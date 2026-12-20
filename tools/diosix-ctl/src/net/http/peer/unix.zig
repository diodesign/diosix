// Local Unix Domain Socket Transport & Kernel SO_PEERCRED Authentication.
//
// Replaces unauthenticated loopback TCP (`127.0.0.1 -> caller_cid = 0`) with
// kernel-enforced `SO_PEERCRED` UID attribution so UID 0 maps to `CID_PARENT`
// (`0`) and UID 1000 (`agent`) maps to restricted `CID_SELF` (`1`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../../common.zig");
const net_http = @import("../../http.zig");
const ssh = @import("../../../ssh.zig");
const peer = @import("../peer.zig");

pub const AGENT_UID: u32 = 1000;
pub const AGENT_GID: u32 = 1000;
const LISTEN_BACKLOG: u32 = 32;
const MAX_RESP_HEADER_BYTES: usize = 16 * 1024;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const Ucred = extern struct {
    pid: i32 = -1,
    uid: u32 = std.math.maxInt(u32),
    gid: u32 = std.math.maxInt(u32),
};

pub const LocalCallerRole = enum {
    root_parent,
    local_agent,
    denied,
};

pub fn classifyLocalUid(uid: u32) LocalCallerRole {
    if (uid == 0) return .root_parent;
    if (uid == AGENT_UID) return .local_agent;
    return .denied;
}

pub fn queryUnixPeerCred(fd: i32) !Ucred {
    var cred = Ucred{};
    var len: linux.socklen_t = @sizeOf(Ucred);
    const rc: isize = @bitCast(linux.getsockopt(
        fd,
        linux.SOL.SOCKET,
        linux.SO.PEERCRED,
        @ptrCast(&cred),
        &len,
    ));
    if (rc < 0 or len < @sizeOf(Ucred)) return error.PeerCredFailed;
    return cred;
}

pub fn resolveUnixPeerCid(fd: i32, allow_local_agent: bool) ?usize {
    const cred = queryUnixPeerCred(fd) catch return null;
    return switch (classifyLocalUid(cred.uid)) {
        .root_parent => common.CID_PARENT,
        .local_agent => if (allow_local_agent) common.CID_SELF else null,
        .denied => null,
    };
}

fn fillUnixSockaddr(sock_path: []const u8) !linux.sockaddr.un {
    var addr = linux.sockaddr.un{
        .family = linux.AF.UNIX,
        .path = @splat(0),
    };
    if (sock_path.len == 0 or sock_path.len >= addr.path.len) {
        return error.PathTooLong;
    }
    for (sock_path) |c| {
        if (c == 0) return error.InvalidPath;
    }
    @memcpy(addr.path[0..sock_path.len], sock_path);
    return addr;
}

pub fn unlinkExistingSocketOnly(sock_path: []const u8) !void {
    var pbuf: [128]u8 = undefined;
    const pz = common.toPathZ(sock_path, &pbuf) orelse
        return error.PathTooLong;
    var st: linux.Statx = undefined;
    const rc: isize = @bitCast(linux.statx(
        linux.AT.FDCWD,
        pz.ptr,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .TYPE = true },
        &st,
    ));
    if (rc < 0) return;
    if (!st.mask.TYPE or !linux.S.ISSOCK(@as(linux.mode_t, st.mode))) {
        return error.RefusingNonSocketPath;
    }
    _ = linux.unlink(pz.ptr);
}

pub fn openUnixListener(
    sock_path: []const u8,
    mode: linux.mode_t,
    gid_opt: ?linux.gid_t,
) !i32 {
    common.ensureParentDir(sock_path);
    try unlinkExistingSocketOnly(sock_path);
    var addr = try fillUnixSockaddr(sock_path);

    const stype = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.UNIX, stype, 0));
    if (fd_s < 0) return error.SocketFailed;
    const fd: i32 = @intCast(fd_s);
    errdefer _ = linux.close(fd);

    // Set umask to (~mode & 0o777) around bind() so the socket is created
    // atomically with exact permissions without calling symlink-following
    // fchmodat (DSX-052 / DSX-044).
    const bind_umask: usize = @as(usize, ~mode) & 0o777;
    const prev_mask = linux.syscall1(.umask, bind_umask);
    const b_rc: isize = @bitCast(
        linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)),
    );
    _ = linux.syscall1(.umask, prev_mask);
    if (b_rc < 0) return error.BindFailed;

    var pbuf: [128]u8 = undefined;
    if (common.toPathZ(sock_path, &pbuf)) |pz| {
        if (linux.geteuid() == 0) {
            const gid: linux.gid_t = gid_opt orelse 0;
            _ = linux.fchownat(
                linux.AT.FDCWD,
                pz.ptr,
                0,
                gid,
                linux.AT.SYMLINK_NOFOLLOW,
            );
        }
        var st: linux.Statx = undefined;
        const sx: isize = @bitCast(linux.statx(
            linux.AT.FDCWD,
            pz.ptr,
            linux.AT.SYMLINK_NOFOLLOW,
            .{ .TYPE = true },
            &st,
        ));
        if (sx < 0 or !st.mask.TYPE or
            !linux.S.ISSOCK(@as(linux.mode_t, st.mode)))
        {
            return error.RefusingNonSocketPath;
        }
    }

    const l_rc: isize = @bitCast(linux.listen(fd, LISTEN_BACKLOG));
    if (l_rc < 0) return error.ListenFailed;
    return fd;
}

pub fn connectUnixSocket(sock_path: []const u8, timeout_sec: i64) !i32 {
    var addr = try fillUnixSockaddr(sock_path);
    const stype = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.UNIX, stype, 0));
    if (fd_s < 0) return error.SocketFailed;
    const fd: i32 = @intCast(fd_s);
    errdefer _ = linux.close(fd);
    peer.setSocketTimeouts(fd, timeout_sec);

    const c_rc: isize = @bitCast(
        linux.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.un)),
    );
    if (c_rc < 0) return error.ConnectFailed;
    return fd;
}

pub fn httpUnixClientRequestWithTimeout(
    allocator: std.mem.Allocator,
    sock_path: []const u8,
    method: []const u8,
    path: []const u8,
    content_type: ?[]const u8,
    req_body: []const u8,
    max_resp: usize,
    timeout_sec: i64,
) !net_http.HttpResponse {
    const ct = content_type orelse "application/octet-stream";
    if (!net_http.isValidHttpMethod(method) or path.len == 0 or
        net_http.hasControlOrWhitespace(path) or
        net_http.hasControlOrCrlf(ct))
    {
        return error.InvalidHttpHeader;
    }
    const fd = try connectUnixSocket(sock_path, timeout_sec);
    defer _ = linux.close(fd);

    const req_hdr = if (req_body.len > 0)
        try allocator.print(
            "{s} {s} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {s}\r\n" ++
                "Content-Length: {d}\r\nConnection: close\r\n\r\n",
            .{ method, path, ct, req_body.len },
        )
    else
        try allocator.print(
            "{s} {s} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            .{ method, path },
        );
    defer allocator.free(req_hdr);
    try net_http.writeAllFd(fd, req_hdr);
    if (req_body.len > 0) try net_http.writeAllFd(fd, req_body);

    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(allocator);
    const cap = std.math.add(usize, max_resp, MAX_RESP_HEADER_BYTES) catch
        std.math.maxInt(usize);
    var chunk: [4096]u8 = undefined;
    while (true) {
        const rr: isize = @bitCast(
            linux.recvfrom(fd, &chunk, chunk.len, 0, null, null),
        );
        if (rr == E_INTR) continue;
        if (rr < 0) return error.ReadFailed;
        if (rr == 0) break;
        const n: usize = @intCast(rr);
        if (raw.items.len + n > cap) return error.ResponseTooLarge;
        try raw.appendSlice(allocator, chunk[0..n]);
    }
    const sep = std.mem.indexOf(u8, raw.items, "\r\n\r\n") orelse
        return error.InvalidHttpResponse;
    const hdr = raw.items[0..sep];
    const le = std.mem.indexOf(u8, hdr, "\r\n") orelse hdr.len;
    var tok = std.mem.tokenizeScalar(u8, hdr[0..le], ' ');
    _ = tok.next() orelse return error.InvalidHttpResponse;
    const st_s = tok.next() orelse return error.InvalidHttpResponse;
    const st = std.fmt.parseInt(u16, st_s, 10) catch
        return error.InvalidHttpResponse;
    const cl_opt = try net_http.parseContentLengthHeader(hdr);
    const body = raw.items[sep + 4 ..];
    const end_idx: usize = if (cl_opt) |cl| blk: {
        if (body.len < cl) return error.TruncatedHttpBody;
        break :blk cl;
    } else body.len;
    if (end_idx > max_resp) return error.ResponseTooLarge;
    return .{ .status = st, .body = try allocator.dupe(u8, body[0..end_idx]) };
}

pub const AcceptedClient = struct {
    cfd: i32,
    caller_cid: ?usize,
    peer_uid: ?u32 = null,
};

pub const DownstreamListener = struct {
    br_fd: i32 = -1,
    uds_fd: i32 = -1,
    allow_local_agent: bool = false,

    pub fn openWithUnix(
        port: u16,
        sock_path: []const u8,
        sock_mode: linux.mode_t,
        gid_opt: ?linux.gid_t,
        allow_local_agent: bool,
    ) !DownstreamListener {
        const uds_fd = try openUnixListener(sock_path, sock_mode, gid_opt);
        errdefer _ = linux.close(uds_fd);
        const lo_ip = ssh.parseIpv4("127.0.0.1") orelse 0;
        var br_fd: i32 = -1;
        if (port > 0) {
            if (peer.queryIfaceIpv4("diosix0")) |br_ip| {
                if (br_ip != lo_ip) {
                    br_fd = peer.bindTcpOnAddr(port, br_ip, "diosix0") catch -1;
                }
            }
        }
        return .{
            .br_fd = br_fd,
            .uds_fd = uds_fd,
            .allow_local_agent = allow_local_agent,
        };
    }

    pub fn close(self: *const DownstreamListener) void {
        if (self.br_fd >= 0) _ = linux.close(self.br_fd);
        if (self.uds_fd >= 0) _ = linux.close(self.uds_fd);
    }

    pub fn accept(
        self: *const DownstreamListener,
        timeout_sec: i64,
    ) ?AcceptedClient {
        var fds: [2]linux.pollfd = undefined;
        var kinds: [2]u8 = undefined;
        var nfds: usize = 0;
        if (self.uds_fd >= 0) {
            fds[nfds] = .{
                .fd = self.uds_fd,
                .events = linux.POLL.IN,
                .revents = 0,
            };
            kinds[nfds] = 0;
            nfds += 1;
        }
        if (self.br_fd >= 0) {
            fds[nfds] = .{
                .fd = self.br_fd,
                .events = linux.POLL.IN,
                .revents = 0,
            };
            kinds[nfds] = 1;
            nfds += 1;
        }
        if (nfds == 0) return null;
        const prc: isize = @bitCast(linux.poll(&fds, nfds, -1));
        if (prc <= 0) return null;
        for (0..nfds) |idx| {
            if ((fds[idx].revents & linux.POLL.IN) == 0) continue;
            if (kinds[idx] == 0) {
                const acc_s: isize = @bitCast(
                    linux.accept4(fds[idx].fd, null, null, linux.SOCK.CLOEXEC),
                );
                if (acc_s < 0) continue;
                const cfd: i32 = @intCast(acc_s);
                peer.setSocketTimeouts(cfd, timeout_sec);
                const cred = queryUnixPeerCred(cfd) catch {
                    return .{ .cfd = cfd, .caller_cid = null };
                };
                const cid = resolveUnixPeerCid(cfd, self.allow_local_agent);
                return .{
                    .cfd = cfd,
                    .caller_cid = cid,
                    .peer_uid = cred.uid,
                };
            }
            var sa: linux.sockaddr.in = undefined;
            var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            const acc_s: isize = @bitCast(linux.accept4(
                fds[idx].fd,
                @ptrCast(&sa),
                &plen,
                linux.SOCK.CLOEXEC,
            ));
            if (acc_s < 0) continue;
            const cfd: i32 = @intCast(acc_s);
            peer.setSocketTimeouts(cfd, timeout_sec);
            const cid = peer.resolvePeerChildCid(sa.addr);
            return .{ .cfd = cfd, .caller_cid = cid, .peer_uid = null };
        }
        return null;
    }
};

pub fn daemonizeListener(
    listener: *const DownstreamListener,
    pid_path: []const u8,
    log_path: []const u8,
) !bool {
    return peer.daemonizeServer(
        listener.uds_fd,
        listener.br_fd,
        pid_path,
        log_path,
    );
}

test "net/http/peer/unix: SO_PEERCRED role mapping & HTTP-over-UDS" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expectEqual(LocalCallerRole.root_parent, classifyLocalUid(0));
    try t.expectEqual(LocalCallerRole.local_agent, classifyLocalUid(1000));
    try t.expectEqual(LocalCallerRole.denied, classifyLocalUid(65534));
    try t.expectEqual(LocalCallerRole.denied, classifyLocalUid(1001));

    const sock_p = ".zig-cache/test-peercred.sock";
    _ = linux.unlink(sock_p);
    defer _ = linux.unlink(sock_p);

    const lfd = try openUnixListener(sock_p, 0o600, null);
    defer _ = linux.close(lfd);

    const Srv = struct {
        fd: i32,
        got_uid: u32 = std.math.maxInt(u32),
        got_pid: i32 = -1,
        fn run(self: *@This()) void {
            const cfd_s: isize = @bitCast(
                linux.accept4(self.fd, null, null, linux.SOCK.CLOEXEC),
            );
            if (cfd_s < 0) return;
            const cfd: i32 = @intCast(cfd_s);
            defer _ = linux.close(cfd);
            if (queryUnixPeerCred(cfd)) |cred| {
                self.got_uid = cred.uid;
                self.got_pid = cred.pid;
            } else |_| {}
            var rbuf: [256]u8 = undefined;
            _ = linux.recvfrom(cfd, &rbuf, rbuf.len, 0, null, null);
            net_http.writeHttpResponse(
                cfd,
                200,
                "OK",
                "application/json",
                "{\"ok\":true}",
            ) catch {};
        }
    };
    var srv = Srv{ .fd = lfd };
    const th = try std.Thread.spawn(.{}, Srv.run, .{&srv});
    const resp = try httpUnixClientRequestWithTimeout(
        t.allocator,
        sock_p,
        "GET",
        "/v1/status",
        null,
        "",
        4096,
        5,
    );
    defer resp.deinit(t.allocator);
    th.join();

    try t.expectEqual(@as(u16, 200), resp.status);
    try t.expectEqualStrings("{\"ok\":true}", resp.body);
    try t.expectEqual(linux.geteuid(), srv.got_uid);
    try t.expectEqual(linux.getpid(), srv.got_pid);
}
