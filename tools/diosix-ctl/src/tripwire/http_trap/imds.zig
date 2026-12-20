// IMDS Link-Local Trap Socket & Multiplexed Accept Helper (:80).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const net_http = @import("../../net/http.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");

pub const ImdsAccept = struct {
    cfd: i32,
    caller_cid: ?usize,
    is_imds: bool,
};

pub fn openImdsTrapFd() i32 {
    const ip_be = ssh.parseIpv4(sysconfig.IMDS_LINK_LOCAL_IP) orelse return -1;
    return net_http.peer.bindTcpOnAddr(80, ip_be, "diosix0") catch -1;
}

pub fn acceptPkgWithImds(
    listener: *const net_http.DownstreamListener,
    imds_fd: i32,
) ?ImdsAccept {
    return acceptWithImdsTrap(listener, imds_fd, 10, 2000);
}

pub fn acceptWithImdsTrap(
    listener: *const net_http.DownstreamListener,
    imds_fd: i32,
    timeout_sec: i64,
    poll_ms: i32,
) ?ImdsAccept {
    var fds: [3]linux.pollfd = undefined;
    var nfds: usize = 0;
    for ([_]i32{ listener.uds_fd, listener.br_fd, imds_fd }) |fd| {
        if (fd < 0) continue;
        fds[nfds] = .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 };
        nfds += 1;
    }
    if (nfds == 0) return null;
    const prc: isize = @bitCast(linux.poll(&fds, nfds, poll_ms));
    if (prc <= 0) return null;

    for (fds[0..nfds]) |pfd| {
        if ((pfd.revents & linux.POLL.IN) == 0) continue;
        if (pfd.fd == listener.uds_fd) {
            const acc_s: isize = @bitCast(
                linux.accept4(pfd.fd, null, null, linux.SOCK.CLOEXEC),
            );
            if (acc_s < 0) continue;
            const cfd: i32 = @intCast(acc_s);
            net_http.setSocketTimeouts(cfd, timeout_sec);
            return .{
                .cfd = cfd,
                .caller_cid = net_http.peer.resolveUnixPeerCid(
                    cfd,
                    listener.allow_local_agent,
                ),
                .is_imds = false,
            };
        }
        var peer: linux.sockaddr.in = undefined;
        var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        const acc_s: isize = @bitCast(linux.accept4(
            pfd.fd,
            @ptrCast(&peer),
            &plen,
            linux.SOCK.CLOEXEC,
        ));
        if (acc_s < 0) continue;
        const cfd: i32 = @intCast(acc_s);
        net_http.setSocketTimeouts(cfd, timeout_sec);
        return .{
            .cfd = cfd,
            .caller_cid = net_http.resolvePeerChildCid(peer.addr),
            .is_imds = pfd.fd == imds_fd,
        };
    }
    return null;
}

test "tripwire/http_trap/imds: accepts AF_UNIX SO_PEERCRED listener" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const sp = ".zig-cache/test-http-trap.sock";
    _ = linux.unlink(sp);
    defer _ = linux.unlink(sp);
    const l = try net_http.DownstreamListener.openWithUnix(
        0,
        sp,
        0o600,
        null,
        true,
    );
    defer l.close();
    const cfd = try net_http.peer.connectUnixSocket(sp, 2);
    defer _ = linux.close(cfd);
    const acc = acceptWithImdsTrap(&l, -1, 2, 500).?;
    defer _ = linux.close(acc.cfd);
    try t.expect(!acc.is_imds);
}
