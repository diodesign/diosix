// UDS-Only Root Lifecycle Broker Server & Route-Aware Framing (GAP-102).
//
// Strictly `AF_UNIX` only (`/run/diosix/lifecycle.sock`, `0660 root:agent`),
// authenticated via `SO_PEERCRED`, with disjoint domain mutexes (`vm_mu`,
// `pkg_mu`, `charter_mu`) and unblocked emergency `hold` slots.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const skills_loader = @import("../skills/loader.zig");
const sysconfig = @import("../../sysconfig.zig");
const limits = @import("limits.zig");
const ops = @import("ops.zig");
const types = @import("types.zig");
const dispatch = @import("server/dispatch.zig");

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));
const E_AGAIN: isize = -@as(isize, @backingInt(linux.E.AGAIN));
const AGENT_UID: u32 = net_http.peer.unix.AGENT_UID;
const AGENT_GID: u32 = net_http.peer.unix.AGENT_GID;

var global_shutdown = std.atomic.Value(bool).init(false);

fn handleShutdownSig(_: linux.SIG) callconv(.c) void {
    global_shutdown.store(true, .release);
}

fn installShutdownHandlers() void {
    const sa: linux.Sigaction = .{
        .handler = .{ .handler = handleShutdownSig },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.TERM, &sa, null);
    _ = linux.sigaction(linux.SIG.INT, &sa, null);
}

/// Server-side `SO_PEERCRED` allowlist: UID 0 OR (UID 1000 AND GID 1000),
/// strictly requiring `pid > 1`.
pub fn isAllowedPeerCred(cred: net_http.peer.unix.Ucred) bool {
    if (cred.pid <= 1) return false;
    if (cred.uid == 0) return true;
    return cred.uid == AGENT_UID and cred.gid == AGENT_GID;
}

pub const TestDispatchHook = *const fn (
    ctx: *anyopaque,
    route: types.BrokerRoute,
    body: []const u8,
) ?types.BrokerResponse;

pub const BrokerServerState = struct {
    vm_mu: net_http.Mutex = .{},
    pkg_mu: net_http.Mutex = .{},
    charter_mu: net_http.Mutex = .{},
    pool: limits.ConnPool = .{},
    rate_limiter: limits.RateLimiter = .{},
    term_win: limits.UnitTermWindow = .{},
    test_allow_self_uid: bool = false,
    test_hook: ?TestDispatchHook = null,
    test_hook_ctx: ?*anyopaque = null,
};

fn pollReadReady(fd: i32, deadline_ms: i64) !void {
    while (true) {
        const rem = deadline_ms - common.nowMonotonicMs();
        if (rem <= 0) return error.Timeout;
        const slice: i32 = @intCast(@min(rem, 500));
        var pfds = [1]linux.pollfd{.{
            .fd = fd,
            .events = linux.POLL.IN,
            .revents = 0,
        }};
        const prc: isize = @bitCast(linux.poll(&pfds, 1, slice));
        if (prc == E_INTR) continue;
        if (prc < 0) return error.ReadFailed;
        if (prc == 0) continue;
        const mask = linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR;
        if ((pfds[0].revents & mask) != 0) return;
    }
}

fn hasJsonContentType(headers: []const u8) bool {
    var lines = std.mem.splitSequence(u8, headers, "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const k = common.trimWhitespace(line[0..colon]);
        if (!std.ascii.eqlIgnoreCase(k, "Content-Type")) continue;
        const v = common.trimWhitespace(line[colon + 1 ..]);
        return std.ascii.startsWithIgnoreCase(v, "application/json");
    }
    return false;
}

fn sendErr(
    allocator: std.mem.Allocator,
    cfd: i32,
    status: u16,
    code: []const u8,
    detail: []const u8,
) void {
    const r = types.makeErrorResp(allocator, status, code, detail) catch return;
    defer r.deinit(allocator);
    net_http.writeHttpResponse(
        cfd,
        r.status,
        types.httpReason(r.status),
        "application/json",
        r.body,
    ) catch {};
}

/// Handles one accepted UDS client connection with route-aware header-first
/// reading and 2-tier emergency `hold` pool promotion.
pub fn handleClientFd(
    allocator: std.mem.Allocator,
    state: *BrokerServerState,
    cfd: i32,
) void {
    const cred = net_http.peer.unix.queryUnixPeerCred(cfd) catch {
        sendErr(allocator, cfd, 403, "peer_auth_failed", "SO_PEERCRED failed");
        ops.appendAuditLog(std.math.maxInt(u32), -1, "unknown", 403, "peer");
        return;
    };
    const allowed = isAllowedPeerCred(cred) or
        (state.test_allow_self_uid and cred.uid == linux.geteuid() and
            cred.pid > 1);
    if (!allowed) {
        sendErr(allocator, cfd, 403, "peer_auth_failed", "peer uid/gid denied");
        ops.appendAuditLog(cred.uid, cred.pid, "unknown", 403, "peer_auth");
        return;
    }

    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    var chunk: [2048]u8 = undefined;
    var hdr_end_opt: ?usize = null;
    const hdr_deadline = common.nowMonotonicMs() +| 3_000;

    while (hdr_end_opt == null) {
        if (buf.items.len > limits.MAX_HEADER_BYTES) {
            return sendErr(allocator, cfd, 400, "headers_too_large", "hdr>8K");
        }
        pollReadReady(cfd, hdr_deadline) catch {
            return sendErr(allocator, cfd, 400, "header_timeout", "timeout");
        };
        const rs: isize = @bitCast(
            linux.recvfrom(cfd, &chunk, chunk.len, 0, null, null),
        );
        if (rs == E_INTR or rs == E_AGAIN) continue;
        if (rs <= 0) return;
        const n: usize = @intCast(rs);
        if (buf.items.len + n > limits.MAX_HEADER_BYTES + 4096) {
            return sendErr(allocator, cfd, 400, "headers_too_large", "hdr cap");
        }
        buf.appendSlice(allocator, chunk[0..n]) catch return;
        if (std.mem.indexOf(u8, buf.items, "\r\n\r\n")) |hend| {
            if (hend > limits.MAX_HEADER_BYTES) {
                return sendErr(allocator, cfd, 400, "headers_too_large", "hdr");
            }
            hdr_end_opt = hend;
        }
    }
    const hend = hdr_end_opt.?;
    const hdr_bytes = buf.items[0..hend];
    const cl_opt = net_http.parseContentLengthHeader(hdr_bytes) catch {
        return sendErr(allocator, cfd, 400, "invalid_http_header", "bad hdr");
    };
    const cl = cl_opt orelse 0;

    const line_end = std.mem.indexOf(u8, hdr_bytes, "\r\n") orelse
        hdr_bytes.len;
    const req_line = hdr_bytes[0..line_end];
    var parts = std.mem.splitScalar(u8, req_line, ' ');
    const method = parts.next() orelse
        return sendErr(allocator, cfd, 400, "invalid_request", "no method");
    const target_path = parts.next() orelse
        return sendErr(allocator, cfd, 400, "invalid_request", "missing path");
    const version = parts.next() orelse
        return sendErr(allocator, cfd, 400, "invalid_request", "missing ver");
    if (parts.next() != null or !net_http.isValidHttpMethod(method) or
        net_http.hasControlOrWhitespace(target_path) or
        (!std.mem.eql(u8, version, "HTTP/1.1") and
            !std.mem.eql(u8, version, "HTTP/1.0")))
    {
        return sendErr(allocator, cfd, 400, "invalid_request", "bad req line");
    }

    const route = types.BrokerRoute.fromPath(target_path) orelse {
        return sendErr(allocator, cfd, 404, "not_found", "unknown route");
    };
    if (!std.mem.eql(u8, method, route.expectedMethod())) {
        return sendErr(allocator, cfd, 405, "method_not_allowed", "bad method");
    }
    if (std.mem.eql(u8, method, "POST") and !hasJsonContentType(hdr_bytes)) {
        return sendErr(
            allocator,
            cfd,
            400,
            "invalid_content_type",
            "POST requires application/json",
        );
    }

    const is_hold = route == .@"/v1/lifecycle/hold";
    const tier = state.pool.tryAcquireRoute(is_hold) orelse {
        ops.appendAuditLog(cred.uid, cred.pid, route.shortName(), 429, "pool");
        return sendErr(allocator, cfd, 429, "too_many_connections", "full");
    };
    defer state.pool.releaseRoute(tier);

    const rlim = limits.limitsFor(route);
    if (cl > rlim.max_body) {
        ops.appendAuditLog(cred.uid, cred.pid, route.shortName(), 413, "size");
        return sendErr(allocator, cfd, 413, "payload_too_large", "too big");
    }

    const body_start = hend + 4;
    const total_need = body_start + cl;
    const body_deadline = common.nowMonotonicMs() +|
        (rlim.body_deadline_sec *| 1000);
    while (buf.items.len < total_need) {
        pollReadReady(cfd, body_deadline) catch {
            return sendErr(allocator, cfd, 400, "body_timeout", "body timeout");
        };
        const rs: isize = @bitCast(
            linux.recvfrom(cfd, &chunk, chunk.len, 0, null, null),
        );
        if (rs == E_INTR or rs == E_AGAIN) continue;
        if (rs <= 0) {
            return sendErr(allocator, cfd, 400, "truncated_body", "short body");
        }
        const take: usize = @min(
            @as(usize, @intCast(rs)),
            total_need - buf.items.len,
        );
        buf.appendSlice(allocator, chunk[0..take]) catch return;
    }

    const rname = route.shortName();
    const resp = dispatch.dispatchRoute(
        allocator,
        state,
        route,
        buf.items[body_start..total_need],
    ) catch |e| {
        ops.appendAuditLog(cred.uid, cred.pid, rname, 500, @errorName(e));
        return sendErr(allocator, cfd, 500, "internal_error", @errorName(e));
    };
    defer resp.deinit(allocator);
    ops.appendAuditLog(cred.uid, cred.pid, rname, resp.status, resp.code);
    net_http.writeHttpResponse(
        cfd,
        resp.status,
        types.httpReason(resp.status),
        "application/json",
        resp.body,
    ) catch {};
}

const WorkerCtx = struct { state: *BrokerServerState, cfd: i32 };

fn workerEntry(ctx: WorkerCtx) void {
    defer {
        _ = linux.close(ctx.cfd);
        ctx.state.pool.releaseAccepted();
    }
    handleClientFd(std.heap.page_allocator, ctx.state, ctx.cfd);
}

fn validateRunDirRootOwned() !void {
    if (builtin.is_test) return;
    common.ensureDirRecursive(sysconfig.RUN_DIOSIX_DIR);
    const dfd = skills_loader.openAbsoluteDirNoFollow(
        sysconfig.RUN_DIOSIX_DIR,
    ) catch return error.UnsafeRunDir;
    defer _ = linux.close(dfd);
    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(linux.statx(
        dfd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true, .UID = true },
        &st,
    ));
    if (sx < 0 or !st.mask.TYPE or !st.mask.MODE or !st.mask.UID) {
        return error.UnsafeRunDir;
    }
    if (!linux.S.ISDIR(@as(linux.mode_t, st.mode)) or
        st.uid != 0 or (st.mode & 0o022) != 0) return error.UnsafeRunDir;
}

const SockIdentity = struct { dev_major: u32, dev_minor: u32, ino: u64 };

fn statSockIdentity(path: []const u8) ?SockIdentity {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &pbuf) orelse return null;
    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(linux.statx(
        linux.AT.FDCWD,
        pz.ptr,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .TYPE = true, .INO = true },
        &st,
    ));
    if (sx < 0 or !st.mask.TYPE or !st.mask.INO) return null;
    if (!linux.S.ISSOCK(@as(linux.mode_t, st.mode))) return null;
    return .{
        .dev_major = st.dev_major,
        .dev_minor = st.dev_minor,
        .ino = st.ino,
    };
}

fn unlinkSockIfMatching(path: []const u8, id: SockIdentity) void {
    const cur = statSockIdentity(path) orelse return;
    if (cur.dev_major != id.dev_major or cur.dev_minor != id.dev_minor or
        cur.ino != id.ino) return;
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(path, &pbuf)) |pz| _ = linux.unlink(pz.ptr);
}

/// Unlinks `path` ONLY if its recorded PID still matches `linux.getpid()`,
/// preventing a stopping broker from unlinking a restarted broker's PID file.
pub fn unlinkPidFileIfSelf(path: []const u8) void {
    const raw = common.readBinaryFile(path, 128) catch return;
    defer common.unmapBinaryFile(raw);
    var tok = std.mem.tokenizeAny(u8, common.trimWhitespace(raw), " \t\r\n");
    const pid_s = tok.next() orelse return;
    const recorded = std.fmt.parseInt(linux.pid_t, pid_s, 10) catch return;
    if (recorded != linux.getpid()) return;
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(path, &pbuf)) |pz| _ = linux.unlink(pz.ptr);
}

/// Runs the UDS-only UID 0 lifecycle broker daemon (synchronous bind-before-
/// fork when `daemon == true`).
pub fn runBrokerServer(daemon: bool) !void {
    if (!builtin.is_test and linux.geteuid() != 0) {
        return error.PermissionDenied;
    }
    try validateRunDirRootOwned();

    var startup_lk = try common.FileLock.acquireExclusive(
        sysconfig.LIFECYCLE_LOCK_PATH,
    );
    var lock_held = true;
    defer if (lock_held) startup_lk.release();

    if (net_http.isPidFileRunning(sysconfig.LIFECYCLE_PID_PATH) != null) return;

    const uds_fd = try net_http.peer.unix.openUnixListener(
        sysconfig.LIFECYCLE_SOCK_PATH,
        0o660,
        AGENT_GID,
    );
    errdefer _ = linux.close(uds_fd);
    const sock_id = statSockIdentity(sysconfig.LIFECYCLE_SOCK_PATH);

    if (daemon) {
        const am_child = try net_http.daemonizeServer(
            uds_fd,
            sysconfig.LIFECYCLE_PID_PATH,
            sysconfig.LIFECYCLE_LOG_PATH,
        );
        if (!am_child) return;
        startup_lk.release();
        lock_held = false;
    } else {
        net_http.writePidFile(sysconfig.LIFECYCLE_PID_PATH, linux.getpid());
        startup_lk.release();
        lock_held = false;
    }

    global_shutdown.store(false, .release);
    installShutdownHandlers();

    var state = BrokerServerState{};
    defer {
        _ = linux.close(uds_fd);
        if (sock_id) |sid| {
            unlinkSockIfMatching(sysconfig.LIFECYCLE_SOCK_PATH, sid);
        }
        unlinkPidFileIfSelf(sysconfig.LIFECYCLE_PID_PATH);
    }

    while (!global_shutdown.load(.acquire)) {
        var pfd = [1]linux.pollfd{.{
            .fd = uds_fd,
            .events = linux.POLL.IN,
            .revents = 0,
        }};
        const prc: isize = @bitCast(linux.poll(&pfd, 1, 250));
        if (prc <= 0 or (pfd[0].revents & linux.POLL.IN) == 0) continue;

        const cfd_s: isize = @bitCast(
            linux.accept4(uds_fd, null, null, linux.SOCK.CLOEXEC),
        );
        if (cfd_s < 0) continue;
        const cfd: i32 = @intCast(cfd_s);
        if (!state.pool.tryAccept()) {
            sendErr(
                std.heap.page_allocator,
                cfd,
                429,
                "too_many_connections",
                "max",
            );
            _ = linux.close(cfd);
            continue;
        }
        const th = std.Thread.spawn(
            .{ .stack_size = limits.WORKER_STACK_BYTES },
            workerEntry,
            .{WorkerCtx{ .state = &state, .cfd = cfd }},
        ) catch {
            _ = linux.close(cfd);
            state.pool.releaseAccepted();
            continue;
        };
        th.detach();
    }

    var wait_i: usize = 0;
    while (state.pool.activeCount() > 0 and wait_i < 20) : (wait_i += 1) {
        var ts = linux.timespec{ .sec = 0, .nsec = 50_000_000 };
        _ = linux.nanosleep(&ts, null);
    }
}

test "agent/broker/server: wires dispatch and server unit tests" {
    std.testing.refAllDecls(@This());
    _ = dispatch;
    _ = @import("server/tests.zig");
}
