// Real Loopback TCP Socket HTTP Tests for Parent Message Board (`dsx board`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const testing = std.testing;
const board_server = @import("../board/server.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");

const NO_CID: usize = std.math.maxInt(usize);

const LoopbackBoardHarness = struct {
    listen_fd: i32,
    port: u16,
    stop: std.atomic.Value(bool),
    next_cid: std.atomic.Value(usize),
    policy_path: []const u8,
    store_path: []const u8,
    thread: ?std.Thread = null,

    fn serverLoop(self: *LoopbackBoardHarness) void {
        const alloc = std.heap.page_allocator;
        while (!self.stop.load(.acquire)) {
            var fds = [_]linux.pollfd{.{
                .fd = self.listen_fd,
                .events = linux.POLL.IN,
                .revents = 0,
            }};
            const prc: isize = @bitCast(linux.poll(&fds, 1, 20));
            if (prc <= 0) continue;
            var sa: linux.sockaddr.in = undefined;
            var sl: linux.socklen_t = @sizeOf(linux.sockaddr.in);
            const cfd_s: isize = @bitCast(linux.accept4(
                self.listen_fd,
                @ptrCast(&sa),
                &sl,
                linux.SOCK.CLOEXEC,
            ));
            if (cfd_s < 0) continue;
            const cfd: i32 = @intCast(cfd_s);
            defer _ = linux.close(cfd);

            const raw_cid = self.next_cid.load(.acquire);
            const cid_opt: ?usize = if (raw_cid == NO_CID) null else raw_cid;
            board_server.handleBoardClient(
                alloc,
                cfd,
                cid_opt,
                self.policy_path,
                self.store_path,
            );
        }
    }
};

fn bindLoopbackEphemeral() !struct { fd: i32, port: u16 } {
    const lo = std.mem.nativeToBig(u32, 0x7f000001);
    const fd = try net_http.peer.bindTcpOnAddr(0, lo, null);
    errdefer _ = linux.close(fd);
    var sa: linux.sockaddr.in = undefined;
    var sl: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    const rc: isize = @bitCast(linux.getsockname(fd, @ptrCast(&sa), &sl));
    if (rc < 0) return error.GetsocknameFailed;
    return .{ .fd = fd, .port = std.mem.bigToNative(u16, sa.port) };
}

test "board_http: real loopback HTTP isolation, DAG provenance & smuggling" {
    const alloc = testing.allocator;
    const base_dir = ".zig-cache/test-board-http";
    const store_path = base_dir ++ "/board.jsonl";
    const policy_path = base_dir ++ "/policy.toml";
    common.ensureDirRecursive(base_dir);
    defer {
        _ = linux.unlink(store_path);
        _ = linux.unlink(base_dir ++ "/board.jsonl.lock");
        _ = linux.unlink(policy_path);
        _ = linux.rmdir(base_dir);
    }
    _ = linux.unlink(store_path);
    _ = linux.unlink(policy_path);

    const bound = try bindLoopbackEphemeral();
    defer _ = linux.close(bound.fd);

    var harness = LoopbackBoardHarness{
        .listen_fd = bound.fd,
        .port = bound.port,
        .stop = std.atomic.Value(bool).init(false),
        .next_cid = std.atomic.Value(usize).init(0),
        .policy_path = policy_path,
        .store_path = store_path,
    };
    harness.thread = try std.Thread.spawn(
        .{},
        LoopbackBoardHarness.serverLoop,
        .{&harness},
    );
    defer {
        harness.stop.store(true, .release);
        if (harness.thread) |th| th.join();
    }

    const lo = std.mem.nativeToBig(u32, 0x7f000001);

    // 1. Parent (cid=0) posts task targeted strictly to child cid=2.
    harness.next_cid.store(0, .release);
    const r1 = try net_http.httpClientRequest(
        alloc,
        lo,
        bound.port,
        "POST",
        "/v1/messages",
        "application/json",
        "{\"topic\":\"task\",\"target_cid\":2,\"body\":\"DEPLOY_WORK\"}",
        16 * 1024,
    );
    defer r1.deinit(alloc);
    try testing.expectEqual(@as(u16, 201), r1.status);
    const PostRcpt = struct { hash: []const u8 };
    const rcpt1 = try std.json.parseFromSlice(
        PostRcpt,
        alloc,
        r1.body,
        .{ .ignore_unknown_fields = true },
    );
    defer rcpt1.deinit();

    // Child cid=2 sees it; sibling cid=3 MUST NOT see it.
    harness.next_cid.store(2, .release);
    const g2 = try net_http.httpClientRequest(
        alloc,
        lo,
        bound.port,
        "GET",
        "/v1/messages?topic=task",
        null,
        "",
        16 * 1024,
    );
    defer g2.deinit(alloc);
    try testing.expectEqual(@as(u16, 200), g2.status);
    try testing.expect(std.mem.indexOf(u8, g2.body, "DEPLOY_WORK") != null);

    harness.next_cid.store(3, .release);
    const g3 = try net_http.httpClientRequest(
        alloc,
        lo,
        bound.port,
        "GET",
        "/v1/messages?topic=task",
        null,
        "",
        16 * 1024,
    );
    defer g3.deinit(alloc);
    try testing.expectEqual(@as(u16, 200), g3.status);
    try testing.expect(std.mem.indexOf(u8, g3.body, "DEPLOY_WORK") == null);

    // 2. Child cid=2 denied parent-only topics & sibling messaging (403).
    harness.next_cid.store(2, .release);
    for ([_][]const u8{
        "{\"topic\":\"contract\",\"target_cid\":0,\"body\":\"spoof\"}",
        "{\"topic\":\"charter\",\"target_cid\":0,\"body\":\"spoof\"}",
        "{\"topic\":\"task\",\"target_cid\":0,\"body\":\"spoof\"}",
        "{\"topic\":\"ops\",\"target_cid\":3,\"body\":\"collude\"}",
    }) |bad_body| {
        const rf = try net_http.httpClientRequest(
            alloc,
            lo,
            bound.port,
            "POST",
            "/v1/messages",
            "application/json",
            bad_body,
            16 * 1024,
        );
        defer rf.deinit(alloc);
        try testing.expectEqual(@as(u16, 403), rf.status);
    }

    // 3. Causal DAG provenance: valid input hash succeeds; unknown hash fails.
    const valid_ops = try alloc.print(
        "{{\"topic\":\"ops\",\"target_cid\":0,\"body\":\"DONE\"," ++
            "\"inputs\":[\"{s}\"]}}",
        .{rcpt1.value.hash},
    );
    defer alloc.free(valid_ops);
    const ro = try net_http.httpClientRequest(
        alloc,
        lo,
        bound.port,
        "POST",
        "/v1/messages",
        "application/json",
        valid_ops,
        16 * 1024,
    );
    defer ro.deinit(alloc);
    try testing.expectEqual(@as(u16, 201), ro.status);

    const st = try net_http.httpClientRequest(
        alloc,
        lo,
        bound.port,
        "GET",
        "/v1/status",
        null,
        "",
        16 * 1024,
    );
    defer st.deinit(alloc);
    try testing.expect(
        std.mem.indexOf(u8, st.body, "\"chain_valid\":true") != null,
    );

    const bad_inp = "{\"topic\":\"ops\",\"target_cid\":0,\"body\":\"x\"," ++
        "\"inputs\":[\"00000000000000000000000000000000" ++
        "00000000000000000000000000000000\"]}";
    const ri = try net_http.httpClientRequest(
        alloc,
        lo,
        bound.port,
        "POST",
        "/v1/messages",
        "application/json",
        bad_inp,
        16 * 1024,
    );
    defer ri.deinit(alloc);
    try testing.expectEqual(@as(u16, 400), ri.status);

    // 4. Control-char injection rejected (400), unauth caller rejected (403).
    const ansi = try net_http.httpClientRequest(
        alloc,
        lo,
        bound.port,
        "POST",
        "/v1/messages",
        "application/json",
        "{\"topic\":\"ops\",\"target_cid\":0,\"body\":\"bad\\u001b[31m\"}",
        16 * 1024,
    );
    defer ansi.deinit(alloc);
    try testing.expectEqual(@as(u16, 400), ansi.status);

    harness.next_cid.store(NO_CID, .release);
    const unauth = try net_http.httpClientRequest(
        alloc,
        lo,
        bound.port,
        "GET",
        "/v1/status",
        null,
        "",
        16 * 1024,
    );
    defer unauth.deinit(alloc);
    try testing.expectEqual(@as(u16, 403), unauth.status);

    // 5. Request smuggling via Transfer-Encoding: chunked rejected (400).
    harness.next_cid.store(0, .release);
    const sfd_s: isize = @bitCast(
        linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0),
    );
    try testing.expect(sfd_s >= 0);
    const sfd: i32 = @intCast(sfd_s);
    defer _ = linux.close(sfd);
    var caddr: linux.sockaddr.in = .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, bound.port),
        .addr = lo,
        .zero = @splat(0),
    };
    const crc: isize = @bitCast(
        linux.connect(sfd, @ptrCast(&caddr), @sizeOf(linux.sockaddr.in)),
    );
    try testing.expectEqual(@as(isize, 0), crc);
    try net_http.writeAllFd(
        sfd,
        "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\n" ++
            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    var resp_buf: [256]u8 = undefined;
    const rlen: isize = @bitCast(linux.read(sfd, &resp_buf, resp_buf.len));
    try testing.expect(rlen > 12);
    try testing.expect(
        std.mem.startsWith(u8, resp_buf[0..@intCast(rlen)], "HTTP/1.1 400 "),
    );
}
