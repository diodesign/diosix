// Parent-Moderated Anti-Collusion Message Board HTTP Server.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const store = @import("store.zig");
const tw_http = @import("../tripwire/http_trap.zig");

const MAX_POST_REQ_BYTES: usize = 128 * 1024;

const PostPayload = struct {
    topic: []const u8 = "general",
    target_cid: usize = 0,
    body: []const u8,
    inputs: []const []const u8 = &.{},
};

pub fn extractQueryParam(query: []const u8, key: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, query, '&');
    while (it.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], key)) return pair[eq + 1 ..];
    }
    return null;
}

fn writeJsonErr(
    cfd: i32,
    status: u16,
    reason: []const u8,
    msg: []const u8,
) void {
    var buf: [256]u8 = undefined;
    const body = std.fmt.bufPrint(&buf, "{{\"error\":\"{s}\"}}\n", .{msg}) catch
        "{\"error\":\"request_failed\"}\n";
    net_http.writeHttpResponse(
        cfd,
        status,
        reason,
        "application/json",
        body,
    ) catch {};
}

fn handleGetStatus(
    allocator: std.mem.Allocator,
    cfd: i32,
    caller_cid: usize,
    store_path: []const u8,
) void {
    var st = store.loadStore(allocator, store_path) catch {
        return writeJsonErr(cfd, 500, "Internal Server Error", "load_failed");
    };
    defer st.deinit(allocator);
    // DSX-056: child callers see only their visible message count (no global
    // count or global head_hash covert signaling channel).
    const body = if (caller_cid >= common.CID_FIRST_CHILD) blk: {
        const vis_cnt = store.visibility.countVisibleEntries(
            st.entries.items,
            caller_cid,
        );
        break :blk allocator.print(
            "{{\"ok\":true,\"caller_cid\":{d},\"message_count\":{d}," ++
                "\"chain_valid\":{}}}\n",
            .{ caller_cid, vis_cnt, st.chain_valid },
        ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    } else allocator.print(
        "{{\"ok\":true,\"caller_cid\":{d},\"message_count\":{d}," ++
            "\"chain_valid\":{},\"head_hash\":\"{s}\"}}\n",
        .{ caller_cid, st.entries.items.len, st.chain_valid, st.head_hash },
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(body);
    net_http.writeHttpResponse(cfd, 200, "OK", "application/json", body) catch
        {};
}

fn handleGetMessages(
    allocator: std.mem.Allocator,
    cfd: i32,
    caller_cid: usize,
    query: []const u8,
    store_path: []const u8,
) void {
    const topic_q = extractQueryParam(query, "topic");
    if (topic_q) |t| {
        if (t.len > 0 and !store.isValidTopic(t)) {
            return writeJsonErr(cfd, 400, "Bad Request", "invalid_topic");
        }
    }
    const since_seq: u64 = if (extractQueryParam(query, "since")) |s|
        std.fmt.parseInt(u64, s, 10) catch 0
    else
        0;

    var st = store.loadStore(allocator, store_path) catch {
        return writeJsonErr(cfd, 500, "Internal Server Error", "load_failed");
    };
    defer st.deinit(allocator);
    const json_arr = store.formatVisibleJson(
        allocator,
        st.entries.items,
        caller_cid,
        topic_q,
        since_seq,
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(json_arr);
    net_http.writeHttpResponse(
        cfd,
        200,
        "OK",
        "application/json",
        json_arr,
    ) catch {};
}

fn handlePostMessage(
    allocator: std.mem.Allocator,
    cfd: i32,
    caller_cid: usize,
    req_body: []const u8,
    policy_path: []const u8,
    store_path: []const u8,
) void {
    const parsed = std.json.parseFromSlice(
        PostPayload,
        allocator,
        req_body,
        .{ .ignore_unknown_fields = false },
    ) catch return writeJsonErr(cfd, 400, "Bad Request", "invalid_json");
    defer parsed.deinit();

    const p = parsed.value;
    if (tw_http.inspectBoardFields(
        allocator,
        cfd,
        caller_cid,
        p.topic,
        p.body,
        p.inputs,
    )) return;
    const rcpt = store.appendPostWithInputs(
        allocator,
        policy_path,
        store_path,
        caller_cid,
        p.target_cid,
        p.topic,
        p.body,
        p.inputs,
    ) catch |err| {
        switch (err) {
            error.LateralMessagingDenied => writeJsonErr(
                cfd,
                403,
                "Forbidden",
                "lateral_messaging_denied",
            ),
            error.ParentOnlyTopic => writeJsonErr(
                cfd,
                403,
                "Forbidden",
                "parent_only_topic",
            ),
            error.SenderMuted => writeJsonErr(
                cfd,
                403,
                "Forbidden",
                "sender_muted",
            ),
            error.TopicNotAllowed => writeJsonErr(
                cfd,
                403,
                "Forbidden",
                "topic_not_allowed",
            ),
            error.InvalidTopic => writeJsonErr(
                cfd,
                400,
                "Bad Request",
                "invalid_topic",
            ),
            error.InvalidBodyChars => writeJsonErr(
                cfd,
                400,
                "Bad Request",
                "invalid_body_chars",
            ),
            error.InvalidInputRef, error.TooManyInputRefs => writeJsonErr(
                cfd,
                400,
                "Bad Request",
                "invalid_inputs",
            ),
            error.EmptyBody => writeJsonErr(
                cfd,
                400,
                "Bad Request",
                "empty_body",
            ),
            error.BodyTooLarge => writeJsonErr(
                cfd,
                400,
                "Bad Request",
                "body_too_large",
            ),
            error.RateLimited => writeJsonErr(
                cfd,
                429,
                "Too Many Requests",
                "rate_limited",
            ),
            else => writeJsonErr(
                cfd,
                500,
                "Internal Server Error",
                "append_failed",
            ),
        }
        common.printFmt("[board] cid={d} target={d} POST rejected ({s})\n", .{
            caller_cid, p.target_cid, @errorName(err),
        });
        return;
    };

    const t_esc = common.escapeJsonAlloc(
        allocator,
        if (p.topic.len == 0) "general" else p.topic,
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(t_esc);
    const resp = allocator.print(
        "{{\"seq\":{d},\"ts\":{d},\"author_cid\":{d}," ++
            "\"target_cid\":{d},\"topic\":\"{s}\",\"hash\":\"{s}\"}}\n",
        .{
            rcpt.caller_seq,
            rcpt.ts,
            rcpt.author_cid,
            rcpt.target_cid,
            t_esc,
            rcpt.hash,
        },
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(resp);
    net_http.writeHttpResponse(
        cfd,
        201,
        "Created",
        "application/json",
        resp,
    ) catch {};
}

pub fn handleBoardClient(
    allocator: std.mem.Allocator,
    cfd: i32,
    caller_cid: ?usize,
    policy_path: []const u8,
    store_path: []const u8,
) void {
    const cid = caller_cid orelse {
        return writeJsonErr(cfd, 403, "Forbidden", "peer_auth_failed");
    };
    const req = net_http.readHttpRequestWithDeadlines(
        allocator,
        cfd,
        MAX_POST_REQ_BYTES,
        3,
        5,
    ) catch return writeJsonErr(cfd, 400, "Bad Request", "malformed_http");
    defer req.deinit(allocator);
    if (tw_http.interceptBoardRequest(allocator, cfd, cid, &req)) return;

    if (std.mem.eql(u8, req.method, "GET") and
        std.mem.eql(u8, req.path, "/v1/status"))
    {
        return handleGetStatus(allocator, cfd, cid, store_path);
    }
    if (std.mem.eql(u8, req.method, "GET") and
        std.mem.eql(u8, req.path, "/v1/messages"))
    {
        return handleGetMessages(allocator, cfd, cid, req.query, store_path);
    }
    if (std.mem.eql(u8, req.method, "POST") and
        std.mem.eql(u8, req.path, "/v1/messages"))
    {
        return handlePostMessage(
            allocator,
            cfd,
            cid,
            req.body,
            policy_path,
            store_path,
        );
    }
    writeJsonErr(cfd, 404, "Not Found", "unknown_endpoint");
}

const BoardWorkerArg = struct {
    cfd: i32,
    caller_cid: ?usize,
};

fn boardWorkerMain(arg: BoardWorkerArg) void {
    defer _ = linux.close(arg.cfd);
    handleBoardClient(
        std.heap.page_allocator,
        arg.cfd,
        arg.caller_cid,
        sysconfig.BOARD_POLICY_PATH,
        sysconfig.BOARD_STORE_PATH,
    );
}

pub fn runServer(port: u16, daemon: bool) !void {
    if (net_http.isPidFileRunning(sysconfig.BOARD_PID_PATH) != null) return;
    const listener = try net_http.DownstreamListener.openWithUnix(
        port,
        sysconfig.BOARD_SOCK_PATH,
        0o660,
        net_http.peer.unix.AGENT_GID,
        true,
    );
    if (daemon) {
        const is_child = net_http.peer.daemonizeListener(
            &listener,
            sysconfig.BOARD_PID_PATH,
            sysconfig.BOARD_LOG_PATH,
        ) catch |err| {
            listener.close();
            return err;
        };
        if (!is_child) return;
    }
    defer listener.close();

    var limiter = net_http.ConnLimiter{
        .max_total = 16,
        .max_per_child_cid = 2,
        .max_per_local = 6,
    };
    while (true) {
        const acc = listener.accept(3) orelse continue;
        net_http.spawnBounded(
            &limiter,
            acc.caller_cid,
            boardWorkerMain,
            BoardWorkerArg{
                .cfd = acc.cfd,
                .caller_cid = acc.caller_cid,
            },
        ) catch {
            writeJsonErr(
                acc.cfd,
                429,
                "Too Many Requests",
                "too_many_connections",
            );
            _ = linux.close(acc.cfd);
        };
    }
}

fn sendTestReqAlloc(
    allocator: std.mem.Allocator,
    cid: ?usize,
    raw_req: []const u8,
    pp: []const u8,
    sp: []const u8,
) ![]u8 {
    var pair: [2]i32 = undefined;
    const rc: isize = @bitCast(linux.socketpair(
        linux.AF.UNIX,
        linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
        0,
        &pair,
    ));
    if (rc != 0) return error.SocketFailed;
    defer {
        _ = linux.close(pair[0]);
        _ = linux.close(pair[1]);
    }
    try net_http.writeAllFd(pair[1], raw_req);
    handleBoardClient(allocator, pair[0], cid, pp, sp);
    _ = linux.shutdown(pair[0], linux.SHUT.WR);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var buf: [512]u8 = undefined;
    while (true) {
        const n: isize = @bitCast(linux.read(pair[1], &buf, buf.len));
        if (n <= 0) break;
        try out.appendSlice(allocator, buf[0..@intCast(n)]);
    }
    return out.toOwnedSlice(allocator);
}

test "board/server: DSX-056 status/seq isolation and DSX-044 CID_SELF deny" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const a = t.allocator;
    try t.expectEqualStrings(
        "ops",
        extractQueryParam("topic=ops&since=7", "topic").?,
    );
    try t.expectEqualStrings(
        "7",
        extractQueryParam("topic=ops&since=7", "since").?,
    );
    try t.expect(extractQueryParam("topic=ops", "since") == null);

    store.policy.resetRateLimiterForTest();
    const pp = ".zig-cache/test-bsrv-pol.toml";
    const sp = ".zig-cache/test-bsrv-store.jsonl";
    const lp = ".zig-cache/test-bsrv-store.jsonl.lock";
    _ = linux.unlink(pp);
    _ = linux.unlink(sp);
    _ = linux.unlink(lp);
    defer {
        _ = linux.unlink(pp);
        _ = linux.unlink(sp);
        _ = linux.unlink(lp);
    }

    // DSX-044: CID_SELF (UID 1000) blocked from posting parent-only topics.
    const self_task =
        "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\n" ++
        "Content-Length: 42\r\n\r\n" ++
        "{\"topic\":\"task\",\"target_cid\":0,\"body\":\"x\"}";
    const r_deny = try sendTestReqAlloc(a, common.CID_SELF, self_task, pp, sp);
    defer a.free(r_deny);
    try t.expect(std.mem.indexOf(u8, r_deny, "403 Forbidden") != null);

    // DSX-056: CID 2 status before & after hidden CID 3 post is identical and
    // omits head_hash; CID 2's first POST receives caller_seq 1, not 2.
    const get_st = "GET /v1/status HTTP/1.1\r\nHost: localhost\r\n\r\n";
    const st_before = try sendTestReqAlloc(a, 2, get_st, pp, sp);
    defer a.free(st_before);
    try t.expect(std.mem.indexOf(u8, st_before, "\"message_count\":0") != null);
    try t.expect(std.mem.indexOf(u8, st_before, "head_hash") == null);

    const post_ops =
        "POST /v1/messages HTTP/1.1\r\nHost: localhost\r\n" ++
        "Content-Length: 41\r\n\r\n" ++
        "{\"topic\":\"ops\",\"target_cid\":0,\"body\":\"a\"}";
    const r3 = try sendTestReqAlloc(a, 3, post_ops, pp, sp);
    defer a.free(r3);
    try t.expect(std.mem.indexOf(u8, r3, "201 Created") != null);

    const st_after = try sendTestReqAlloc(a, 2, get_st, pp, sp);
    defer a.free(st_after);
    try t.expectEqualStrings(st_before, st_after);

    const r2 = try sendTestReqAlloc(a, 2, post_ops, pp, sp);
    defer a.free(r2);
    try t.expect(std.mem.indexOf(u8, r2, "\"seq\":1,") != null);
}
