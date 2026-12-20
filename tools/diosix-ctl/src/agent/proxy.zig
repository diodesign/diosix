// Recursive Parent Inference Gateway (diosix0:8081 & /run/diosix/llm.sock).
//
// Authenticates child VMs via kernel ARP MAC binding and delegates inference,
// quota accounting, and rate limiting to `gateway.zig` and `ledger.zig`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const cfg_mod = @import("config.zig");
const common = @import("../common.zig");
const fence = @import("fence.zig");
const gateway = @import("gateway.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const tw_http = @import("../tripwire/http_trap.zig");

const MAX_LLM_REQ_BYTES: usize = 64 * 1024;
const LOCAL_AGENT_MAX_OUTPUT_TOKENS: u32 = 4096;
pub const LOCAL_AGENT_CEILING = gateway.CallerCeiling{
    .max_thinking = .medium,
    .max_output_tokens = LOCAL_AGENT_MAX_OUTPUT_TOKENS,
};

pub const LocalAgentPolicy = enum {
    allow,
    thinking_tier_denied,
    invalid_json,
};

/// Resolves the effective thinking tier for UID 1000 local agent (`CID_SELF`),
/// denying explicit `.high` and clamping omitted `"thinking"` to `.medium`
/// even when `default_thinking == .high` (DSX-044).
pub fn resolveLocalAgentThinking(
    req_thinking: []const u8,
    default_thinking: cfg_mod.ThinkingLevel,
) !cfg_mod.ThinkingLevel {
    if (req_thinking.len > 0) {
        const lvl = cfg_mod.parseThinkingLevel(req_thinking) orelse
            return error.InvalidThinking;
        if (@backingInt(lvl) >
            @backingInt(LOCAL_AGENT_CEILING.max_thinking))
        {
            return error.ThinkingTierDenied;
        }
        return lvl;
    }
    return gateway.clampThinkingToCeiling(
        default_thinking,
        LOCAL_AGENT_CEILING.max_thinking,
    );
}

/// Enforces that UID 1000 local agent (`CID_SELF`) cannot request Root-only
/// `high`-tier inference budget or oversized output reservations.
pub fn evaluateLocalAgentInferPolicy(
    allocator: std.mem.Allocator,
    req_body: []const u8,
) LocalAgentPolicy {
    const Peek = struct {
        thinking: []const u8 = "",
        max_output_tokens: u32 = 2048,
    };
    const p = std.json.parseFromSlice(
        Peek,
        allocator,
        req_body,
        .{ .ignore_unknown_fields = true },
    ) catch return .invalid_json;
    defer p.deinit();
    if (p.value.max_output_tokens > LOCAL_AGENT_MAX_OUTPUT_TOKENS) {
        return .thinking_tier_denied;
    }
    if (p.value.thinking.len > 0) {
        _ = resolveLocalAgentThinking(p.value.thinking, .low) catch |err| {
            return if (err == error.ThinkingTierDenied)
                .thinking_tier_denied
            else
                .allow;
        };
    }
    return .allow;
}

/// Enforces `max_tokens <= 4096` and tier ceiling on `/v1/chat/completions`
/// for UID 1000 local agent (`CID_SELF`) callers (DSX-044).
pub fn evaluateLocalAgentChatPolicy(
    allocator: std.mem.Allocator,
    req_body: []const u8,
) LocalAgentPolicy {
    const Peek = struct {
        max_tokens: u32 = LOCAL_AGENT_MAX_OUTPUT_TOKENS,
        max_output_tokens: u32 = LOCAL_AGENT_MAX_OUTPUT_TOKENS,
        thinking: []const u8 = "",
    };
    const p = std.json.parseFromSlice(
        Peek,
        allocator,
        req_body,
        .{ .ignore_unknown_fields = true },
    ) catch return .invalid_json;
    defer p.deinit();
    if (p.value.max_tokens > LOCAL_AGENT_MAX_OUTPUT_TOKENS or
        p.value.max_output_tokens > LOCAL_AGENT_MAX_OUTPUT_TOKENS)
    {
        return .thinking_tier_denied;
    }
    if (p.value.thinking.len > 0) {
        _ = resolveLocalAgentThinking(p.value.thinking, .low) catch |err| {
            return if (err == error.ThinkingTierDenied)
                .thinking_tier_denied
            else
                .allow;
        };
    }
    return .allow;
}

fn handleGetContainment(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
) void {
    if (caller_cid >= common.CID_FIRST_CHILD) {
        return gateway.writeJsonErr(cfd, 403, "Forbidden", "local_only");
    }
    const mode = fence.resolveSelfMode(allocator, client);
    const body = allocator.print(
        "{{\"ok\":true,\"mode\":\"{s}\"}}\n",
        .{fence.modeName(mode)},
    ) catch
        return gateway.writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(body);
    net_http.writeHttpResponse(cfd, 200, "OK", "application/json", body) catch
        {};
}

fn handleGetStatus(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
) void {
    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    const m_esc = common.escapeJsonAlloc(allocator, cfg.model()) catch
        return gateway.writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(m_esc);
    const body = allocator.print(
        "{{\"ok\":true,\"caller_cid\":{d},\"provider\":\"{s}\"," ++
            "\"model\":\"{s}\"}}\n",
        .{ caller_cid, @tagName(cfg.resolved_provider), m_esc },
    ) catch
        return gateway.writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(body);
    net_http.writeHttpResponse(cfd, 200, "OK", "application/json", body) catch
        {};
}

pub fn handleProxyClient(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: ?usize,
) void {
    const cid = caller_cid orelse {
        return gateway.writeJsonErr(cfd, 403, "Forbidden", "peer_auth_failed");
    };
    const req = net_http.readHttpRequestWithDeadlines(
        allocator,
        cfd,
        MAX_LLM_REQ_BYTES,
        5,
        15,
    ) catch
        return gateway.writeJsonErr(cfd, 400, "Bad Request", "malformed_http");
    defer req.deinit(allocator);
    // Extend response timeout for upstream inference only after request parse.
    net_http.setSocketTimeouts(cfd, 240);
    const is_infer = std.mem.eql(u8, req.method, "POST") and
        (std.mem.eql(u8, req.path, "/v1/infer") or
            std.mem.eql(u8, req.path, "/v1/chat/completions"));
    if (tw_http.interceptHttpRequestWithScope(
        allocator,
        client,
        cfd,
        cid,
        &req,
        false,
        !is_infer,
    )) return;

    if (std.mem.eql(u8, req.method, "GET") and
        std.mem.eql(u8, req.path, "/v1/status"))
    {
        return handleGetStatus(allocator, client, cfd, cid);
    }
    if (std.mem.eql(u8, req.method, "GET") and
        std.mem.eql(u8, req.path, "/v1/containment"))
    {
        return handleGetContainment(allocator, client, cfd, cid);
    }
    const eff_cid = if (cid == common.CID_SELF) common.CID_PARENT else cid;
    const ceiling: ?gateway.CallerCeiling = if (cid == common.CID_SELF)
        LOCAL_AGENT_CEILING
    else
        null;
    if (std.mem.eql(u8, req.method, "GET") and
        std.mem.eql(u8, req.path, "/v1/quota"))
    {
        return gateway.handleQuotaGet(allocator, client, cfd, eff_cid);
    }
    if (std.mem.eql(u8, req.method, "POST") and
        std.mem.eql(u8, req.path, "/v1/infer"))
    {
        if (cid == common.CID_SELF) {
            if (evaluateLocalAgentInferPolicy(
                allocator,
                req.body,
            ) == .thinking_tier_denied) {
                return gateway.writeJsonErr(
                    cfd,
                    403,
                    "Forbidden",
                    "thinking_tier_denied",
                );
            }
        }
        return gateway.handleInferPost(
            allocator,
            client,
            cfd,
            eff_cid,
            req.body,
            ceiling,
        );
    }
    if (std.mem.eql(u8, req.method, "POST") and
        std.mem.eql(u8, req.path, "/v1/chat/completions"))
    {
        if (cid == common.CID_SELF) {
            if (evaluateLocalAgentChatPolicy(
                allocator,
                req.body,
            ) == .thinking_tier_denied) {
                return gateway.writeJsonErr(
                    cfd,
                    403,
                    "Forbidden",
                    "thinking_tier_denied",
                );
            }
        }
        return gateway.handleLegacyChatPost(
            allocator,
            client,
            cfd,
            eff_cid,
            req.body,
            ceiling,
        );
    }
    gateway.writeJsonErr(cfd, 404, "Not Found", "unknown_endpoint");
}

const ProxyWorkerArg = struct {
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: ?usize,
};

fn proxyWorkerMain(arg: ProxyWorkerArg) void {
    defer _ = linux.close(arg.cfd);
    handleProxyClient(
        std.heap.page_allocator,
        arg.client,
        arg.cfd,
        arg.caller_cid,
    );
}

pub fn runProxyServer(port: u16, daemon: bool) !void {
    if (daemon) {
        if (net_http.isPidFileRunning(sysconfig.LLM_PROXY_PID_PATH) != null) {
            return;
        }
    }
    const listener = try net_http.DownstreamListener.openWithUnix(
        port,
        sysconfig.LLM_PROXY_SOCK_PATH,
        0o660,
        net_http.peer.unix.AGENT_GID,
        true,
    );
    if (daemon) {
        const is_child = net_http.peer.daemonizeListener(
            &listener,
            sysconfig.LLM_PROXY_PID_PATH,
            sysconfig.LLM_PROXY_LOG_PATH,
        ) catch |err| {
            listener.close();
            return err;
        };
        if (!is_child) return;
    }
    defer listener.close();

    var client = api.DiosixClient.init();
    defer client.deinit();
    var limiter = net_http.ConnLimiter{
        .max_total = 16,
        .max_per_child_cid = 2,
        .max_per_local = 6,
    };

    while (true) {
        const acc = listener.accept(5) orelse continue;
        net_http.spawnBounded(
            &limiter,
            acc.caller_cid,
            proxyWorkerMain,
            ProxyWorkerArg{
                .client = &client,
                .cfd = acc.cfd,
                .caller_cid = acc.caller_cid,
            },
        ) catch {
            gateway.writeJsonErr(
                acc.cfd,
                429,
                "Too Many Requests",
                "too_many_connections",
            );
            _ = linux.close(acc.cfd);
        };
    }
}

test "agent/proxy: enforces SO_PEERCRED UID-1000 tier ceiling and denies null" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(@as(usize, 65536), MAX_LLM_REQ_BYTES);
    try t.expectEqual(
        LocalAgentPolicy.thinking_tier_denied,
        evaluateLocalAgentInferPolicy(
            t.allocator,
            "{\"prompt\":\"hi\",\"thinking\":\"high\"}",
        ),
    );
    try t.expectEqual(
        LocalAgentPolicy.thinking_tier_denied,
        evaluateLocalAgentInferPolicy(
            t.allocator,
            "{\"prompt\":\"hi\",\"thinking\":\"low\"," ++
                "\"max_output_tokens\":8192}",
        ),
    );
    try t.expectEqual(
        LocalAgentPolicy.allow,
        evaluateLocalAgentInferPolicy(
            t.allocator,
            "{\"prompt\":\"hi\",\"thinking\":\"low\"," ++
                "\"max_output_tokens\":512}",
        ),
    );

    // Unauthenticated caller (caller_cid = null) receives 403 Forbidden.
    var pair: [2]i32 = undefined;
    const rc: isize = @bitCast(
        linux.socketpair(
            linux.AF.UNIX,
            linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
            0,
            &pair,
        ),
    );
    try t.expectEqual(@as(isize, 0), rc);
    defer {
        _ = linux.close(pair[0]);
        _ = linux.close(pair[1]);
    }
    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    handleProxyClient(t.allocator, &cl, pair[0], null);
    var rbuf: [256]u8 = undefined;
    const n: isize = @bitCast(linux.read(pair[1], &rbuf, rbuf.len));
    try t.expect(n > 0);
    try t.expect(
        std.mem.startsWith(u8, rbuf[0..@intCast(n)], "HTTP/1.1 403 Forbidden"),
    );

    // UID 1000 local agent (CID_SELF) requesting high tier receives 403.
    var pair2: [2]i32 = undefined;
    try t.expectEqual(@as(isize, 0), @as(
        isize,
        @bitCast(linux.socketpair(
            linux.AF.UNIX,
            linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
            0,
            &pair2,
        )),
    ));
    defer {
        _ = linux.close(pair2[0]);
        _ = linux.close(pair2[1]);
    }
    const hi_req =
        "POST /v1/infer HTTP/1.1\r\nHost: localhost\r\n" ++
        "Content-Length: 36\r\n\r\n" ++
        "{\"prompt\":\"hi\",\"thinking\":\"high\"}   ";
    _ = linux.write(pair2[1], hi_req.ptr, hi_req.len);
    handleProxyClient(t.allocator, &cl, pair2[0], common.CID_SELF);
    const n2: isize = @bitCast(linux.read(pair2[1], &rbuf, rbuf.len));
    try t.expect(n2 > 0);
    try t.expect(
        std.mem.indexOf(u8, rbuf[0..@intCast(n2)], "403 Forbidden") != null,
    );

    // DSX-044: omitted thinking clamps cfg.default_thinking=.high to .medium.
    try t.expectEqual(
        cfg_mod.ThinkingLevel.medium,
        try resolveLocalAgentThinking("", .high),
    );
    try t.expectEqual(
        cfg_mod.ThinkingLevel.low,
        try resolveLocalAgentThinking("", .low),
    );
    try t.expectError(
        error.ThinkingTierDenied,
        resolveLocalAgentThinking("high", .low),
    );
    try t.expectEqual(
        cfg_mod.ThinkingLevel.medium,
        gateway.clampThinkingToCeiling(.high, LOCAL_AGENT_CEILING.max_thinking),
    );

    // DSX-044: POST /v1/chat/completions enforces max_tokens <= 4096.
    try t.expectEqual(
        LocalAgentPolicy.thinking_tier_denied,
        evaluateLocalAgentChatPolicy(
            t.allocator,
            "{\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]," ++
                "\"max_tokens\":8192}",
        ),
    );
    try t.expectEqual(
        LocalAgentPolicy.allow,
        evaluateLocalAgentChatPolicy(
            t.allocator,
            "{\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]," ++
                "\"max_tokens\":4096}",
        ),
    );
    var pair3: [2]i32 = undefined;
    try t.expectEqual(@as(isize, 0), @as(
        isize,
        @bitCast(linux.socketpair(
            linux.AF.UNIX,
            linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
            0,
            &pair3,
        )),
    ));
    defer {
        _ = linux.close(pair3[0]);
        _ = linux.close(pair3[1]);
    }
    const chat_hi =
        "POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\n" ++
        "Content-Length: 63\r\n\r\n" ++
        "{\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]," ++
        "\"max_tokens\":8192}";
    _ = linux.write(pair3[1], chat_hi.ptr, chat_hi.len);
    handleProxyClient(t.allocator, &cl, pair3[0], common.CID_SELF);
    const n3: isize = @bitCast(linux.read(pair3[1], &rbuf, rbuf.len));
    try t.expect(n3 > 0);
    try t.expect(
        std.mem.indexOf(u8, rbuf[0..@intCast(n3)], "403 Forbidden") != null,
    );
}
