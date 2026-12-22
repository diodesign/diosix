// Loopback `:8081` SSE Client Reader for Interactive Streaming Chat.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../../api.zig");
const cfg_mod = @import("../../config.zig");
const common = @import("../../../common.zig");
const ledger = @import("../../ledger.zig");
const llm = @import("../../llm.zig");
const net_http = @import("../../../net/http.zig");
const sysconfig = @import("../../../sysconfig.zig");
const backend = @import("../backend.zig");
const sse = @import("sse.zig");

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));
pub const DeltaCallback = *const fn (ctx: ?*anyopaque, delta: []const u8) void;

const ClientStreamState = struct {
    ans: std.ArrayList(u8) = .empty,
    tier: cfg_mod.ThinkingLevel,
    prov: []u8 = &.{},
    mdl: []u8 = &.{},
    rsn: []u8 = &.{},
    usage: ledger.UsageSummary = .{},
    done_seen: bool = false,

    fn deinitErr(self: *ClientStreamState, allocator: std.mem.Allocator) void {
        self.ans.deinit(allocator);
        if (self.prov.len > 0) allocator.free(self.prov);
        if (self.mdl.len > 0) allocator.free(self.mdl);
        if (self.rsn.len > 0) allocator.free(self.rsn);
    }
};

const GwUsageJson = struct {
    input_tokens: u64 = 0,
    output_tokens: u64 = 0,
    total_tokens: u64 = 0,
    cost_micros_usd: u64 = 0,
    remaining_tokens: u64 = 0,
    remaining_cost_micros_usd: u64 = 0,
};

const GwEventJson = struct {
    delta: []const u8 = "",
    done: bool = false,
    thinking_used: []const u8 = "",
    provider: []const u8 = "",
    model_used: []const u8 = "",
    model_reason: []const u8 = "",
    usage: GwUsageJson = .{},
};

pub fn applyGatewaySseLine(
    allocator: std.mem.Allocator,
    raw_line: []const u8,
    st: *ClientStreamState,
    delta_ctx: ?*anyopaque,
    on_delta_opt: ?DeltaCallback,
) !void {
    const line = common.trimWhitespace(raw_line);
    if (!std.mem.startsWith(u8, line, "data:")) return;
    const payload = common.trimWhitespace(line["data:".len..]);
    if (payload.len == 0 or payload[0] != '{') return;

    const p = std.json.parseFromSlice(
        GwEventJson,
        allocator,
        payload,
        .{ .ignore_unknown_fields = true },
    ) catch return;
    defer p.deinit();

    if (p.value.delta.len > 0) {
        if (st.ans.items.len +| p.value.delta.len > sse.MAX_SSE_ANSWER_BYTES) {
            return error.ResponseTooLarge;
        }
        try st.ans.appendSlice(allocator, p.value.delta);
        if (on_delta_opt) |cb| cb(delta_ctx, p.value.delta);
    }
    if (!p.value.done) return;

    st.done_seen = true;
    st.tier = cfg_mod.parseThinkingLevel(p.value.thinking_used) orelse st.tier;
    if (p.value.provider.len > 0 and st.prov.len == 0) {
        st.prov = try allocator.dupe(u8, p.value.provider);
    }
    if (p.value.model_used.len > 0 and st.mdl.len == 0) {
        st.mdl = try allocator.dupe(u8, p.value.model_used);
    }
    if (p.value.model_reason.len > 0 and st.rsn.len == 0) {
        st.rsn = try allocator.dupe(u8, p.value.model_reason);
    }
    const u = p.value.usage;
    st.usage = .{
        .input_tokens = u.input_tokens,
        .output_tokens = u.output_tokens,
        .total_tokens = u.total_tokens,
        .cost_micros_usd = u.cost_micros_usd,
        .remaining_tokens = u.remaining_tokens,
        .remaining_cost_micros_usd = u.remaining_cost_micros_usd,
    };
}

fn readHttpHeadersAndCheck(
    allocator: std.mem.Allocator,
    fd: i32,
    buf: *std.ArrayList(u8),
) !void {
    var chunk: [2048]u8 = undefined;
    var hdr_end: ?usize = null;
    while (hdr_end == null) {
        const rr: isize = @bitCast(
            linux.recvfrom(fd, &chunk, chunk.len, 0, null, null),
        );
        if (rr == E_INTR) continue;
        if (rr <= 0) return error.InvalidHttpResponse;
        try buf.appendSlice(allocator, chunk[0..@intCast(rr)]);
        hdr_end = std.mem.indexOf(u8, buf.items, "\r\n\r\n");
        if (hdr_end == null and buf.items.len > 16 * 1024) {
            return error.InvalidHttpResponse;
        }
    }
    const hend = hdr_end.?;
    const le = std.mem.indexOf(u8, buf.items[0..hend], "\r\n") orelse hend;
    var tok = std.mem.tokenizeScalar(u8, buf.items[0..le], ' ');
    _ = tok.next() orelse return error.InvalidHttpResponse;
    const code = std.fmt.parseInt(u16, tok.next() orelse "", 10) catch
        return error.InvalidHttpResponse;
    const rest_len = buf.items.len - (hend + 4);
    std.mem.copyForwards(u8, buf.items[0..rest_len], buf.items[hend + 4 ..]);
    buf.items.len = rest_len;
    if (code == 429) {
        if (buf.items.len == 0) {
            var b_chunk: [256]u8 = undefined;
            const br: isize = @bitCast(
                linux.recvfrom(fd, &b_chunk, b_chunk.len, 0, null, null),
            );
            if (br > 0) {
                buf.appendSlice(allocator, b_chunk[0..@intCast(br)]) catch {};
            }
        }
        if (std.mem.indexOf(u8, buf.items, "rate_limited") != null) {
            return error.RateLimited;
        }
        return error.QuotaExceeded;
    }
    if (code == 403) return error.ThinkingTierDenied;
    if (code >= 400) return error.UpstreamLlmFailed;
}

/// Streams a `/v1/infer` turn over `:8081` SSE, invoking `on_delta` per chunk.
pub fn queryLocalGatewayStream(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    system_prompt: []const u8,
    history: []const llm.ChatTurnMsg,
    user_prompt: []const u8,
    req_thinking: ?cfg_mod.ThinkingLevel,
    max_out_tokens: u32,
    format: []const u8,
    delta_ctx: ?*anyopaque,
    on_delta: DeltaCallback,
) !backend.InferClientResult {
    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    const eff_max_out = std.math.clamp(max_out_tokens, 1, 8192);
    const fallback_lvl = req_thinking orelse cfg.default_thinking;

    // DSX-044: connect over SO_PEERCRED-authenticated LLM proxy UDS.
    const fd = net_http.peer.connectUnixSocket(
        sysconfig.LLM_PROXY_SOCK_PATH,
        90,
    ) catch |err| {
        if (err == error.ConnectFailed) {
            const direct = try backend.queryLocalGatewayWithHistory(
                allocator,
                client,
                system_prompt,
                history,
                user_prompt,
                req_thinking,
                max_out_tokens,
                format,
            );
            on_delta(delta_ctx, direct.answer);
            return direct;
        }
        return err;
    };
    defer _ = linux.close(fd);

    const base_req = try backend.buildInferRequestJsonWithHistory(
        allocator,
        system_prompt,
        history,
        user_prompt,
        req_thinking,
        eff_max_out,
        format,
    );
    defer allocator.free(base_req);
    const req_j = try sse.appendStreamOptionsAlloc(allocator, base_req, false);
    defer allocator.free(req_j);

    const req_hdr = try allocator.print(
        "POST /v1/infer HTTP/1.1\r\nHost: localhost\r\n" ++
            "Content-Type: application/json\r\nContent-Length: {d}\r\n" ++
            "Connection: close\r\n\r\n",
        .{req_j.len},
    );
    defer allocator.free(req_hdr);
    try net_http.writeAllFd(fd, req_hdr);
    try net_http.writeAllFd(fd, req_j);

    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(allocator);
    try readHttpHeadersAndCheck(allocator, fd, &buf);

    var st = ClientStreamState{ .tier = fallback_lvl };
    errdefer st.deinitErr(allocator);
    var chunk: [2048]u8 = undefined;
    while (!st.done_seen) {
        while (std.mem.indexOfScalar(u8, buf.items, '\n')) |nl| {
            try applyGatewaySseLine(
                allocator,
                buf.items[0..nl],
                &st,
                delta_ctx,
                on_delta,
            );
            const rem = buf.items.len - (nl + 1);
            std.mem.copyForwards(u8, buf.items[0..rem], buf.items[nl + 1 ..]);
            buf.items.len = rem;
        }
        if (st.done_seen) break;
        const rr: isize = @bitCast(
            linux.recvfrom(fd, &chunk, chunk.len, 0, null, null),
        );
        if (rr == E_INTR) continue;
        if (rr <= 0) break;
        const n: usize = @intCast(rr);
        if (buf.items.len +| n > sse.MAX_SSE_LINE_BYTES) {
            return error.ResponseTooLarge;
        }
        try buf.appendSlice(allocator, chunk[0..n]);
    }
    if (!st.done_seen and buf.items.len > 0) {
        try applyGatewaySseLine(
            allocator,
            buf.items,
            &st,
            delta_ctx,
            on_delta,
        );
    }

    if (st.prov.len == 0) st.prov = try allocator.dupe(u8, "openrouter");
    if (st.mdl.len == 0) {
        st.mdl = try allocator.dupe(u8, cfg.tierModel(st.tier));
    }
    if (st.rsn.len == 0) {
        st.rsn = try allocator.dupe(u8, cfg.tierReason(st.tier).label());
    }
    return .{
        .answer = try st.ans.toOwnedSlice(allocator),
        .thinking_used = st.tier,
        .provider = st.prov,
        .model_used = st.mdl,
        .model_reason = st.rsn,
        .usage = st.usage,
    };
}

test "agent/gateway/stream/client: parses gateway SSE delta and done frames" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var st = ClientStreamState{ .tier = .low };
    defer st.deinitErr(t.allocator);

    try applyGatewaySseLine(
        t.allocator,
        "data: {\"delta\":\"READY\"}\n",
        &st,
        null,
        null,
    );
    try applyGatewaySseLine(
        t.allocator,
        "data: {\"done\":true,\"thinking_used\":\"minimal\"," ++
            "\"provider\":\"openrouter\",\"model_used\":\"m\"," ++
            "\"model_reason\":\"default tier\"," ++
            "\"usage\":{\"total_tokens\":42,\"cost_micros_usd\":7}}\n",
        &st,
        null,
        null,
    );
    try t.expect(st.done_seen);
    try t.expectEqualStrings("READY", st.ans.items);
    try t.expectEqual(cfg_mod.ThinkingLevel.minimal, st.tier);
    try t.expectEqual(@as(u64, 42), st.usage.total_tokens);
    try t.expectEqual(@as(u64, 7), st.usage.cost_micros_usd);

    // DSX-053: client SSE accumulator caps total answer bytes at 256 KiB.
    var st2 = ClientStreamState{ .tier = .low };
    defer st2.deinitErr(t.allocator);
    try st2.ans.appendNTimes(t.allocator, 'b', sse.MAX_SSE_ANSWER_BYTES);
    try t.expectError(
        error.ResponseTooLarge,
        applyGatewaySseLine(
            t.allocator,
            "data: {\"delta\":\"overflow\"}\n",
            &st2,
            null,
            null,
        ),
    );

    // 429 rate_limited maps to error.RateLimited rather than QuotaExceeded.
    var pair: [2]i32 = undefined;
    try t.expectEqual(@as(isize, 0), @as(
        isize,
        @bitCast(linux.socketpair(
            linux.AF.UNIX,
            linux.SOCK.STREAM | linux.SOCK.CLOEXEC,
            0,
            &pair,
        )),
    ));
    defer {
        _ = linux.close(pair[0]);
        _ = linux.close(pair[1]);
    }
    const rl_resp =
        "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 24\r\n\r\n" ++
        "{\"error\":\"rate_limited\"}";
    _ = linux.write(pair[1], rl_resp.ptr, rl_resp.len);
    _ = linux.shutdown(pair[1], linux.SHUT.WR);
    var rbuf = std.ArrayList(u8).empty;
    defer rbuf.deinit(t.allocator);
    try t.expectError(
        error.RateLimited,
        readHttpHeadersAndCheck(t.allocator, pair[0], &rbuf),
    );
}
