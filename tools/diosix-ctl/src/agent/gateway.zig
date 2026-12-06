// Generic Thinking Gateway Server Handlers (/v1/infer, /v1/quota).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const cfg_mod = @import("config.zig");
const common = @import("../common.zig");
const fence = @import("fence.zig");
const ledger = @import("ledger.zig");
const net_http = @import("../net/http.zig");
const tw_http = @import("../tripwire/http_trap.zig");
pub const backend = @import("gateway/backend.zig");
pub const stream = @import("gateway/stream.zig");
pub const upstream = backend.upstream;

const llm = @import("llm.zig");
const ThinkingLevel = cfg_mod.ThinkingLevel;
pub const InferBackendResult = backend.InferBackendResult;
pub const InferClientResult = backend.InferClientResult;
pub const buildInferRequestJson = backend.buildInferRequestJson;
pub const invokeTieredBackend = backend.invokeTieredBackend;
pub const queryLocalGatewayOrDirect = backend.queryLocalGatewayOrDirect;
pub const queryLocalGatewayWithHistory = backend.queryLocalGatewayWithHistory;
pub const queryLocalGatewayStream = stream.queryLocalGatewayStream;

pub fn formatQuotaViewJsonAlloc(
    allocator: std.mem.Allocator,
    q: ledger.QuotaView,
) ![]u8 {
    return allocator.print(
        "{{\"cid\":{d},\"provider\":\"{s}\",\"max_tokens\":{d}," ++
            "\"used_tokens\":{d},\"reserved_tokens\":{d}," ++
            "\"delegated_tokens\":{d},\"remaining_tokens\":{d}," ++
            "\"max_cost_micros\":{d},\"used_cost_micros\":{d}," ++
            "\"reserved_cost_micros\":{d},\"delegated_cost_micros\":{d}," ++
            "\"remaining_cost_micros\":{d},\"max_thinking\":\"{s}\"," ++
            "\"rpm_limit\":{d},\"tpm_limit\":{d}}}\n",
        .{
            q.cid,                    @tagName(q.provider),
            q.max_tokens,             q.used_tokens,
            q.reserved_tokens,        q.delegated_tokens,
            q.remaining_tokens,       q.max_cost_micros,
            q.used_cost_micros,       q.reserved_cost_micros,
            q.delegated_cost_micros,  q.remaining_cost_micros,
            @tagName(q.max_thinking), q.rpm_limit,
            q.tpm_limit,
        },
    );
}

pub fn writeJsonErr(
    cfd: i32,
    status: u16,
    reason: []const u8,
    msg: []const u8,
) void {
    var buf: [256]u8 = undefined;
    const body = std.fmt.bufPrint(&buf, "{{\"error\":\"{s}\"}}\n", .{msg}) catch
        "{\"error\":\"proxy_failed\"}\n";
    net_http.writeHttpResponse(
        cfd,
        status,
        reason,
        "application/json",
        body,
    ) catch {};
}

pub fn mapGatewayErr(cfd: i32, err: anyerror, fallback_status: u16) void {
    switch (err) {
        error.QuotaExceeded => writeJsonErr(
            cfd,
            429,
            "Too Many Requests",
            "quota_exceeded",
        ),
        error.RateLimited => writeJsonErr(
            cfd,
            429,
            "Too Many Requests",
            "rate_limited",
        ),
        error.ThinkingTierDenied => writeJsonErr(
            cfd,
            403,
            "Forbidden",
            "thinking_tier_denied",
        ),
        else => if (fallback_status == 502)
            writeJsonErr(cfd, 502, "Bad Gateway", "upstream_llm_error")
        else
            writeJsonErr(cfd, 500, "Internal Server Error", "gateway_error"),
    }
}

pub fn handleInferPost(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    req_body: []const u8,
) void {
    const InferReq = struct {
        system: []const u8 = "",
        prompt: []const u8 = "",
        thinking: []const u8 = "",
        max_output_tokens: u32 = 4096,
        format: []const u8 = "text",
        stream: bool = false,
        messages: []const llm.ChatTurnMsg = &.{},
    };
    const parsed = std.json.parseFromSlice(
        InferReq,
        allocator,
        req_body,
        .{ .ignore_unknown_fields = true },
    ) catch {
        if (tw_http.inspectInferPayload(
            allocator,
            client,
            cfd,
            caller_cid,
            req_body,
        )) return;
        upstream.appendAgentLogLine("[gateway] bad /v1/infer json");
        return writeJsonErr(cfd, 400, "Bad Request", "invalid_json");
    };
    defer parsed.deinit();
    const r = parsed.value;
    if (common.trimWhitespace(r.prompt).len == 0) {
        if (tw_http.inspectInferPayload(
            allocator,
            client,
            cfd,
            caller_cid,
            req_body,
        )) return;
        return writeJsonErr(cfd, 400, "Bad Request", "empty_prompt");
    }
    var req_lvl: ?ThinkingLevel = null;
    if (r.thinking.len > 0) {
        req_lvl = cfg_mod.parseThinkingLevel(r.thinking) orelse
            return writeJsonErr(cfd, 400, "Bad Request", "invalid_thinking");
    }
    const max_out = std.math.clamp(r.max_output_tokens, 1, 8192);
    var msg_bytes: usize = 0;
    for (r.messages) |m| msg_bytes +|= m.role.len +| m.content.len;
    const est_in = backend.approxTokens(
        r.system.len +| r.prompt.len +| msg_bytes,
    );
    var extra: std.ArrayList([]const u8) = .empty;
    defer extra.deinit(allocator);
    extra.append(allocator, r.system) catch {};
    extra.append(allocator, r.prompt) catch {};
    for (r.messages) |m| extra.append(allocator, m.content) catch {};
    if (tw_http.inspectInferPayloadWithFields(
        allocator,
        client,
        cfd,
        caller_cid,
        req_body,
        extra.items,
    )) return;

    if (!fence.checkCallerPermitted(allocator, client, caller_cid)) {
        return writeJsonErr(cfd, 423, "Locked", "containment_hold");
    }

    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();

    const res = ledger.reserveInference(
        allocator,
        client,
        &cfg,
        has_p,
        caller_cid,
        req_lvl,
        est_in,
        max_out,
        null,
    ) catch |err| return mapGatewayErr(cfd, err, 500);

    if (r.stream) {
        return stream.handleInferStreamPost(
            allocator,
            client,
            cfd,
            caller_cid,
            &cfg,
            res,
            r.system,
            r.messages,
            r.prompt,
            max_out,
            r.format,
            est_in,
        );
    }

    const back = backend.invokeTieredBackendWithHistory(
        allocator,
        client,
        &cfg,
        caller_cid,
        res.thinking,
        r.system,
        r.messages,
        r.prompt,
        max_out,
        r.format,
    ) catch |err| {
        if (allocator.print(
            "[gateway] infer failed caller={d} err={s}",
            .{ caller_cid, @errorName(err) },
        )) |lm| {
            defer allocator.free(lm);
            upstream.appendAgentLogLine(lm);
        } else |_| {}
        ledger.abortInference(allocator, res, null);
        return mapGatewayErr(cfd, err, 502);
    };
    defer back.deinit(allocator);

    if (!fence.checkCallerPermitted(allocator, client, caller_cid)) {
        ledger.abortInference(allocator, res, null);
        return writeJsonErr(cfd, 423, "Locked", "containment_hold");
    }

    const u = ledger.settleInferenceWithCost(
        allocator,
        &cfg,
        res,
        back.input_tokens,
        back.output_tokens,
        back.actual_cost_micros,
        null,
    ) catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "settle_err");

    const ans_esc = common.escapeJsonAlloc(allocator, back.answer) catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(ans_esc);
    const m_esc = common.escapeJsonAlloc(allocator, back.model_used) catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(m_esc);
    const r_esc = common.escapeJsonAlloc(allocator, back.model_reason) catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(r_esc);
    const body = allocator.print(
        "{{\"answer\":\"{s}\",\"thinking_used\":\"{s}\"," ++
            "\"provider\":\"{s}\",\"model_used\":\"{s}\"," ++
            "\"model_reason\":\"{s}\"," ++
            "\"usage\":{{\"input_tokens\":{d},\"output_tokens\":{d}," ++
            "\"total_tokens\":{d},\"cost_micros_usd\":{d}," ++
            "\"remaining_tokens\":{d},\"remaining_cost_micros_usd\":{d}}}}}\n",
        .{
            ans_esc,
            @tagName(res.thinking),
            @tagName(cfg.resolved_provider),
            m_esc,
            r_esc,
            u.input_tokens,
            u.output_tokens,
            u.total_tokens,
            u.cost_micros_usd,
            u.remaining_tokens,
            u.remaining_cost_micros_usd,
        },
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(body);
    net_http.writeHttpResponse(cfd, 200, "OK", "application/json", body) catch
        {};
}

const ChatMsg = struct {
    role: []const u8 = "",
    content: []const u8 = "",
};

fn collectLegacyChatMessages(
    allocator: std.mem.Allocator,
    messages: []const ChatMsg,
    sys_out: *std.ArrayList(u8),
    usr_out: *std.ArrayList(u8),
    total_bytes_out: *usize,
) !void {
    var usr_count: usize = 0;
    var single_usr_content: ?[]const u8 = null;
    for (messages) |m| {
        total_bytes_out.* +|= m.role.len +| m.content.len;
        if (common.trimWhitespace(m.content).len == 0) continue;
        if (std.mem.eql(u8, m.role, "system")) {
            if (sys_out.items.len > 0) try sys_out.append(allocator, '\n');
            try sys_out.appendSlice(allocator, m.content);
            continue;
        }
        if (usr_count == 0 and std.mem.eql(u8, m.role, "user")) {
            single_usr_content = m.content;
        } else {
            single_usr_content = null;
        }
        if (usr_out.items.len > 0) try usr_out.append(allocator, '\n');
        const role_s = if (m.role.len > 0) m.role else "user";
        const line = try allocator.print("{s}: {s}", .{ role_s, m.content });
        defer allocator.free(line);
        try usr_out.appendSlice(allocator, line);
        usr_count += 1;
    }
    if (single_usr_content) |plain| {
        usr_out.clearRetainingCapacity();
        try usr_out.appendSlice(allocator, plain);
    }
}

pub fn handleLegacyChatPost(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    req_body: []const u8,
) void {
    const ChatReq = struct {
        messages: []const ChatMsg = &.{},
        max_tokens: u32 = 4096,
    };
    const parsed = std.json.parseFromSlice(
        ChatReq,
        allocator,
        req_body,
        .{ .ignore_unknown_fields = true },
    ) catch {
        if (tw_http.inspectInferPayload(
            allocator,
            client,
            cfd,
            caller_cid,
            req_body,
        )) return;
        return writeJsonErr(cfd, 400, "Bad Request", "invalid_json");
    };
    defer parsed.deinit();

    var sys_buf: std.ArrayList(u8) = .empty;
    defer sys_buf.deinit(allocator);
    var usr_buf: std.ArrayList(u8) = .empty;
    defer usr_buf.deinit(allocator);
    var total_bytes: usize = 0;
    collectLegacyChatMessages(
        allocator,
        parsed.value.messages,
        &sys_buf,
        &usr_buf,
        &total_bytes,
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "oom");

    const sys_msg = sys_buf.items;
    const usr_msg = usr_buf.items;
    if (tw_http.inspectInferPayloadWithFields(
        allocator,
        client,
        cfd,
        caller_cid,
        req_body,
        &.{ sys_msg, usr_msg },
    )) return;
    if (common.trimWhitespace(usr_msg).len == 0) {
        return writeJsonErr(cfd, 400, "Bad Request", "empty_prompt");
    }
    const max_out = std.math.clamp(parsed.value.max_tokens, 1, 8192);
    const est_in = backend.approxTokens(total_bytes);

    if (!fence.checkCallerPermitted(allocator, client, caller_cid)) {
        return writeJsonErr(cfd, 423, "Locked", "containment_hold");
    }

    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();

    const res = ledger.reserveInference(
        allocator,
        client,
        &cfg,
        has_p,
        caller_cid,
        .low,
        est_in,
        max_out,
        null,
    ) catch |err| return mapGatewayErr(cfd, err, 500);

    const back = backend.invokeTieredBackendForCaller(
        allocator,
        client,
        &cfg,
        caller_cid,
        res.thinking,
        sys_msg,
        usr_msg,
        max_out,
        "text",
    ) catch |err| {
        if (allocator.print(
            "[gateway] infer failed caller={d} err={s}",
            .{ caller_cid, @errorName(err) },
        )) |lm| {
            defer allocator.free(lm);
            upstream.appendAgentLogLine(lm);
        } else |_| {}
        ledger.abortInference(allocator, res, null);
        return mapGatewayErr(cfd, err, 502);
    };
    defer back.deinit(allocator);

    if (!fence.checkCallerPermitted(allocator, client, caller_cid)) {
        ledger.abortInference(allocator, res, null);
        return writeJsonErr(cfd, 423, "Locked", "containment_hold");
    }

    _ = ledger.settleInferenceWithCost(
        allocator,
        &cfg,
        res,
        back.input_tokens,
        back.output_tokens,
        back.actual_cost_micros,
        null,
    ) catch return writeJsonErr(
        cfd,
        500,
        "Internal Server Error",
        "settle_err",
    );

    const esc = common.escapeJsonAlloc(allocator, back.answer) catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(esc);
    const m_esc = common.escapeJsonAlloc(allocator, back.model_used) catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(m_esc);
    const resp = allocator.print(
        "{{\"id\":\"diosix-gw-1\",\"object\":\"chat.completion\"," ++
            "\"model\":\"{s}\",\"choices\":[{{\"index\":0," ++
            "\"message\":{{\"role\":\"assistant\",\"content\":\"{s}\"}}," ++
            "\"finish_reason\":\"stop\"}}]," ++
            "\"usage\":{{\"prompt_tokens\":{d}," ++
            "\"completion_tokens\":{d},\"total_tokens\":{d}}}}}\n",
        .{
            m_esc,
            esc,
            back.input_tokens,
            back.output_tokens,
            back.input_tokens +| back.output_tokens,
        },
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(resp);
    net_http.writeHttpResponse(cfd, 200, "OK", "application/json", resp) catch
        {};
}

pub fn handleQuotaGet(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
) void {
    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    const q = ledger.queryQuotaView(
        allocator,
        client,
        &cfg,
        has_p,
        caller_cid,
        null,
    ) catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "quota_err");
    const body = formatQuotaViewJsonAlloc(allocator, q) catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(body);
    net_http.writeHttpResponse(cfd, 200, "OK", "application/json", body) catch
        {};
}

test "agent/gateway: wires backend and server handlers" {
    _ = backend;
    _ = stream;
    std.testing.refAllDecls(@This());
}
