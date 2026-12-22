// Generic Thinking Gateway Backend Dispatch and Client Helper.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
pub const diversity = @import("diversity.zig");
const ledger = @import("../ledger.zig");
const llm = @import("../llm.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");
pub const upstream = @import("upstream.zig");

const ThinkingLevel = cfg_mod.ThinkingLevel;

pub const InferBackendResult = struct {
    answer: []u8,
    model_used: []u8,
    model_reason: []u8,
    input_tokens: u64,
    output_tokens: u64,
    actual_cost_micros: ?u64 = null,

    pub fn deinit(self: *const InferBackendResult, a: std.mem.Allocator) void {
        a.free(self.answer);
        a.free(self.model_used);
        a.free(self.model_reason);
    }
};

pub const InferClientResult = struct {
    answer: []u8,
    thinking_used: ThinkingLevel,
    provider: []u8,
    model_used: []u8,
    model_reason: []u8,
    usage: ledger.UsageSummary,

    pub fn deinit(self: *const InferClientResult, a: std.mem.Allocator) void {
        a.free(self.answer);
        a.free(self.provider);
        a.free(self.model_used);
        a.free(self.model_reason);
    }
};

const UsageJson = struct {
    input_tokens: u64 = 0,
    output_tokens: u64 = 0,
    total_tokens: u64 = 0,
    cost_micros_usd: u64 = 0,
    remaining_tokens: u64 = 0,
    remaining_cost_micros_usd: u64 = 0,
    prompt_tokens: u64 = 0,
    completion_tokens: u64 = 0,
};

const ParentInferRespJson = struct {
    answer: []const u8 = "",
    thinking_used: []const u8 = "low",
    provider: []const u8 = "parent",
    model_used: []const u8 = "",
    model_reason: []const u8 = "",
    usage: UsageJson = .{},
};

pub fn approxTokens(bytes: usize) u64 {
    return @max(@as(u64, 1), (@as(u64, bytes) + 3) / 4);
}

pub fn buildInferRequestJsonWithHistory(
    allocator: std.mem.Allocator,
    system_prompt: []const u8,
    history: []const llm.ChatTurnMsg,
    user_prompt: []const u8,
    lvl: ?ThinkingLevel,
    max_out_tokens: u32,
    format: []const u8,
) ![]u8 {
    const s_e = try common.escapeJsonAlloc(allocator, system_prompt);
    defer allocator.free(s_e);
    const p_e = try common.escapeJsonAlloc(allocator, user_prompt);
    defer allocator.free(p_e);
    const f_e = try common.escapeJsonAlloc(
        allocator,
        if (format.len > 0) format else "text",
    );
    defer allocator.free(f_e);
    const t_str = if (lvl) |l| @tagName(l) else "";
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(
        allocator,
        "{{\"system\":\"{s}\",\"prompt\":\"{s}\",\"thinking\":\"{s}\"," ++
            "\"max_output_tokens\":{d},\"format\":\"{s}\"",
        .{ s_e, p_e, t_str, max_out_tokens, f_e },
    );
    if (history.len > 0) {
        try out.appendSlice(allocator, ",\"messages\":[");
        var first = true;
        for (history) |m| {
            if (m.content.len == 0) continue;
            if (!std.mem.eql(u8, m.role, "user") and
                !std.mem.eql(u8, m.role, "assistant")) continue;
            const c_e = try common.escapeJsonAlloc(allocator, m.content);
            defer allocator.free(c_e);
            if (!first) try out.append(allocator, ',');
            first = false;
            try out.print(
                allocator,
                "{{\"role\":\"{s}\",\"content\":\"{s}\"}}",
                .{ m.role, c_e },
            );
        }
        try out.append(allocator, ']');
    }
    try out.append(allocator, '}');
    return out.toOwnedSlice(allocator);
}

fn sumHistoryBytes(history: []const llm.ChatTurnMsg) usize {
    var total: usize = 0;
    for (history) |m| total +|= m.role.len +| m.content.len;
    return total;
}

fn dupOr(a: std.mem.Allocator, val: []const u8, fb: []const u8) ![]u8 {
    return a.dupe(u8, if (val.len > 0) val else fb);
}

pub fn invokeTieredBackendWithHistory(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    caller_cid: usize,
    lvl: ThinkingLevel,
    system_prompt: []const u8,
    history: []const llm.ChatTurnMsg,
    user_prompt: []const u8,
    max_out_tokens: u32,
    format: []const u8,
) !InferBackendResult {
    const sel = diversity.selectModelWithReason(cfg, caller_cid, lvl);
    const in_est = approxTokens(
        system_prompt.len +| user_prompt.len +| sumHistoryBytes(history),
    );
    if (cfg.resolved_provider == .policy) {
        const raw = try llm.evaluatePolicyBrain(
            allocator,
            sel.model,
            user_prompt,
        );
        defer allocator.free(raw);
        const ans = try llm.extractAssistantContentAlloc(allocator, raw);
        errdefer allocator.free(ans);
        const used_m = try allocator.dupe(u8, sel.model);
        errdefer allocator.free(used_m);
        const used_r = try allocator.dupe(
            u8,
            cfg_mod.ModelReason.offline_policy.label(),
        );
        return .{
            .answer = ans,
            .model_used = used_m,
            .model_reason = used_r,
            .input_tokens = in_est,
            .output_tokens = approxTokens(ans.len),
        };
    }

    if (cfg.resolved_provider == .parent) {
        const req_j = try buildInferRequestJsonWithHistory(
            allocator,
            system_prompt,
            history,
            user_prompt,
            lvl,
            max_out_tokens,
            format,
        );
        defer allocator.free(req_j);
        var url_p = llm.parseHttpUrl(cfg.endpoint()) orelse
            llm.parseHttpUrl(cfg_mod.DEFAULT_PARENT_INFER_URL).?;
        if (std.mem.endsWith(u8, url_p.path, "/chat/completions")) {
            url_p.path = "/v1/infer";
        }
        const raw = try llm.httpPostJson(allocator, client, url_p, "", req_j);
        defer allocator.free(raw);
        const p = std.json.parseFromSlice(
            ParentInferRespJson,
            allocator,
            raw,
            .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
        ) catch return error.UpstreamLlmFailed;
        defer p.deinit();
        const ans = try allocator.dupe(u8, p.value.answer);
        errdefer allocator.free(ans);
        const used_m = try dupOr(allocator, p.value.model_used, sel.model);
        errdefer allocator.free(used_m);
        const used_r = try dupOr(
            allocator,
            p.value.model_reason,
            sel.reason.label(),
        );
        const u = p.value.usage;
        return .{
            .answer = ans,
            .model_used = used_m,
            .model_reason = used_r,
            .input_tokens = if (u.input_tokens > 0) u.input_tokens else in_est,
            .output_tokens = if (u.output_tokens > 0)
                u.output_tokens
            else
                approxTokens(ans.len),
            .actual_cost_micros = if (p.value.model_used.len > 0)
                u.cost_micros_usd
            else
                null,
        };
    }

    const up = try upstream.invokeUpstreamChat(
        allocator,
        client,
        cfg,
        caller_cid,
        lvl,
        sel.model,
        sel.reason,
        system_prompt,
        history,
        user_prompt,
        max_out_tokens,
        in_est,
    );
    return .{
        .answer = up.answer,
        .model_used = up.model_used,
        .model_reason = up.model_reason,
        .input_tokens = up.input_tokens,
        .output_tokens = up.output_tokens,
        .actual_cost_micros = up.actual_cost_micros,
    };
}

pub fn invokeTieredBackendForCaller(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    caller_cid: usize,
    lvl: ThinkingLevel,
    system_prompt: []const u8,
    user_prompt: []const u8,
    max_out_tokens: u32,
    format: []const u8,
) !InferBackendResult {
    return invokeTieredBackendWithHistory(
        allocator,
        client,
        cfg,
        caller_cid,
        lvl,
        system_prompt,
        &.{},
        user_prompt,
        max_out_tokens,
        format,
    );
}

pub fn queryLocalGatewayWithHistory(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    system_prompt: []const u8,
    history: []const llm.ChatTurnMsg,
    user_prompt: []const u8,
    req_thinking: ?ThinkingLevel,
    max_out_tokens: u32,
    format: []const u8,
) !InferClientResult {
    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    const eff_max_out = std.math.clamp(max_out_tokens, 1, 8192);
    const fallback_lvl = req_thinking orelse cfg.default_thinking;

    const req_j = try buildInferRequestJsonWithHistory(
        allocator,
        system_prompt,
        history,
        user_prompt,
        req_thinking,
        eff_max_out,
        format,
    );
    defer allocator.free(req_j);

    if (net_http.peer.httpUnixClientRequestWithTimeout(
        allocator,
        sysconfig.LLM_PROXY_SOCK_PATH,
        "POST",
        "/v1/infer",
        "application/json",
        req_j,
        256 * 1024,
        240,
    )) |resp| {
        defer resp.deinit(allocator);
        if (resp.status == 429) {
            return if (std.mem.indexOf(u8, resp.body, "rate_limited") != null)
                error.RateLimited
            else
                error.QuotaExceeded;
        }
        if (resp.status == 403) return error.ThinkingTierDenied;
        if (resp.status >= 400) return error.UpstreamLlmFailed;
        const p = try std.json.parseFromSlice(
            ParentInferRespJson,
            allocator,
            resp.body,
            .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
        );
        defer p.deinit();
        const ans = try allocator.dupe(u8, p.value.answer);
        errdefer allocator.free(ans);
        const prov = try allocator.dupe(u8, p.value.provider);
        errdefer allocator.free(prov);
        const eff_lvl = cfg_mod.parseThinkingLevel(
            p.value.thinking_used,
        ) orelse fallback_lvl;
        const m_used = try dupOr(
            allocator,
            p.value.model_used,
            cfg.tierModel(eff_lvl),
        );
        errdefer allocator.free(m_used);
        const m_reason = try dupOr(
            allocator,
            p.value.model_reason,
            cfg.tierReason(eff_lvl).label(),
        );
        const u = p.value.usage;
        return .{
            .answer = ans,
            .thinking_used = eff_lvl,
            .provider = prov,
            .model_used = m_used,
            .model_reason = m_reason,
            .usage = .{
                .input_tokens = u.input_tokens,
                .output_tokens = u.output_tokens,
                .total_tokens = u.total_tokens,
                .cost_micros_usd = u.cost_micros_usd,
                .remaining_tokens = u.remaining_tokens,
                .remaining_cost_micros_usd = u.remaining_cost_micros_usd,
            },
        };
    } else |err| {
        if (err != error.ConnectFailed) return err;
    }

    const est_in = approxTokens(
        system_prompt.len +| user_prompt.len +| sumHistoryBytes(history),
    );
    const res = try ledger.reserveInference(
        allocator,
        client,
        &cfg,
        has_p,
        common.CID_PARENT,
        req_thinking,
        est_in,
        eff_max_out,
        null,
    );
    const back = invokeTieredBackendWithHistory(
        allocator,
        client,
        &cfg,
        common.CID_PARENT,
        res.thinking,
        system_prompt,
        history,
        user_prompt,
        eff_max_out,
        format,
    ) catch |err| {
        ledger.abortInference(allocator, res, null);
        return err;
    };
    errdefer back.deinit(allocator);
    const u = try ledger.settleInferenceWithCost(
        allocator,
        &cfg,
        res,
        back.input_tokens,
        back.output_tokens,
        back.actual_cost_micros,
        null,
    );
    const prov = try allocator.dupe(u8, @tagName(cfg.resolved_provider));
    return .{
        .answer = back.answer,
        .thinking_used = res.thinking,
        .provider = prov,
        .model_used = back.model_used,
        .model_reason = back.model_reason,
        .usage = u,
    };
}

pub fn queryLocalGatewayOrDirect(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    system_prompt: []const u8,
    user_prompt: []const u8,
    req_thinking: ?ThinkingLevel,
    max_out_tokens: u32,
    format: []const u8,
) !InferClientResult {
    return queryLocalGatewayWithHistory(
        allocator,
        client,
        system_prompt,
        &.{},
        user_prompt,
        req_thinking,
        max_out_tokens,
        format,
    );
}

pub const ChatMsg = struct {
    role: []const u8 = "",
    content: []const u8 = "",
};

pub fn collectLegacyChatMessages(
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

test "agent/gateway/backend: request formatting compiles cleanly" {
    _ = diversity;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const rj = try buildInferRequestJsonWithHistory(
        t.allocator,
        "sys",
        &.{},
        "hello",
        .medium,
        256,
        "json",
    );
    defer t.allocator.free(rj);
    try t.expect(std.mem.indexOf(u8, rj, "\"thinking\":\"medium\"") != null);
}
