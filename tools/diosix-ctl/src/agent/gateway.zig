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

pub const writeJsonErr = upstream.writeJsonErr;
pub const mapGatewayErr = upstream.mapGatewayErr;
pub const CallerCeiling = upstream.CallerCeiling;
pub const clampThinkingToCeiling = upstream.clampThinkingToCeiling;
const logInferFail = upstream.logInferFail;

fn writeTierDenied(cfd: i32) void {
    writeJsonErr(cfd, 403, "Forbidden", "thinking_tier_denied");
}

fn writeOom(cfd: i32) void {
    writeJsonErr(cfd, 500, "Internal Server Error", "oom");
}

fn parseThinkingWithCeiling(
    cfd: i32,
    raw_thinking: []const u8,
    req_max_tokens: u32,
    ceiling_opt: ?CallerCeiling,
) ?struct { lvl: ?ThinkingLevel, max_out: u32 } {
    var req_lvl: ?ThinkingLevel = null;
    if (raw_thinking.len > 0) {
        req_lvl = cfg_mod.parseThinkingLevel(raw_thinking) orelse {
            writeJsonErr(cfd, 400, "Bad Request", "invalid_thinking");
            return null;
        };
    }
    if (ceiling_opt) |ceil| {
        if (req_max_tokens > ceil.max_output_tokens) {
            writeTierDenied(cfd);
            return null;
        }
        if (req_lvl) |lvl| {
            if (@backingInt(lvl) > @backingInt(ceil.max_thinking)) {
                writeTierDenied(cfd);
                return null;
            }
        }
    }
    const max_cap: u32 = if (ceiling_opt) |c| c.max_output_tokens else 8192;
    return .{
        .lvl = req_lvl,
        .max_out = std.math.clamp(req_max_tokens, 1, max_cap),
    };
}

fn settleOnContainmentHold(
    allocator: std.mem.Allocator,
    cfg: *const cfg_mod.AgentConfig,
    res: ledger.Reservation,
    back: InferBackendResult,
) void {
    _ = ledger.settleInferenceWithCost(
        allocator,
        cfg,
        res,
        back.input_tokens,
        back.output_tokens,
        back.actual_cost_micros,
        null,
    ) catch {};
}

pub fn handleInferPost(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    req_body: []const u8,
    ceiling_opt: ?CallerCeiling,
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
    const tc = parseThinkingWithCeiling(
        cfd,
        r.thinking,
        r.max_output_tokens,
        ceiling_opt,
    ) orelse return;
    const req_lvl = tc.lvl;
    const max_out = tc.max_out;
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
    if (ceiling_opt) |ceil| {
        cfg.default_thinking = clampThinkingToCeiling(
            cfg.default_thinking,
            ceil.max_thinking,
        );
    }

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
        logInferFail(allocator, caller_cid, err);
        ledger.abortInference(allocator, res, null);
        return mapGatewayErr(cfd, err, 502);
    };
    defer back.deinit(allocator);

    if (!fence.checkCallerPermitted(allocator, client, caller_cid)) {
        settleOnContainmentHold(allocator, &cfg, res, back);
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
        return writeOom(cfd);
    defer allocator.free(ans_esc);
    const m_esc = common.escapeJsonAlloc(allocator, back.model_used) catch
        return writeOom(cfd);
    defer allocator.free(m_esc);
    const r_esc = common.escapeJsonAlloc(allocator, back.model_reason) catch
        return writeOom(cfd);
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
    ) catch return writeOom(cfd);
    defer allocator.free(body);
    net_http.writeHttpResponse(cfd, 200, "OK", "application/json", body) catch
        {};
}

pub fn handleLegacyChatPost(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    req_body: []const u8,
    ceiling_opt: ?CallerCeiling,
) void {
    const ChatReq = struct {
        messages: []const backend.ChatMsg = &.{},
        max_tokens: u32 = 4096,
        thinking: []const u8 = "",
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
    backend.collectLegacyChatMessages(
        allocator,
        parsed.value.messages,
        &sys_buf,
        &usr_buf,
        &total_bytes,
    ) catch return writeOom(cfd);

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
    const tc = parseThinkingWithCeiling(
        cfd,
        parsed.value.thinking,
        parsed.value.max_tokens,
        ceiling_opt,
    ) orelse return;
    const req_lvl = tc.lvl;
    const max_out = tc.max_out;
    const est_in = backend.approxTokens(total_bytes);

    if (!fence.checkCallerPermitted(allocator, client, caller_cid)) {
        return writeJsonErr(cfd, 423, "Locked", "containment_hold");
    }

    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    if (ceiling_opt) |ceil| {
        cfg.default_thinking = clampThinkingToCeiling(
            cfg.default_thinking,
            ceil.max_thinking,
        );
    }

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
        logInferFail(allocator, caller_cid, err);
        ledger.abortInference(allocator, res, null);
        return mapGatewayErr(cfd, err, 502);
    };
    defer back.deinit(allocator);

    if (!fence.checkCallerPermitted(allocator, client, caller_cid)) {
        settleOnContainmentHold(allocator, &cfg, res, back);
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
        return writeOom(cfd);
    defer allocator.free(esc);
    const m_esc = common.escapeJsonAlloc(allocator, back.model_used) catch
        return writeOom(cfd);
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
    ) catch return writeOom(cfd);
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
        return writeOom(cfd);
    defer allocator.free(body);
    net_http.writeHttpResponse(cfd, 200, "OK", "application/json", body) catch
        {};
}

test "agent/gateway: wires backend and server handlers" {
    _ = backend;
    _ = stream;
    std.testing.refAllDecls(@This());
}
