// Upstream OpenRouter / OpenAI-Compatible HTTP Client & BYOM Chat Fallback.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const llm = @import("../llm.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");
pub const catalog = @import("catalog.zig");

pub const httpGetJson = catalog.httpGetJson;
pub const deriveCatalogUrlForProviderAlloc =
    catalog.deriveCatalogUrlForProviderAlloc;
pub const fetchOpenRouterCatalogAlloc = catalog.fetchOpenRouterCatalogAlloc;
pub const fetchCatalogForProviderAlloc = catalog.fetchCatalogForProviderAlloc;

pub const CallerCeiling = struct {
    max_thinking: cfg_mod.ThinkingLevel = .high,
    max_output_tokens: u32 = 8192,
};

pub fn clampThinkingToCeiling(
    lvl: cfg_mod.ThinkingLevel,
    max_allowed: cfg_mod.ThinkingLevel,
) cfg_mod.ThinkingLevel {
    return if (@backingInt(lvl) > @backingInt(max_allowed))
        max_allowed
    else
        lvl;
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

pub fn logInferFail(
    allocator: std.mem.Allocator,
    caller_cid: usize,
    err: anyerror,
) void {
    const lm = allocator.print(
        "[gateway] infer failed caller={d} err={s}",
        .{ caller_cid, @errorName(err) },
    ) catch return;
    defer allocator.free(lm);
    appendAgentLogLine(lm);
}

fn writeFileFd(fd: i32, data: []const u8) void {
    var off: usize = 0;
    while (off < data.len) {
        const rc: isize = @bitCast(
            linux.write(fd, data.ptr + off, data.len - off),
        );
        if (rc == @as(isize, -@as(isize, @backingInt(linux.E.INTR)))) continue;
        if (rc <= 0) return;
        off += @intCast(rc);
    }
}

/// Appends one diagnostic line to `/var/log/diosix-agent.log` (mode 0600).
pub fn appendAgentLogLine(line: []const u8) void {
    if (line.len == 0) return;
    net_http.ensureParentDir(sysconfig.AGENT_LOG_PATH);
    var p_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(sysconfig.AGENT_LOG_PATH, &p_buf) orelse return;
    const fl: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const fd_s: isize = @bitCast(linux.open(pz.ptr, fl, 0o600));
    if (fd_s < 0) return;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    writeFileFd(fd, line);
    if (line[line.len - 1] != '\n') writeFileFd(fd, "\n");
}

/// Appends the BYOM catalog summary line to `/var/log/diosix-agent.log`.
pub fn logByomSummary(
    allocator: std.mem.Allocator,
    sum: *const cfg_mod.byom.ProbeSummary,
) void {
    var log_buf: std.ArrayList(u8) = .empty;
    defer log_buf.deinit(allocator);
    log_buf.print(
        allocator,
        "[byom] catalog unlocked {d} model(s)",
        .{sum.allowed_count},
    ) catch return;
    for (cfg_mod.byom.TIER_KEYS, 0..) |tk, idx| {
        const rep = sum.replaced(idx);
        if (rep.len == 0) continue;
        log_buf.print(allocator, "; {s}: {s} -> {s} ({s})", .{
            tk, rep, sum.model(idx), sum.tier_reasons[idx].label(),
        }) catch break;
    }
    appendAgentLogLine(log_buf.items);
}

pub const UpstreamChatResult = struct {
    answer: []u8,
    model_used: []u8,
    model_reason: []u8,
    input_tokens: u64,
    output_tokens: u64,
    actual_cost_micros: ?u64 = null,
};

const UpstreamMeta = struct {
    model: []const u8 = "",
    in_tokens: ?u64 = null,
    out_tokens: ?u64 = null,
    actual_cost_micros: ?u64 = null,
};

/// Converts OpenRouter USD `usage.cost` into micro-USD (ceiling to 1e-6).
pub fn costUsdToMicros(cost_opt: ?f64) ?u64 {
    const usd = cost_opt orelse return null;
    if (!std.math.isFinite(usd) or usd < 0.0) return null;
    if (usd == 0.0) return 0;
    const scaled = @ceil(usd * 1_000_000.0 - 1e-9);
    if (scaled <= 0.0) return 0;
    if (scaled >= @as(f64, @floatFromInt(std.math.maxInt(u64)))) {
        return std.math.maxInt(u64);
    }
    return @intFromFloat(scaled);
}

/// Extracts reported model name, token counts, and `usage.cost` from JSON.
pub fn parseUpstreamMetaAlloc(
    allocator: std.mem.Allocator,
    raw_json: []const u8,
) !?struct { meta: UpstreamMeta, model_owned: []u8 } {
    const Usage = struct {
        prompt_tokens: u64 = 0,
        completion_tokens: u64 = 0,
        cost: ?f64 = null,
    };
    const Resp = struct {
        model: ?[]const u8 = null,
        usage: Usage = .{},
    };
    const p = std.json.parseFromSlice(Resp, allocator, raw_json, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    }) catch return null;
    defer p.deinit();
    const m_owned = try allocator.dupe(u8, p.value.model orelse "");
    const u = p.value.usage;
    const out_tok: ?u64 = if (u.completion_tokens > 0)
        u.completion_tokens
    else
        null;
    return .{
        .meta = .{
            .model = m_owned,
            .in_tokens = if (u.prompt_tokens > 0) u.prompt_tokens else null,
            .out_tokens = out_tok,
            .actual_cost_micros = costUsdToMicros(u.cost),
        },
        .model_owned = m_owned,
    };
}

fn logUpstreamFailure(
    allocator: std.mem.Allocator,
    stage: []const u8,
    err: anyerror,
    raw_opt: ?[]const u8,
) void {
    var snip: [120]u8 = undefined;
    var n: usize = 0;
    if (raw_opt) |r| {
        const t = common.trimAscii(r);
        n = @min(t.len, snip.len);
        for (t[0..n], 0..) |ch, i| {
            snip[i] = if (ch >= 0x20 and ch < 0x7f) ch else ' ';
        }
    }
    const line = allocator.print(
        "[upstream] {s} failed: {s} body={s}",
        .{ stage, @errorName(err), snip[0..n] },
    ) catch return;
    defer allocator.free(line);
    appendAgentLogLine(line);
}

const RawParsedChat = struct { raw: []u8, ans: []u8 };

fn callAndParseOnceAlloc(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    provider: cfg_mod.AgentProvider,
    url: []const u8,
    api_key: []const u8,
    req_json: []const u8,
) !RawParsedChat {
    const pu = llm.parseHttpUrl(url) orelse return error.InvalidEndpointUrl;
    if (!llm.canUsePlaintextBearer(provider, client, pu, api_key)) {
        return error.InsecureEndpointScheme;
    }
    const post_res = if (!pu.is_https and
        llm.resolveUrlHostIp(client, pu.host) != null)
        llm.httpPostJson(allocator, client, pu, api_key, req_json)
    else
        llm.httpsPostJsonViaTool(allocator, url, api_key, req_json);
    const raw = post_res catch |e| {
        logUpstreamFailure(allocator, "post", e, null);
        return e;
    };
    errdefer allocator.free(raw);
    const ans = llm.extractAssistantContentAlloc(allocator, raw) catch |e| {
        logUpstreamFailure(allocator, "parse", e, raw);
        return e;
    };
    return .{ .raw = raw, .ans = ans };
}

fn isTransientErr(err: anyerror) bool {
    return err == error.UpstreamLlmFailed or
        err == error.InvalidLlmResponse or
        err == error.InvalidHttpResponse;
}

pub fn effectiveUpstreamMaxTokens(
    max_out_tokens: u32,
    reasoning_effort_opt: ?[]const u8,
) u32 {
    if (reasoning_effort_opt != null) return @max(max_out_tokens, 128);
    return max_out_tokens;
}

/// Returns `"openrouter/auto"` ONLY when auto-router fallback is explicitly
/// opted in (`cfg.allow_auto_fallback == true`), provider is `.openrouter`,
/// and the tier/model is NOT pinned by config override or steward diversity
/// (DSX-092).
pub fn resolveAutoFallbackModel(
    cfg: *const cfg_mod.AgentConfig,
    model_id: []const u8,
    reason: cfg_mod.ModelReason,
) ?[]const u8 {
    if (!cfg.allow_auto_fallback) return null;
    if (cfg.resolved_provider != .openrouter) return null;
    if (cfg_mod.byom.isAutoOrPreset(model_id)) return null;
    return switch (reason) {
        .config_override,
        .single_model_override,
        .steward_rotation,
        => null,
        else => "openrouter/auto",
    };
}

/// Sends an OpenAI/OpenRouter chat completion request (fail-closed unless
/// opt-in `allow_auto_fallback` is explicitly enabled).
pub fn invokeUpstreamChat(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    caller_cid: usize,
    lvl: cfg_mod.ThinkingLevel,
    model_id: []const u8,
    reason: cfg_mod.ModelReason,
    system_prompt: []const u8,
    history: []const llm.ChatTurnMsg,
    user_prompt: []const u8,
    max_out_tokens: u32,
    in_est: u64,
) !UpstreamChatResult {
    const is_or = cfg.resolved_provider == .openrouter;
    const eff_opt: ?[]const u8 = if (is_or) @tagName(lvl) else null;
    const fb_opt = resolveAutoFallbackModel(cfg, model_id, reason);
    const start_ms = common.nowMonotonicMs();
    const max_retry_start_ms: i64 = 150_000; // +90s wget cap <= 240s total.
    var retried_auto = false;
    var parsed: ?RawParsedChat = null;
    var last_err: anyerror = error.UpstreamLlmFailed;
    for (0..3) |attempt| {
        const use_fb = (attempt == 2);
        if (attempt > 0 and
            common.nowMonotonicMs() - start_ms > max_retry_start_ms) break;
        if (use_fb) {
            // DSX-092: never retry ThinkingTierDenied or without opt-in.
            if (fb_opt == null or !isTransientErr(last_err)) break;
            if (allocator.print(
                "[byom] primary '{s}' failed; fell back to 'openrouter/auto'",
                .{model_id},
            )) |lm| {
                defer allocator.free(lm);
                appendAgentLogLine(lm);
            } else |_| {}
        } else if (attempt == 1) {
            if (!isTransientErr(last_err)) continue;
            const ts: linux.timespec = .{ .sec = 1, .nsec = 0 };
            _ = linux.nanosleep(&ts, null);
        }
        const m_cur = if (use_fb) "openrouter/auto" else model_id;
        const f_cur = if (use_fb) null else fb_opt;
        const eff_max = effectiveUpstreamMaxTokens(max_out_tokens, eff_opt);
        const body = try llm.buildChatMessagesWithFallbackAlloc(
            allocator,
            m_cur,
            system_prompt,
            history,
            user_prompt,
            eff_max,
            eff_opt,
            f_cur,
        );
        defer allocator.free(body);
        if (callAndParseOnceAlloc(
            allocator,
            client,
            cfg.resolved_provider,
            cfg.endpoint(),
            cfg.apiKey(),
            body,
        )) |p| {
            parsed = p;
            retried_auto = use_fb;
            break;
        } else |e| {
            last_err = e;
            retried_auto = use_fb;
        }
    }
    const ok = parsed orelse return last_err;
    const raw = ok.raw;
    defer allocator.free(raw);
    const ans = ok.ans;
    errdefer allocator.free(ans);

    var in_t = in_est;
    var out_t = @max(@as(u64, 1), (@as(u64, ans.len) + 3) / 4);
    var cost_opt: ?u64 = null;
    var used_owned: []u8 = &.{};
    errdefer if (used_owned.len > 0) allocator.free(used_owned);

    if (try parseUpstreamMetaAlloc(allocator, raw)) |pm| {
        if (pm.meta.in_tokens) |v| in_t = v;
        if (pm.meta.out_tokens) |v| out_t = v;
        cost_opt = if (cfg.resolved_provider == .local)
            0
        else
            pm.meta.actual_cost_micros;
        if (pm.model_owned.len > 0) {
            used_owned = pm.model_owned;
        } else {
            allocator.free(pm.model_owned);
        }
    }
    if (used_owned.len == 0) {
        const fb_name = if (retried_auto) "openrouter/auto" else model_id;
        used_owned = try allocator.dupe(u8, fb_name);
    }

    const fin_reason: cfg_mod.ModelReason = if (retried_auto)
        .auto_router_fallback
    else
        reason;
    const reason_owned = try allocator.dupe(u8, fin_reason.label());
    errdefer allocator.free(reason_owned);

    if (allocator.print(
        "[infer] cid={d} tier={s} model={s} reason={s} tok={d}+{d}",
        .{ caller_cid, @tagName(lvl), used_owned, reason_owned, in_t, out_t },
    )) |ll| {
        defer allocator.free(ll);
        appendAgentLogLine(ll);
    } else |_| {}

    return .{
        .answer = ans,
        .model_used = used_owned,
        .model_reason = reason_owned,
        .input_tokens = in_t,
        .output_tokens = out_t,
        .actual_cost_micros = cost_opt,
    };
}

test "agent/gateway/upstream: parses usage.cost and response model" {
    _ = catalog;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(@as(?u64, 420), costUsdToMicros(0.00042));
    try t.expectEqual(@as(?u64, 0), costUsdToMicros(0.0));
    try t.expectEqual(@as(?u64, 1), costUsdToMicros(0.0000005));
    try t.expectEqual(@as(?u64, null), costUsdToMicros(null));
    try t.expectEqual(@as(?u64, null), costUsdToMicros(-0.1));

    const sample =
        \\{"model":"anthropic/claude-3.5-haiku",
        \\ "choices":[{"message":{"content":"ok"}}],
        \\ "usage":{"prompt_tokens":10,"completion_tokens":5,"cost":0.00042}}
    ;
    const pm = (try parseUpstreamMetaAlloc(t.allocator, sample)).?;
    defer t.allocator.free(pm.model_owned);
    try t.expectEqualStrings("anthropic/claude-3.5-haiku", pm.meta.model);
    try t.expectEqual(@as(?u64, 10), pm.meta.in_tokens);
    try t.expectEqual(@as(?u64, 5), pm.meta.out_tokens);
    try t.expectEqual(@as(?u64, 420), pm.meta.actual_cost_micros);
    try t.expectEqual(@as(u32, 128), effectiveUpstreamMaxTokens(16, "minimal"));
    try t.expectEqual(@as(u32, 16), effectiveUpstreamMaxTokens(16, null));

    // DSX-092: auto-router fallback is disabled by default, blocked on pinned
    // overrides and steward diversity, and never retries ThinkingTierDenied.
    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();
    cfg.resolved_provider = .openrouter;
    try t.expect(resolveAutoFallbackModel(&cfg, "m/a", .default_tier) == null);
    cfg.allow_auto_fallback = true;
    try t.expectEqualStrings(
        "openrouter/auto",
        resolveAutoFallbackModel(&cfg, "m/a", .default_tier).?,
    );
    try t.expect(
        resolveAutoFallbackModel(&cfg, "m/a", .config_override) == null,
    );
    try t.expect(
        resolveAutoFallbackModel(&cfg, "m/a", .single_model_override) == null,
    );
    try t.expect(
        resolveAutoFallbackModel(&cfg, "m/a", .steward_rotation) == null,
    );
    try t.expect(!isTransientErr(error.ThinkingTierDenied));
}
