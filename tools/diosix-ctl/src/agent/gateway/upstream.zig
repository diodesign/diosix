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

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

fn writeFileFd(fd: i32, data: []const u8) void {
    var off: usize = 0;
    while (off < data.len) {
        const rc: isize = @bitCast(
            linux.write(fd, data.ptr + off, data.len - off),
        );
        if (rc == E_INTR) continue;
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

fn httpGetJson(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    parsed: llm.ParsedHttpUrl,
    bearer_key: []const u8,
) ![]u8 {
    const ip_be = llm.resolveUrlHostIp(client, parsed.host) orelse
        return error.UnsupportedHost;
    const stype = linux.SOCK.STREAM | linux.SOCK.CLOEXEC;
    const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (fd_s < 0) return error.SocketFailed;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    net_http.setSocketTimeouts(fd, 20);

    var addr: linux.sockaddr.in = .{
        .family = linux.AF.INET,
        .port = std.mem.nativeToBig(u16, parsed.port),
        .addr = ip_be,
        .zero = @splat(0),
    };
    const cs: isize = @bitCast(
        linux.connect(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in)),
    );
    if (cs < 0) return error.ConnectFailed;

    var hdr: std.ArrayList(u8) = .empty;
    defer {
        std.crypto.secureZero(u8, hdr.items);
        hdr.deinit(allocator);
    }
    try hdr.print(
        allocator,
        "GET {s} HTTP/1.1\r\nHost: {s}:{d}\r\nAccept: application/json\r\n",
        .{ parsed.path, parsed.host, parsed.port },
    );
    if (bearer_key.len > 0) {
        try hdr.print(
            allocator,
            "Authorization: Bearer {s}\r\n",
            .{bearer_key},
        );
    }
    try hdr.appendSlice(allocator, "Connection: close\r\n\r\n");
    try net_http.writeAllFd(fd, hdr.items);

    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(allocator);
    var chunk: [4096]u8 = undefined;
    while (true) {
        const rr: isize = @bitCast(
            linux.recvfrom(fd, &chunk, chunk.len, 0, null, null),
        );
        if (rr == E_INTR) continue;
        if (rr < 0) return error.ReadFailed;
        if (rr == 0) break;
        const n: usize = @intCast(rr);
        if (raw.items.len + n > cfg_mod.byom.MAX_CATALOG_BYTES) {
            return error.ResponseTooLarge;
        }
        try raw.appendSlice(allocator, chunk[0..n]);
    }
    const sep = std.mem.indexOf(u8, raw.items, "\r\n\r\n") orelse
        return error.InvalidHttpResponse;
    const hdr_s = raw.items[0..sep];
    const le = std.mem.indexOf(u8, hdr_s, "\r\n") orelse hdr_s.len;
    var tok = std.mem.tokenizeScalar(u8, hdr_s[0..le], ' ');
    _ = tok.next() orelse return error.InvalidHttpResponse;
    const code = std.fmt.parseInt(u16, tok.next() orelse "", 10) catch
        return error.InvalidHttpResponse;
    if (code >= 400) return error.UpstreamLlmFailed;
    return allocator.dupe(u8, raw.items[sep + 4 ..]);
}

/// Derives the key-scoped `/models/user` URL from a configured chat endpoint.
pub fn deriveCatalogUrlAlloc(a: std.mem.Allocator, endpoint: []const u8) ![]u8 {
    const t = common.trimWhitespace(endpoint);
    if (t.len == 0 or std.mem.startsWith(u8, t, "https://openrouter.ai")) {
        return a.dupe(u8, "https://openrouter.ai/api/v1/models/user");
    }
    const suffix = "/chat/completions";
    if (std.mem.endsWith(u8, t, suffix)) {
        return a.print("{s}/models/user", .{t[0 .. t.len - suffix.len]});
    }
    return if (std.mem.endsWith(u8, t, "/"))
        a.print("{s}models/user", .{t})
    else
        a.print("{s}/models/user", .{t});
}

/// Fetches OpenRouter's key-scoped catalog JSON over HTTP or HTTPS (`wget`).
pub fn fetchOpenRouterCatalogAlloc(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    url: []const u8,
    bearer_key: []const u8,
) ![]u8 {
    if (net_http.hasControlOrCrlf(url) or
        net_http.hasControlOrCrlf(bearer_key)) return error.InvalidHttpHeader;
    const parsed = llm.parseHttpUrl(url) orelse return error.InvalidUrl;
    if (!parsed.is_https and
        llm.resolveUrlHostIp(client, parsed.host) != null)
    {
        return httpGetJson(allocator, client, parsed, bearer_key);
    }
    net_http.ensureDirRecursive(sysconfig.CHARTER_SECRETS_DIR);
    const pid = linux.getpid();
    const cfg_p = try allocator.print(
        "{s}/byom-{d}.cfg",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid },
    );
    defer allocator.free(cfg_p);
    const resp_p = try allocator.print(
        "{s}/byom-{d}.resp",
        .{ sysconfig.CHARTER_SECRETS_DIR, pid },
    );
    defer allocator.free(resp_p);
    var c_z: [common.MAX_PATH_LEN]u8 = undefined;
    var r_z: [common.MAX_PATH_LEN]u8 = undefined;
    var u_z: [512]u8 = undefined;
    const cz = common.toPathZ(cfg_p, &c_z) orelse return error.PathTooLong;
    const rz = common.toPathZ(resp_p, &r_z) orelse return error.PathTooLong;
    const uz = common.toPathZ(url, &u_z) orelse return error.InvalidUrl;
    defer {
        _ = linux.unlink(cz.ptr);
        _ = linux.unlink(rz.ptr);
    }
    const hdr_auth = "header = Accept: application/json\n" ++
        "header = Authorization: Bearer {s}\n";
    const hdr_plain = "header = Accept: application/json\n";
    const cfg_body = if (bearer_key.len > 0)
        try allocator.print(hdr_auth, .{bearer_key})
    else
        try allocator.dupe(u8, hdr_plain);
    defer {
        std.crypto.secureZero(u8, cfg_body);
        allocator.free(cfg_body);
    }
    try common.writePrivateFile(cfg_p, cfg_body);
    const wb = sysconfig.resolveBin(
        sysconfig.WGET_LOCAL_BIN,
        sysconfig.WGET_BIN,
    );
    const w_cfg = try allocator.printSentinel("--config={s}", .{cfg_p}, 0);
    defer allocator.free(w_cfg);
    const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        wb.ptr,    "-q", "-T",   "15",   "-t", "1",
        w_cfg.ptr, "-O", rz.ptr, uz.ptr, null,
    };
    if (common.runSubprocess(argv) != 0) return error.UpstreamLlmFailed;
    const max_b = cfg_mod.byom.MAX_CATALOG_BYTES;
    const raw = try common.readBinaryFile(resp_p, max_b);
    defer common.unmapBinaryFile(raw);
    return allocator.dupe(u8, raw);
}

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
    url: []const u8,
    api_key: []const u8,
    req_json: []const u8,
) !RawParsedChat {
    const pu = llm.parseHttpUrl(url) orelse return error.InvalidEndpointUrl;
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

/// Sends an OpenAI/OpenRouter chat completion request with BYOM auto fallback.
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
    const fb_opt: ?[]const u8 = if (is_or and
        !cfg_mod.byom.isAutoOrPreset(model_id)) "openrouter/auto" else null;
    var retried_auto = false;
    var parsed: ?RawParsedChat = null;
    var last_err: anyerror = error.UpstreamLlmFailed;
    for (0..3) |attempt| {
        const use_fb = (attempt == 2);
        if (use_fb) {
            if (fb_opt == null or (!isTransientErr(last_err) and
                last_err != error.ThinkingTierDenied)) break;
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
        cost_opt = pm.meta.actual_cost_micros;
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
}
