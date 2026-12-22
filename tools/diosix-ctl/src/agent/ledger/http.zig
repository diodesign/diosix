// Local LLM Proxy Quota HTTP Query Over `/run/diosix/llm.sock`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");
const parse = @import("parse.zig");

fn parseManifestDirective(line: []const u8, pfx: []const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, line, pfx)) return null;
    return common.trimWhitespace(line[pfx.len..]);
}

pub fn syncNodeCeilingState(
    allocator: std.mem.Allocator,
    state: *parse.LedgerState,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    has_parent: bool,
) !void {
    if (!has_parent) {
        if (state.self_max_tokens == 0 and cfg.root_token_budget > 0) {
            state.self_max_tokens = cfg.root_token_budget;
        }
        if (state.self_max_cost_micros == 0 and
            cfg.root_cost_budget_micros > 0)
        {
            state.self_max_cost_micros = cfg.root_cost_budget_micros;
        }
        if (cfg.requests_per_min > 0) state.rpm_limit = cfg.requests_per_min;
        if (cfg.tokens_per_min > 0) state.tpm_limit = cfg.tokens_per_min;
        return;
    }

    const cl = client orelse return;
    const mbuf = allocator.alloc(u8, common.MAX_MANIFEST_SIZE) catch return;
    defer allocator.free(mbuf);
    const mlen = cl.getManifest(common.CID_SELF, mbuf) catch return;
    var lines = std.mem.splitScalar(u8, mbuf[0..mlen], '\n');
    while (lines.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (parseManifestDirective(line, "# diosix-llm-max-tokens:")) |v| {
            state.self_max_tokens = std.fmt.parseInt(u64, v, 10) catch
                state.self_max_tokens;
        } else if (parseManifestDirective(
            line,
            "# diosix-llm-max-cost-micros:",
        )) |v| {
            state.self_max_cost_micros = std.fmt.parseInt(u64, v, 10) catch
                state.self_max_cost_micros;
        } else if (parseManifestDirective(
            line,
            "# diosix-llm-max-thinking:",
        )) |v| {
            if (cfg_mod.parseThinkingLevel(v) != null) {
                state.self_max_thinking = parse.canonicalThinkingName(v);
            }
        } else if (parseManifestDirective(line, "# diosix-llm-rpm:")) |v| {
            state.rpm_limit = std.fmt.parseInt(u32, v, 10) catch
                state.rpm_limit;
        } else if (parseManifestDirective(line, "# diosix-llm-tpm:")) |v| {
            state.tpm_limit = std.fmt.parseInt(u32, v, 10) catch
                state.tpm_limit;
        }
    }
}

/// Queries live gateway quota and provider state over `LLM_PROXY_SOCK_PATH`.
pub fn queryLocalQuotaHttp(
    allocator: std.mem.Allocator,
    port: u16,
) ?parse.QuotaView {
    _ = port;
    const resp = net_http.peer.httpUnixClientRequestWithTimeout(
        allocator,
        sysconfig.LLM_PROXY_SOCK_PATH,
        "GET",
        "/v1/quota",
        null,
        "",
        64 * 1024,
        10,
    ) catch return null;
    defer resp.deinit(allocator);
    if (resp.status >= 400) return null;
    return parseQuotaViewJson(allocator, resp.body);
}

pub fn parseQuotaViewJson(
    allocator: std.mem.Allocator,
    body: []const u8,
) ?parse.QuotaView {
    const QJson = struct {
        cid: usize = 0,
        provider: []const u8 = "policy",
        max_tokens: u64 = 0,
        used_tokens: u64 = 0,
        reserved_tokens: u64 = 0,
        delegated_tokens: u64 = 0,
        remaining_tokens: u64 = 0,
        max_cost_micros: u64 = 0,
        used_cost_micros: u64 = 0,
        reserved_cost_micros: u64 = 0,
        delegated_cost_micros: u64 = 0,
        remaining_cost_micros: u64 = 0,
        max_thinking: []const u8 = "low",
        rpm_limit: u32 = 0,
        tpm_limit: u32 = 0,
    };
    const p = std.json.parseFromSlice(
        QJson,
        allocator,
        body,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    ) catch return null;
    defer p.deinit();
    const v = p.value;
    const prov = std.meta.stringToEnum(
        cfg_mod.AgentProvider,
        v.provider,
    ) orelse .policy;
    return .{
        .cid = v.cid,
        .provider = prov,
        .max_tokens = v.max_tokens,
        .used_tokens = v.used_tokens,
        .reserved_tokens = v.reserved_tokens,
        .delegated_tokens = v.delegated_tokens,
        .remaining_tokens = v.remaining_tokens,
        .max_cost_micros = v.max_cost_micros,
        .used_cost_micros = v.used_cost_micros,
        .reserved_cost_micros = v.reserved_cost_micros,
        .delegated_cost_micros = v.delegated_cost_micros,
        .remaining_cost_micros = v.remaining_cost_micros,
        .max_thinking = cfg_mod.parseThinkingLevel(v.max_thinking) orelse .low,
        .rpm_limit = v.rpm_limit,
        .tpm_limit = v.tpm_limit,
    };
}

test "agent/ledger/http: parses quota JSON response" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const q = parseQuotaViewJson(
        t.allocator,
        "{\"cid\":0,\"provider\":\"openrouter\",\"max_tokens\":5000," ++
            "\"used_tokens\":100,\"max_thinking\":\"medium\",\"rpm_limit\":30}",
    ).?;
    try t.expectEqual(cfg_mod.AgentProvider.openrouter, q.provider);
    try t.expectEqual(@as(u64, 5000), q.max_tokens);
    try t.expectEqual(cfg_mod.ThinkingLevel.medium, q.max_thinking);
    try t.expectEqual(@as(u32, 30), q.rpm_limit);

    // Root rpm_limit/tpm_limit sync from cfg over LedgerState defaults.
    var st = parse.LedgerState{};
    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();
    cfg.requests_per_min = 15;
    cfg.tokens_per_min = 25_000;
    try syncNodeCeilingState(t.allocator, &st, null, &cfg, false);
    try t.expectEqual(@as(u32, 15), st.rpm_limit);
    try t.expectEqual(@as(u32, 25_000), st.tpm_limit);
}
