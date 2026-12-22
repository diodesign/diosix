// Agent Administrative & Client Subcommands (`status`, `ask`, & Re-exports).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const cfg_mod = @import("config.zig");
const common = @import("../common.zig");
const gateway = @import("gateway.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
pub const models = @import("admin/models.zig");
pub const quota = @import("admin/quota.zig");

pub const failExit = quota.failExit;
pub const cmdSetKey = models.cmdSetKey;
pub const cmdClearKey = models.key_input.cmdClearKey;
pub const cmdModels = models.cmdModels;
pub const cmdQuota = quota.cmdQuota;
pub const cmdGrant = quota.cmdGrant;
pub const updateManifestLlmDirectives = quota.updateManifestLlmDirectives;

const AskOption = enum {
    @"--thinking",
    @"-t",
    @"--max-tokens",
    @"-m",
    @"--format",
    @"-f",
    @"--json",
    @"-j",
};

fn appendStatusRow(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    label: []const u8,
    val: []const u8,
) !void {
    try out.print(allocator, "  {s:<18}: {s}\n", .{ label, val });
}

fn formatLabelValueRow(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    label: []const u8,
    a: []const u8,
    b: []const u8,
) !void {
    const combined = try allocator.print("{s} ({s})", .{ a, b });
    defer allocator.free(combined);
    try appendStatusRow(allocator, out, label, combined);
}

pub fn formatStatusTextAlloc(
    allocator: std.mem.Allocator,
    cfg: *const cfg_mod.AgentConfig,
    sum: *const cfg_mod.byom.ProbeSummary,
    proxy_running: bool,
    agent_running: bool,
    agent_mode_opt: ?[]const u8,
) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "=== Diosix Autonomous Node Agent ===\n");

    const ep_disp = if (cfg.endpoint().len > 0)
        cfg.endpoint()
    else
        "(deterministic policy)";
    try appendStatusRow(
        allocator,
        &out,
        "Resolved provider",
        @tagName(cfg.resolved_provider),
    );
    try formatLabelValueRow(
        allocator,
        &out,
        "Model",
        cfg.model(),
        cfg.tierReason(cfg.default_thinking).label(),
    );
    try appendStatusRow(
        allocator,
        &out,
        "Default thinking",
        @tagName(cfg.default_thinking),
    );
    try appendStatusRow(allocator, &out, "Endpoint", ep_disp);

    var proxy_lbl_buf: [24]u8 = undefined;
    const proxy_lbl = std.fmt.bufPrint(
        &proxy_lbl_buf,
        "LLM proxy (:{d})",
        .{cfg.proxy_port},
    ) catch "LLM proxy";
    try appendStatusRow(
        allocator,
        &out,
        proxy_lbl,
        if (proxy_running) "running" else "stopped",
    );

    const agent_val = if (!agent_running)
        try allocator.dupe(u8, "stopped")
    else if (agent_mode_opt) |m|
        try allocator.print("running ({s})", .{m})
    else
        try allocator.dupe(u8, "running");
    defer allocator.free(agent_val);
    try appendStatusRow(allocator, &out, "Agent daemon", agent_val);

    for (cfg_mod.byom.TIER_KEYS, 0..) |tk, idx| {
        var tier_lbl_buf: [24]u8 = undefined;
        const tier_lbl = std.fmt.bufPrint(
            &tier_lbl_buf,
            "Tier {s}",
            .{tk},
        ) catch "Tier";
        try formatLabelValueRow(
            allocator,
            &out,
            tier_lbl,
            sum.model(idx),
            sum.tier_reasons[idx].label(),
        );
    }
    return out.toOwnedSlice(allocator);
}

fn readAgentModeLabelAlloc(allocator: std.mem.Allocator) ?[]u8 {
    const raw = common.readBinaryFile(sysconfig.AGENT_MODE_PATH, 64) catch
        return null;
    defer common.unmapBinaryFile(raw);
    const trimmed = common.trimWhitespace(raw);
    if (trimmed.len == 0) return null;
    return allocator.dupe(u8, trimmed) catch null;
}

fn cmdStatusImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    json_f: bool,
) !void {
    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    const proxy_pid = net_http.isPidFileRunning(sysconfig.LLM_PROXY_PID_PATH);
    const agent_pid = net_http.isPidFileRunning(sysconfig.AGENT_PID_PATH);
    const mode_opt = readAgentModeLabelAlloc(allocator);
    defer if (mode_opt) |m| allocator.free(m);
    const sum = cfg_mod.byom.readCachedCatalogSummary(
        sysconfig.AGENT_MODELS_CACHE_PATH,
        &cfg,
    );

    if (json_f) {
        const m_esc = try common.escapeJsonAlloc(allocator, cfg.model());
        defer allocator.free(m_esc);
        const e_esc = try common.escapeJsonAlloc(allocator, cfg.endpoint());
        defer allocator.free(e_esc);
        const r_esc = try common.escapeJsonAlloc(
            allocator,
            cfg.tierReason(cfg.default_thinking).label(),
        );
        defer allocator.free(r_esc);
        const am_s = mode_opt orelse @tagName(cfg.user_mode);
        const am_esc = try common.escapeJsonAlloc(allocator, am_s);
        defer allocator.free(am_esc);
        const tj = try models.formatTiersJsonAlloc(allocator, &sum);
        defer allocator.free(tj);
        common.printFmt(
            "{{\"provider\":\"{s}\",\"model\":\"{s}\"," ++
                "\"model_reason\":\"{s}\",\"endpoint\":\"{s}\"," ++
                "\"default_thinking\":\"{s}\",\"has_parent\":{}," ++
                "\"proxy_running\":{},\"agent_running\":{}," ++
                "\"agent_mode\":\"{s}\",\"proxy_port\":{d}," ++
                "\"tiers\":{s}}}\n",
            .{
                @tagName(cfg.resolved_provider),
                m_esc,
                r_esc,
                e_esc,
                @tagName(cfg.default_thinking),
                has_p,
                proxy_pid != null,
                agent_pid != null,
                am_esc,
                cfg.proxy_port,
                tj,
            },
        );
        return;
    }

    const txt = try formatStatusTextAlloc(
        allocator,
        &cfg,
        &sum,
        proxy_pid != null,
        agent_pid != null,
        mode_opt,
    );
    defer allocator.free(txt);
    common.printStr(txt);
}

pub fn cmdStatus(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    json_f: bool,
) void {
    cmdStatusImpl(allocator, client, json_f) catch failExit();
}

fn cmdAskImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) !void {
    var prompt_opt: ?[]const u8 = null;
    var req_thinking: ?cfg_mod.ThinkingLevel = null;
    var max_out: u32 = 2048;
    var format: []const u8 = "text";

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.meta.stringToEnum(AskOption, s)) |opt| {
            switch (opt) {
                .@"--thinking", .@"-t" => {
                    const v = quota.takeArg(args, &i) orelse {
                        common.printStr("Error: '--thinking' needs value.\n");
                        return error.InvalidArgument;
                    };
                    req_thinking = cfg_mod.parseThinkingLevel(v) orelse {
                        common.printStr("Error: Invalid thinking tier.\n");
                        return error.InvalidArgument;
                    };
                },
                .@"--max-tokens", .@"-m" => {
                    const v = quota.takeArg(args, &i) orelse
                        return error.InvalidArgument;
                    max_out = std.fmt.parseInt(u32, v, 10) catch {
                        common.printFmt(
                            "Error: Invalid --max-tokens '{s}'.\n",
                            .{v},
                        );
                        return error.InvalidArgument;
                    };
                },
                .@"--format", .@"-f" => {
                    format = quota.takeArg(args, &i) orelse
                        return error.InvalidArgument;
                },
                .@"--json", .@"-j" => {},
            }
        } else if (std.mem.startsWith(u8, s, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            return error.InvalidArgument;
        } else if (prompt_opt == null) {
            prompt_opt = s;
        }
    }
    const prompt = prompt_opt orelse {
        common.printStr(
            "Usage: dsx agent ask <prompt> [--thinking T] [--max-tokens N] " ++
                "[--format text|json] [--json]\n",
        );
        return error.InvalidArgument;
    };

    const res = gateway.queryLocalGatewayOrDirect(
        allocator,
        client,
        "",
        prompt,
        req_thinking,
        max_out,
        format,
    ) catch |e| {
        common.printApiError("Query agent thinking gateway", e);
        return e;
    };
    defer res.deinit(allocator);

    if (json_f) {
        const a_esc = try common.escapeJsonAlloc(allocator, res.answer);
        defer allocator.free(a_esc);
        const p_esc = try common.escapeJsonAlloc(allocator, res.provider);
        defer allocator.free(p_esc);
        const m_esc = try common.escapeJsonAlloc(allocator, res.model_used);
        defer allocator.free(m_esc);
        const r_esc = try common.escapeJsonAlloc(allocator, res.model_reason);
        defer allocator.free(r_esc);
        common.printFmt(
            "{{\"provider\":\"{s}\",\"thinking\":\"{s}\"," ++
                "\"model_used\":\"{s}\",\"model_reason\":\"{s}\"," ++
                "\"response\":\"{s}\",\"usage\":{{\"input_tokens\":{d}," ++
                "\"output_tokens\":{d},\"total_tokens\":{d}," ++
                "\"cost_micros_usd\":{d},\"remaining_tokens\":{d}," ++
                "\"remaining_cost_micros_usd\":{d}}}}}\n",
            .{
                p_esc,
                @tagName(res.thinking_used),
                m_esc,
                r_esc,
                a_esc,
                res.usage.input_tokens,
                res.usage.output_tokens,
                res.usage.total_tokens,
                res.usage.cost_micros_usd,
                res.usage.remaining_tokens,
                res.usage.remaining_cost_micros_usd,
            },
        );
    } else {
        common.printFmt("{s}\n", .{res.answer});
    }
}

pub fn cmdAsk(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    cmdAskImpl(allocator, client, args, json_f) catch failExit();
}

test "agent/admin: AskOption enum and aligned status colons" {
    _ = models;
    _ = quota;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(
        AskOption.@"--thinking",
        std.meta.stringToEnum(AskOption, "--thinking").?,
    );

    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();
    var sum = cfg_mod.byom.ProbeSummary{};
    const txt = try formatStatusTextAlloc(
        t.allocator,
        &cfg,
        &sum,
        true,
        true,
        "sudoer",
    );
    defer t.allocator.free(txt);
    var expected_col: ?usize = null;
    var lines = std.mem.splitScalar(u8, txt, '\n');
    while (lines.next()) |ln| {
        if (!std.mem.startsWith(u8, ln, "  ")) continue;
        const col = std.mem.indexOf(u8, ln, ": ").?;
        if (expected_col) |ec| {
            try t.expectEqual(ec, col);
        } else {
            expected_col = col;
        }
    }
    try t.expectEqual(@as(?usize, 20), expected_col);
    try t.expect(std.mem.indexOf(u8, txt, "running (sudoer)") != null);
}
