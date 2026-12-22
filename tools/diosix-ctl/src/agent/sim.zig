// Self-Improvement Memory (SIM) CLI, Auto-Evolve & TUI Slash Integration.
//
// Implements CRSI operator inspection, manual evolution rounds, and Cold Start
// resets (`dsx agent sim` / `dsx agent evolve`) over arXiv:2611.18856 state.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const cfg_mod = @import("config.zig");
const charter_ops = @import("../charter/ops.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
pub const types = @import("sim/types.zig");
pub const store = @import("sim/store.zig");
pub const evolve = @import("sim/evolve.zig");

const SimSubcmd = enum { status, show, evolve, reset, help, @"--help", @"-h" };
const SimOpt = enum {
    @"--problem",
    @"-p",
    @"--candidates",
    @"-k",
    @"--thinking",
    @"-t",
    @"--dry-run",
    @"--keep-memory",
    @"--json",
    @"-j",
};

pub const ActiveEnv = struct {
    model: []u8,
    domain: []u8,
    pub fn deinit(self: *ActiveEnv, a: std.mem.Allocator) void {
        a.free(self.model);
        a.free(self.domain);
    }
};

pub fn resolveActiveEnvAlloc(
    a: std.mem.Allocator,
    client: *api.DiosixClient,
) !ActiveEnv {
    var cfg = cfg_mod.loadAgentConfig(a, net_http.isHasParent(client));
    defer cfg.deinit();
    const model_s = try a.dupe(u8, cfg.model());
    errdefer a.free(model_s);
    const dom_s = if (charter_ops.loadActiveCharterFile()) |ch|
        try std.fmt.allocPrint(a, "{s}@v{d}", .{ ch.id(), ch.version })
    else
        try a.dupe(u8, "adhoc-node@v0");
    return .{ .model = model_s, .domain = dom_s };
}

pub fn loadActiveAdaptationsAlloc(a: std.mem.Allocator) []u8 {
    var ov_d = store.loadOverlayDoc(a, .{});
    defer ov_d.deinit();
    return store.formatHarnessAdaptationsAlloc(a, &ov_d.val) catch
        (a.dupe(u8, "") catch @constCast(&.{}));
}

pub fn recordTrustedTrace(
    a: std.mem.Allocator,
    client: *api.DiosixClient,
    tr_in: types.EvolveTrace,
) void {
    var env = resolveActiveEnvAlloc(a, client) catch return;
    defer env.deinit(a);
    var tr = tr_in;
    tr.model = env.model;
    tr.domain = env.domain;
    store.appendTraceAndBackfill(a, .{}, &tr) catch {};
}

fn sanitizeLogToken(dst: []u8, src: []const u8) []const u8 {
    const n: usize = @min(src.len, dst.len);
    for (src[0..n], 0..) |c, i| {
        dst[i] = if (c >= 0x20 and c < 0x7f) c else '_';
    }
    return dst[0..n];
}

pub fn logSimEvent(
    res: *const evolve.EvolveResult,
    m: []const u8,
    d: []const u8,
) void {
    var pb: [common.MAX_PATH_LEN]u8 = undefined;
    const lp = common.toPathZ(sysconfig.AGENT_LOG_PATH, &pb) orelse return;
    // DSX-063: O_NOFOLLOW prevents root symlink-following log writes.
    const fl: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const fd_s: isize = @bitCast(linux.open(lp.ptr, fl, 0o640));
    if (fd_s < 0) return;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    var p_s: [16]u8 = undefined;
    var m_s: [64]u8 = undefined;
    var d_s: [64]u8 = undefined;
    var buf: [320]u8 = undefined;
    const msg = std.fmt.bufPrint(
        &buf,
        "[sim] round={d} accepted={} id={s} op={s} model={s} domain={s}\n",
        .{
            res.round,
            res.accepted,
            sanitizeLogToken(&p_s, res.problemId()),
            @tagName(res.op),
            sanitizeLogToken(&m_s, m),
            sanitizeLogToken(&d_s, d),
        },
    ) catch return;
    _ = linux.write(fd, msg.ptr, msg.len);
}

pub fn evolveIfAutoEnabled(
    a: std.mem.Allocator,
    client: *api.DiosixClient,
    tasks_completed: usize,
) void {
    if (tasks_completed == 0) return;
    var cfg = cfg_mod.loadAgentConfig(a, net_http.isHasParent(client));
    defer cfg.deinit();
    if (!cfg.sim_auto_evolve) return;
    var env = resolveActiveEnvAlloc(a, client) catch return;
    defer env.deinit(a);
    const res = evolve.runEvolveRound(
        a,
        client,
        env.model,
        env.domain,
        .{},
    ) catch return;
    if (res.accepted) logSimEvent(&res, env.model, env.domain);
}

const ParsedArgs = struct {
    sub: SimSubcmd = .status,
    problem: []const u8 = "",
    candidates: u8 = 2,
    thinking: ?cfg_mod.ThinkingLevel = null,
    dry_run: bool = false,
    keep_memory: bool = false,
};

pub fn parseSimArgs(args: []const [*:0]const u8) !ParsedArgs {
    var out = ParsedArgs{};
    var idx: usize = 1;
    if (args.len > 0 and std.mem.eql(u8, std.mem.span(args[0]), "evolve")) {
        out.sub = .evolve;
    } else if (args.len > 1) {
        const s1 = std.mem.span(args[1]);
        if (s1.len > 0 and s1[0] != '-') {
            out.sub = std.meta.stringToEnum(SimSubcmd, s1) orelse
                return error.UnknownSubcommand;
            idx = 2;
        }
    }
    while (idx < args.len) : (idx += 1) {
        const s = std.mem.span(args[idx]);
        const opt = std.meta.stringToEnum(SimOpt, s) orelse
            return error.UnknownOption;
        switch (opt) {
            .@"--json", .@"-j" => {},
            .@"--dry-run" => out.dry_run = true,
            .@"--keep-memory" => out.keep_memory = true,
            .@"--problem", .@"-p" => {
                if (idx + 1 >= args.len) return error.MissingOptionValue;
                idx += 1;
                out.problem = std.mem.span(args[idx]);
            },
            .@"--candidates", .@"-k" => {
                if (idx + 1 >= args.len) return error.MissingOptionValue;
                idx += 1;
                const k = std.fmt.parseInt(
                    u8,
                    std.mem.span(args[idx]),
                    10,
                ) catch return error.InvalidArgument;
                out.candidates = std.math.clamp(k, 1, 4);
            },
            .@"--thinking", .@"-t" => {
                if (idx + 1 >= args.len) return error.MissingOptionValue;
                idx += 1;
                const ts = std.mem.span(args[idx]);
                out.thinking = cfg_mod.parseThinkingLevel(ts) orelse
                    return error.InvalidArgument;
            },
        }
    }
    return out;
}

fn printSimUsage() void {
    const exe = common.getExeName();
    common.printFmt(
        \\Usage:
        \\  {s} agent sim [status] [--json]       Show SIM & harness overlay
        \\  {s} agent sim show [--problem P] [-j]  Dump SIM entries & rules
        \\  {s} agent sim evolve [opts] [--json]   Run CRSI optimization round
        \\  {s} agent sim reset [--keep-memory]    Reset overlay (and SIM)
        \\  {s} agent evolve [opts] [--json]       Alias for `sim evolve`
        \\
    , .{ exe, exe, exe, exe, exe });
}

fn runStatus(
    a: std.mem.Allocator,
    client: *api.DiosixClient,
    json_f: bool,
) void {
    var env = resolveActiveEnvAlloc(a, client) catch return;
    defer env.deinit(a);
    var st_d = store.loadSimDoc(a, .{});
    defer st_d.deinit();
    var ov_d = store.loadOverlayDoc(a, .{});
    defer ov_d.deinit();
    var tr_d = store.loadTracesDoc(a, .{}) catch types.TraceDoc.init(a);
    defer tr_d.deinit();
    const st = st_d.val;
    const ov = ov_d.val;

    if (json_f) {
        const out = std.fmt.allocPrint(a, "{f}\n", .{std.json.fmt(.{
            .round = st.round,
            .problems = st.problems.len,
            .aliases = st.aliases.len,
            .active_model = env.model,
            .active_domain = env.domain,
            .carried_from = st.carried_from,
            .overlay = ov,
            .traces = tr_d.val.items.len,
        }, .{})}) catch return;
        defer a.free(out);
        common.printStr(out);
        return;
    }
    common.printStr("=== Self-Improvement Memory (SIM) ===\n");
    common.printFmt("  {s:<18}: {d}\n", .{ "Round", st.round });
    common.printFmt(
        "  {s:<18}: {d} (aliases={d})\n",
        .{ "Problems", st.problems.len, st.aliases.len },
    );
    common.printFmt("  {s:<18}: {s}\n", .{ "Active model", env.model });
    common.printFmt("  {s:<18}: {s}\n", .{ "Active domain", env.domain });
    if (st.carried_from) |cf| {
        common.printFmt(
            "  {s:<18}: {s} ({s}) -> {s}\n",
            .{ "Carried from", cf.arm, cf.domain, cf.into },
        );
    } else {
        common.printFmt("  {s:<18}: (none)\n", .{"Carried from"});
    }
    common.printFmt(
        "  {s:<18}: {} (max_rejections={d})\n",
        .{
            "Gate (after_err)",
            ov.reject_after_error_no_exec,
            ov.max_rejections,
        },
    );
    common.printFmt(
        "  {s:<18}: {}\n",
        .{ "Gate (verify_mut)", ov.require_verify_after_mutation },
    );
    common.printFmt(
        "  {s:<18}: inline={d}B masked_head={d}B\n",
        .{ "Obs budget", ov.obs_inline_bytes, ov.masked_head_bytes },
    );
    common.printFmt("  {s:<18}: {d}\n", .{ "Guidelines", ov.guidelines.len });
    common.printFmt(
        "  {s:<18}: {d}\n",
        .{ "Traces recorded", tr_d.val.items.len },
    );
}

fn runShow(a: std.mem.Allocator, prob_filter: []const u8, json_f: bool) void {
    var st_d = store.loadSimDoc(a, .{});
    defer st_d.deinit();
    var ov_d = store.loadOverlayDoc(a, .{});
    defer ov_d.deinit();
    var tr_d = store.loadTracesDoc(a, .{}) catch types.TraceDoc.init(a);
    defer tr_d.deinit();

    if (json_f) {
        const sim_js = types.serializeSimAlloc(a, &st_d.val) catch return;
        defer a.free(sim_js);
        const ov_js = types.serializeOverlayAlloc(a, &ov_d.val) catch return;
        defer a.free(ov_js);
        common.printFmt(
            "{{\"sim\":{s},\"overlay\":{s},\"traces\":{d}}}\n",
            .{
                common.trimWhitespace(sim_js),
                common.trimWhitespace(ov_js),
                tr_d.val.items.len,
            },
        );
        return;
    }
    const canon = if (prob_filter.len > 0)
        store.resolveCanonicalId(&st_d.val, prob_filter)
    else
        "";
    common.printFmt("=== SIM Entries (round={d}) ===\n", .{st_d.val.round});
    for (st_d.val.problems) |pr| {
        if (canon.len > 0 and !std.ascii.eqlIgnoreCase(pr.id, canon)) continue;
        common.printFmt("  {s} (opened r{d}): {s}\n", .{
            pr.id, pr.opened_round, pr.name,
        });
        for (pr.attempts) |att| {
            common.printFmt(
                "    - r{d} op={s} acc={} bf={} [{d}/{d}] {s}\n",
                .{
                    att.round,  att.op,    att.accepted, att.backfilled,
                    att.passed, att.total, att.what,
                },
            );
        }
    }
    const ad = store.formatHarnessAdaptationsAlloc(a, &ov_d.val) catch return;
    defer a.free(ad);
    if (ad.len > 0) common.printStr(ad);
}

fn runEvolveCmdImpl(
    a: std.mem.Allocator,
    client: *api.DiosixClient,
    pa: ParsedArgs,
    json_f: bool,
) !void {
    var env = try resolveActiveEnvAlloc(a, client);
    defer env.deinit(a);
    const res = evolve.runEvolveRound(a, client, env.model, env.domain, .{
        .candidates = pa.candidates,
        .thinking = pa.thinking,
        .problem = if (pa.problem.len > 0) pa.problem else null,
        .dry_run = pa.dry_run,
        .allow_text_guidelines = true,
    }) catch |e| {
        common.printApiError("Evolve harness via SIM", e);
        return e;
    };
    if (res.accepted and !pa.dry_run) logSimEvent(&res, env.model, env.domain);
    if (json_f) {
        const js = try std.fmt.allocPrint(a, "{f}\n", .{std.json.fmt(.{
            .round = res.round,
            .accepted = res.accepted,
            .shifted = res.shifted,
            .dry_run = pa.dry_run,
            .problem_id = res.problemId(),
            .op = @tagName(res.op),
            .what = res.what(),
            .candidates_screened = res.candidates_screened,
            .candidates_passed_tcb = res.candidates_passed_tcb,
            .tokens = res.usage.total_tokens,
            .cost_micros_usd = res.usage.cost_micros_usd,
        }, .{})});
        defer a.free(js);
        common.printStr(js);
        return;
    }
    if (res.accepted) {
        common.printFmt(
            "✓ CRSI round {d}: {s} {s} ({s}) [screened {d}/{d}, tok={d}]\n",
            .{
                res.round,
                @tagName(res.op),
                res.problemId(),
                res.what(),
                res.candidates_passed_tcb,
                res.candidates_screened,
                res.usage.total_tokens,
            },
        );
    } else {
        common.printFmt(
            "No harness changes applied at round {d} (screened {d}/{d}).\n",
            .{ res.round, res.candidates_passed_tcb, res.candidates_screened },
        );
    }
}

fn runEvolveCmd(
    a: std.mem.Allocator,
    client: *api.DiosixClient,
    pa: ParsedArgs,
    json_f: bool,
) void {
    runEvolveCmdImpl(a, client, pa, json_f) catch common.failExit();
}

pub fn cmdSim(
    a: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    const pa = parseSimArgs(args) catch |e| {
        common.printFmt("Error: Invalid sim arguments ({s}).\n", .{
            @errorName(e),
        });
        printSimUsage();
        return common.failExit();
    };
    switch (pa.sub) {
        .status => runStatus(a, client, json_f),
        .show => runShow(a, pa.problem, json_f),
        .evolve => runEvolveCmd(a, client, pa, json_f),
        .reset => {
            store.resetPaths(a, .{}, pa.keep_memory) catch |e| {
                common.printApiError("Reset SIM state", e);
                return common.failExit();
            };
            if (json_f) {
                common.printFmt(
                    "{{\"reset\":true,\"keep_memory\":{}}}\n",
                    .{pa.keep_memory},
                );
            } else {
                common.printFmt(
                    "✓ Reset harness overlay (keep_memory={}).\n",
                    .{pa.keep_memory},
                );
            }
        },
        .help, .@"--help", .@"-h" => printSimUsage(),
    }
}

pub fn cmdEvolve(
    a: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    cmdSim(a, client, args, json_f);
}

pub fn handleTuiSimSlash(
    a: std.mem.Allocator,
    client: *api.DiosixClient,
    arg: []const u8,
) void {
    const t_arg = common.trimWhitespace(arg);
    const key = if (t_arg.len == 0) "status" else t_arg;
    const sc = std.meta.stringToEnum(SimSubcmd, key) orelse {
        common.printStr("Usage: /sim [status|show|evolve|reset]\n");
        return;
    };
    switch (sc) {
        .status => runStatus(a, client, false),
        .show => runShow(a, "", false),
        .evolve => runEvolveCmdImpl(a, client, .{ .sub = .evolve }, false) catch
            {},
        .reset => {
            store.resetPaths(a, .{}, false) catch return;
            common.printStr("✓ Reset harness overlay & SIM.\n");
        },
        .help, .@"--help", .@"-h" => common.printStr(
            "Usage: /sim [status|show|evolve|reset]\n",
        ),
    }
}

test "agent/sim: argument parsing and module wiring" {
    _ = types;
    _ = store;
    _ = evolve;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const ev_args = [_][*:0]const u8{
        "evolve", "--candidates", "3", "--thinking", "high", "--dry-run",
    };
    const p1 = try parseSimArgs(&ev_args);
    try t.expectEqual(SimSubcmd.evolve, p1.sub);
    try t.expectEqual(@as(u8, 3), p1.candidates);
    try t.expectEqual(cfg_mod.ThinkingLevel.high, p1.thinking.?);
    try t.expect(p1.dry_run);

    const sh_args = [_][*:0]const u8{ "sim", "show", "--problem", "P2" };
    const p2 = try parseSimArgs(&sh_args);
    try t.expectEqual(SimSubcmd.show, p2.sub);
    try t.expectEqualStrings("P2", p2.problem);
    const bad_opt = [_][*:0]const u8{ "sim", "evolve", "--bogus" };
    try t.expectError(error.UnknownOption, parseSimArgs(&bad_opt));
}
