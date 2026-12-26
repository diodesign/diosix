// Diosix Autonomous Node Agent & Inference Gateway CLI (`dsx agent`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("api.zig");
const common = @import("common.zig");
const sysconfig = @import("sysconfig.zig");
pub const config = @import("agent/config.zig");
pub const llm = @import("agent/llm.zig");
pub const ledger = @import("agent/ledger.zig");
pub const gateway = @import("agent/gateway.zig");
pub const proxy = @import("agent/proxy.zig");
pub const loop = @import("agent/loop.zig");
pub const admin = @import("agent/admin.zig");
pub const autonomy = @import("agent/autonomy.zig");
pub const chat = @import("agent/chat.zig");
pub const daemon_mod = @import("agent/daemon.zig");
pub const fence = @import("agent/fence.zig");
pub const kv_service = @import("agent/kv_service.zig");
pub const sim = @import("agent/sim.zig");
pub const skills = @import("agent/skills.zig");
pub const vsock_ctrl = @import("agent/vsock_ctrl.zig");
pub const broker = @import("agent/broker.zig");

const AgentSubcmd = enum {
    status,
    ask,
    chat,
    skills,
    skill,
    @"set-key",
    @"clear-key",
    @"unset-key",
    models,
    quota,
    grant,
    hold,
    release,
    sim,
    evolve,
    proxy,
    broker,
    step,
    start,
    stop,
    restart,
    run,
    help,
    @"--help",
    @"-h",
};

const AgentOption = enum {
    @"--port",
    @"-p",
    @"--interval",
    @"-i",
    @"--mode",
    @"-m",
    @"--as-root",
    @"--daemon",
    @"-d",
    @"--json",
    @"-j",
};

fn printAgentUsage() void {
    const exe = common.getExeName();
    common.printFmt(
        \\Usage:
        \\  {s} agent status [--json]            Show provider & daemon state
        \\  {s} agent ask <prompt> [--thinking T] Query thinking gateway
        \\  {s} agent chat [msg] [--once M] [-j]  Root/Principal agent chat
        \\  {s} agent skills [--json]             List agentskills.io skills
        \\  {s} agent skill <name> [--ref R]      Inspect a skill or reference
        \\  {s} agent set-key [opts]            Set root API key (.diosixrc/TTY)
        \\  {s} agent clear-key [--json]          Remove root API key & cache
        \\  {s} agent models [--refresh] [-j]     Inspect/probe BYOM tier models
        \\  {s} agent quota [<vm|cid|self>]       Show conserved LLM quota
        \\  {s} agent grant <vm|cid> [opts]       Grant token/USD child budget
        \\  {s} agent hold <vm|cid> [--mode M]    Apply containment hold
        \\  {s} agent release <vm|cid> [opts]     Clear hold with --ack-seq
        \\  {s} agent sim [status|show|evolve]    Inspect or evolve SIM memory
        \\  {s} agent evolve [opts] [--json]      Alias for `agent sim evolve`
        \\  {s} agent proxy [--port 8081] [-d]    Serve :8081 thinking gateway
        \\  {s} agent broker [--daemon|--ping]    UID 0 UDS lifecycle broker
        \\  {s} agent step [--mode M] [--json]    Run one autonomous step
        \\  {s} agent start [--mode M] [-i S]     Start background agent daemon
        \\  {s} agent stop [--json]               Stop background agent daemon
        \\  {s} agent restart [--mode M] [-i S]   Restart agent daemon
        \\  {s} agent run [--interval S] [-d]     Run agent loop (UID 1000)
        \\
    , .{
        exe, exe, exe, exe, exe, exe, exe, exe, exe, exe,
        exe, exe, exe, exe, exe, exe, exe, exe, exe, exe,
        exe,
    });
}

pub const LifecycleOpts = struct {
    port: u16 = sysconfig.DEFAULT_LLM_PROXY_PORT,
    interval_sec: u32 = 5,
    daemon: bool = false,
    as_root: bool = false,
    mode_opt: ?config.AgentUserMode = null,
};

fn takesUserModeOpt(sub: AgentSubcmd) bool {
    return switch (sub) {
        .step, .start, .restart, .run => true,
        else => false,
    };
}

pub fn hasJsonFlag(args: []const [*:0]const u8) bool {
    for (args[1..]) |a| {
        const s = std.mem.span(a);
        if (std.mem.eql(u8, s, "--json") or std.mem.eql(u8, s, "-j")) {
            return true;
        }
    }
    return false;
}

pub fn parseLifecycleOptions(
    sub: AgentSubcmd,
    args: []const [*:0]const u8,
) !LifecycleOpts {
    var out = LifecycleOpts{};
    const accept_user_mode = takesUserModeOpt(sub);
    const accept_proxy = sub == .proxy;
    if (!accept_user_mode and !accept_proxy) return out;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(AgentOption, s) orelse {
            return error.UnknownOption;
        };
        switch (opt) {
            .@"--daemon", .@"-d" => out.daemon = true,
            .@"--json", .@"-j" => {},
            .@"--as-root" => {
                if (!accept_user_mode) return error.UnknownOption;
                out.as_root = true;
            },
            .@"--mode", .@"-m" => {
                if (!accept_user_mode) return error.UnknownOption;
                if (i + 1 >= args.len) return error.MissingOptionValue;
                i += 1;
                const ms = std.mem.span(args[i]);
                out.mode_opt = std.meta.stringToEnum(
                    config.AgentUserMode,
                    ms,
                ) orelse return error.InvalidAgentUserMode;
            },
            .@"--port", .@"-p" => {
                if (!accept_proxy) return error.UnknownOption;
                if (i + 1 >= args.len) return error.MissingOptionValue;
                i += 1;
                const ps = std.mem.span(args[i]);
                const p = std.fmt.parseInt(u16, ps, 10) catch
                    return error.InvalidPort;
                if (p == 0) return error.InvalidPort;
                out.port = p;
            },
            .@"--interval", .@"-i" => {
                if (!accept_user_mode) return error.UnknownOption;
                if (i + 1 >= args.len) return error.MissingOptionValue;
                i += 1;
                const iv_s = std.mem.span(args[i]);
                // DSX-121: clamp poll interval to [1, 3600] to prevent spin.
                const raw_iv = std.fmt.parseInt(u32, iv_s, 10) catch
                    return error.InvalidInterval;
                out.interval_sec = std.math.clamp(raw_iv, 1, 3600);
            },
        }
    }
    return out;
}

pub fn cmdAgent(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    if (args.len == 0) return printAgentUsage();
    const allocator = std.heap.page_allocator;
    const sub_raw = std.mem.span(args[0]);
    const sub = std.meta.stringToEnum(AgentSubcmd, sub_raw) orelse {
        common.printFmt(
            "Error: Unknown agent subcommand '{s}'.\n",
            .{sub_raw},
        );
        printAgentUsage();
        return admin.failExit();
    };

    const json_f = hasJsonFlag(args);
    const opts = parseLifecycleOptions(sub, args) catch |err| {
        const msg = switch (err) {
            error.InvalidAgentUserMode => "'--mode' must be sudoer|" ++
                "non-sudoer|root.",
            error.InvalidPort => "Invalid '--port' value (expected 1..65535).",
            error.InvalidInterval => "Invalid '--interval' integer.",
            error.MissingOptionValue => "Missing value for agent option.",
            else => "Unknown or unsupported agent option.",
        };
        common.printFmt("Error: {s}\n", .{msg});
        return admin.failExit();
    };
    const port = opts.port;
    const interval_sec = opts.interval_sec;
    const daemon = opts.daemon;
    const as_root = opts.as_root;
    const mode_opt = opts.mode_opt;

    switch (sub) {
        .status => admin.cmdStatus(allocator, client, json_f),
        .ask => admin.cmdAsk(allocator, client, args, json_f),
        .chat => chat.cmdChat(allocator, client, args, json_f),
        .skills => chat.cmdSkills(allocator, json_f),
        .skill => chat.cmdSkill(allocator, args, json_f),
        .@"set-key" => admin.cmdSetKey(allocator, client, args, json_f),
        .@"clear-key", .@"unset-key" => admin.cmdClearKey(client, json_f),
        .models => admin.cmdModels(allocator, client, args, json_f),
        .quota => admin.cmdQuota(allocator, client, args, json_f),
        .grant => admin.cmdGrant(allocator, client, args, json_f),
        .hold => fence.cmdHold(allocator, client, args, json_f),
        .release => fence.cmdRelease(allocator, client, args, json_f),
        .sim => sim.cmdSim(allocator, client, args, json_f),
        .evolve => sim.cmdEvolve(allocator, client, args, json_f),
        .proxy => proxy.runProxyServer(port, daemon) catch |e| {
            common.printApiError("Start agent LLM proxy", e);
            admin.failExit();
        },
        .broker => broker.cmdBroker(allocator, args, json_f),
        .step => {
            const eff = blk: {
                const has_p = @import("net/http.zig").isHasParent(client);
                var cfg = config.loadAgentConfig(allocator, has_p);
                defer cfg.deinit();
                break :blk daemon_mod.resolveEffectiveMode(
                    &cfg,
                    mode_opt,
                    as_root,
                );
            };
            daemon_mod.dropToAgentUserIfNeeded(client, eff) catch |e| {
                common.printApiError("Drop agent privileges", e);
                return admin.failExit();
            };
            const rep = loop.runAgentStep(allocator, client);
            if (json_f) {
                common.printFmt(
                    "{{\"proposals_seen\":{d},\"votes_cast\":{d}," ++
                        "\"votes_approved\":{d},\"votes_rejected\":{d}," ++
                        "\"sealed_version\":{d},\"replicas_spawned\":{d}," ++
                        "\"tasks_completed\":{d}}}\n",
                    .{
                        rep.proposals_seen,
                        rep.votes_cast,
                        rep.votes_approved,
                        rep.votes_rejected,
                        rep.sealed_version,
                        rep.replicas_spawned,
                        rep.tasks_completed,
                    },
                );
            } else {
                common.printFmt(
                    "✓ Agent step: proposals={d} votes={d} " ++
                        "(approve={d}, reject={d}) sealed_v={d} " ++
                        "spawned={d} tasks={d}.\n",
                    .{
                        rep.proposals_seen,
                        rep.votes_cast,
                        rep.votes_approved,
                        rep.votes_rejected,
                        rep.sealed_version,
                        rep.replicas_spawned,
                        rep.tasks_completed,
                    },
                );
            }
        },
        .start, .restart => {
            const eff = blk: {
                const has_p = @import("net/http.zig").isHasParent(client);
                var cfg = config.loadAgentConfig(allocator, has_p);
                defer cfg.deinit();
                break :blk daemon_mod.resolveEffectiveMode(
                    &cfg,
                    mode_opt,
                    as_root,
                );
            };
            daemon_mod.startDaemon(
                allocator,
                client,
                eff,
                interval_sec,
                json_f,
            ) catch |e| {
                common.printApiError("Start agent daemon", e);
                admin.failExit();
            };
        },
        .stop => daemon_mod.cmdStop(json_f),
        .run => {
            const eff = blk: {
                const has_p = @import("net/http.zig").isHasParent(client);
                var cfg = config.loadAgentConfig(allocator, has_p);
                defer cfg.deinit();
                break :blk daemon_mod.resolveEffectiveMode(
                    &cfg,
                    mode_opt,
                    as_root,
                );
            };
            if (daemon) {
                daemon_mod.startDaemon(
                    allocator,
                    client,
                    eff,
                    interval_sec,
                    json_f,
                ) catch |e| {
                    common.printApiError("Start agent daemon", e);
                    admin.failExit();
                };
                return;
            }
            daemon_mod.dropToAgentUserIfNeeded(client, eff) catch |e| {
                common.printApiError("Drop agent privileges", e);
                return admin.failExit();
            };
            loop.runAgentLoop(allocator, client, interval_sec);
        },
        .help, .@"--help", .@"-h" => printAgentUsage(),
    }
}

test "agent: subcommand enum and submodule declarations compile" {
    std.testing.refAllDecls(@This());
    _ = config;
    _ = daemon_mod;
    _ = llm;
    _ = ledger;
    _ = gateway;
    _ = proxy;
    _ = loop;
    _ = admin;
    _ = autonomy;
    _ = chat;
    _ = fence;
    _ = kv_service;
    _ = sim;
    _ = skills;
    _ = vsock_ctrl;
    _ = broker;
    try std.testing.expectEqual(
        AgentSubcmd.grant,
        std.meta.stringToEnum(AgentSubcmd, "grant").?,
    );
    try std.testing.expectEqual(
        AgentSubcmd.sim,
        std.meta.stringToEnum(AgentSubcmd, "sim").?,
    );
    try std.testing.expectEqual(
        AgentSubcmd.evolve,
        std.meta.stringToEnum(AgentSubcmd, "evolve").?,
    );

    const hold_args = [_][*:0]const u8{
        "hold", "edge-web", "--mode", "jail", "--json",
    };
    try std.testing.expect(hasJsonFlag(&hold_args));
    const hold_opts = try parseLifecycleOptions(.hold, &hold_args);
    try std.testing.expect(hold_opts.mode_opt == null);

    const ask_args = [_][*:0]const u8{ "ask", "hello", "-m", "128" };
    const ask_opts = try parseLifecycleOptions(.ask, &ask_args);
    try std.testing.expect(ask_opts.mode_opt == null);

    const bad_step = [_][*:0]const u8{ "step", "--mode", "jail" };
    try std.testing.expectError(
        error.InvalidAgentUserMode,
        parseLifecycleOptions(.step, &bad_step),
    );

    const ok_start = [_][*:0]const u8{
        "start", "--mode", "non-sudoer", "-i", "9",
    };
    const ok_opts = try parseLifecycleOptions(.start, &ok_start);
    try std.testing.expectEqual(
        config.AgentUserMode.@"non-sudoer",
        ok_opts.mode_opt.?,
    );
    try std.testing.expectEqual(@as(u32, 9), ok_opts.interval_sec);

    // DSX-121: --interval 0 clamps to 1s and oversized clamps to 3600s.
    const zero_iv = [_][*:0]const u8{ "start", "--interval", "0" };
    try std.testing.expectEqual(
        @as(u32, 1),
        (try parseLifecycleOptions(.start, &zero_iv)).interval_sec,
    );
    const big_iv = [_][*:0]const u8{ "start", "--interval", "99999" };
    try std.testing.expectEqual(
        @as(u32, 3600),
        (try parseLifecycleOptions(.start, &big_iv)).interval_sec,
    );
    const bad_port = [_][*:0]const u8{ "proxy", "--port", "abc" };
    try std.testing.expectError(
        error.InvalidPort,
        parseLifecycleOptions(.proxy, &bad_port),
    );
    const miss_mode = [_][*:0]const u8{ "start", "--mode" };
    try std.testing.expectError(
        error.MissingOptionValue,
        parseLifecycleOptions(.start, &miss_mode),
    );
}
