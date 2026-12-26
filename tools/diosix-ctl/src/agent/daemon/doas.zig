// Least-Privilege `doas` Policy for `.sudoer` Mode (DSX-014 / GAP-102).
//
// Contains ONLY exact fixed-arg `.needs_root` inspection commands. Never
// includes `board` (preserving DSX-044/DSX-056 `CID_SELF` redaction),
// `/sbin/apk`, `rc-service`, or any mutating verb.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const broker_inspect = @import("../broker/inspect.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const tripwire_fim = @import("../../tripwire/fim.zig");
const daemon_fs = @import("fs.zig");

const RULE_PREFIX = "permit nopass agent as root cmd /usr/sbin/dsx args ";

pub const DOAS_AGENT_CONF =
    RULE_PREFIX ++ "list\n" ++
    RULE_PREFIX ++ "list --json\n" ++
    RULE_PREFIX ++ "info\n" ++
    RULE_PREFIX ++ "info --json\n" ++
    RULE_PREFIX ++ "agent status\n" ++
    RULE_PREFIX ++ "agent status --json\n" ++
    RULE_PREFIX ++ "agent quota\n" ++
    RULE_PREFIX ++ "agent quota --json\n" ++
    RULE_PREFIX ++ "charter status\n" ++
    RULE_PREFIX ++ "charter status --json\n" ++
    RULE_PREFIX ++ "charter audit\n" ++
    RULE_PREFIX ++ "charter audit --json\n" ++
    RULE_PREFIX ++ "charter contract\n" ++
    RULE_PREFIX ++ "charter contract --json\n" ++
    RULE_PREFIX ++ "steward status\n" ++
    RULE_PREFIX ++ "steward status --json\n" ++
    RULE_PREFIX ++ "steward info\n" ++
    RULE_PREFIX ++ "steward info --json\n" ++
    RULE_PREFIX ++ "host status\n" ++
    RULE_PREFIX ++ "host status --json\n" ++
    RULE_PREFIX ++ "host info\n" ++
    RULE_PREFIX ++ "host info --json\n" ++
    RULE_PREFIX ++ "swarm resources\n" ++
    RULE_PREFIX ++ "swarm resources --json\n" ++
    RULE_PREFIX ++ "swarm status\n" ++
    RULE_PREFIX ++ "swarm status --json\n" ++
    RULE_PREFIX ++ "tripwire check\n" ++
    RULE_PREFIX ++ "tripwire check --json\n" ++
    RULE_PREFIX ++ "tripwire events\n" ++
    RULE_PREFIX ++ "tripwire events --json\n" ++
    RULE_PREFIX ++ "tripwire status\n" ++
    RULE_PREFIX ++ "tripwire status --json\n" ++
    RULE_PREFIX ++ "tripwire fim --check\n" ++
    RULE_PREFIX ++ "tripwire fim --check --json\n" ++
    RULE_PREFIX ++ "tripwire ids --status\n" ++
    RULE_PREFIX ++ "tripwire ids --status --json\n" ++
    RULE_PREFIX ++ "disk list\n" ++
    RULE_PREFIX ++ "disk list --json\n" ++
    RULE_PREFIX ++ "storage list\n" ++
    RULE_PREFIX ++ "storage list --json\n" ++
    RULE_PREFIX ++ "image list\n" ++
    RULE_PREFIX ++ "image list --json\n" ++
    RULE_PREFIX ++ "snapshot list\n" ++
    RULE_PREFIX ++ "snapshot list --json\n" ++
    RULE_PREFIX ++ "manifest show --hv\n";

pub fn syncDoasPolicy(mode: cfg_mod.AgentUserMode) void {
    var conf_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const conf_z = common.toPathZ(
        sysconfig.DOAS_AGENT_CONF_PATH,
        &conf_buf,
    ) orelse return;

    if (mode == .sudoer) {
        common.ensureParentDir(sysconfig.DOAS_AGENT_CONF_PATH);
        common.writePrivateFile(
            sysconfig.DOAS_AGENT_CONF_PATH,
            DOAS_AGENT_CONF,
        ) catch {};
        daemon_fs.chownAndChmodBestEffort(
            sysconfig.DOAS_AGENT_CONF_PATH,
            0,
            0,
            0o600,
            false,
        );
        tripwire_fim.syncManagedFileInBaseline(
            std.heap.page_allocator,
            sysconfig.DOAS_AGENT_CONF_PATH,
        );
        daemon_fs.chownAndChmodBestEffort(
            sysconfig.DOAS_BIN_PATH,
            0,
            0,
            0o4755,
            false,
        );
        return;
    }

    _ = linux.unlink(conf_z.ptr);
    tripwire_fim.syncManagedFileInBaseline(
        std.heap.page_allocator,
        sysconfig.DOAS_AGENT_CONF_PATH,
    );
    if (mode == .@"non-sudoer") {
        daemon_fs.chownAndChmodBestEffort(
            sysconfig.DOAS_BIN_PATH,
            0,
            0,
            0o0755,
            false,
        );
    }
}

test "agent/daemon/doas: every rule matches broker.inspect .needs_root" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expect(std.mem.indexOf(u8, DOAS_AGENT_CONF, "/sbin/apk") == null);
    try t.expect(std.mem.indexOf(u8, DOAS_AGENT_CONF, "rc-service") == null);
    try t.expect(std.mem.indexOf(u8, DOAS_AGENT_CONF, "board") == null);
    for ([_][]const u8{
        " run",   " stop",      " hold",       " grant",    " deploy",
        " vote",  "--file",     "--init",      "--refresh", "--periodic",
        "--scan", "--self-act", "--self-jail",
    }) |bad| {
        try t.expect(std.mem.indexOf(u8, DOAS_AGENT_CONF, bad) == null);
    }

    var count: usize = 0;
    var lines = std.mem.splitScalar(u8, DOAS_AGENT_CONF, '\n');
    while (lines.next()) |ln| {
        if (ln.len == 0) continue;
        count += 1;
        try t.expect(std.mem.startsWith(u8, ln, RULE_PREFIX));
        const rest = ln[RULE_PREFIX.len..];
        var args_buf: [broker_inspect.MAX_INSPECT_ARGS][]const u8 = undefined;
        var argc: usize = 0;
        var tok = std.mem.tokenizeScalar(u8, rest, ' ');
        while (tok.next()) |a| {
            try t.expect(argc < args_buf.len);
            args_buf[argc] = a;
            argc += 1;
        }
        try t.expect(argc > 0);
        try t.expectEqual(
            broker_inspect.InspectClass.needs_root,
            broker_inspect.classify(args_buf[0..argc]).?,
        );
    }
    try t.expect(count >= 40);
}
