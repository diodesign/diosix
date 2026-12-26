// Diosix Charter CLI Option Parsers, Flag Guards, and Help Formatter.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const charter = @import("../../charter.zig");
const common = @import("../../common.zig");
const ops = @import("../ops.zig");

pub const CharterCommonOption = enum {
    @"--json",
    @"-j",
    @"--file",
    @"-f",
    @"--bundle",
    @"-b",
};

const RatifyOpName = enum {
    steward_default,
    @"steward-default",
    amend_charter,
    @"amend-charter",
    root_failover,
    @"root-failover",
    reset_steward,
    @"reset-steward",
    root_terminate_steward,
    @"root-terminate-steward",
    root_quota_steward,
    @"root-quota-steward",
    root_contain_steward,
    @"root-contain-steward",
    root_run_steward,
    @"root-run-steward",
    host_shutdown,
    @"host-shutdown",
};

pub fn parseRatifyOp(str: []const u8) ?api.CharterRatifyOp {
    const mapped = std.meta.stringToEnum(RatifyOpName, str) orelse return null;
    return switch (mapped) {
        .steward_default, .@"steward-default" => .steward_default,
        .amend_charter, .@"amend-charter" => .amend_charter,
        .root_failover, .@"root-failover" => .root_failover,
        .reset_steward, .@"reset-steward" => .reset_steward,
        .root_terminate_steward,
        .@"root-terminate-steward",
        => .root_terminate_steward,
        .root_quota_steward, .@"root-quota-steward" => .root_quota_steward,
        .root_contain_steward,
        .@"root-contain-steward",
        => .root_contain_steward,
        .root_run_steward, .@"root-run-steward" => .root_run_steward,
        .host_shutdown, .@"host-shutdown" => .host_shutdown,
    };
}

const ProposalActionAlias = enum {
    amend_charter,
    @"amend-charter",
    terminate_steward,
    @"terminate-steward",
    @"retire-steward",
    reset_steward,
    @"reset-steward",
    root_failover,
    @"root-failover",
    @"promote-standby-root",
    terminate_units,
    @"terminate-units",
    @"terminate-vm",
    delete_volume,
    @"delete-volume",
    export_volume,
    @"export-volume",
    enable_wan_egress,
    @"enable-wan-egress",
};

pub fn parseProposalAction(str: []const u8) ?charter.ProposalAction {
    if (std.meta.stringToEnum(ProposalActionAlias, str)) |alias| {
        return switch (alias) {
            .amend_charter, .@"amend-charter" => .amend_charter,
            .terminate_steward,
            .@"terminate-steward",
            .@"retire-steward",
            => .terminate_steward,
            .reset_steward, .@"reset-steward" => .reset_steward,
            .root_failover,
            .@"root-failover",
            .@"promote-standby-root",
            => .root_failover,
            .terminate_units,
            .@"terminate-units",
            .@"terminate-vm",
            => .terminate_units,
            .delete_volume, .@"delete-volume" => .delete_volume,
            .export_volume, .@"export-volume" => .export_volume,
            .enable_wan_egress, .@"enable-wan-egress" => .enable_wan_egress,
        };
    }
    return null;
}

pub fn isSubcmdValueFlag(span: []const u8) bool {
    const ValOpt = enum {
        @"--priv",
        @"-p",
        @"--pub",
        @"--key",
        @"-k",
        @"--out",
        @"-o",
        @"--against",
        @"--pubkey",
        @"--port",
        @"--unit",
        @"--count",
        @"--total",
        @"--target",
        @"--op",
        @"--aux-cid",
        @"--standby",
        @"--to",
        @"--type",
        @"--payload",
        @"--frame",
    };
    return std.meta.stringToEnum(ValOpt, span) != null;
}

pub fn checkCommonOnlyFlags(
    args: []const [*:0]const u8,
    arg_start: usize,
    allow_bundle: bool,
) bool {
    var i: usize = arg_start;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(CharterCommonOption, span) orelse {
            if (std.mem.startsWith(u8, span, "-")) {
                common.printFmt("Error: Unknown option '{s}'.\n", .{span});
                ops.failExit();
                return false;
            }
            continue;
        };
        switch (opt) {
            .@"--json", .@"-j" => {},
            .@"--file", .@"-f" => i += 1,
            .@"--bundle", .@"-b" => {
                if (!allow_bundle) {
                    common.printFmt("Error: Unknown option '{s}'.\n", .{span});
                    ops.failExit();
                    return false;
                }
                i += 1;
            },
        }
    }
    return true;
}

pub const DeployOption = enum {
    @"--json",
    @"-j",
    @"--file",
    @"-f",
    @"--bundle",
    @"-b",
    @"--trust-first-seal",
};

/// Validates `dsx charter deploy` flags and returns whether
/// `--trust-first-seal` was explicitly supplied (or `null` on error).
pub fn parseDeployTrustFlag(
    args: []const [*:0]const u8,
    arg_start: usize,
) ?bool {
    var trust_first_seal = false;
    var i: usize = arg_start;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(DeployOption, span) orelse {
            if (std.mem.startsWith(u8, span, "-")) {
                common.printFmt("Error: Unknown option '{s}'.\n", .{span});
                ops.failExit();
                return null;
            }
            continue;
        };
        switch (opt) {
            .@"--json", .@"-j" => {},
            .@"--file", .@"-f", .@"--bundle", .@"-b" => i += 1,
            .@"--trust-first-seal" => trust_first_seal = true,
        }
    }
    return trust_first_seal;
}

pub fn printCharterHelp(exe_name: []const u8) void {
    common.printFmt(
        \\Usage: {s} charter <subcmd> [options]
        \\
        \\Subcommands:
        \\  status [--file <path>] [--json]      Show Charter & M-mode state
        \\  contract [--file <path>] [--json]    Audit bilateral contract
        \\  keygen [--priv P] [--pub Q] [--json] Generate Principal keypair
        \\  sign --file <path>|--bundle <dir>    Sign Charter or Bundle
        \\      [--key K] [--out O] [--json]
        \\  verify --file <path>|--bundle <dir>  Verify sig & bundle SHA-384
        \\      [--against A] [--pubkey HEX] [--json]
        \\  deploy --file <path>|--bundle <dir>  Seal Charter or Bundle
        \\      [--trust-first-seal] [--json]
        \\  disseminate [--file <path>] [--port P] [--json]
        \\  vote [--file <path>] [--approve|--reject|--auto] [--port P]
        \\  propose <action> [options] [--json]  Evaluate proposal
        \\      [--unit <id>] [--count <N>] [--total <M>] [--quorum]
        \\  ratify [--op OP] [--target CID] [--aux-cid CID] [--json]
        \\  whisper <send|recv> [opts] [--json]  Whisper Protocol IPC
        \\  reset-steward <cid> [--json]         Reset Steward VM
        \\  failover [--standby <cid>] [--json]  Promote Standby Root
        \\  audit [--file <path>] [--json]       Audit M-mode Charter
        \\
    , .{exe_name});
}

test "charter/cmd/parse: parses ratify ops and proposal actions" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(
        api.CharterRatifyOp.amend_charter,
        parseRatifyOp("amend-charter").?,
    );
    try t.expectEqual(
        charter.ProposalAction.root_failover,
        parseProposalAction("promote-standby-root").?,
    );
    try t.expect(!isSubcmdValueFlag("--rotate-from"));
    try t.expect(isSubcmdValueFlag("--key"));
    try t.expect(!isSubcmdValueFlag("--json"));
    try t.expectEqual(
        DeployOption.@"--trust-first-seal",
        std.meta.stringToEnum(DeployOption, "--trust-first-seal").?,
    );
    const args = [_][*:0]const u8{
        "--file",
        "/etc/diosix/charter.toml",
        "--trust-first-seal",
    };
    try t.expectEqual(@as(?bool, true), parseDeployTrustFlag(&args, 0));
}
