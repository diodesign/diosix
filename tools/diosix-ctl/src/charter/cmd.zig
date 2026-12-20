// Diosix Constitutional Charter & Steward Quorum CLI (dsx charter).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const charter = @import("../charter.zig");
const whisper = @import("../whisper.zig");
const common = @import("../common.zig");
const ops = @import("ops.zig");
const sign = @import("sign.zig");
const status = @import("status.zig");
const sysconfig = @import("../sysconfig.zig");

pub const cmdCharterStatus = status.cmdCharterStatus;
pub const cmdCharterDeploy = status.cmdCharterDeploy;
pub const cmdCharterPropose = status.cmdCharterPropose;
pub const cmdCharterAudit = status.cmdCharterAudit;

const printStr = common.printStr;
const printFmt = common.printFmt;
const parseCid = common.parseCid;
const printApiError = common.printApiError;

const CharterSubcommand = enum {
    help,
    @"--help",
    status,
    contract,
    deploy,
    seal,
    keygen,
    sign,
    verify,
    disseminate,
    vote,
    propose,
    ratify,
    whisper,
    @"reset-steward",
    failover,
    audit,
};

const CharterCommonOption = enum {
    @"--json",
    @"-j",
    @"--file",
    @"-f",
    @"--bundle",
    @"-b",
};
const CharterRatifyOption = enum {
    @"--target",
    @"--op",
    @"--aux-cid",
};
const CharterFailoverOption = enum { @"--standby" };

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

fn parseRatifyOp(str: []const u8) ?api.CharterRatifyOp {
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

/// Resolves the Charter path for read-only inspection (`status`, `contract`,
/// `audit`): uses `active_path` when present unless `--file` was passed.
pub fn resolveReadCharterPath(
    explicit_file: bool,
    requested: []const u8,
    active_path: []const u8,
) []const u8 {
    if (explicit_file) return requested;
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(active_path, &pbuf) orelse return requested;
    if (common.fileExistsPath(pz.ptr)) return active_path;
    return requested;
}

pub fn cmdCharter(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    const exe_name = common.getExeName();
    const sys_cfg = common.loadRuntimeSystemConfig();
    var subcmd: []const u8 = "status";
    var arg_start: usize = 0;
    if (args.len > 0) {
        const first = std.mem.span(args[0]);
        if (!std.mem.startsWith(u8, first, "-")) {
            subcmd = first;
            arg_start = 1;
        }
    }

    var file_path: []const u8 = sys_cfg.charterConfigPath();
    var explicit_file = false;
    var bundle_dir: ?[]const u8 = null;
    var json_mode = false;
    for (args[arg_start..], arg_start..) |arg, idx| {
        const span = std.mem.span(arg);
        if (std.meta.stringToEnum(CharterCommonOption, span)) |opt| {
            switch (opt) {
                .@"--json", .@"-j" => json_mode = true,
                .@"--file", .@"-f" => if (idx + 1 < args.len) {
                    file_path = std.mem.span(args[idx + 1]);
                    explicit_file = true;
                },
                .@"--bundle", .@"-b" => if (idx + 1 < args.len) {
                    bundle_dir = std.mem.span(args[idx + 1]);
                },
            }
        }
    }
    const read_path = resolveReadCharterPath(
        explicit_file,
        file_path,
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
    );

    const cmd = std.meta.stringToEnum(CharterSubcommand, subcmd) orelse {
        printFmt(
            "Error: Unknown charter subcommand '{s}'. " ++
                "Use '{s} charter help'.\n",
            .{ subcmd, exe_name },
        );
        ops.failExit();
        return;
    };

    switch (cmd) {
        .help, .@"--help" => printFmt(
            \\Usage: {s} charter <subcmd> [options]
            \\
            \\Subcommands:
            \\  status [--file <path>] [--json]      Show Charter & M-mode state
            \\  contract [--file <path>] [--json]    Audit bilateral contract
            \\  keygen [--priv P] [--pub Q]          Generate Principal keypair
            \\  sign --file <path>|--bundle <dir>   Sign Charter or Bundle
            \\  verify --file <path>|--bundle <dir> Verify sig & bundle SHA-384
            \\  deploy --file <path>|--bundle <dir> Seal Charter or Bundle
            \\  disseminate [--file <path>]          Post proposal down tree
            \\  vote [--file <path>] [--auto]        Cast conserved stake vote
            \\  propose <action> [options] [--json]  Evaluate proposal
            \\      [--unit <id>]                    Target unit ID
            \\      [--count <N>] [--total <M>]      Unit/Steward counts
            \\      [--quorum]                       Mark quorum ratified
            \\  ratify [--op OP] [--target CID]      Cast Steward vote
            \\  whisper <send|recv> [opts] [--json]  Whisper Protocol IPC
            \\  reset-steward <cid> [--json]         Reset Steward VM
            \\  failover [--standby <cid>] [--json]  Promote Standby Root
            \\  audit [--file <path>] [--json]       Audit M-mode Charter
            \\
        , .{exe_name}),
        .status => cmdCharterStatus(client, read_path, json_mode),
        .contract => charter.contract.cmdCharterContract(
            std.heap.page_allocator,
            client,
            read_path,
            json_mode,
        ),
        .deploy, .seal => cmdCharterDeploy(
            client,
            file_path,
            bundle_dir,
            json_mode,
        ),
        .keygen => sign.cmdCharterKeygen(args, arg_start, json_mode),
        .sign => sign.cmdCharterSign(args, arg_start, file_path, json_mode),
        .verify => sign.cmdCharterVerify(args, arg_start, file_path, json_mode),
        .disseminate => ops.cmdCharterDisseminate(
            client,
            args,
            arg_start,
            file_path,
            json_mode,
        ),
        .vote => ops.cmdCharterVote(
            client,
            args,
            arg_start,
            file_path,
            json_mode,
        ),
        .propose => cmdCharterPropose(args, arg_start, read_path, json_mode),
        .ratify => {
            var target_cid: usize = 1;
            var aux_cid: usize = 0;
            var op_opt: ?api.CharterRatifyOp = null;
            var i: usize = arg_start;
            while (i < args.len) : (i += 1) {
                const span = std.mem.span(args[i]);
                if (std.meta.stringToEnum(CharterRatifyOption, span)) |opt| {
                    if (i + 1 >= args.len) {
                        printFmt("Error: {s} requires a value.\n", .{span});
                        return ops.failExit();
                    }
                    i += 1;
                    const val = std.mem.span(args[i]);
                    switch (opt) {
                        .@"--target" => {
                            target_cid = parseCid(val) catch {
                                printStr("Error: Invalid --target CID.\n");
                                return ops.failExit();
                            };
                        },
                        .@"--aux-cid" => {
                            aux_cid = parseCid(val) catch {
                                printStr("Error: Invalid --aux-cid CID.\n");
                                return ops.failExit();
                            };
                        },
                        .@"--op" => {
                            op_opt = parseRatifyOp(val) orelse {
                                printStr("Error: Unknown --op action.\n");
                                return ops.failExit();
                            };
                        },
                    }
                } else if (!std.mem.startsWith(u8, span, "-")) {
                    target_cid = parseCid(span) catch {
                        printStr("Error: Invalid ratify target CID.\n");
                        return ops.failExit();
                    };
                }
            }
            const bitmap = (if (op_opt != null or aux_cid != 0) blk: {
                const t32 = std.math.cast(u32, target_cid) orelse {
                    printStr("Error: --target CID exceeds u32 range.\n");
                    return ops.failExit();
                };
                const a16 = std.math.cast(u16, aux_cid) orelse {
                    printStr("Error: --aux-cid exceeds u16 range.\n");
                    return ops.failExit();
                };
                break :blk client.ratifyCharterOp(
                    t32,
                    op_opt orelse .steward_default,
                    a16,
                );
            } else client.ratifyCharter(target_cid)) catch |err| {
                printApiError("Ratify Constitutional Charter action", err);
                ops.failExit();
                return;
            };
            if (json_mode) {
                printFmt(
                    "{{\"status\":\"ratified\",\"target_cid\":{d}," ++
                        "\"ratified_mask\":{d}}}\n",
                    .{ target_cid, bitmap },
                );
            } else {
                printFmt(
                    "✓ Recorded Steward ratification vote for target " ++
                        "CID {d} (mask: 0x{x}).\n",
                    .{ target_cid, bitmap },
                );
            }
        },
        .whisper => whisper.cmdCharterWhisper(args, arg_start, json_mode),
        .@"reset-steward" => {
            if (arg_start >= args.len) {
                printStr(
                    "Error: 'charter reset-steward' requires a Steward CID.\n",
                );
                ops.failExit();
                return;
            }
            const target_cid = parseCid(std.mem.span(args[arg_start])) catch {
                printStr("Error: Invalid Steward CID.\n");
                ops.failExit();
                return;
            };
            _ = client.resetSteward(target_cid) catch |err| {
                printApiError("Reset Steward VM", err);
                ops.failExit();
                return;
            };
            printStr(if (json_mode)
                "{\"status\":\"reset\"}\n"
            else
                "✓ Steward VM reset to clean M-mode measurement " ++
                    "and entry point.\n");
        },
        .failover => {
            var standby_cid: usize = 0;
            var i: usize = arg_start;
            while (i < args.len) : (i += 1) {
                const span = std.mem.span(args[i]);
                if (std.meta.stringToEnum(
                    CharterFailoverOption,
                    span,
                ) != null) {
                    if (i + 1 >= args.len) {
                        printStr("Error: --standby requires a CID.\n");
                        return ops.failExit();
                    }
                    i += 1;
                    standby_cid = parseCid(std.mem.span(args[i])) catch {
                        printStr("Error: Invalid --standby CID.\n");
                        return ops.failExit();
                    };
                } else if (!std.mem.startsWith(u8, span, "-")) {
                    standby_cid = parseCid(span) catch {
                        printStr("Error: Invalid standby CID.\n");
                        return ops.failExit();
                    };
                }
            }
            _ = client.requestRootFailover(standby_cid) catch |err| {
                printApiError("Promote Standby Root VM", err);
                ops.failExit();
                return;
            };
            printStr(if (json_mode)
                "{\"status\":\"promoted\"}\n"
            else
                "✓ Standby Root VM promoted via M-mode " ++
                    "Constitutional Guard.\n");
        },
        .audit => cmdCharterAudit(client, read_path, json_mode),
    }
}

test "charter_cmd: parseProposalAction & resolveReadCharterPath" {
    std.testing.refAllDecls(@This());
    _ = status;
    const t = std.testing;
    const A = charter.ProposalAction;
    try t.expectEqual(A.amend_charter, parseProposalAction("amend-charter").?);
    try t.expectEqual(
        A.root_failover,
        parseProposalAction("promote-standby-root").?,
    );
    try t.expect(parseProposalAction("invalid") == null);

    const active_tmp = "/tmp/dsx-test-active-charter.toml";
    common.writeFileWithMode(active_tmp, "[charter]\nid = \"a\"\n", 0o644) catch
        unreachable;
    defer _ = std.os.linux.unlink(active_tmp);
    try t.expectEqualStrings(
        active_tmp,
        resolveReadCharterPath(false, "/etc/diosix/charter.toml", active_tmp),
    );
    try t.expectEqualStrings(
        "/etc/diosix/charter.toml",
        resolveReadCharterPath(true, "/etc/diosix/charter.toml", active_tmp),
    );
    try t.expectEqualStrings(
        "/etc/diosix/charter.toml",
        resolveReadCharterPath(
            false,
            "/etc/diosix/charter.toml",
            "/tmp/dsx-nonexistent-active-charter.toml",
        ),
    );
}
