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
const parse_mod = @import("cmd/parse.zig");
const sign = @import("sign.zig");
const status = @import("status.zig");
const sysconfig = @import("../sysconfig.zig");

pub const cmdCharterStatus = status.cmdCharterStatus;
pub const cmdCharterPropose = status.cmdCharterPropose;
pub const cmdCharterAudit = status.cmdCharterAudit;
pub const parseProposalAction = parse_mod.parseProposalAction;

const CharterCommonOption = parse_mod.CharterCommonOption;
const parseRatifyOp = parse_mod.parseRatifyOp;
const checkCommonOnlyFlags = parse_mod.checkCommonOnlyFlags;
const printCharterHelp = parse_mod.printCharterHelp;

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

const CharterRatifyOption = enum {
    @"--target",
    @"--op",
    @"--aux-cid",
};
const CharterFailoverOption = enum { @"--standby" };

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
    var scan_i: usize = arg_start;
    while (scan_i < args.len) : (scan_i += 1) {
        const span = std.mem.span(args[scan_i]);
        if (std.meta.stringToEnum(CharterCommonOption, span)) |opt| {
            switch (opt) {
                .@"--json", .@"-j" => json_mode = true,
                .@"--file", .@"-f" => {
                    if (scan_i + 1 >= args.len) {
                        printFmt("Error: {s} requires a file path.\n", .{span});
                        return ops.failExit();
                    }
                    scan_i += 1;
                    file_path = std.mem.span(args[scan_i]);
                    explicit_file = true;
                },
                .@"--bundle", .@"-b" => {
                    if (scan_i + 1 >= args.len) {
                        printFmt("Error: {s} requires a directory.\n", .{span});
                        return ops.failExit();
                    }
                    scan_i += 1;
                    bundle_dir = std.mem.span(args[scan_i]);
                },
            }
        } else if (std.mem.startsWith(u8, span, "-") and
            scan_i + 1 < args.len and
            !std.mem.startsWith(u8, std.mem.span(args[scan_i + 1]), "-") and
            parse_mod.isSubcmdValueFlag(span))
        {
            scan_i += 1;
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
        .help, .@"--help" => printCharterHelp(exe_name),
        .status => {
            if (!checkCommonOnlyFlags(args, arg_start, false)) return;
            cmdCharterStatus(client, read_path, json_mode);
        },
        .contract => {
            if (!checkCommonOnlyFlags(args, arg_start, false)) return;
            charter.contract.cmdCharterContract(
                std.heap.page_allocator,
                client,
                read_path,
                json_mode,
            );
        },
        .deploy, .seal => {
            const trust_first = parse_mod.parseDeployTrustFlag(
                args,
                arg_start,
            ) orelse return;
            status.cmdCharterDeployWithTrust(
                client,
                file_path,
                bundle_dir,
                json_mode,
                trust_first,
            );
        },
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
                } else if (std.mem.eql(u8, span, "--json") or
                    std.mem.eql(u8, span, "-j"))
                {
                    continue;
                } else if (std.mem.startsWith(u8, span, "-")) {
                    printFmt("Error: Unknown ratify option '{s}'.\n", .{span});
                    return ops.failExit();
                } else {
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
                } else if (std.mem.eql(u8, span, "--json") or
                    std.mem.eql(u8, span, "-j"))
                {
                    continue;
                } else if (std.mem.startsWith(u8, span, "-")) {
                    printFmt(
                        "Error: Unknown failover option '{s}'.\n",
                        .{span},
                    );
                    return ops.failExit();
                } else {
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
        .audit => {
            if (!checkCommonOnlyFlags(args, arg_start, false)) return;
            cmdCharterAudit(client, read_path, json_mode);
        },
    }
}

test "charter_cmd: parseProposalAction & resolveReadCharterPath" {
    std.testing.refAllDecls(@This());
    _ = parse_mod;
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
