// Read-Only `dsx_inspect` Argument Allowlist & Execution (DSX-093).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const board_policy = @import("../../../board/store/policy.zig");
const common = @import("../../../common.zig");
const sysconfig = @import("../../../sysconfig.zig");
const skills = @import("../../skills.zig");
const capture = @import("../../autonomy/capture.zig");
const prompt_mod = @import("../../autonomy/prompt.zig");

const TopInspectCmd = enum {
    list,
    ps,
    ls,
    info,
    agent,
    board,
    charter,
    steward,
    disk,
    storage,
    image,
    snapshot,
    host,
};

fn isSafeArgToken(s: []const u8) bool {
    if (s.len == 0 or s.len > 128) return false;
    for (s) |c| {
        if (c < 0x20 or c >= 0x7f) return false;
    }
    return true;
}

fn hasOnlyJsonFlags(args: []const []const u8) bool {
    if (args.len > 1) return false;
    for (args) |a| {
        if (!std.mem.eql(u8, a, "--json") and !std.mem.eql(u8, a, "-j")) {
            return false;
        }
    }
    return true;
}

fn isSafeOptionalTargetAndJson(args: []const []const u8) bool {
    if (args.len == 0) return true;
    if (args.len == 1) {
        return hasOnlyJsonFlags(args) or common.isValidVmIdentifier(args[0]);
    }
    if (args.len == 2) {
        return common.isValidVmIdentifier(args[0]) and
            hasOnlyJsonFlags(args[1..]);
    }
    return false;
}

fn isSafeBoardListArgs(args: []const []const u8) bool {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--json") or std.mem.eql(u8, a, "-j")) {
            continue;
        }
        if (std.mem.eql(u8, a, "--topic")) {
            if (i + 1 >= args.len) return false;
            i += 1;
            if (!board_policy.isValidTopic(args[i])) return false;
            continue;
        }
        if (std.mem.eql(u8, a, "--since")) {
            if (i + 1 >= args.len) return false;
            i += 1;
            _ = std.fmt.parseInt(u64, args[i], 10) catch return false;
            continue;
        }
        return false;
    }
    return true;
}

fn isSafeSkillInspectArgs(args: []const []const u8) bool {
    if (args.len == 0 or !skills.isValidSkillName(args[0])) return false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--json") or std.mem.eql(u8, a, "-j")) {
            continue;
        }
        if (std.mem.eql(u8, a, "--ref")) {
            if (i + 1 >= args.len) return false;
            i += 1;
            if (!skills.isSafeSubpath(args[i])) return false;
            continue;
        }
        return false;
    }
    return true;
}

/// Strictly validates every argument of `dsx_inspect` against a read-only
/// allowlist, forbidding `--file`, `--refresh`, and path flags (DSX-093).
pub fn isSafeInspectArgv(argv: []const []const u8) bool {
    if (argv.len == 0 or argv.len > 8) return false;
    for (argv) |a| {
        if (!isSafeArgToken(a)) return false;
    }
    const top = std.meta.stringToEnum(TopInspectCmd, argv[0]) orelse
        return false;
    return switch (top) {
        .list, .ps, .ls => hasOnlyJsonFlags(argv[1..]),
        .info => isSafeOptionalTargetAndJson(argv[1..]),
        .agent => blk: {
            if (argv.len < 2) break :blk false;
            const Sub = enum { status, models, quota, skills, skill, sim };
            const sub = std.meta.stringToEnum(Sub, argv[1]) orelse
                break :blk false;
            break :blk switch (sub) {
                .status, .models, .skills => hasOnlyJsonFlags(argv[2..]),
                .quota => isSafeOptionalTargetAndJson(argv[2..]),
                .skill => isSafeSkillInspectArgs(argv[2..]),
                .sim => if (argv.len == 2)
                    true
                else if (std.mem.eql(u8, argv[2], "status") or
                    std.mem.eql(u8, argv[2], "show"))
                    hasOnlyJsonFlags(argv[3..])
                else
                    hasOnlyJsonFlags(argv[2..]),
            };
        },
        .board => argv.len >= 2 and (std.mem.eql(u8, argv[1], "list") or
            std.mem.eql(u8, argv[1], "ls")) and
            isSafeBoardListArgs(argv[2..]),
        .charter => argv.len >= 2 and (std.mem.eql(u8, argv[1], "status") or
            std.mem.eql(u8, argv[1], "audit")) and
            hasOnlyJsonFlags(argv[2..]),
        .steward, .host => argv.len >= 2 and
            (std.mem.eql(u8, argv[1], "status") or
                std.mem.eql(u8, argv[1], "info")) and
            hasOnlyJsonFlags(argv[2..]),
        .disk, .storage, .image, .snapshot => argv.len >= 2 and
            (std.mem.eql(u8, argv[1], "list") or
                std.mem.eql(u8, argv[1], "ls")) and
            hasOnlyJsonFlags(argv[2..]),
    };
}

pub fn runDsxInspect(
    allocator: std.mem.Allocator,
    argv: []const []const u8,
) capture.ActionResult {
    if (!isSafeInspectArgv(argv)) {
        return capture.makeResult(
            allocator,
            false,
            1,
            "",
            "dsx_inspect subcommand denied by read-only policy",
        );
    }
    var owned: [8]?[:0]u8 = @splat(null);
    defer for (owned) |o| if (o) |z| allocator.free(z);
    var c_argv: [11:null]?[*:0]const u8 = @splat(null);
    var argc: usize = 0;
    if (prompt_mod.resolveDoasPrefix()) |dp| {
        c_argv[argc] = dp;
        argc += 1;
    }
    c_argv[argc] = sysconfig.resolveDsxBin().ptr;
    argc += 1;
    for (argv, 0..) |arg, idx| {
        const z = allocator.dupeSentinel(u8, arg, 0) catch
            return capture.makeResult(allocator, false, 1, "", "oom");
        owned[idx] = z;
        c_argv[argc] = z.ptr;
        argc += 1;
    }
    return capture.spawnCapturedSubprocess(allocator, &c_argv, true);
}

test "chat/tools/inspect: blocks arbitrary flags on read-only inspect" {
    const t = std.testing;
    try t.expect(isSafeInspectArgv(&.{ "charter", "status", "--json" }));
    try t.expect(!isSafeInspectArgv(&.{
        "charter",
        "status",
        "--file",
        "/etc/shadow",
    }));
    try t.expect(!isSafeInspectArgv(&.{ "agent", "models", "--refresh" }));
}
