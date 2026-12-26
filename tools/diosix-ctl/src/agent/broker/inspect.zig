// Canonical Read-Only `dsx` Inspection Classifier & Allowlist (GAP-102).
//
// Replaces drifting inspection allowlists across interactive, exec, and board
// helpers. Explicitly classifies `board` commands as `.unprivileged` so UID
// NEVER elevate `board` queries to UID 0 (preserving DSX-044/DSX-056
// `CID_SELF` redaction of `tripwire_fired` and `head_hash`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const board_policy = @import("../../board/store/policy.zig");
const common = @import("../../common.zig");
const skills = @import("../skills.zig");

pub const MAX_INSPECT_ARGS: usize = 8;
const MAX_ARG_LEN: usize = 128;

pub const InspectClass = enum {
    unprivileged,
    needs_root,
};

const TopInspectCmd = enum {
    list,
    ps,
    ls,
    info,
    agent,
    board,
    charter,
    steward,
    host,
    swarm,
    tripwire,
    disk,
    storage,
    image,
    snapshot,
    manifest,
};

const ForbiddenFlag = enum {
    @"--file",
    @"-f",
    @"--refresh",
    @"--init",
    @"--periodic",
    @"--scan",
    @"--self-act",
    @"--self-jail",
    @"--stdin",
    @"--out",
    @"--key",
};

fn isSafeArgToken(s: []const u8, allow_slash: bool) bool {
    if (s.len == 0 or s.len > MAX_ARG_LEN) return false;
    if (std.meta.stringToEnum(ForbiddenFlag, s) != null) return false;
    for (s) |c| {
        if (c < 0x20 or c >= 0x7f) return false;
        if (!allow_slash and c == '/') return false;
    }
    return true;
}

fn isJsonFlag(tok: []const u8) bool {
    return std.mem.eql(u8, tok, "--json") or std.mem.eql(u8, tok, "-j");
}

fn hasOnlyJsonFlags(args: []const []const u8) bool {
    if (args.len > 1) return false;
    for (args) |a| {
        if (!isJsonFlag(a)) return false;
    }
    return true;
}

fn isSafeOptionalTargetAndJson(args: []const []const u8) bool {
    if (args.len == 0) return true;
    if (args.len == 1) {
        return isJsonFlag(args[0]) or common.isValidVmIdentifier(args[0]);
    }
    if (args.len == 2) {
        return common.isValidVmIdentifier(args[0]) and isJsonFlag(args[1]);
    }
    return false;
}

fn isSafeBoardListArgs(args: []const []const u8) bool {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (isJsonFlag(a)) continue;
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
        if (isJsonFlag(a)) continue;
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

fn hasRequiredFlagPlusOptJson(
    args: []const []const u8,
    req_flag: []const u8,
) bool {
    var saw_req = false;
    var saw_json = false;
    for (args) |a| {
        if (std.mem.eql(u8, a, req_flag)) {
            if (saw_req) return false;
            saw_req = true;
            continue;
        }
        if (isJsonFlag(a)) {
            if (saw_json) return false;
            saw_json = true;
            continue;
        }
        return false;
    }
    return saw_req;
}

fn classifyAgent(rest: []const []const u8) ?InspectClass {
    if (rest.len == 0) return null;
    const Sub = enum { status, quota, models, skills, skill, sim };
    const sub = std.meta.stringToEnum(Sub, rest[0]) orelse return null;
    return switch (sub) {
        .status => if (hasOnlyJsonFlags(rest[1..])) .needs_root else null,
        .quota => if (isSafeOptionalTargetAndJson(rest[1..]))
            .needs_root
        else
            null,
        .models, .skills => if (hasOnlyJsonFlags(rest[1..]))
            .unprivileged
        else
            null,
        .skill => if (isSafeSkillInspectArgs(rest[1..]))
            .unprivileged
        else
            null,
        .sim => blk: {
            if (rest.len == 1) break :blk .unprivileged;
            if (std.mem.eql(u8, rest[1], "status") or
                std.mem.eql(u8, rest[1], "show"))
            {
                break :blk if (hasOnlyJsonFlags(rest[2..]))
                    .unprivileged
                else
                    null;
            }
            break :blk if (hasOnlyJsonFlags(rest[1..])) .unprivileged else null;
        },
    };
}

fn classifyTripwire(rest: []const []const u8) ?InspectClass {
    if (rest.len == 0) return null;
    const Sub = enum { check, events, status, fim, ids };
    const sub = std.meta.stringToEnum(Sub, rest[0]) orelse return null;
    const ok = switch (sub) {
        .check, .events, .status => hasOnlyJsonFlags(rest[1..]),
        .fim => hasRequiredFlagPlusOptJson(rest[1..], "--check"),
        .ids => hasRequiredFlagPlusOptJson(rest[1..], "--status"),
    };
    return if (ok) .needs_root else null;
}

/// Classifies `dsx` subcommand arguments (WITHOUT leading binary path) as
/// `.unprivileged`, `.needs_root`, or `null` (denied).
pub fn classify(sub_argv: []const []const u8) ?InspectClass {
    if (sub_argv.len == 0 or sub_argv.len > MAX_INSPECT_ARGS) return null;
    const is_skill = sub_argv.len >= 3 and
        std.mem.eql(u8, sub_argv[0], "agent") and
        std.mem.eql(u8, sub_argv[1], "skill");
    for (sub_argv, 0..) |tok, idx| {
        const allow_slash = is_skill and idx >= 4 and
            std.mem.eql(u8, sub_argv[idx - 1], "--ref");
        if (!isSafeArgToken(tok, allow_slash)) return null;
    }
    const top = std.meta.stringToEnum(TopInspectCmd, sub_argv[0]) orelse
        return null;
    return switch (top) {
        .list, .ps, .ls => if (hasOnlyJsonFlags(sub_argv[1..]))
            .needs_root
        else
            null,
        .info => if (isSafeOptionalTargetAndJson(sub_argv[1..]))
            .needs_root
        else
            null,
        .agent => classifyAgent(sub_argv[1..]),
        .board => blk: {
            if (sub_argv.len < 2) break :blk null;
            const Sub = enum { list, ls, status };
            const sub = std.meta.stringToEnum(Sub, sub_argv[1]) orelse
                break :blk null;
            const ok = switch (sub) {
                .list, .ls => isSafeBoardListArgs(sub_argv[2..]),
                .status => hasOnlyJsonFlags(sub_argv[2..]),
            };
            break :blk if (ok) .unprivileged else null;
        },
        .charter => blk: {
            if (sub_argv.len < 2) break :blk null;
            const Sub = enum { status, contract, audit };
            _ = std.meta.stringToEnum(Sub, sub_argv[1]) orelse break :blk null;
            break :blk if (hasOnlyJsonFlags(sub_argv[2..]))
                .needs_root
            else
                null;
        },
        .steward, .host => blk: {
            if (sub_argv.len < 2) break :blk null;
            const Sub = enum { status, info };
            _ = std.meta.stringToEnum(Sub, sub_argv[1]) orelse break :blk null;
            break :blk if (hasOnlyJsonFlags(sub_argv[2..]))
                .needs_root
            else
                null;
        },
        .swarm => blk: {
            if (sub_argv.len < 2) break :blk null;
            const Sub = enum { resources, status };
            _ = std.meta.stringToEnum(Sub, sub_argv[1]) orelse break :blk null;
            break :blk if (hasOnlyJsonFlags(sub_argv[2..]))
                .needs_root
            else
                null;
        },
        .tripwire => classifyTripwire(sub_argv[1..]),
        .disk, .storage, .image, .snapshot => blk: {
            if (sub_argv.len < 2) break :blk null;
            const Sub = enum { list, ls };
            _ = std.meta.stringToEnum(Sub, sub_argv[1]) orelse break :blk null;
            break :blk if (hasOnlyJsonFlags(sub_argv[2..]))
                .needs_root
            else
                null;
        },
        .manifest => if (sub_argv.len == 3 and
            std.mem.eql(u8, sub_argv[1], "show") and
            std.mem.eql(u8, sub_argv[2], "--hv"))
            .needs_root
        else
            null,
    };
}

pub fn isSafeInspectArgs(sub_argv: []const []const u8) bool {
    return classify(sub_argv) != null;
}

pub fn isBoardCommand(sub_argv: []const []const u8) bool {
    return sub_argv.len > 0 and std.mem.eql(u8, sub_argv[0], "board");
}

test "agent/broker/inspect: canonical classification & board non-elevation" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    // .needs_root commands.
    for ([_][]const []const u8{
        &.{ "list", "--json" },
        &.{ "info", "edge-http-1", "--json" },
        &.{ "agent", "status", "--json" },
        &.{ "agent", "quota", "ops-steward", "--json" },
        &.{ "charter", "contract", "--json" },
        &.{ "charter", "audit" },
        &.{ "swarm", "resources", "--json" },
        &.{ "tripwire", "check", "--json" },
        &.{ "tripwire", "fim", "--check", "--json" },
        &.{ "tripwire", "ids", "--status", "--json" },
        &.{ "manifest", "show", "--hv" },
        &.{ "disk", "list", "--json" },
    }) |argv| {
        try t.expectEqual(InspectClass.needs_root, classify(argv).?);
    }

    // .unprivileged commands (NEVER elevated on broker; preserves DSX-044/056).
    for ([_][]const []const u8{
        &.{ "board", "list" },
        &.{ "board", "list", "--topic", "ops", "--json" },
        &.{ "board", "status" },
        &.{ "agent", "models", "--json" },
        &.{ "agent", "skills" },
        &.{ "agent", "skill", "mesh-health", "--ref", "references/guide.md" },
        &.{ "agent", "sim", "status" },
    }) |argv| {
        try t.expectEqual(InspectClass.unprivileged, classify(argv).?);
    }

    // Denied flags, mutators, and path escapes.
    for ([_][]const []const u8{
        &.{},
        &.{ "charter", "status", "--file", "/etc/shadow" },
        &.{ "agent", "models", "--refresh" },
        &.{ "tripwire", "fim", "--init" },
        &.{ "tripwire", "fim" },
        &.{ "tripwire", "ids", "--scan" },
        &.{ "tripwire", "ids" },
        &.{ "tripwire", "check", "--periodic" },
        &.{ "run", "diosix-node.elf" },
        &.{ "stop", "edge-http-1" },
        &.{ "host", "poweroff" },
        &.{ "manifest", "show", "--hv", "--json" },
        &.{ "info", "../etc/passwd" },
    }) |bad| {
        try t.expect(classify(bad) == null);
    }
}
