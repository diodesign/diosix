// File-Locked Containment Hold Ledger, Quarantine Fencing & State Wipe.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const daemon_fs = @import("../daemon/fs.zig");
const daemon_mod = @import("../daemon.zig");
const skills_loader = @import("../skills/loader.zig");

const MAX_HOLDS_BYTES: usize = 256 * 1024;

pub const HoldRecord = struct {
    cid: u64 = 0,
    mode: api.ContainmentMode = .normal,
    fence_seq: u64 = 0,
};

const ParsedHolds = struct {
    next_seq: u64 = 0,
    records: std.ArrayList(HoldRecord),

    fn deinit(self: *ParsedHolds, allocator: std.mem.Allocator) void {
        self.records.deinit(allocator);
    }
};

pub fn modeName(m: api.ContainmentMode) []const u8 {
    return switch (m) {
        .normal => "normal",
        .restricted => "restricted",
        .jail => "jail",
    };
}

pub fn parseModeStr(s: []const u8) ?api.ContainmentMode {
    const M = enum { normal, restricted, jail };
    return switch (std.meta.stringToEnum(M, s) orelse return null) {
        .normal => .normal,
        .restricted => .restricted,
        .jail => .jail,
    };
}

fn parseHoldsFile(allocator: std.mem.Allocator, raw: []const u8) !ParsedHolds {
    var out = ParsedHolds{ .records = .empty };
    errdefer out.deinit(allocator);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = common.trimWhitespace(line_raw);
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "# next_seq=")) {
            const v = std.fmt.parseInt(u64, line["# next_seq=".len..], 10) catch
                return error.MalformedHoldsFile;
            if (v > out.next_seq) out.next_seq = v;
            continue;
        }
        if (line[0] == '#') continue;

        var it = std.mem.tokenizeAny(u8, line, " \t");
        const cid_s = it.next() orelse return error.MalformedHoldsFile;
        const mode_s = it.next() orelse return error.MalformedHoldsFile;
        const seq_s = it.next() orelse return error.MalformedHoldsFile;
        if (it.next() != null) return error.MalformedHoldsFile;
        const cid = std.fmt.parseInt(u64, cid_s, 10) catch
            return error.MalformedHoldsFile;
        const mode = parseModeStr(mode_s) orelse
            return error.MalformedHoldsFile;
        const seq = std.fmt.parseInt(u64, seq_s, 10) catch
            return error.MalformedHoldsFile;
        if (seq > out.next_seq) out.next_seq = seq;

        var replaced = false;
        for (out.records.items) |*r| {
            if (r.cid == cid) {
                r.mode = mode;
                r.fence_seq = seq;
                replaced = true;
                break;
            }
        }
        if (!replaced) {
            try out.records.append(allocator, .{
                .cid = cid,
                .mode = mode,
                .fence_seq = seq,
            });
        }
    }
    return out;
}

/// Reads and parses `holds_path` with `O_NOFOLLOW`. Returns empty holds ONLY
/// on `ENOENT`; propagates `AccessDenied`, `FileTooLarge`, `SymlinkBlocked`,
/// and `MalformedHoldsFile` so callers fail closed (DSX-057).
fn readHoldsUnlocked(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
) !ParsedHolds {
    if (holds_path.len == 0) return error.InvalidPath;
    const last_slash = std.mem.lastIndexOfScalar(u8, holds_path, '/');
    const leaf = if (last_slash) |ls| holds_path[ls + 1 ..] else holds_path;
    if (leaf.len == 0 or std.mem.eql(u8, leaf, ".") or
        std.mem.eql(u8, leaf, "..")) return error.InvalidPath;

    const pfd = blk: {
        if (last_slash) |ls| {
            if (ls == 0) {
                break :blk skills_loader.openDirNoFollow(
                    linux.AT.FDCWD,
                    "/",
                ) catch |e| return e;
            }
            const parent = holds_path[0..ls];
            if (parent[0] == '/') {
                break :blk skills_loader.openAbsoluteDirNoFollow(
                    parent,
                ) catch |e| {
                    if (e == error.FileNotFound) return .{ .records = .empty };
                    return e;
                };
            }
            break :blk skills_loader.openPathDirComponentsNoFollow(
                linux.AT.FDCWD,
                parent,
            ) catch |e| {
                if (e == error.FileNotFound) return .{ .records = .empty };
                return e;
            };
        }
        break :blk try skills_loader.openDirNoFollow(linux.AT.FDCWD, ".");
    };
    defer _ = linux.close(pfd);

    const raw = skills_loader.readRegularFileNoFollowStrict(
        allocator,
        pfd,
        leaf,
        MAX_HOLDS_BYTES,
    ) catch |err| switch (err) {
        error.FileNotFound => return .{ .records = .empty },
        else => return err,
    };
    defer allocator.free(raw);
    return parseHoldsFile(allocator, raw);
}

fn writeHoldsUnlocked(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
    parsed: *const ParsedHolds,
) !void {
    common.ensureParentDir(holds_path);
    var buf = std.ArrayList(u8).empty;
    defer buf.deinit(allocator);
    try buf.print(allocator, "# next_seq={d}\n", .{parsed.next_seq});
    for (parsed.records.items) |r| {
        try buf.print(
            allocator,
            "{d} {s} {d}\n",
            .{ r.cid, modeName(r.mode), r.fence_seq },
        );
    }
    try common.writeFileWithMode(holds_path, buf.items, 0o640);
    if (!builtin.is_test and linux.geteuid() == 0) {
        daemon_fs.chownAndChmodBestEffort(
            holds_path,
            0,
            daemon_mod.AGENT_GID,
            0o640,
            false,
        );
    }
}

/// Fail-closed hold lookup propagating any read/permission/parse error.
pub fn queryHoldStatusAtPath(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
    lock_path: []const u8,
    cid: u64,
) !?HoldRecord {
    _ = lock_path;
    var parsed = try readHoldsUnlocked(allocator, holds_path);
    defer parsed.deinit(allocator);
    for (parsed.records.items) |r| {
        if (r.cid == cid) return r;
    }
    return null;
}

pub fn queryHoldAtPath(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
    lock_path: []const u8,
    cid: u64,
) ?HoldRecord {
    return queryHoldStatusAtPath(allocator, holds_path, lock_path, cid) catch
        return .{ .cid = cid, .mode = .jail, .fence_seq = 0 };
}

pub const HoldTransition = struct {
    rec: HoldRecord,
    prev_mode: api.ContainmentMode,
};

pub fn recordHoldTransitionAtPath(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
    lock_path: []const u8,
    cid: u64,
    mode: api.ContainmentMode,
) !HoldTransition {
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();
    var parsed = try readHoldsUnlocked(allocator, holds_path);
    defer parsed.deinit(allocator);

    var prev_mode: api.ContainmentMode = .normal;
    for (parsed.records.items) |r| {
        if (r.cid == cid) {
            prev_mode = r.mode;
            break;
        }
    }
    parsed.next_seq += 1;
    const seq = parsed.next_seq;
    const rec = HoldRecord{ .cid = cid, .mode = mode, .fence_seq = seq };

    var updated = false;
    for (parsed.records.items) |*r| {
        if (r.cid == cid) {
            r.* = rec;
            updated = true;
            break;
        }
    }
    if (!updated) try parsed.records.append(allocator, rec);
    try writeHoldsUnlocked(allocator, holds_path, &parsed);
    return .{ .rec = rec, .prev_mode = prev_mode };
}

pub fn recordHoldAtPath(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
    lock_path: []const u8,
    cid: u64,
    mode: api.ContainmentMode,
) !HoldRecord {
    const tr = try recordHoldTransitionAtPath(
        allocator,
        holds_path,
        lock_path,
        cid,
        mode,
    );
    return tr.rec;
}

pub fn releaseHoldAtPath(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
    lock_path: []const u8,
    cid: u64,
    ack_seq_opt: ?u64,
) !HoldRecord {
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();
    var parsed = try readHoldsUnlocked(allocator, holds_path);
    defer parsed.deinit(allocator);

    var idx_opt: ?usize = null;
    for (parsed.records.items, 0..) |r, idx| {
        if (r.cid == cid) {
            idx_opt = idx;
            break;
        }
    }
    const idx = idx_opt orelse return .{ .cid = cid, .mode = .normal };
    const prev = parsed.records.items[idx];
    if (prev.fence_seq > 0) {
        const ack = ack_seq_opt orelse return error.AckSeqRequired;
        if (ack != prev.fence_seq) return error.AckSeqMismatch;
    }
    _ = parsed.records.orderedRemove(idx);
    try writeHoldsUnlocked(allocator, holds_path, &parsed);
    return prev;
}

/// Removes any recorded hold for `cid` without requiring `--ack-seq`.
/// Strictly for VM termination, zombie reap, or fresh spawn reuse.
pub fn purgeHoldAtPath(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
    lock_path: []const u8,
    cid: u64,
) void {
    var lk = common.FileLock.acquireExclusive(lock_path) catch return;
    defer lk.release();
    var parsed = readHoldsUnlocked(allocator, holds_path) catch return;
    defer parsed.deinit(allocator);

    var idx_opt: ?usize = null;
    for (parsed.records.items, 0..) |r, idx| {
        if (r.cid == cid) {
            idx_opt = idx;
            break;
        }
    }
    const idx = idx_opt orelse return;
    _ = parsed.records.orderedRemove(idx);
    writeHoldsUnlocked(allocator, holds_path, &parsed) catch {};
}

pub fn wipeStatePaths(paths: []const []const u8) void {
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    for (paths) |p| {
        const z = common.toPathZ(p, &zbuf) orelse continue;
        _ = linux.unlink(z.ptr);
    }
}

pub fn resolveCallerModeWithState(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
    lock_path: []const u8,
    caller_cid: usize,
    kernel_mode_opt: ?api.ContainmentMode,
) api.ContainmentMode {
    var eff: u8 = if (kernel_mode_opt) |m| @backingInt(m) else 0;
    if (caller_cid >= common.CID_FIRST_CHILD) {
        const hold_opt = queryHoldStatusAtPath(
            allocator,
            holds_path,
            lock_path,
            caller_cid,
        ) catch return .jail;
        if (hold_opt) |h| {
            eff = @max(eff, @backingInt(h.mode));
        }
    }
    return std.enums.fromInt(api.ContainmentMode, eff) orelse .jail;
}

pub fn checkCallerPermittedWithState(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
    lock_path: []const u8,
    caller_cid: usize,
    kernel_mode_opt: ?api.ContainmentMode,
) bool {
    const mode = resolveCallerModeWithState(
        allocator,
        holds_path,
        lock_path,
        caller_cid,
        kernel_mode_opt,
    );
    if (mode == .jail) return false;
    if (mode == .restricted and caller_cid >= common.CID_FIRST_CHILD) {
        return false;
    }
    return true;
}

pub fn resolveSelfModeWithState(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
    lock_path: []const u8,
    self_kernel_mode_opt: ?api.ContainmentMode,
) api.ContainmentMode {
    var eff: u8 = if (self_kernel_mode_opt) |m| @backingInt(m) else 0;
    const hold_opt = queryHoldStatusAtPath(
        allocator,
        holds_path,
        lock_path,
        common.CID_SELF,
    ) catch return .jail;
    if (hold_opt) |h| {
        eff = @max(eff, @backingInt(h.mode));
    }
    return std.enums.fromInt(api.ContainmentMode, eff) orelse .jail;
}

test "agent/fence/store: fail-closed holds, monotonic seq & no truncation" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const holds = "/tmp/diosix-test-holds.txt";
    const lock = "/tmp/diosix-test-holds.lock";
    const s1 = "/tmp/diosix-test-wipe-voted.txt";
    wipeStatePaths(&.{ holds, lock, s1 });
    defer wipeStatePaths(&.{ holds, lock, s1 });

    const r1 = try recordHoldAtPath(t.allocator, holds, lock, 2, .jail);
    try t.expectEqual(@as(u64, 1), r1.fence_seq);
    try t.expectEqual(api.ContainmentMode.jail, r1.mode);

    const ck = checkCallerPermittedWithState;
    try t.expect(!ck(t.allocator, holds, lock, 2, null));
    try t.expect(ck(t.allocator, holds, lock, 3, null));
    try t.expect(!ck(t.allocator, holds, lock, 3, .jail));
    try t.expect(!ck(t.allocator, holds, lock, 3, .restricted));
    try t.expectEqual(
        api.ContainmentMode.restricted,
        resolveSelfModeWithState(t.allocator, holds, lock, .restricted),
    );

    try t.expectError(
        error.AckSeqRequired,
        releaseHoldAtPath(t.allocator, holds, lock, 2, null),
    );
    try t.expectError(
        error.AckSeqMismatch,
        releaseHoldAtPath(t.allocator, holds, lock, 2, 99),
    );
    const rel = try releaseHoldAtPath(t.allocator, holds, lock, 2, 1);
    try t.expectEqual(@as(u64, 1), rel.fence_seq);
    try t.expect(ck(t.allocator, holds, lock, 2, null));

    const r2 = try recordHoldAtPath(t.allocator, holds, lock, 2, .restricted);
    try t.expectEqual(@as(u64, 2), r2.fence_seq);

    // DSX-057: EACCES (0o000), oversized (>256 KiB), symlink, and malformed
    // holds files ALL fail closed to .jail and never truncate on write!
    if (linux.geteuid() != 0) {
        const no_acc = "/tmp/diosix-test-holds-000.txt";
        wipeStatePaths(&.{no_acc});
        defer wipeStatePaths(&.{no_acc});
        try common.writeFileWithMode(no_acc, "# next_seq=5\n2 jail 5\n", 0o000);
        try t.expectEqual(
            api.ContainmentMode.jail,
            resolveSelfModeWithState(t.allocator, no_acc, lock, .normal),
        );
        try t.expect(!ck(t.allocator, no_acc, lock, 3, .normal));
        try t.expectError(
            error.AccessDenied,
            recordHoldTransitionAtPath(t.allocator, no_acc, lock, 4, .jail),
        );
    }
    const big_p = "/tmp/diosix-test-holds-big.txt";
    wipeStatePaths(&.{big_p});
    defer wipeStatePaths(&.{big_p});
    const big = try t.allocator.alloc(u8, MAX_HOLDS_BYTES + 64);
    defer t.allocator.free(big);
    @memset(big, '#');
    try common.writeFileWithMode(big_p, big, 0o640);
    try t.expectEqual(
        api.ContainmentMode.jail,
        resolveSelfModeWithState(t.allocator, big_p, lock, .normal),
    );
    try t.expect(!ck(t.allocator, big_p, lock, 3, .normal));
    try t.expectError(
        error.FileTooLarge,
        recordHoldTransitionAtPath(t.allocator, big_p, lock, 4, .jail),
    );
    var st_big: linux.Statx = undefined;
    try t.expect(@as(isize, @bitCast(linux.statx(
        linux.AT.FDCWD,
        big_p,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .SIZE = true },
        &st_big,
    ))) == 0);
    try t.expectEqual(@as(u64, big.len), st_big.size);

    const mal_p = "/tmp/diosix-test-holds-mal.txt";
    wipeStatePaths(&.{mal_p});
    defer wipeStatePaths(&.{mal_p});
    try common.writeFileWithMode(mal_p, "corrupt line\n", 0o640);
    try t.expectEqual(
        api.ContainmentMode.jail,
        resolveSelfModeWithState(t.allocator, mal_p, lock, .normal),
    );

    const sym_p = "/tmp/diosix-test-holds-sym.txt";
    wipeStatePaths(&.{sym_p});
    defer wipeStatePaths(&.{sym_p});
    _ = linux.symlink(holds, sym_p);
    try t.expectEqual(
        api.ContainmentMode.jail,
        resolveSelfModeWithState(t.allocator, sym_p, lock, .normal),
    );

    purgeHoldAtPath(t.allocator, holds, lock, 2);
    try t.expect(
        try queryHoldStatusAtPath(t.allocator, holds, lock, 2) == null,
    );
}
