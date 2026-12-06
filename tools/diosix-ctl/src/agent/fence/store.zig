// File-Locked Containment Hold Ledger, Quarantine Fencing & State Wipe.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const common = @import("../../common.zig");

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

fn parseHoldsFile(allocator: std.mem.Allocator, raw: []const u8) ParsedHolds {
    var out = ParsedHolds{ .records = .empty };
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = common.trimWhitespace(line_raw);
        if (line.len == 0) continue;
        if (std.mem.startsWith(u8, line, "# next_seq=")) {
            const v = std.fmt.parseInt(u64, line["# next_seq=".len..], 10) catch
                0;
            if (v > out.next_seq) out.next_seq = v;
            continue;
        }
        if (line[0] == '#') continue;

        var it = std.mem.tokenizeAny(u8, line, " \t");
        const cid_s = it.next() orelse continue;
        const mode_s = it.next() orelse continue;
        const seq_s = it.next() orelse continue;
        const cid = std.fmt.parseInt(u64, cid_s, 10) catch continue;
        const mode = parseModeStr(mode_s) orelse continue;
        const seq = std.fmt.parseInt(u64, seq_s, 10) catch continue;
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
            out.records.append(allocator, .{
                .cid = cid,
                .mode = mode,
                .fence_seq = seq,
            }) catch {};
        }
    }
    return out;
}

fn readHoldsUnlocked(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
) ParsedHolds {
    const raw = common.readBinaryFile(holds_path, MAX_HOLDS_BYTES) catch
        return .{ .records = .empty };
    defer common.unmapBinaryFile(raw);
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
    const hdr = try std.fmt.allocPrint(
        allocator,
        "# next_seq={d}\n",
        .{parsed.next_seq},
    );
    defer allocator.free(hdr);
    try buf.appendSlice(allocator, hdr);
    for (parsed.records.items) |r| {
        const row = try std.fmt.allocPrint(
            allocator,
            "{d} {s} {d}\n",
            .{ r.cid, modeName(r.mode), r.fence_seq },
        );
        defer allocator.free(row);
        try buf.appendSlice(allocator, row);
    }
    try common.writePrivateFile(holds_path, buf.items);
}

pub fn queryHoldAtPath(
    allocator: std.mem.Allocator,
    holds_path: []const u8,
    lock_path: []const u8,
    cid: u64,
) ?HoldRecord {
    var lk = common.FileLock.acquireExclusive(lock_path) catch null;
    defer if (lk) |*l| l.release();
    var parsed = readHoldsUnlocked(allocator, holds_path);
    defer parsed.deinit(allocator);
    for (parsed.records.items) |r| {
        if (r.cid == cid) return r;
    }
    return null;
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
    var parsed = readHoldsUnlocked(allocator, holds_path);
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
    var parsed = readHoldsUnlocked(allocator, holds_path);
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
    var parsed = readHoldsUnlocked(allocator, holds_path);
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
        if (queryHoldAtPath(allocator, holds_path, lock_path, caller_cid)) |h| {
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
    if (queryHoldAtPath(
        allocator,
        holds_path,
        lock_path,
        common.CID_SELF,
    )) |h| {
        eff = @max(eff, @backingInt(h.mode));
    }
    return std.enums.fromInt(api.ContainmentMode, eff) orelse .jail;
}

test "agent/fence/store: monotonic fence_seq, ack enforcement & state wipe" {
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

    try common.writeFile(s1, "stale-vote\n");
    wipeStatePaths(&.{s1});
    try t.expectError(error.FileNotFound, common.readBinaryFile(s1, 1024));

    try t.expectEqual(
        api.ContainmentMode.jail,
        resolveSelfModeWithState(t.allocator, holds, lock, .jail),
    );
    try t.expectEqual(
        api.ContainmentMode.restricted,
        resolveSelfModeWithState(t.allocator, holds, lock, .restricted),
    );
    try t.expectEqual(
        api.ContainmentMode.normal,
        resolveSelfModeWithState(t.allocator, holds, lock, .normal),
    );
    purgeHoldAtPath(t.allocator, holds, lock, 2);
    try t.expect(queryHoldAtPath(t.allocator, holds, lock, 2) == null);
}
