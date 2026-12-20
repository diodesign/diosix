// Fleet Monotonic Epoch Fencing & Per-Host Stake Clamping (PRIMUS).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const charter = @import("../charter.zig");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");

pub const DEFAULT_MAX_HOST_STAKE_PAGES: u64 = 1_048_576;
const MAX_EPOCHS_BYTES: usize = 512 * 1024;
const MAX_EPOCH_ENTRIES: usize = 1024;
const SHA384_HEX_LEN: usize = 96;

pub const ClampedStake = struct {
    eligible: u64,
    approved: u64,
    rejected: u64,
};

const EpochEntry = struct {
    key_hex: [SHA384_HEX_LEN]u8,
    max_epoch: u64,
};

/// Computes the SHA-384 fencing table key over canonical lowercased ASCII
/// bytes so mixed-case variants of the same key always map to one slot.
pub fn epochKeyHex(
    node_pubkey: []const u8,
    out_hex: *[SHA384_HEX_LEN]u8,
) []const u8 {
    var h = std.crypto.hash.sha2.Sha384.init(.{});
    var chunk: [128]u8 = undefined;
    var off: usize = 0;
    while (off < node_pubkey.len) {
        const n: usize = @min(chunk.len, node_pubkey.len - off);
        for (0..n) |i| {
            chunk[i] = std.ascii.toLower(node_pubkey[off + i]);
        }
        h.update(chunk[0..n]);
        off += n;
    }
    var digest: [48]u8 = undefined;
    h.final(&digest);
    return common.bytesToHex(&digest, out_hex);
}

pub fn clampPeerStake(
    eligible: u64,
    approved: u64,
    rejected: u64,
    max_cap: u64,
) ClampedStake {
    const cap = if (max_cap > 0) max_cap else DEFAULT_MAX_HOST_STAKE_PAGES;
    const eff_elig = @min(eligible, cap);
    const eff_app = @min(approved, eff_elig);
    const eff_rej = @min(rejected, eff_elig -| eff_app);
    return .{
        .eligible = eff_elig,
        .approved = eff_app,
        .rejected = eff_rej,
    };
}

pub fn loadActiveMaxHostStakePages() u64 {
    const raw = common.readBinaryFile(
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return DEFAULT_MAX_HOST_STAKE_PAGES;
    defer common.unmapBinaryFile(raw);
    const parsed = charter.parseCharterToml(raw) catch
        return DEFAULT_MAX_HOST_STAKE_PAGES;
    return parsed.max_host_stake_pages;
}

fn appendOrUpdateParsedEpoch(
    allocator: std.mem.Allocator,
    entries: *std.ArrayList(EpochEntry),
    key_slice: []const u8,
    ep: u64,
) !void {
    if (key_slice.len != SHA384_HEX_LEN) return;
    var key: [SHA384_HEX_LEN]u8 = undefined;
    for (key_slice, 0..) |c, idx| {
        if (!std.ascii.isHex(c)) return;
        key[idx] = std.ascii.toLower(c);
    }
    for (entries.items) |*e| {
        if (std.mem.eql(u8, &e.key_hex, &key)) {
            if (ep > e.max_epoch) e.max_epoch = ep;
            return;
        }
    }
    if (entries.items.len >= MAX_EPOCH_ENTRIES) return error.EpochTableFull;
    try entries.append(allocator, .{ .key_hex = key, .max_epoch = ep });
}

pub fn checkAndUpdatePeerEpochAtPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    node_pubkey: []const u8,
    epoch: u64,
) !bool {
    if (node_pubkey.len == 0) return false;
    var want_key: [SHA384_HEX_LEN]u8 = undefined;
    _ = epochKeyHex(node_pubkey, &want_key);

    const lock_path = if (std.mem.eql(u8, path, sysconfig.SWARM_EPOCHS_PATH))
        try allocator.dupe(u8, sysconfig.SWARM_LOCK_PATH)
    else
        try std.fmt.allocPrint(allocator, "{s}.lock", .{path});
    defer allocator.free(lock_path);
    common.ensureParentDir(lock_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    var entries: std.ArrayList(EpochEntry) = .empty;
    defer entries.deinit(allocator);

    const raw_opt = common.readBinaryFile(path, MAX_EPOCHS_BYTES) catch |err|
        switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
    defer if (raw_opt) |raw| common.unmapBinaryFile(raw);

    if (raw_opt) |raw| {
        var lines = std.mem.splitScalar(u8, raw, '\n');
        while (lines.next()) |line_raw| {
            const line = common.trimWhitespace(line_raw);
            if (line.len == 0 or line[0] == '#') continue;
            var it = std.mem.tokenizeAny(u8, line, " \t");
            const pk = it.next() orelse continue;
            const ep_s = it.next() orelse continue;
            const ep = std.fmt.parseInt(u64, ep_s, 10) catch continue;
            try appendOrUpdateParsedEpoch(allocator, &entries, pk, ep);
        }
    }

    var found_idx: ?usize = null;
    for (entries.items, 0..) |e, idx| {
        if (std.mem.eql(u8, &e.key_hex, &want_key)) {
            found_idx = idx;
            break;
        }
    }

    if (found_idx) |idx| {
        if (epoch < entries.items[idx].max_epoch) return false;
        if (epoch == entries.items[idx].max_epoch) return true;
        entries.items[idx].max_epoch = epoch;
    } else {
        if (entries.items.len >= MAX_EPOCH_ENTRIES) {
            return error.EpochTableFull;
        }
        try entries.append(allocator, .{
            .key_hex = want_key,
            .max_epoch = epoch,
        });
    }

    common.ensureParentDir(path);
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    for (entries.items) |e| {
        const row = try std.fmt.allocPrint(
            allocator,
            "{s} {d}\n",
            .{ &e.key_hex, e.max_epoch },
        );
        defer allocator.free(row);
        try buf.appendSlice(allocator, row);
    }
    try common.writePrivateFile(path, buf.items);
    return true;
}

pub fn checkAndUpdatePeerEpoch(
    allocator: std.mem.Allocator,
    node_pubkey: []const u8,
    epoch: u64,
) !bool {
    return checkAndUpdatePeerEpochAtPath(
        allocator,
        sysconfig.SWARM_EPOCHS_PATH,
        node_pubkey,
        epoch,
    );
}

test "swarm/fencing: monotonic epoch checks and stake cap clamping" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const ep_path = "/tmp/diosix-test-swarm-epochs.txt";
    const lock_p = "/tmp/diosix-test-swarm-epochs.txt.lock";
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    var lzbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(ep_path, &zbuf).?;
    const lzp = common.toPathZ(lock_p, &lzbuf).?;
    _ = std.os.linux.unlink(pz.ptr);
    defer _ = std.os.linux.unlink(pz.ptr);
    defer _ = std.os.linux.unlink(lzp.ptr);

    const check = checkAndUpdatePeerEpochAtPath;
    try t.expect(try check(t.allocator, ep_path, "pkA", 3));
    try t.expect(!(try check(t.allocator, ep_path, "pkA", 2)));
    try t.expect(try check(t.allocator, ep_path, "pkA", 3));
    try t.expect(try check(t.allocator, ep_path, "pkA", 4));

    const cl = clampPeerStake(9_000_000, 8_000_000, 500_000, 256);
    try t.expectEqual(@as(u64, 256), cl.eligible);
    try t.expectEqual(@as(u64, 256), cl.approved);
    try t.expectEqual(@as(u64, 0), cl.rejected);

    const cl2 = clampPeerStake(200, 120, 150, 256);
    try t.expectEqual(@as(u64, 200), cl2.eligible);
    try t.expectEqual(@as(u64, 120), cl2.approved);
    try t.expectEqual(@as(u64, 80), cl2.rejected);

    const saved = try common.readBinaryFile(ep_path, MAX_EPOCHS_BYTES);
    defer common.unmapBinaryFile(saved);
    try t.expect(std.mem.indexOf(u8, saved, "pkA") == null);
    var kh: [SHA384_HEX_LEN]u8 = undefined;
    try t.expect(std.mem.indexOf(u8, saved, epochKeyHex("pkA", &kh)) != null);

    // DSX-012: mixed-case node_pubkey hashes identically to lowercase and
    // cannot bypass monotonic failover_epoch fencing.
    var kh_lo: [SHA384_HEX_LEN]u8 = undefined;
    var kh_hi: [SHA384_HEX_LEN]u8 = undefined;
    _ = epochKeyHex("deadbeef0123", &kh_lo);
    _ = epochKeyHex("DeAdBeEf0123", &kh_hi);
    try t.expectEqualStrings(&kh_lo, &kh_hi);
    try t.expect(try check(t.allocator, ep_path, "deadbeef0123", 5));
    try t.expect(!(try check(t.allocator, ep_path, "DeAdBeEf0123", 4)));
}
