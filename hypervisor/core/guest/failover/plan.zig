// Pure Standby Root failover eligibility, capacity, depth, and CID-remap rules.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sbi = @import("interface").sbi;

pub const MAX_REPARENT_DEPTH: usize = 32;

pub const CidRemap = struct {
    old_cid: usize,
    new_cid: usize,
};

pub const PromotionPrecheck = struct {
    old_root_active: bool,
    old_root_has_parent: bool,
    standby_is_standby_root: bool,
    standby_valid: bool,
    standby_parent_is_old_root: bool,
    standby_jailed: bool,
};

/// Fail-closed Standby Root promotion eligibility check.
pub fn canPromoteStandby(e: PromotionPrecheck) bool {
    return e.old_root_active and
        !e.old_root_has_parent and
        e.standby_is_standby_root and
        e.standby_valid and
        e.standby_parent_is_old_root and
        !e.standby_jailed;
}

/// Overflow-free handle capacity pre-check performed before mutating lineage.
pub fn hasSlotCapacity(
    max_handles: usize,
    standby_used_handles: usize,
    transferable_children: usize,
) bool {
    const free_slots = max_handles -| standby_used_handles;
    return transferable_children <= free_slots;
}

/// Bounded subtree depth step enforcing `MAX_REPARENT_DEPTH` termination.
pub fn nextReparentDepth(depth: usize) ?usize {
    if (depth >= MAX_REPARENT_DEPTH) return null;
    return depth + 1;
}

/// Maps a surviving child's previous CID into `[0, static_handles)` if eligible
/// for static-slot preservation on the promoted Standby Root.
pub fn staticCidSlotIndex(prev_cid: usize, static_handles: usize) ?usize {
    if (prev_cid < sbi.CID_FIRST_CHILD) return null;
    const idx = prev_cid - sbi.CID_FIRST_CHILD;
    if (idx >= static_handles) return null;
    return idx;
}

/// Fixed-capacity OOM fallback buffer for CID remapping records during
/// Standby Root failover.
pub fn RemapFallback(comptime cap: usize) type {
    comptime {
        std.debug.assert(cap > 0);
    }
    return struct {
        const Self = @This();
        entries: [cap]CidRemap = undefined,
        len: usize = 0,

        pub fn push(self: *Self, old_cid: usize, new_cid: usize) bool {
            if (old_cid == new_cid or self.len >= cap) return false;
            self.entries[self.len] = .{
                .old_cid = old_cid,
                .new_cid = new_cid,
            };
            self.len += 1;
            return true;
        }

        pub fn slice(self: *const Self) []const CidRemap {
            return self.entries[0..self.len];
        }
    };
}

/// Resolves a reparented sibling's `net_upstream_cid` through dynamic and
/// stack-fallback CID remap tables, preserving `0` (direct/parent) unchanged.
pub fn resolveNetUpstreamCid(
    upstream_cid: usize,
    dyn_remaps: []const CidRemap,
    stack_remaps: []const CidRemap,
) ?usize {
    if (upstream_cid == 0) return null;
    for (dyn_remaps) |r| {
        if (upstream_cid == r.old_cid) return r.new_cid;
    }
    for (stack_remaps) |r| {
        if (upstream_cid == r.old_cid) return r.new_cid;
    }
    return null;
}

test "failover/plan: eligibility, capacity, depth, static CID, and remaps" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    const ok = PromotionPrecheck{
        .old_root_active = true,
        .old_root_has_parent = false,
        .standby_is_standby_root = true,
        .standby_valid = true,
        .standby_parent_is_old_root = true,
        .standby_jailed = false,
    };
    try t.expect(canPromoteStandby(ok));
    var bad = ok;
    bad.standby_jailed = true;
    try t.expect(!canPromoteStandby(bad));

    try t.expect(hasSlotCapacity(64, 10, 54));
    try t.expect(!hasSlotCapacity(64, 10, 55));
    try t.expect(!hasSlotCapacity(64, 100, 1));
    try t.expect(hasSlotCapacity(64, 100, 0));

    try t.expectEqual(@as(?usize, 1), nextReparentDepth(0));
    try t.expectEqual(
        @as(?usize, MAX_REPARENT_DEPTH),
        nextReparentDepth(MAX_REPARENT_DEPTH - 1),
    );
    try t.expectEqual(@as(?usize, null), nextReparentDepth(MAX_REPARENT_DEPTH));

    try t.expectEqual(@as(?usize, null), staticCidSlotIndex(0, 32));
    try t.expectEqual(@as(?usize, null), staticCidSlotIndex(1, 32));
    try t.expectEqual(@as(?usize, 0), staticCidSlotIndex(2, 32));
    try t.expectEqual(@as(?usize, 31), staticCidSlotIndex(33, 32));
    try t.expectEqual(@as(?usize, null), staticCidSlotIndex(34, 32));

    var fb = RemapFallback(2){};
    try t.expect(!fb.push(5, 5));
    try t.expect(fb.push(5, 10));
    try t.expect(fb.push(6, 11));
    try t.expect(!fb.push(7, 12));
    const dyn = [_]CidRemap{.{ .old_cid = 5, .new_cid = 99 }};
    try t.expectEqual(
        @as(?usize, null),
        resolveNetUpstreamCid(0, &dyn, fb.slice()),
    );
    try t.expectEqual(
        @as(?usize, 99),
        resolveNetUpstreamCid(5, &dyn, fb.slice()),
    );
    try t.expectEqual(
        @as(?usize, 11),
        resolveNetUpstreamCid(6, &dyn, fb.slice()),
    );
    try t.expectEqual(
        @as(?usize, null),
        resolveNetUpstreamCid(8, &dyn, fb.slice()),
    );
}
