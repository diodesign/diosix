// Production GAP-001 Dekker-style foreign-map revocation gate primitives.
//
// Each method performs a single atomic operation so production spin loops in
// `child_mem.zig` and the bounded interleaving proof in `proofs/models/` step
// the exact same state machine without model drift.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

/// Non-owning view over a parent Guest's revocation and in-flight counters.
pub const GateRef = struct {
    revoke_in_progress: *std.atomic.Value(u32),
    in_flight: *std.atomic.Value(u32),

    /// Mapper check before announcing: true while a revoker owns the barrier.
    pub inline fn revokePending(self: GateRef) bool {
        return self.revoke_in_progress.load(.acquire) != 0;
    }

    /// Mapper Dekker step 1: publish in-flight presence with seq_cst fence.
    pub inline fn announce(self: GateRef) void {
        _ = self.in_flight.fetchAdd(1, .seq_cst);
    }

    /// Mapper Dekker step 2: confirm no revoker claimed the barrier yet.
    pub inline fn confirmNoRevoke(self: GateRef) bool {
        return self.revoke_in_progress.load(.seq_cst) == 0;
    }

    /// Mapper exit (or Dekker retry rollback): drop in-flight count.
    pub inline fn retract(self: GateRef) void {
        _ = self.in_flight.fetchSub(1, .acq_rel);
    }

    /// Revoker Dekker step 1: exclusively claim the revocation barrier.
    pub inline fn tryClaimRevoke(self: GateRef) bool {
        return self.revoke_in_progress.cmpxchgStrong(
            0,
            1,
            .seq_cst,
            .acquire,
        ) == null;
    }

    /// Revoker Dekker step 2: true once all announced mappers have exited.
    pub inline fn isDrained(self: GateRef) bool {
        return self.in_flight.load(.seq_cst) == 0;
    }

    /// Revoker exit: release the revocation barrier.
    pub inline fn releaseRevoke(self: GateRef) void {
        _ = self.revoke_in_progress.fetchSub(1, .acq_rel);
    }

    pub inline fn inFlightCount(self: GateRef) u32 {
        return self.in_flight.load(.acquire);
    }
};

/// Standalone owning gate storage used by unit tests and formal proofs.
pub const Gate = struct {
    revoke_in_progress: std.atomic.Value(u32) = .init(0),
    in_flight: std.atomic.Value(u32) = .init(0),

    pub inline fn ref(self: *Gate) GateRef {
        return .{
            .revoke_in_progress = &self.revoke_in_progress,
            .in_flight = &self.in_flight,
        };
    }
};

/// Pure child foreign-map blocking predicate (`INV-MEM-002`): blocks any
/// foreign mapping once a child is confidential-locked, entering confidential
/// launch (`confidential_locking`), or a Steward/Standby Root during sealing.
pub fn isBlocked(
    confidential_locked: bool,
    confidential_locking: bool,
    is_protected_role: bool,
    sealing_in_progress: bool,
) bool {
    return confidential_locked or
        confidential_locking or
        (is_protected_role and sealing_in_progress);
}

test "child_mem/gate: single-atomic-op handshake and blocking predicate" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    var g: Gate = .{};
    const r = g.ref();
    try t.expect(!r.revokePending());
    r.announce();
    try t.expect(r.confirmNoRevoke());
    try t.expectEqual(@as(u32, 1), r.inFlightCount());
    try t.expect(r.tryClaimRevoke());
    try t.expect(!r.tryClaimRevoke());
    try t.expect(!r.isDrained());
    r.retract();
    try t.expect(r.isDrained());
    r.releaseRevoke();
    try t.expect(!r.revokePending());

    try t.expect(!isBlocked(false, false, false, false));
    try t.expect(!isBlocked(false, false, false, true));
    try t.expect(isBlocked(true, false, false, false));
    try t.expect(isBlocked(false, true, false, false));
    try t.expect(isBlocked(false, false, true, true));
}
