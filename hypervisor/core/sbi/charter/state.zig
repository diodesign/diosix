// M-mode Constitutional Charter locked state and Steward quorum bookkeeping.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../../atomic.zig");
const hal = @import("../../hal.zig");
const guest = @import("../../guest.zig");
const interface = @import("interface").sbi;

pub const quorum = @import("quorum.zig");
pub const MAX_STEWARD_QUORUM_TOTAL = quorum.MAX_STEWARD_QUORUM_TOTAL;
pub const MAX_STEWARD_CID_EXCL = quorum.MAX_STEWARD_CID_EXCL;
pub const CharterState = quorum.QuorumState;
pub const SealError = quorum.SealError;

/// Lock-protected Charter state and sealing barrier store parameterized by
/// Steward table capacity so production uses all 62 stewards while CBMC
/// verifies multi-step locked state transitions on `CharterStateStore(4)`.
pub fn CharterStateStore(comptime max_stewards: usize) type {
    const Table = quorum.QuorumTable(max_stewards);
    return struct {
        const Self = @This();

        manager: atomic.LockPayload(Table) = atomic.LockPayload(Table).init(
            "M-mode Constitutional Charter state",
            .{},
        ),
        sealing_in_progress: std.atomic.Value(u32) =
            std.atomic.Value(u32).init(0),

        pub fn beginSealBarrier(self: *Self) void {
            _ = self.sealing_in_progress.fetchAdd(1, .seq_cst);
        }

        pub fn endSealBarrier(self: *Self) void {
            _ = self.sealing_in_progress.fetchSub(1, .seq_cst);
        }

        pub fn isSealingInProgress(self: *const Self) bool {
            return self.sealing_in_progress.load(.seq_cst) > 0;
        }

        pub fn resetForTest(self: *Self) void {
            if (!builtin.is_test and hal.backend != .proof) {
                @compileError(
                    "resetCharterForTest is restricted to tests and proofs",
                );
            }
            const guard = self.manager.acquire();
            defer guard.release();
            guard.get().* = .{};
            self.sealing_in_progress.store(0, .seq_cst);
        }

        pub fn isCharterSealed(self: *Self) bool {
            const guard = self.manager.acquire();
            defer guard.release();
            return guard.get().sealed;
        }

        pub fn isStewardCharterSealed(self: *Self) bool {
            const guard = self.manager.acquire();
            defer guard.release();
            return guard.get().steward_sealed;
        }

        pub fn syncCharterHashFromMission(
            self: *Self,
            hash: [interface.CHARTER_HASH_LEN]u8,
            has_stewards: bool,
            mission_already_sealed: bool,
            caller_is_steward: bool,
            quorum_required: u8,
            quorum_total: u8,
            standby_replicas: u8,
        ) SealError!void {
            const guard = self.manager.acquire();
            defer guard.release();
            return guard.get().syncFromMission(
                hash,
                has_stewards,
                mission_already_sealed,
                caller_is_steward,
                quorum_required,
                quorum_total,
                standby_replicas,
            );
        }

        pub fn incrementFailoverEpoch(self: *Self) usize {
            const guard = self.manager.acquire();
            defer guard.release();
            return guard.get().incrementFailoverEpoch();
        }

        pub fn clearStewardVote(self: *Self, cid: usize) void {
            if (Table.validateStewardCid(cid) == null) return;
            const guard = self.manager.acquire();
            defer guard.release();
            guard.get().clearStewardVote(cid);
        }

        pub fn hasQuorumOp(
            self: *Self,
            target_cid: usize,
            expected_op: interface.CharterRatifyOp,
        ) bool {
            const guard = self.manager.acquire();
            defer guard.release();
            return guard.get().hasQuorumOp(target_cid, expected_op);
        }

        pub fn checkAndConsumeQuorumOp(
            self: *Self,
            target_cid: usize,
            expected_op: interface.CharterRatifyOp,
        ) bool {
            return self.checkAndConsumeQuorumOpAux(target_cid, expected_op, 0);
        }

        pub fn checkAndConsumeQuorumOpAux(
            self: *Self,
            target_cid: usize,
            expected_op: interface.CharterRatifyOp,
            expected_aux: u16,
        ) bool {
            const guard = self.manager.acquire();
            defer guard.release();
            return guard.get().consumeQuorumOp(
                target_cid,
                expected_op,
                expected_aux,
            );
        }

        pub fn snapshotArgs(self: *Self) interface.CharterArgs {
            const guard = self.manager.acquire();
            defer guard.release();
            return guard.get().snapshotArgs();
        }

        pub fn sealOrAmend(
            self: *Self,
            is_root: bool,
            is_steward: bool,
            in_args: interface.CharterArgs,
        ) SealError!void {
            const guard = self.manager.acquire();
            defer guard.release();
            return guard.get().sealOrAmend(is_root, is_steward, in_args);
        }

        pub fn recordVote(
            self: *Self,
            steward_cid: usize,
            arg: interface.PackedRatifyArg,
        ) usize {
            const guard = self.manager.acquire();
            defer guard.release();
            return guard.get().recordVote(steward_cid, arg);
        }
    };
}

var global_store: CharterStateStore(MAX_STEWARD_QUORUM_TOTAL) = .{};

pub fn beginSealBarrier() void {
    global_store.beginSealBarrier();
}

pub fn endSealBarrier() void {
    global_store.endSealBarrier();
}

pub fn isSealingInProgress() bool {
    return global_store.isSealingInProgress();
}

pub fn resetCharterForTest() void {
    global_store.resetForTest();
}

pub fn isCharterSealed() bool {
    return global_store.isCharterSealed();
}

pub fn isStewardCharterSealed() bool {
    return global_store.isStewardCharterSealed();
}

/// Checks whether `root` has at least one `.valid` direct Steward child while
/// enforcing `tree_lock` acquire/release balance across all return paths.
pub fn rootHasStewardChildWith(comptime Ops: type, root: Ops.GuestPtr) bool {
    const lock_s = Ops.lockTree(root);
    defer Ops.unlockTree(root, lock_s);
    var it = Ops.firstChild(root);
    while (it) |node| : (it = Ops.nextChild(node)) {
        const ch = Ops.nodeGuest(node);
        if (Ops.isValid(ch) and Ops.isSteward(ch)) return true;
    }
    return false;
}

const NativeChildOps = struct {
    pub const GuestPtr = *guest.Guest;
    pub const NodePtr =
        @typeInfo(@FieldType(@FieldType(guest.Guest, "children"), "start"))
            .optional.child;

    pub fn lockTree(root: GuestPtr) usize {
        return root.tree_lock.lock();
    }
    pub fn unlockTree(root: GuestPtr, s: usize) void {
        root.tree_lock.unlock(s);
    }
    pub fn firstChild(root: GuestPtr) ?NodePtr {
        return root.children.start;
    }
    pub fn nextChild(node: NodePtr) ?NodePtr {
        return node.next;
    }
    pub fn nodeGuest(node: NodePtr) GuestPtr {
        return node.contents;
    }
    pub fn isValid(g: GuestPtr) bool {
        return g.loadState() == .valid;
    }
    pub fn isSteward(g: GuestPtr) bool {
        return g.loadSteward();
    }
};

pub fn rootHasStewardChild(root: *guest.Guest) bool {
    return rootHasStewardChildWith(NativeChildOps, root);
}

pub fn syncCharterHashFromMission(
    hash: [interface.CHARTER_HASH_LEN]u8,
    has_stewards: bool,
    mission_already_sealed: bool,
    caller_is_steward: bool,
    quorum_required: u8,
    quorum_total: u8,
    standby_replicas: u8,
) SealError!void {
    return global_store.syncCharterHashFromMission(
        hash,
        has_stewards,
        mission_already_sealed,
        caller_is_steward,
        quorum_required,
        quorum_total,
        standby_replicas,
    );
}

pub fn incrementFailoverEpoch() usize {
    return global_store.incrementFailoverEpoch();
}

pub fn clearStewardVote(cid: usize) void {
    global_store.clearStewardVote(cid);
}

/// Non-consuming check whether Steward quorum currently holds for
/// `(target_cid, expected_op)`. Used before expensive ML-DSA-87 verification.
pub fn hasQuorumOp(
    target_cid: usize,
    expected_op: interface.CharterRatifyOp,
) bool {
    return global_store.hasQuorumOp(target_cid, expected_op);
}

/// Checks and atomically consumes a Steward quorum for a specific
/// `CharterRatifyOp` bound to `target_cid`. Unsealed charters pass.
pub fn checkAndConsumeQuorumOp(
    target_cid: usize,
    expected_op: interface.CharterRatifyOp,
) bool {
    return global_store.checkAndConsumeQuorumOp(target_cid, expected_op);
}

/// Checks and consumes Steward quorum bound to both `(target_cid, op)` and
/// auxiliary target identifier (e.g., Standby Root CID for `.root_failover`).
pub fn checkAndConsumeQuorumOpAux(
    target_cid: usize,
    expected_op: interface.CharterRatifyOp,
    expected_aux: u16,
) bool {
    return global_store.checkAndConsumeQuorumOpAux(
        target_cid,
        expected_op,
        expected_aux,
    );
}

pub fn snapshotArgs() interface.CharterArgs {
    return global_store.snapshotArgs();
}

/// Seals the Charter before seal (Root only) or amends a sealed Charter
/// (Steward only with an `.amend_charter` quorum for `CID_SELF`).
pub fn sealOrAmend(
    is_root: bool,
    is_steward: bool,
    in_args: interface.CharterArgs,
) SealError!void {
    return global_store.sealOrAmend(is_root, is_steward, in_args);
}

pub fn recordVote(
    steward_cid: usize,
    arg: interface.PackedRatifyArg,
) usize {
    return global_store.recordVote(steward_cid, arg);
}

test "charter/state declarations" {
    _ = quorum;
    std.testing.refAllDecls(@This());
}
