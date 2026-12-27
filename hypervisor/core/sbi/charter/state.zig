// M-mode Constitutional Charter locked state and Steward quorum bookkeeping.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../../atomic.zig");
const guest = @import("../../guest.zig");
const interface = @import("interface").sbi;

pub const quorum = @import("quorum.zig");
pub const MAX_STEWARD_QUORUM_TOTAL = quorum.MAX_STEWARD_QUORUM_TOTAL;
pub const MAX_STEWARD_CID_EXCL = quorum.MAX_STEWARD_CID_EXCL;
pub const CharterState = quorum.QuorumState;
pub const SealError = quorum.SealError;

var charter_manager = atomic.LockPayload(CharterState).init(
    "M-mode Constitutional Charter state",
    .{},
);
var sealing_in_progress = std.atomic.Value(u32).init(0);

pub fn beginSealBarrier() void {
    _ = sealing_in_progress.fetchAdd(1, .seq_cst);
}

pub fn endSealBarrier() void {
    _ = sealing_in_progress.fetchSub(1, .seq_cst);
}

pub fn isSealingInProgress() bool {
    return sealing_in_progress.load(.seq_cst) > 0;
}

pub fn resetCharterForTest() void {
    if (!builtin.is_test) {
        @compileError("resetCharterForTest is restricted to unit tests");
    }
    const guard = charter_manager.acquire();
    defer guard.release();
    guard.get().* = .{};
    sealing_in_progress.store(0, .seq_cst);
}

pub fn isCharterSealed() bool {
    const guard = charter_manager.acquire();
    defer guard.release();
    return guard.get().sealed;
}

pub fn isStewardCharterSealed() bool {
    const guard = charter_manager.acquire();
    defer guard.release();
    return guard.get().steward_sealed;
}

pub fn rootHasStewardChild(root: *guest.Guest) bool {
    const lock_s = root.tree_lock.lock();
    defer root.tree_lock.unlock(lock_s);
    var it = root.children.start;
    while (it) |node| : (it = node.next) {
        const ch = node.contents;
        if (ch.loadState() == .valid and ch.loadSteward()) return true;
    }
    return false;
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
    const guard = charter_manager.acquire();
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

pub fn incrementFailoverEpoch() usize {
    const guard = charter_manager.acquire();
    defer guard.release();
    return guard.get().incrementFailoverEpoch();
}

pub fn clearStewardVote(cid: usize) void {
    if (CharterState.validateStewardCid(cid) == null) return;
    const guard = charter_manager.acquire();
    defer guard.release();
    guard.get().clearStewardVote(cid);
}

/// Non-consuming check whether Steward quorum currently holds for
/// `(target_cid, expected_op)`. Used before expensive ML-DSA-87 verification.
pub fn hasQuorumOp(
    target_cid: usize,
    expected_op: interface.CharterRatifyOp,
) bool {
    const guard = charter_manager.acquire();
    defer guard.release();
    return guard.get().hasQuorumOp(target_cid, expected_op);
}

/// Checks and atomically consumes a Steward quorum for a specific
/// `CharterRatifyOp` bound to `target_cid`. Unsealed charters pass.
pub fn checkAndConsumeQuorumOp(
    target_cid: usize,
    expected_op: interface.CharterRatifyOp,
) bool {
    return checkAndConsumeQuorumOpAux(target_cid, expected_op, 0);
}

/// Checks and consumes Steward quorum bound to both `(target_cid, op)` and
/// auxiliary target identifier (e.g., Standby Root CID for `.root_failover`).
pub fn checkAndConsumeQuorumOpAux(
    target_cid: usize,
    expected_op: interface.CharterRatifyOp,
    expected_aux: u16,
) bool {
    const guard = charter_manager.acquire();
    defer guard.release();
    return guard.get().consumeQuorumOp(target_cid, expected_op, expected_aux);
}

pub fn snapshotArgs() interface.CharterArgs {
    const guard = charter_manager.acquire();
    defer guard.release();
    return guard.get().snapshotArgs();
}

/// Seals the Charter before seal (Root only) or amends a sealed Charter
/// (Steward only with an `.amend_charter` quorum for `CID_SELF`).
pub fn sealOrAmend(
    is_root: bool,
    is_steward: bool,
    in_args: interface.CharterArgs,
) SealError!void {
    const guard = charter_manager.acquire();
    defer guard.release();
    return guard.get().sealOrAmend(is_root, is_steward, in_args);
}

pub fn recordVote(
    steward_cid: usize,
    arg: interface.PackedRatifyArg,
) usize {
    const guard = charter_manager.acquire();
    defer guard.release();
    return guard.get().recordVote(steward_cid, arg);
}

test "charter/state declarations" {
    _ = quorum;
    std.testing.refAllDecls(@This());
}
