// M-mode Constitutional Charter locked state and Steward quorum bookkeeping.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../../atomic.zig");
const guest = @import("../../guest.zig");
const interface = @import("interface").sbi;

pub const MAX_STEWARD_QUORUM_TOTAL: u16 = 62;
pub const MAX_STEWARD_CID_EXCL: usize =
    guest.CID_FIRST_CHILD + MAX_STEWARD_QUORUM_TOTAL;

pub const CharterState = struct {
    sealed: bool = false,
    steward_sealed: bool = false,
    charter_hash: [interface.CHARTER_HASH_LEN]u8 = @splat(0),
    quorum_required: u16 = 2,
    quorum_total: u16 = 3,
    standby_replicas: u16 = 1,
    ratified_mask: u64 = 0,
    vote_target_cids: [MAX_STEWARD_CID_EXCL]u64 = @splat(0),
    vote_ops: [MAX_STEWARD_CID_EXCL]u8 = @splat(0),
    vote_aux_cids: [MAX_STEWARD_CID_EXCL]u16 = @splat(0),
    approved_target_cid: u64 = 0,
    approved_op: u8 = 0,
    failover_epoch: u64 = 0,
};

var charter_manager = atomic.LockPayload(CharterState).init(
    "M-mode Constitutional Charter state",
    .{},
);
var sealing_in_progress = std.atomic.Value(u32).init(0);

pub fn beginSealBarrier() void {
    _ = sealing_in_progress.fetchAdd(1, .acq_rel);
}

pub fn endSealBarrier() void {
    _ = sealing_in_progress.fetchSub(1, .acq_rel);
}

pub fn isSealingInProgress() bool {
    return sealing_in_progress.load(.acquire) > 0;
}

pub const SealError = error{
    NotRootBeforeSeal,
    RootDeniedAfterSeal,
    NeedQuorum,
};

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
    const st = guard.get();
    if (st.sealed and !mission_already_sealed) {
        if (!caller_is_steward) return error.RootDeniedAfterSeal;
        if (!consumeQuorumOpLocked(st, guest.CID_SELF, .amend_charter, 0)) {
            return error.NeedQuorum;
        }
    }
    st.sealed = true;
    st.steward_sealed = st.steward_sealed or has_stewards;
    st.charter_hash = hash;
    if (quorum_required != 0 and quorum_total != 0) {
        st.quorum_required = quorum_required;
        st.quorum_total = quorum_total;
        st.standby_replicas = standby_replicas;
    } else if (standby_replicas != 0) {
        st.standby_replicas = standby_replicas;
    }
}

pub fn incrementFailoverEpoch() usize {
    const guard = charter_manager.acquire();
    defer guard.release();
    const st = guard.get();
    st.failover_epoch += 1;
    return @intCast(st.failover_epoch);
}

pub fn clearStewardVote(cid: usize) void {
    if (cid < guest.CID_FIRST_CHILD or cid >= MAX_STEWARD_CID_EXCL) return;
    const guard = charter_manager.acquire();
    defer guard.release();
    const st = guard.get();
    st.ratified_mask &= ~(@as(u64, 1) << @intCast(cid));
    st.vote_target_cids[cid] = 0;
    st.vote_ops[cid] = 0;
    st.vote_aux_cids[cid] = 0;
}

fn clearAllVotesLocked(st: *CharterState) void {
    st.ratified_mask = 0;
    st.vote_target_cids = @splat(0);
    st.vote_ops = @splat(0);
    st.vote_aux_cids = @splat(0);
    st.approved_target_cid = 0;
    st.approved_op = 0;
}

fn countVotesForOpLocked(
    st: *const CharterState,
    target_cid: u64,
    expected_op: interface.CharterRatifyOp,
    expected_aux: u16,
) usize {
    const allow_default = (expected_op == .reset_steward or
        expected_op == .root_failover);
    const match_aux = (expected_op == .root_failover);
    const default_raw = @backingInt(interface.CharterRatifyOp.steward_default);
    const expected_raw = @backingInt(expected_op);

    var count: usize = 0;
    for (guest.CID_FIRST_CHILD..MAX_STEWARD_CID_EXCL) |cid| {
        const bit = @as(u64, 1) << @intCast(cid);
        const aux_ok = !match_aux or st.vote_aux_cids[cid] == expected_aux;
        if ((st.ratified_mask & bit) != 0 and
            st.vote_target_cids[cid] == target_cid and
            aux_ok and
            (st.vote_ops[cid] == expected_raw or
                (allow_default and st.vote_ops[cid] == default_raw)))
        {
            count += 1;
        }
    }
    return count;
}

fn consumeQuorumOpLocked(
    st: *CharterState,
    target_cid: usize,
    expected_op: interface.CharterRatifyOp,
    expected_aux: u16,
) bool {
    if (!st.sealed) return true;
    const votes = countVotesForOpLocked(
        st,
        @intCast(target_cid),
        expected_op,
        expected_aux,
    );
    if (votes >= st.quorum_required) {
        clearAllVotesLocked(st);
        return true;
    }
    return false;
}

/// Non-consuming check whether Steward quorum currently holds for
/// `(target_cid, expected_op)`. Used before expensive ML-DSA-87 verification.
pub fn hasQuorumOp(
    target_cid: usize,
    expected_op: interface.CharterRatifyOp,
) bool {
    const guard = charter_manager.acquire();
    defer guard.release();
    const st = guard.get();
    if (!st.sealed) return true;
    const votes = countVotesForOpLocked(
        st,
        @intCast(target_cid),
        expected_op,
        0,
    );
    return votes >= st.quorum_required;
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
    return consumeQuorumOpLocked(
        guard.get(),
        target_cid,
        expected_op,
        expected_aux,
    );
}

pub fn snapshotArgs() interface.CharterArgs {
    const guard = charter_manager.acquire();
    defer guard.release();
    const st = guard.get();
    return .{
        .charter_hash = st.charter_hash,
        .quorum_required = st.quorum_required,
        .quorum_total = st.quorum_total,
        .standby_replicas = st.standby_replicas,
        .is_sealed = if (st.sealed) 1 else 0,
        .ratified_mask = st.ratified_mask,
        .approved_target_cid = st.approved_target_cid,
        .failover_epoch = st.failover_epoch,
    };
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
    const st = guard.get();
    if (!st.sealed) {
        if (!is_root) return error.NotRootBeforeSeal;
    } else {
        if (!is_steward) return error.RootDeniedAfterSeal;
        if (!consumeQuorumOpLocked(st, guest.CID_SELF, .amend_charter, 0)) {
            return error.NeedQuorum;
        }
    }
    st.sealed = true;
    st.steward_sealed = true;
    st.charter_hash = in_args.charter_hash;
    st.quorum_required = in_args.quorum_required;
    st.quorum_total = in_args.quorum_total;
    st.standby_replicas = in_args.standby_replicas;
    clearAllVotesLocked(st);
}

pub fn recordVote(
    steward_cid: usize,
    arg: interface.PackedRatifyArg,
) usize {
    const guard = charter_manager.acquire();
    defer guard.release();
    const st = guard.get();
    st.vote_target_cids[steward_cid] = arg.target_cid;
    st.vote_ops[steward_cid] = @backingInt(arg.op);
    st.vote_aux_cids[steward_cid] = arg.aux_cid;
    st.ratified_mask |= (@as(u64, 1) << @intCast(steward_cid));

    const tally_op: interface.CharterRatifyOp = switch (arg.op) {
        .steward_default => if (arg.target_cid == guest.CID_SELF)
            .root_failover
        else if (arg.target_cid >= guest.CID_FIRST_CHILD)
            .reset_steward
        else
            .steward_default,
        else => arg.op,
    };
    const votes = countVotesForOpLocked(
        st,
        arg.target_cid,
        tally_op,
        arg.aux_cid,
    );
    if (votes >= st.quorum_required) {
        st.approved_target_cid = arg.target_cid;
        st.approved_op = @backingInt(tally_op);
    }
    return votes;
}
