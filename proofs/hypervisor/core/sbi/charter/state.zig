// Formal verification proofs for locked Charter state & barrier manager
// (`hypervisor/core/sbi/charter/state.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const sbi = @import("interface").sbi;
const cstate = hv.sbi_charter_state;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const SmallStore = cstate.CharterStateStore(4);

const StateOp = enum(u8) {
    barrier_pair,
    record_vote,
    has_quorum,
    consume_quorum,
    clear_vote,
    seal_or_amend,
    sync_mission,
    inc_epoch,
};

pub export fn proof_charter_state_seq_and_barrier() void {
    var store: SmallStore = .{};
    var shadow_sealed = false;
    var shadow_steward_sealed = false;
    var shadow_epoch: u64 = 0;

    var saw_seal = false;
    var saw_consume = false;
    var saw_has_nonconsuming = false;
    var saw_sync = false;
    var saw_barrier = false;

    for (0..3) |_| {
        const op = ziguard.any(StateOp);
        switch (op) {
            .barrier_pair => {
                ziguard.assert(
                    !store.isSealingInProgress(),
                    "INV-CST-001: barrier starts idle",
                );
                store.beginSealBarrier();
                ziguard.assert(
                    store.isSealingInProgress(),
                    "INV-CST-001: beginSealBarrier activates barrier",
                );
                const nested = ziguard.any(bool);
                if (nested) {
                    store.beginSealBarrier();
                    store.endSealBarrier();
                    ziguard.assert(
                        store.isSealingInProgress(),
                        "INV-CST-001: nested barrier remains active",
                    );
                }
                store.endSealBarrier();
                ziguard.assert(
                    !store.isSealingInProgress(),
                    "INV-CST-001: paired endSealBarrier clears barrier",
                );
                saw_barrier = true;
            },
            .record_vote => {
                const cid = ziguard.anyRange(usize, 0, 7);
                const arg = sbi.PackedRatifyArg{
                    .target_cid = ziguard.anyRange(u32, 0, 5),
                    .op = ziguard.any(sbi.CharterRatifyOp),
                    .aux_cid = ziguard.anyRange(u16, 0, 3),
                };
                const pre = store.snapshotArgs();
                const cnt = store.recordVote(cid, arg);
                const post = store.snapshotArgs();
                const valid_cid = cid >= sbi.CID_FIRST_CHILD and cid < 6;
                if (!valid_cid) {
                    ziguard.assert(
                        cnt == 0 and post.ratified_mask == pre.ratified_mask,
                        "INV-CST-002: out-of-range CID leaves votes untouched",
                    );
                } else {
                    const bit = @as(u64, 1) << @as(u6, @intCast(cid));
                    const pop: usize = @popCount(post.ratified_mask);
                    ziguard.assert(
                        (post.ratified_mask & bit) != 0 and cnt <= pop,
                        "INV-CST-002: valid vote sets exact bit and bounds cnt",
                    );
                }
            },
            .has_quorum => {
                const pre = store.snapshotArgs();
                const tgt = ziguard.anyRange(usize, 0, 5);
                const qop = ziguard.any(sbi.CharterRatifyOp);
                const has = store.hasQuorumOp(tgt, qop);
                const post = store.snapshotArgs();
                ziguard.assert(
                    post.ratified_mask == pre.ratified_mask and
                        post.is_sealed == pre.is_sealed and
                        post.approved_target_cid == pre.approved_target_cid,
                    "INV-CST-003: hasQuorumOp is strictly non-consuming",
                );
                if (!shadow_sealed) {
                    ziguard.assert(
                        has,
                        "INV-CST-003: unsealed charter passes hasQuorumOp",
                    );
                }
                if (shadow_sealed and has) saw_has_nonconsuming = true;
            },
            .consume_quorum => {
                const pre = store.snapshotArgs();
                const tgt = ziguard.anyRange(usize, 0, 5);
                const qop = ziguard.any(sbi.CharterRatifyOp);
                const aux = ziguard.anyRange(u16, 0, 3);
                const ok = if (aux == 0)
                    store.checkAndConsumeQuorumOp(tgt, qop)
                else
                    store.checkAndConsumeQuorumOpAux(tgt, qop, aux);
                const post = store.snapshotArgs();
                if (!shadow_sealed) {
                    ziguard.assert(
                        ok,
                        "INV-CST-004: unsealed charter passes consume",
                    );
                } else if (ok) {
                    ziguard.assert(
                        post.ratified_mask == 0,
                        "INV-CST-004: sealed consume clears all votes",
                    );
                    ziguard.assert(
                        !store.checkAndConsumeQuorumOpAux(tgt, qop, aux),
                        "INV-CST-004: consumed quorum cannot replay",
                    );
                    saw_consume = true;
                } else {
                    ziguard.assert(
                        post.ratified_mask == pre.ratified_mask,
                        "INV-CST-004: denied consume preserves pending votes",
                    );
                }
            },
            .clear_vote => {
                const cid = ziguard.anyRange(usize, 0, 7);
                const pre = store.snapshotArgs();
                store.clearStewardVote(cid);
                const post = store.snapshotArgs();
                if (cid >= sbi.CID_FIRST_CHILD and cid < 6) {
                    const bit = @as(u64, 1) << @as(u6, @intCast(cid));
                    ziguard.assert(
                        (post.ratified_mask & bit) == 0 and
                            (post.ratified_mask & ~bit) ==
                                (pre.ratified_mask & ~bit),
                        "INV-CST-005: clearStewardVote clears only target bit",
                    );
                } else {
                    ziguard.assert(
                        post.ratified_mask == pre.ratified_mask,
                        "INV-CST-005: OOB clearStewardVote is a safe no-op",
                    );
                }
            },
            .seal_or_amend => {
                const pre = store.snapshotArgs();
                const is_root = ziguard.any(bool);
                const is_stew = ziguard.any(bool);
                var args = sbi.CharterArgs{
                    .quorum_required = ziguard.anyRange(u16, 0, 5),
                    .quorum_total = ziguard.anyRange(u16, 0, 5),
                    .standby_replicas = ziguard.anyRange(u16, 0, 3),
                };
                const nz = ziguard.any(bool);
                if (nz) args.charter_hash[0] = 0x5a;
                const ok = if (store.sealOrAmend(is_root, is_stew, args)) |_|
                    true
                else |_|
                    false;
                const post = store.snapshotArgs();
                if (ok) {
                    ziguard.assert(
                        nz and args.quorum_required >= 1 and
                            args.quorum_required <= args.quorum_total and
                            args.quorum_total <= 4,
                        "INV-CST-006: accepted sealOrAmend has valid params",
                    );
                    if (!shadow_sealed) {
                        ziguard.assert(
                            is_root,
                            "INV-CST-006: pre-seal allows Root only",
                        );
                    } else {
                        ziguard.assert(
                            is_stew,
                            "INV-CST-006: post-seal amend allows Steward only",
                        );
                    }
                    ziguard.assert(
                        post.is_sealed == 1 and post.ratified_mask == 0 and
                            store.isCharterSealed() and
                            store.isStewardCharterSealed(),
                        "INV-CST-006: accepted sealOrAmend locks and clears",
                    );
                    shadow_sealed = true;
                    shadow_steward_sealed = true;
                    saw_seal = true;
                } else {
                    ziguard.assert(
                        post.is_sealed == pre.is_sealed and
                            post.quorum_required == pre.quorum_required and
                            post.quorum_total == pre.quorum_total and
                            post.ratified_mask == pre.ratified_mask,
                        "INV-CST-006: rejected sealOrAmend mutates no state",
                    );
                }
            },
            .sync_mission => {
                const pre = store.snapshotArgs();
                var hash: [sbi.CHARTER_HASH_LEN]u8 = @splat(0);
                const nz = ziguard.any(bool);
                if (nz) hash[0] = 0xa5;
                const has_stew = ziguard.any(bool);
                const m_already = ziguard.any(bool);
                const c_stew = ziguard.any(bool);
                const req = ziguard.anyRange(u8, 0, 5);
                const tot = ziguard.anyRange(u8, 0, 5);
                const stby = ziguard.anyRange(u8, 0, 3);
                const ok = if (store.syncCharterHashFromMission(
                    hash,
                    has_stew,
                    m_already,
                    c_stew,
                    req,
                    tot,
                    stby,
                )) |_| true else |_| false;
                const post = store.snapshotArgs();
                if (ok) {
                    ziguard.assert(
                        nz and post.is_sealed == 1 and post.ratified_mask == 0,
                        "INV-CST-007: syncMission seals, validates, clears",
                    );
                    if (shadow_sealed and !m_already) {
                        ziguard.assert(
                            c_stew,
                            "INV-CST-007: sealed charter sync needs Steward",
                        );
                    }
                    shadow_sealed = true;
                    shadow_steward_sealed = shadow_steward_sealed or has_stew;
                    saw_sync = true;
                } else {
                    ziguard.assert(
                        post.is_sealed == pre.is_sealed and
                            post.quorum_required == pre.quorum_required and
                            post.ratified_mask == pre.ratified_mask,
                        "INV-CST-007: rejected syncMission mutates no state",
                    );
                }
            },
            .inc_epoch => {
                const e = store.incrementFailoverEpoch();
                shadow_epoch +|= 1;
                ziguard.assert(
                    e == shadow_epoch and
                        store.snapshotArgs().failover_epoch == shadow_epoch,
                    "INV-CST-008: failover epoch increments monotonically",
                );
            },
        }
        ziguard.assert(
            store.isCharterSealed() == shadow_sealed and
                store.isStewardCharterSealed() == shadow_steward_sealed,
            "INV-CST-009: sealed flags stay monotonic and consistent",
        );
    }

    ziguard.cover(saw_barrier);
    ziguard.cover(saw_seal);
    ziguard.cover(saw_has_nonconsuming);
    ziguard.cover(saw_consume);
    ziguard.cover(saw_sync);
}

const ChildRec = struct {
    valid: bool = false,
    steward: bool = false,
};

const TreeState = struct {
    len: usize = 0,
    children: [3]ChildRec = @splat(.{}),
    locks: i8 = 0,
};

var tstate: TreeState = .{};

const MockChildOps = struct {
    pub const GuestPtr = u8;
    pub const NodePtr = usize;

    pub fn lockTree(root: u8) usize {
        ziguard.assert(root == 1, "INV-CST-010: lock on root");
        tstate.locks += 1;
        return 0x55;
    }
    pub fn unlockTree(root: u8, s: usize) void {
        ziguard.assert(root == 1 and s == 0x55, "INV-CST-010: unlock root");
        tstate.locks -= 1;
    }
    pub fn firstChild(root: u8) ?usize {
        ziguard.assert(root == 1 and tstate.locks == 1, "INV-CST-010: locked");
        return if (tstate.len > 0) 0 else null;
    }
    pub fn nextChild(idx: usize) ?usize {
        ziguard.assert(tstate.locks == 1, "INV-CST-010: locked");
        return if (idx + 1 < tstate.len) idx + 1 else null;
    }
    pub fn nodeGuest(idx: usize) u8 {
        return @intCast(idx + 2);
    }
    pub fn isValid(g: u8) bool {
        return tstate.children[g - 2].valid;
    }
    pub fn isSteward(g: u8) bool {
        return tstate.children[g - 2].steward;
    }
};

pub export fn proof_charter_state_root_steward_and_globals() void {
    const len = ziguard.anyRange(usize, 0, 3);
    tstate = .{ .len = len };
    var expected = false;
    for (0..3) |i| {
        const v = ziguard.any(bool);
        const s = ziguard.any(bool);
        tstate.children[i] = .{ .valid = v, .steward = s };
        if (i < len and v and s) expected = true;
    }
    const got = cstate.rootHasStewardChildWith(MockChildOps, 1);
    ziguard.assert(
        got == expected and tstate.locks == 0,
        "INV-CST-010: rootHasStewardChildWith exact match and lock balance",
    );

    // Exercise production global wrappers (O(1) paths on 62-steward store).
    cstate.resetCharterForTest();
    ziguard.assert(
        !cstate.isCharterSealed() and !cstate.isStewardCharterSealed() and
            !cstate.isSealingInProgress(),
        "INV-CST-011: global charter state resets cleanly",
    );
    cstate.beginSealBarrier();
    ziguard.assert(
        cstate.isSealingInProgress(),
        "INV-CST-011: global beginSealBarrier sets active",
    );
    cstate.endSealBarrier();
    ziguard.assert(
        !cstate.isSealingInProgress(),
        "INV-CST-011: global endSealBarrier clears active",
    );
    const cid = ziguard.any(usize);
    cstate.clearStewardVote(cid);
    const ep = cstate.incrementFailoverEpoch();
    const snap = cstate.snapshotArgs();
    ziguard.assert(
        ep == 1 and snap.failover_epoch == 1 and snap.is_sealed == 0,
        "INV-CST-011: global epoch and snapshot stay synchronized",
    );

    ziguard.cover(got);
    ziguard.cover(!got and len > 0);
    ziguard.cover(len == 0);
    ziguard.cover(
        cid < sbi.CID_FIRST_CHILD or cid >= cstate.MAX_STEWARD_CID_EXCL,
    );
}
