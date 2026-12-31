// Formal verification proofs for Steward golden reset, Standby Root atomic
// failover handoff, lock ordering, split-brain prevention, and child reparent
// rollback (`hypervisor/core/guest/failover.zig` & `failover/reparent.zig`,
// INV-FLV-007..010).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const failover = hv.guest_failover;
const reparent = hv.guest_failover_reparent;
const plan = hv.failover_plan;
const lineage = hv.guest_lineage;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockPromoteState = struct {
    old_root_active: bool,
    old_root_has_parent: bool,
    old_root_trusted: bool = true,
    standby_is_standby: bool,
    standby_valid: bool,
    standby_parent_is_old: bool,
    standby_jailed: bool,
    standby_trusted: bool = false,
    quiesce_ok: bool,
    used_slots: usize,
    need_slots: usize,
    fail_reparent: bool,
    lock_held: bool = false,
    reparent_flag: bool = false,
    phase: u8 = 0, // 0..9 strict monotonic handoff phase
    detached: bool = false,
    quotas_promoted: bool = false,
    detach_rolled_back: bool = false,
    depths_updated: bool = false,
    old_revoked: bool = false,
    global_root_is_standby: bool = false,
    old_stopped_and_dropped: bool = false,
};

const CapInfo = struct { used_slots: usize, need_slots: usize };

fn assertNoDualTrust(s: *const MockPromoteState) void {
    ziguard.assert(
        !(s.old_root_trusted and s.standby_trusted),
        "INV-FLV-009: old_root and standby are NEVER simultaneously trusted",
    );
}

fn assertLockedPhase(s: *const MockPromoteState, p: u8, need_rep: bool) void {
    assertNoDualTrust(s);
    ziguard.assert(
        s.lock_held and s.reparent_flag == need_rep and s.phase == p,
        "INV-FLV-009: strict failover lock & phase progression",
    );
}

const MockPromoteOps = struct {
    pub const Ctx = *MockPromoteState;
    pub const Err = error{ InvalidParam, QuotaExceeded };
    pub fn lockFailover(s: Ctx) usize {
        ziguard.assert(!s.lock_held and !s.reparent_flag, "INV-FLV-009: lock");
        s.lock_held = true;
        return 1;
    }
    pub fn unlockFailover(s: Ctx, tok: usize) void {
        const ok = s.lock_held and !s.reparent_flag and tok == 1;
        ziguard.assert(ok, "INV-FLV-009: balanced failover unlock");
        s.lock_held = false;
    }
    pub fn buildPrecheck(s: Ctx) plan.PromotionPrecheck {
        assertLockedPhase(s, 0, false);
        s.phase = 1;
        return .{
            .old_root_active = s.old_root_active,
            .old_root_has_parent = s.old_root_has_parent,
            .standby_is_standby_root = s.standby_is_standby,
            .standby_valid = s.standby_valid,
            .standby_parent_is_old_root = s.standby_parent_is_old,
            .standby_jailed = s.standby_jailed,
        };
    }
    pub fn setReparentingFlags(s: Ctx, v: bool) void {
        assertNoDualTrust(s);
        ziguard.assert(s.lock_held, "INV-FLV-009: reparent_flag locked");
        s.reparent_flag = v;
    }
    pub fn quiesceAndRecheckLocked(s: Ctx) bool {
        assertLockedPhase(s, 1, true);
        s.phase = 2;
        return s.quiesce_ok;
    }
    pub fn measureCapacityLocked(s: Ctx) CapInfo {
        assertLockedPhase(s, 2, true);
        s.phase = 3;
        return .{ .used_slots = s.used_slots, .need_slots = s.need_slots };
    }
    pub fn detachStandbyAndPromoteQuotas(s: Ctx) void {
        assertLockedPhase(s, 3, true);
        ziguard.assert(!s.standby_trusted, "INV-FLV-009: detach pre-trust");
        s.detached = true;
        s.quotas_promoted = true;
        s.standby_parent_is_old = false;
        s.phase = 4;
    }
    pub fn rollbackStandbyDetachAndQuotas(s: Ctx) void {
        assertLockedPhase(s, 4, true);
        const ok = s.detached and s.quotas_promoted and !s.standby_trusted;
        ziguard.assert(ok, "INV-FLV-009: rollback restores standby attach");
        s.detached = false;
        s.quotas_promoted = false;
        s.standby_parent_is_old = true;
        s.detach_rolled_back = true;
    }
    pub fn reparentAllChildrenAndRemap(s: Ctx) Err!void {
        assertLockedPhase(s, 4, true);
        const ok = s.detached and s.quotas_promoted and !s.standby_trusted;
        ziguard.assert(ok, "INV-FLV-009: reparent after detach, pre-trust");
        if (s.fail_reparent) return error.QuotaExceeded;
        s.phase = 5;
    }
    pub fn updateSubtreeDepths(s: Ctx) void {
        assertLockedPhase(s, 5, true);
        ziguard.assert(!s.standby_trusted, "INV-FLV-009: depths pre-trust");
        s.depths_updated = true;
        s.phase = 6;
    }
    pub fn revokeOldRootTrust(s: Ctx) void {
        assertLockedPhase(s, 6, true);
        const ok = s.old_root_trusted and !s.standby_trusted;
        ziguard.assert(ok, "INV-FLV-009: revoke old before standby grant");
        s.old_root_trusted = false;
        s.old_revoked = true;
        assertNoDualTrust(s);
        s.phase = 7;
    }
    pub fn grantStandbyTrustAndSwapRoot(s: Ctx) void {
        assertLockedPhase(s, 7, true);
        const ok = s.old_revoked and !s.old_root_trusted and !s.standby_trusted;
        ziguard.assert(ok, "INV-FLV-009: grant ONLY after old_root revoked");
        s.standby_is_standby = false;
        s.old_root_active = false;
        s.standby_trusted = true;
        s.global_root_is_standby = true;
        assertNoDualTrust(s);
        s.phase = 8;
    }
    pub fn stopAndDropOldRootOutsideLock(s: Ctx) void {
        assertNoDualTrust(s);
        const ok = !s.lock_held and !s.reparent_flag and s.phase == 8;
        ziguard.assert(ok, "INV-FLV-009: DSX-029 stop/drop outside lock");
        s.old_stopped_and_dropped = true;
        s.phase = 9;
    }
};

const ParentOwner = enum(u8) { old_root, standby, discarded };
const MockCommitted = struct { ch: u8, prev_cid: usize, tr: usize };
const MockPopped = struct { child: u8, prev_cid: usize };

const MockReparentState = struct {
    child_valid: [2]bool,
    alloc_fails: [2]bool,
    quota_val: [2]usize,
    orig_cid: [2]usize,
    new_cid: [2]usize,
    parent: [2]ParentOwner = .{ .old_root, .old_root },
    cur_cid: [2]usize,
    vsock_cid: [2]usize,
    next_idx: u8 = 0,
    com_buf: [2]MockCommitted = undefined,
    com_len: u8 = 0,
    ref_bal: [2]i8 = .{ 0, 0 },
    stby_quota_lock: bool = false,
    child_quota_lock: bool = false,
    stby_tree_lock: bool = false,
    old_quota_lock: bool = false,
    old_tree_lock: bool = false,
    discarded: [2]bool = @splat(false),
    rolled_back: [2]bool = @splat(false),
    standby_credited: usize = 0,
    old_debited: usize = 0,
    finalized: bool = false,
};

fn assertNoReparentLocks(s: *const MockReparentState) void {
    ziguard.assert(
        !s.stby_quota_lock and !s.child_quota_lock and
            !s.stby_tree_lock and !s.old_quota_lock and !s.old_tree_lock,
        "INV-FLV-010: zero reparent locks held",
    );
}

const MockReparentOps = struct {
    pub const Ctx = *MockReparentState;
    pub const Child = u8;
    pub const Err = error{QuotaExceeded};

    pub fn popNextTransferableChild(s: Ctx) ?MockPopped {
        if (s.next_idx >= 2) return null;
        const idx = s.next_idx;
        s.next_idx += 1;
        s.ref_bal[idx] += 1;
        return .{ .child = idx, .prev_cid = s.orig_cid[idx] };
    }
    pub fn releaseCurrentChild(s: Ctx, ch: Child) void {
        s.ref_bal[ch] -= 1;
    }
    pub fn isChildValidLocked(s: Ctx, ch: Child) bool {
        assertNoReparentLocks(s);
        s.stby_quota_lock = true;
        s.child_quota_lock = true;
        if (!s.child_valid[ch]) {
            s.child_quota_lock = false;
            s.stby_quota_lock = false;
            return false;
        }
        return true;
    }
    pub fn discardSkippedNode(s: Ctx, ch: Child) void {
        assertNoReparentLocks(s);
        s.parent[ch] = .discarded;
        s.discarded[ch] = true;
    }
    pub fn allocCidOnStandbyLocked(s: Ctx, ch: Child, _: usize) Err!usize {
        ziguard.assert(
            s.stby_quota_lock and s.child_quota_lock and !s.stby_tree_lock,
            "INV-FLV-010: allocCid acquires tree_lock under quota locks",
        );
        s.stby_tree_lock = true;
        if (s.alloc_fails[ch]) {
            s.stby_tree_lock = false;
            s.child_quota_lock = false;
            s.stby_quota_lock = false;
            return error.QuotaExceeded;
        }
        return s.new_cid[ch];
    }
    pub fn rollbackChildToOldRoot(s: Ctx, ch: Child, prev_cid: usize) void {
        assertNoReparentLocks(s);
        s.old_tree_lock = true;
        s.parent[ch] = .old_root;
        s.cur_cid[ch] = prev_cid;
        s.vsock_cid[ch] = prev_cid;
        s.rolled_back[ch] = true;
        s.old_tree_lock = false;
    }
    pub fn commitChildToStandbyLocked(
        s: Ctx,
        ch: Child,
        _: usize,
        n_cid: usize,
    ) usize {
        ziguard.assert(
            s.stby_quota_lock and s.child_quota_lock and s.stby_tree_lock,
            "INV-FLV-010: commit holds all 3 standby/child locks",
        );
        defer {
            s.stby_tree_lock = false;
            s.child_quota_lock = false;
            s.stby_quota_lock = false;
        }
        s.parent[ch] = .standby;
        s.cur_cid[ch] = n_cid;
        s.vsock_cid[ch] = n_cid;
        s.standby_credited += s.quota_val[ch];
        return s.quota_val[ch];
    }
    pub fn debitOldRootLocked(s: Ctx, tr: usize) void {
        assertNoReparentLocks(s);
        s.old_quota_lock = true;
        s.old_debited += tr;
        s.old_quota_lock = false;
    }
    pub fn finishReparentedChild(
        s: Ctx,
        ch: Child,
        p_cid: usize,
        _: usize,
        tr: usize,
    ) void {
        assertNoReparentLocks(s);
        s.com_buf[s.com_len] = .{ .ch = ch, .prev_cid = p_cid, .tr = tr };
        s.com_len += 1;
    }
    pub fn popCommittedForRollback(s: Ctx) ?MockCommitted {
        if (s.com_len == 0) return null;
        s.com_len -= 1;
        return s.com_buf[s.com_len];
    }
    pub fn rollbackCommittedChild(s: Ctx, rec: MockCommitted) void {
        assertNoReparentLocks(s);
        s.stby_quota_lock = true;
        s.child_quota_lock = true;
        s.stby_tree_lock = true;
        s.standby_credited -= rec.tr;
        s.parent[rec.ch] = .old_root;
        s.cur_cid[rec.ch] = rec.prev_cid;
        s.vsock_cid[rec.ch] = rec.prev_cid;
        s.stby_tree_lock = false;
        s.child_quota_lock = false;
        s.stby_quota_lock = false;
        s.old_quota_lock = true;
        s.old_debited -= rec.tr;
        s.old_quota_lock = false;
        s.old_tree_lock = true;
        s.rolled_back[rec.ch] = true;
        s.old_tree_lock = false;
    }
    pub fn finalizeAllCommitted(s: Ctx) void {
        s.finalized = true;
    }
};

pub export fn proof_failover_promote_handoff_and_reparent() void {
    // 1. executePromoteHandoffWith: lock hygiene, phase order, no split-brain.
    var st = MockPromoteState{
        .old_root_active = ziguard.any(bool),
        .old_root_has_parent = ziguard.any(bool),
        .standby_is_standby = ziguard.any(bool),
        .standby_valid = ziguard.any(bool),
        .standby_parent_is_old = ziguard.any(bool),
        .standby_jailed = ziguard.any(bool),
        .quiesce_ok = ziguard.any(bool),
        .used_slots = ziguard.anyRange(usize, 0, lineage.MAX_CHILD_HANDLES + 2),
        .need_slots = ziguard.anyRange(usize, 0, 4),
        .fail_reparent = ziguard.any(bool),
    };
    const elig = plan.canPromoteStandby(.{
        .old_root_active = st.old_root_active,
        .old_root_has_parent = st.old_root_has_parent,
        .standby_is_standby_root = st.standby_is_standby,
        .standby_valid = st.standby_valid,
        .standby_parent_is_old_root = st.standby_parent_is_old,
        .standby_jailed = st.standby_jailed,
    });
    const cap_ok = plan.hasSlotCapacity(
        lineage.MAX_CHILD_HANDLES,
        st.used_slots,
        st.need_slots,
    );

    const res1 = failover.executePromoteHandoffWith(MockPromoteOps, &st);
    ziguard.assert(
        !st.lock_held and !st.reparent_flag,
        "INV-FLV-009: failover lock & reparenting flag always cleared on exit",
    );
    assertNoDualTrust(&st);

    if (!elig or !st.quiesce_ok or !cap_ok) {
        ziguard.assert(
            (if (res1) |_| false else |_| true) and
                !st.detached and !st.quotas_promoted and
                !st.detach_rolled_back and !st.standby_trusted and
                !st.global_root_is_standby and !st.old_stopped_and_dropped and
                st.old_root_trusted,
            "INV-FLV-009: precheck/quiescence/cap rejection mutates nothing",
        );
    } else if (st.fail_reparent) {
        ziguard.assert(
            (if (res1) |_| false else |e| e == error.QuotaExceeded) and
                !st.detached and !st.quotas_promoted and
                st.detach_rolled_back and st.standby_parent_is_old and
                !st.standby_trusted and !st.old_revoked and
                st.old_root_trusted and !st.global_root_is_standby and
                !st.old_stopped_and_dropped,
            "INV-FLV-009: reparent error rolls back standby detach & quotas",
        );
    } else {
        ziguard.assert(
            (if (res1) |_| true else |_| false) and
                st.phase == 9 and st.global_root_is_standby and
                st.standby_trusted and !st.old_root_trusted and
                st.old_revoked and !st.old_root_active and
                st.depths_updated and st.old_stopped_and_dropped,
            "INV-FLV-009: promote revokes old, grants new, drops outside lock",
        );
        // Second promotion on same pair MUST fail closed (no split-brain).
        st.phase = 0;
        const res2 = failover.executePromoteHandoffWith(MockPromoteOps, &st);
        ziguard.assert(
            (if (res2) |_| false else |e| e == error.InvalidParam) and
                !st.lock_held and !st.reparent_flag and
                !(st.old_root_trusted and st.standby_trusted) and
                st.global_root_is_standby and !st.old_root_trusted,
            "INV-FLV-009: double promotion fails closed (no split-brain)",
        );
    }

    // 2. Child descendant saturation, atomic copy, & FULL multi-child rollback.
    const raw_desc = ziguard.any(usize);
    const tr_desc = reparent.computeChildDescendantTransfer(raw_desc);
    ziguard.assert(
        tr_desc >= 1 and tr_desc >= raw_desc,
        "INV-FLV-010: child descendant transfer saturates without overflow",
    );
    var dst_u: usize = 0;
    const src_u: usize = raw_desc;
    reparent.copyAtomicUsize(&dst_u, &src_u);
    ziguard.assert(dst_u == src_u, "INV-FLV-010: copyAtomicUsize exact");

    const q0 = ziguard.anyRange(usize, 1, 1000);
    const q1 = ziguard.anyRange(usize, 1, 1000);
    const orig0 = ziguard.anyRange(usize, 2, 10);
    const orig1 = ziguard.anyRange(usize, 11, 20);
    var r_st = MockReparentState{
        .child_valid = .{ ziguard.any(bool), ziguard.any(bool) },
        .alloc_fails = .{ ziguard.any(bool), ziguard.any(bool) },
        .quota_val = .{ q0, q1 },
        .orig_cid = .{ orig0, orig1 },
        .new_cid = .{
            ziguard.anyRange(usize, 2, 30),
            ziguard.anyRange(usize, 2, 30),
        },
        .cur_cid = .{ orig0, orig1 },
        .vsock_cid = .{ orig0, orig1 },
    };
    const loop_res = reparent.reparentChildrenLoopWith(MockReparentOps, &r_st);
    assertNoReparentLocks(&r_st);
    ziguard.assert(
        r_st.ref_bal[0] == 0 and r_st.ref_bal[1] == 0,
        "INV-FLV-010: zero ref leaks across multi-child loop",
    );

    const c0_fails = r_st.child_valid[0] and r_st.alloc_fails[0];
    const c1_fails = !c0_fails and r_st.child_valid[1] and r_st.alloc_fails[1];
    if (c0_fails or c1_fails) {
        const is_qe = if (loop_res) |_| false else |e| e == error.QuotaExceeded;
        ziguard.assert(
            is_qe and !r_st.finalized and r_st.standby_credited == 0 and
                r_st.old_debited == 0,
            "INV-FLV-010: failure rolls back ALL quotas & skips finalize",
        );
        if (c0_fails) {
            ziguard.assert(
                r_st.parent[0] == .old_root and r_st.cur_cid[0] == orig0 and
                    r_st.vsock_cid[0] == orig0 and r_st.rolled_back[0] and
                    r_st.parent[1] == .old_root,
                "INV-FLV-010: c0 failure leaves both children on old_root",
            );
        } else {
            ziguard.assert(
                r_st.parent[1] == .old_root and r_st.cur_cid[1] == orig1 and
                    r_st.vsock_cid[1] == orig1 and r_st.rolled_back[1],
                "INV-FLV-010: failing c1 restored to old_root with orig CID",
            );
            if (r_st.child_valid[0]) {
                ziguard.assert(
                    r_st.parent[0] == .old_root and r_st.cur_cid[0] == orig0 and
                        r_st.vsock_cid[0] == orig0 and r_st.rolled_back[0],
                    "INV-FLV-010: c0 rolled back to old_root on c1 error",
                );
            }
        }
    } else {
        const exp_q: usize =
            (if (r_st.child_valid[0]) q0 else 0) +
            (if (r_st.child_valid[1]) q1 else 0);
        const is_ok = if (loop_res) |_| true else |_| false;
        ziguard.assert(
            is_ok and r_st.finalized and r_st.standby_credited == exp_q and
                r_st.old_debited == exp_q,
            "INV-FLV-010: success transfers exact quota & finalizes all",
        );
        inline for (0..2) |i| {
            if (r_st.child_valid[i]) {
                ziguard.assert(
                    r_st.parent[i] == .standby and
                        r_st.cur_cid[i] == r_st.new_cid[i] and
                        r_st.vsock_cid[i] == r_st.new_cid[i],
                    "INV-FLV-010: valid child commits to standby with new CID",
                );
            } else {
                ziguard.assert(
                    r_st.parent[i] == .discarded and r_st.discarded[i],
                    "INV-FLV-010: dying child discarded cleanly",
                );
            }
        }
    }

    ziguard.cover(elig and st.quiesce_ok and cap_ok and !st.fail_reparent);
    ziguard.cover(elig and st.quiesce_ok and !cap_ok);
    ziguard.cover(elig and !st.quiesce_ok);
    ziguard.cover(elig and st.quiesce_ok and cap_ok and st.fail_reparent);
    ziguard.cover(raw_desc == std.math.maxInt(usize));
    ziguard.cover(r_st.child_valid[0] and !r_st.alloc_fails[0] and
        r_st.child_valid[1] and r_st.alloc_fails[1]);
    ziguard.cover(r_st.child_valid[0] and !r_st.alloc_fails[0] and
        r_st.child_valid[1] and !r_st.alloc_fails[1]);
    ziguard.cover(!r_st.child_valid[0] and r_st.child_valid[1] and
        !r_st.alloc_fails[1]);
}
