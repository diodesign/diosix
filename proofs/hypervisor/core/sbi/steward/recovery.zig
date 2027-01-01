// Formal verification proofs for `DIOSIX.RESET_STEWARD` and
// `DIOSIX.REQUEST_ROOT_FAILOVER` (`hypervisor/core/sbi/steward.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const steward = hv.sbi_steward;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockState = struct {
    containment_ok: bool = true,
    failover_mode: bool = false,
    charter_sealed: bool = false,
    caller_has_parent: bool = false,
    caller_is_steward: bool = false,
    caller_is_active_root: bool = true,
    caller_ref_ok: bool = true,
    parent_exists: bool = true,
    parent_is_active_root: bool = true,
    target_exists: bool = true,
    target_is_self: bool = false,
    target_direct: bool = true,
    target_steward: bool = true,
    standby_exists: bool = true,
    standby_flag: bool = true,
    standby_valid: bool = true,
    standby_direct: bool = true,
    standby_jail: bool = false,
    quorum_ok: bool = false,
    fail_reset: bool = false,
    fail_promote: bool = false,
    reset_count: usize = 0,
    epoch: u64 = 1,
    expected_fid: usize = 0,
    expected_cid: usize = 0,

    refs: i8 = 0,
    violations: u8 = 0,
    quorum_checks: u8 = 0,
    quorum_cid: usize = 0,
    quorum_op: ?iface.CharterRatifyOp = null,
    quorum_aux: u16 = 0,
    cleared_vote_cid: usize = 0,
    reset_calls: u8 = 0,
    reset_entry: usize = 0,
    requeued: u8 = 0,
    promote_calls: u8 = 0,
    passthrough_released: u8 = 0,
    terminated_old: u8 = 0,
    finalized_old: u8 = 0,
    finalized_self: bool = false,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var st: MockState = .{};

const MockRecoveryOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn getGuest(vc: u8) u8 {
        ziguard.assert(vc == 1, "INV-REC-001: vcore handle");
        return 1;
    }
    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn enforceDiosixCall(g: u8, fid: usize, a1: usize, arg: usize) bool {
        ziguard.assert(
            g == 1 and fid == st.expected_fid and a1 == 0 and
                arg == st.expected_cid,
            "INV-REC-001: containment forwards exact fid & a0 on caller",
        );
        return st.containment_ok;
    }
    pub fn recordViolation(g: u8, fid: usize, cid: usize) void {
        ziguard.assert(
            g == 1 and fid == st.expected_fid and cid == st.expected_cid,
            "INV-REC-001: violation forwards exact fid & cid on caller",
        );
        st.violations += 1;
    }
    pub fn isCharterSealed() bool {
        return st.charter_sealed;
    }
    pub fn hasParent(g: u8) bool {
        ziguard.assert(g == 1, "INV-REC-001: hasParent on caller");
        return st.caller_has_parent;
    }
    pub fn isSteward(g: u8) bool {
        if (g == 1) return st.caller_is_steward;
        return st.target_steward;
    }
    pub fn isActiveRoot(g: u8) bool {
        if (g == 1) return st.caller_is_active_root;
        return st.parent_is_active_root;
    }
    pub fn isStandbyRoot(g: u8) bool {
        ziguard.assert(g == 4, "INV-REC-002: standby flag check");
        return st.standby_flag;
    }
    pub fn isGuestValid(g: u8) bool {
        ziguard.assert(g == 4, "INV-REC-002: standby valid check");
        return st.standby_valid;
    }
    pub fn loadGuestOwnMode(g: u8) iface.ContainmentMode {
        ziguard.assert(g == 4, "INV-REC-002: standby mode check");
        return if (st.standby_jail) .jail else .normal;
    }
    pub fn isDirectChild(parent: u8, child: u8) bool {
        ziguard.assert(
            (parent == 1 or parent == 2) and st.refs >= 2,
            "INV-REC-001: direct child check holds both refs",
        );
        return if (child == 4) st.standby_direct else st.target_direct;
    }
    pub fn tryAcquireRef(g: u8) bool {
        ziguard.assert(g == 1, "INV-REC-001: self ref acquire");
        if (!st.caller_ref_ok) return false;
        st.refs += 1;
        return true;
    }
    pub fn acquireParent(g: u8) ?u8 {
        ziguard.assert(g == 1, "INV-REC-001: acquireParent");
        if (!st.parent_exists) return null;
        st.refs += 1;
        return 2;
    }
    pub fn acquireGuestByCid(root: u8, cid: usize) ?u8 {
        ziguard.assert(
            (root == 1 or root == 2) and st.refs == 1 and
                cid == st.expected_cid,
            "INV-REC-001: acquireGuestByCid forwards exact cid under root ref",
        );
        if (cid == 0) return null;
        if (st.failover_mode) {
            if (!st.standby_exists) return null;
            st.refs += 1;
            return 4;
        }
        if (!st.target_exists) return null;
        st.refs += 1;
        return if (st.target_is_self) 1 else 3;
    }
    pub fn acquireStandbyRoot(root: u8) ?u8 {
        ziguard.assert(
            (root == 1 or root == 2) and st.refs == 1,
            "INV-REC-001: acquireStandbyRoot holds root ref",
        );
        if (!st.standby_exists) return null;
        st.refs += 1;
        return 4;
    }
    pub fn releaseRef(_: u8) void {
        ziguard.assert(st.refs > 0, "INV-REC-001: balanced ref release");
        st.refs -= 1;
    }
    pub fn checkAndConsumeQuorumOp(
        cid: usize,
        op: iface.CharterRatifyOp,
    ) bool {
        st.quorum_checks += 1;
        st.quorum_cid = cid;
        st.quorum_op = op;
        const ok = st.quorum_ok;
        st.quorum_ok = false;
        return ok;
    }
    pub fn checkAndConsumeQuorumOpAux(
        cid: usize,
        op: iface.CharterRatifyOp,
        aux: u16,
    ) bool {
        st.quorum_checks += 1;
        st.quorum_cid = cid;
        st.quorum_op = op;
        st.quorum_aux = aux;
        const ok = st.quorum_ok;
        st.quorum_ok = false;
        return ok;
    }
    pub fn clearStewardVote(cid: usize) void {
        st.cleared_vote_cid = cid;
    }
    pub fn logDeniedReset(_: usize) void {}
    pub fn logDeniedFailover() void {}
    pub fn resetSteward(target: u8, entry: usize) anyerror!void {
        ziguard.assert(target == 3 and st.refs == 2, "INV-REC-002: reset ref");
        st.reset_calls += 1;
        st.reset_entry = entry;
        if (st.fail_reset) return error.GoldenMismatch;
        st.reset_count += 1;
    }
    pub fn requeueStewardVcore(target: u8) void {
        ziguard.assert(target == 3 and st.refs == 2, "INV-REC-002: requeue");
        st.requeued += 1;
    }
    pub fn loadStewardResetCount(target: u8) usize {
        ziguard.assert(target == 3, "INV-REC-002: reset count");
        return st.reset_count;
    }
    pub fn promoteStandbyRoot(old_root: u8, standby: u8) anyerror!void {
        ziguard.assert(
            (old_root == 1 or old_root == 2) and standby == 4 and st.refs == 2,
            "INV-REC-003: promote holds both refs",
        );
        st.promote_calls += 1;
        if (st.fail_promote) return error.PromoteFailed;
        st.caller_is_active_root = false;
        st.parent_is_active_root = false;
    }
    pub fn incrementFailoverEpoch() u64 {
        st.epoch += 1;
        return st.epoch;
    }
    pub fn releasePassthrough(old_root: u8) void {
        ziguard.assert(old_root == 1 or old_root == 2, "INV-REC-003: pt");
        st.passthrough_released += 1;
    }
    pub fn terminateOldRoot(old_root: u8) void {
        ziguard.assert(old_root == 1 or old_root == 2, "INV-REC-003: term");
        st.terminated_old += 1;
    }
    pub fn finalizeOldRoot(old_root: u8, self_term: bool) void {
        ziguard.assert(old_root == 1 or old_root == 2, "INV-REC-003: fin");
        st.finalized_old += 1;
        st.finalized_self = self_term;
    }
};

pub export fn proof_steward_reset_and_root_failover_seq() void {
    // Part A: `handleResetStewardWith` full symbolic authority & rollback.
    const r_cid = ziguard.anyRange(usize, 0, 5);
    const r_entry = ziguard.anyRange(usize, 0, 4);
    const c_ok = ziguard.any(bool);
    const sealed = ziguard.any(bool);
    const has_p = ziguard.any(bool);
    const c_stew = ziguard.any(bool);
    const ref_ok = ziguard.any(bool);
    const p_ex = ziguard.any(bool);
    const t_ex = ziguard.any(bool);
    const t_self = ziguard.any(bool);
    const t_dir = ziguard.any(bool);
    const t_stew = ziguard.any(bool);
    const q_ok = ziguard.any(bool);
    const f_rst = ziguard.any(bool);

    st = .{
        .containment_ok = c_ok,
        .charter_sealed = sealed,
        .caller_has_parent = has_p,
        .caller_is_steward = c_stew,
        .caller_ref_ok = ref_ok,
        .parent_exists = p_ex,
        .target_exists = t_ex,
        .target_is_self = t_self,
        .target_direct = t_dir,
        .target_steward = t_stew,
        .quorum_ok = q_ok,
        .fail_reset = f_rst,
        .reset_count = 4,
        .expected_fid = iface.DIOSIX.RESET_STEWARD,
        .expected_cid = r_cid,
    };

    steward.handleResetStewardWith(MockRecoveryOps, 1, 1, r_cid, r_entry);
    const reset_succeeded = (st.reply_err == sbi.SBI_SUCCESS and
        st.reset_count == 5);
    ziguard.assert(
        st.replied and st.refs == 0,
        "INV-REC-001: RESET_STEWARD balances refs and replies",
    );

    const root_ok = if (!has_p) ref_ok else (c_stew and p_ex);
    const sealed_block = sealed and (!c_stew or r_entry != 0);
    if (!c_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.quorum_checks == 0 and
                st.reset_calls == 0,
            "INV-REC-002: containment denies RESET_STEWARD",
        );
    } else if ((r_entry & 1) != 0) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                st.quorum_checks == 0 and st.reset_calls == 0,
            "INV-REC-002: odd override_entry rejected",
        );
    } else if (sealed_block or !root_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1 and
                st.quorum_checks == 0 and st.reset_calls == 0,
            "INV-REC-002: sealed/unprivileged RESET_STEWARD denied + traps",
        );
    } else if (r_cid < guest.CID_FIRST_CHILD or !t_ex or !t_dir or
        (if (t_self) !c_stew else !t_stew))
    {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                st.quorum_checks == 0 and st.reset_calls == 0,
            "INV-REC-002: non-steward or non-child target rejected",
        );
    } else if (t_self) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.quorum_checks == 0 and
                st.reset_calls == 0,
            "INV-REC-002: steward cannot self-reset",
        );
    } else if (!q_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.quorum_checks == 1 and
                st.quorum_cid == r_cid and st.quorum_op == .reset_steward and
                st.reset_calls == 0,
            "INV-REC-002: missing quorum blocks reset",
        );
    } else if (f_rst) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_FAILED and st.reset_calls == 1 and
                st.requeued == 0 and st.cleared_vote_cid == r_cid,
            "INV-REC-002: failed reset returns FAILED without requeue",
        );
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.reply_val == 5 and
                st.reset_calls == 1 and st.reset_entry == r_entry and
                st.requeued == 1 and st.cleared_vote_cid == r_cid,
            "INV-REC-002: authorized reset requeues and returns new count",
        );
    }

    // Part B: `handleRequestRootFailoverWith` full symbolic proof.
    const f_a0: usize = switch (ziguard.anyRange(u8, 0, 3)) {
        0 => 0,
        1 => guest.CID_SELF,
        2 => 3,
        else => 0x1_0005,
    };
    const fc_ok = ziguard.any(bool);
    const f_sealed = ziguard.any(bool);
    const f_root = ziguard.any(bool);
    const f_stew = ziguard.any(bool);
    const f_ref = ziguard.any(bool);
    const f_pex = ziguard.any(bool);
    const f_pactive = ziguard.any(bool);
    const f_sex = ziguard.any(bool);
    const f_sflag = ziguard.any(bool);
    const f_sval = ziguard.any(bool);
    const f_sdir = ziguard.any(bool);
    const f_sjail = ziguard.any(bool);
    const fq_ok = ziguard.any(bool);
    const f_prom = ziguard.any(bool);

    st = .{
        .containment_ok = fc_ok,
        .failover_mode = true,
        .charter_sealed = f_sealed,
        .caller_is_active_root = f_root,
        .caller_is_steward = f_stew,
        .caller_ref_ok = f_ref,
        .parent_exists = f_pex,
        .parent_is_active_root = f_pactive,
        .standby_exists = f_sex,
        .standby_flag = f_sflag,
        .standby_valid = f_sval,
        .standby_direct = f_sdir,
        .standby_jail = f_sjail,
        .quorum_ok = fq_ok,
        .fail_promote = f_prom,
        .epoch = 10,
        .expected_fid = iface.DIOSIX.REQUEST_ROOT_FAILOVER,
        .expected_cid = f_a0,
    };

    steward.handleRequestRootFailoverWith(MockRecoveryOps, 1, 1, f_a0);
    ziguard.assert(
        st.replied and st.refs == 0,
        "INV-REC-003: REQUEST_ROOT_FAILOVER balances refs and replies",
    );

    const old_root_acq = if (f_root) f_ref else (f_stew and f_pex);
    const old_root_act = if (f_root) true else f_pactive;
    const aux_ok = f_a0 == 0 or (f_a0 >= 2 and f_a0 <= std.math.maxInt(u16));
    const exp_aux: u16 = if (f_a0 == 3) 3 else 0;

    if (!fc_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.promote_calls == 0,
            "INV-REC-003: containment denies failover",
        );
    } else if ((f_sealed and !f_stew) or !old_root_acq or !old_root_act) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1 and
                st.promote_calls == 0 and st.quorum_checks == 0,
            "INV-REC-003: unauthorized failover denied + traps",
        );
    } else if (f_a0 == guest.CID_SELF or !f_sex or !aux_ok or !f_sflag or
        !f_sval or !f_sdir or f_sjail)
    {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                st.promote_calls == 0 and st.quorum_checks == 0,
            "INV-REC-003: invalid/jailed/CID_SELF standby rejected",
        );
    } else if (!fq_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.quorum_checks == 1 and
                st.quorum_cid == guest.CID_SELF and
                st.quorum_op == .root_failover and st.quorum_aux == exp_aux and
                st.promote_calls == 0 and st.epoch == 10,
            "INV-REC-003: failover requires exact quorum + aux binding",
        );
    } else if (f_prom) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                st.promote_calls == 1 and st.epoch == 10 and
                st.passthrough_released == 0 and st.terminated_old == 0,
            "INV-REC-003: failed promotion aborts before epoch/terminate",
        );
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.reply_val == 11 and
                st.epoch == 11 and st.passthrough_released == 1 and
                st.terminated_old == 1 and st.finalized_old == 1 and
                st.finalized_self == f_root,
            "INV-REC-003: failover bumps epoch, releases PT, terminates root",
        );
    }

    // Part C: Multi-step sequence proving single-use quorum & monotonic epoch.
    st = .{
        .failover_mode = true,
        .charter_sealed = true,
        .caller_has_parent = true,
        .caller_is_steward = true,
        .caller_is_active_root = false,
        .parent_exists = true,
        .parent_is_active_root = true,
        .standby_exists = true,
        .standby_flag = true,
        .standby_valid = true,
        .standby_direct = true,
        .quorum_ok = true,
        .epoch = 1,
        .expected_fid = iface.DIOSIX.REQUEST_ROOT_FAILOVER,
        .expected_cid = 0,
    };
    var saw_failover = false;
    var saw_replay_denied = false;
    for (0..3) |_| {
        const prev_epoch = st.epoch;
        const prev_active = st.parent_is_active_root;
        steward.handleRequestRootFailoverWith(MockRecoveryOps, 1, 1, 0);
        ziguard.assert(st.refs == 0, "INV-REC-004: seq ref balance");
        ziguard.assert(
            st.epoch >= prev_epoch,
            "INV-REC-004: failover epoch is strictly monotonic",
        );
        if (st.reply_err == sbi.SBI_SUCCESS) {
            ziguard.assert(
                prev_active and st.epoch == prev_epoch + 1,
                "INV-REC-004: failover succeeds at most once per active root",
            );
            saw_failover = true;
        } else if (!prev_active) {
            saw_replay_denied = true;
        }
    }
    ziguard.assert(
        saw_failover and saw_replay_denied and st.epoch == 2,
        "INV-REC-004: replayed failover after promotion fails closed",
    );

    ziguard.cover(c_ok and sealed and c_stew and r_entry == 0 and q_ok and
        !f_rst and reset_succeeded);
    ziguard.cover(fc_ok and f_a0 == guest.CID_SELF and !f_sealed and f_root and
        f_ref);
    ziguard.cover(fc_ok and f_a0 == 3 and f_sealed and f_stew and f_pex and
        f_pactive and f_sex and f_sflag and f_sval and f_sdir and !f_sjail and
        fq_ok and !f_prom);
}
