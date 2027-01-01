// Formal verification proofs for `DIOSIX.SET_QUOTA` sealed-Charter Steward
// quorum gating, voting-stake RAM protection, CID_PARENT isolation, refcount
// balance, and overflow-safe shrink detection (`sbi/diosix/quota.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const physmem = hv.physmem;
const quota = hv.sbi_diosix_quota;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const ApplyOutcome = enum(u8) { ok, access_denied, invalid_param, out_of_mem };

const MockQuotaState = struct {
    fail_read: bool = false,
    qargs: iface.QuotaArgs = .{},
    has_parent: bool = false,
    sealed: bool = false,
    self_snap: quota.QuotaSnapshot = undefined,
    child_exists: bool = false,
    child_snap: quota.QuotaSnapshot = undefined,
    child_voting_stake: bool = false,
    child_sealed_stake: bool = false,
    child_steward: bool = false,
    child_standby: bool = false,
    quorum_ok: bool = false,
    apply_outcome: ApplyOutcome = .ok,
    expected_a0: usize = 0,

    refs: i8 = 0,
    violations: u8 = 0,
    viol_cid: usize = 0,
    quorum_checks: u8 = 0,
    quorum_cid: usize = 0,
    quorum_op: ?iface.CharterRatifyOp = null,
    apply_calls: u8 = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var qst: MockQuotaState = .{};

const MockQuotaOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        qst.replied = true;
        qst.reply_err = err;
        qst.reply_val = val;
    }
    pub fn readQuotaArgs(g: u8, a0: usize) anyerror!iface.QuotaArgs {
        ziguard.assert(
            g == 1 and a0 == qst.expected_a0,
            "INV-QTA-001: readQuotaArgs on caller guest at exact a0",
        );
        if (qst.fail_read) return error.Fault;
        return qst.qargs;
    }
    pub fn recordViolation(_: u8, fid: usize, detail: usize) void {
        ziguard.assert(
            fid == iface.DIOSIX.SET_QUOTA,
            "INV-QTA-001: violation records SET_QUOTA FID",
        );
        qst.violations += 1;
        qst.viol_cid = detail;
    }
    pub fn isCharterSealed() bool {
        return qst.sealed;
    }
    pub fn checkAndConsumeQuorumOp(
        cid: usize,
        op: iface.CharterRatifyOp,
    ) bool {
        qst.quorum_checks += 1;
        qst.quorum_cid = cid;
        qst.quorum_op = op;
        const ok = qst.quorum_ok;
        qst.quorum_ok = false;
        return ok;
    }
    pub fn hasParent(g: u8) bool {
        ziguard.assert(g == 1, "INV-QTA-001: hasParent on caller");
        return qst.has_parent;
    }
    pub fn acquireGuestByCid(g: u8, cid: usize) ?u8 {
        ziguard.assert(
            g == 1 and cid >= guest.CID_FIRST_CHILD and
                cid == qst.qargs.target_cid,
            "INV-QTA-001: acquireGuestByCid forwards exact child CID",
        );
        if (!qst.child_exists) return null;
        qst.refs += 1;
        return 2;
    }
    pub fn releaseRef(g: u8) void {
        ziguard.assert(g == 2, "INV-QTA-001: releaseRef on acquired child");
        qst.refs -= 1;
    }
    pub fn hasVotingStake(g: u8) bool {
        ziguard.assert(g == 2 and qst.refs == 1, "INV-QTA-001: held ref");
        return qst.child_voting_stake;
    }
    pub fn hasSealedStake(g: u8) bool {
        ziguard.assert(g == 2 and qst.refs == 1, "INV-QTA-001: held ref");
        return qst.child_sealed_stake;
    }
    pub fn isSteward(g: u8) bool {
        ziguard.assert(g == 2 and qst.refs == 1, "INV-QTA-001: held ref");
        return qst.child_steward;
    }
    pub fn isStandbyRoot(g: u8) bool {
        ziguard.assert(g == 2 and qst.refs == 1, "INV-QTA-001: held ref");
        return qst.child_standby;
    }
    pub fn snapshotQuotas(g: u8) quota.QuotaSnapshot {
        if (g == 1) return qst.self_snap;
        ziguard.assert(g == 2 and qst.refs == 1, "INV-QTA-001: held ref");
        return qst.child_snap;
    }
    pub fn applySetQuota(
        g: u8,
        qa: iface.QuotaArgs,
    ) quota.SetQuotaErr!void {
        const exp = qst.qargs;
        ziguard.assert(
            g == 1 and qst.refs == 0 and qa.target_cid == exp.target_cid and
                qa.max_ram_pages == exp.max_ram_pages and
                qa.max_vcpus == exp.max_vcpus and
                qa.max_child_depth == exp.max_child_depth and
                qa.max_descendants == exp.max_descendants and
                qa.pcpu_quota_pct == exp.pcpu_quota_pct and
                qa.logical_ram_pages == exp.logical_ram_pages,
            "INV-QTA-001: applySetQuota releases ref and forwards exact qargs",
        );
        qst.apply_calls += 1;
        return switch (qst.apply_outcome) {
            .ok => {},
            .access_denied => error.AccessDenied,
            .invalid_param => error.InvalidParam,
            .out_of_mem => error.OutOfMemory,
        };
    }
};

fn anySnapshot() quota.QuotaSnapshot {
    return .{
        .max_ram_pages = ziguard.any(usize),
        .max_vcpus = ziguard.any(usize),
        .pcpu_quota_pct = ziguard.any(u32),
        .range_size = ziguard.any(usize),
        .current_depth = ziguard.any(usize),
        .max_child_depth = ziguard.any(usize),
        .max_descendants = ziguard.any(usize),
    };
}

fn specShrinking(cur: quota.QuotaSnapshot, q: iface.QuotaArgs) bool {
    const sent = iface.QUOTA_ZERO_SENTINEL;
    if (q.max_ram_pages != 0 and q.max_ram_pages < cur.max_ram_pages) {
        return true;
    }
    if (q.max_vcpus != 0 and q.max_vcpus < cur.max_vcpus) return true;
    if (q.pcpu_quota_pct != 0 and q.pcpu_quota_pct < cur.pcpu_quota_pct) {
        return true;
    }
    if (q.logical_ram_pages != 0 and cur.range_size != 0) {
        const ps: u128 = physmem.PageSize;
        const req_bytes: u128 = @as(u128, q.logical_ram_pages) * ps;
        if (req_bytes < @as(u128, cur.range_size)) return true;
    }
    if (q.max_child_depth != 0) {
        if (q.max_child_depth == sent) {
            if (cur.current_depth < cur.max_child_depth) return true;
        } else if (q.max_child_depth < cur.max_child_depth) {
            return true;
        }
    }
    if (q.max_descendants != 0) {
        if (q.max_descendants == sent) {
            if (cur.max_descendants > 0) return true;
        } else if (q.max_descendants < cur.max_descendants) {
            return true;
        }
    }
    return false;
}

pub export fn proof_sbi_set_quota_quorum_and_shrink_guard() void {
    const qargs = iface.QuotaArgs{
        .target_cid = ziguard.any(u64),
        .max_ram_pages = ziguard.any(u64),
        .max_vcpus = ziguard.any(u64),
        .max_child_depth = ziguard.any(u64),
        .max_descendants = ziguard.any(u64),
        .pcpu_quota_pct = ziguard.any(u64),
        .logical_ram_pages = ziguard.any(u64),
    };
    const self_snap = anySnapshot();
    const child_snap = anySnapshot();

    // 1. Verify overflow-safe shrink detection against independent u128 spec.
    const got_self_shrink = quota.isShrinkingQuotaSnapshot(self_snap, qargs);
    const exp_self_shrink = specShrinking(self_snap, qargs);
    ziguard.assert(
        got_self_shrink == exp_self_shrink,
        "INV-QTA-002: isShrinkingQuotaSnapshot matches u128 overflow-free spec",
    );

    const fail_read = ziguard.any(bool);
    const has_parent = ziguard.any(bool);
    const sealed = ziguard.any(bool);
    const child_exists = ziguard.any(bool);
    const voting_stake = ziguard.any(bool);
    const sealed_stake = ziguard.any(bool);
    const is_steward = ziguard.any(bool);
    const is_standby = ziguard.any(bool);
    const quorum_ok = ziguard.any(bool);
    const outcome = ziguard.any(ApplyOutcome);

    const qa_ptr = ziguard.any(usize);
    qst = .{
        .fail_read = fail_read,
        .qargs = qargs,
        .has_parent = has_parent,
        .sealed = sealed,
        .self_snap = self_snap,
        .child_exists = child_exists,
        .child_snap = child_snap,
        .child_voting_stake = voting_stake,
        .child_sealed_stake = sealed_stake,
        .child_steward = is_steward,
        .child_standby = is_standby,
        .quorum_ok = quorum_ok,
        .apply_outcome = outcome,
        .expected_a0 = qa_ptr,
    };

    quota.handleSetQuotaWith(MockQuotaOps, 1, 1, 1, qa_ptr);

    // Universal invariants on every path.
    ziguard.assert(
        qst.refs == 0 and qst.replied and qst.reply_val == 0,
        "INV-QTA-001: refcount balanced and reply always written",
    );

    if (fail_read) {
        ziguard.assert(
            qst.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                qst.apply_calls == 0 and qst.quorum_checks == 0,
            "INV-QTA-001: faulting QuotaArgs read returns INVALID_ADDRESS",
        );
    } else if (qargs.target_cid == guest.CID_PARENT) {
        ziguard.assert(
            qst.reply_err == sbi.SBI_ERR_DENIED and qst.violations == 1 and
                qst.viol_cid == guest.CID_PARENT and qst.apply_calls == 0,
            "INV-QTA-003: CID_PARENT SET_QUOTA traps and fails closed",
        );
    } else if (qargs.target_cid == guest.CID_SELF) {
        const need_q = !has_parent and sealed and exp_self_shrink;
        if (need_q and !quorum_ok) {
            ziguard.assert(
                qst.quorum_checks == 1 and
                    qst.quorum_cid == guest.CID_SELF and
                    qst.quorum_op == .root_quota_steward and
                    qst.reply_err == sbi.SBI_ERR_DENIED and
                    qst.apply_calls == 0,
                "INV-QTA-004: sealed Root self-shrink requires Steward quorum",
            );
        } else {
            const exp_err: isize = switch (outcome) {
                .ok => sbi.SBI_SUCCESS,
                .access_denied => sbi.SBI_ERR_DENIED,
                .invalid_param => sbi.SBI_ERR_INVALID_PARAM,
                .out_of_mem => sbi.SBI_ERR_FAILED,
            };
            ziguard.assert(
                qst.apply_calls == 1 and qst.reply_err == exp_err and
                    qst.quorum_checks == @intFromBool(need_q),
                "INV-QTA-004: authorized CID_SELF SET_QUOTA maps exact result",
            );
        }
    } else {
        // target_cid >= CID_FIRST_CHILD
        if (!child_exists) {
            ziguard.assert(
                qst.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                    qst.apply_calls == 0 and qst.quorum_checks == 0,
                "INV-QTA-005: missing child CID returns INVALID_PARAM",
            );
        } else {
            const chg_stake = voting_stake and qargs.max_ram_pages != 0 and
                qargs.max_ram_pages != child_snap.max_ram_pages and
                (sealed_stake or child_snap.max_ram_pages != 0);
            const need_q = sealed and
                (((is_steward or is_standby) and
                    specShrinking(child_snap, qargs)) or chg_stake);
            if (need_q and !quorum_ok) {
                ziguard.assert(
                    qst.quorum_checks == 1 and
                        qst.quorum_cid == qargs.target_cid and
                        qst.quorum_op == .root_quota_steward and
                        qst.reply_err == sbi.SBI_ERR_DENIED and
                        qst.apply_calls == 0,
                    "INV-QTA-005: sealed Steward/Standby/Stake guard blocks",
                );
            } else {
                const exp_err: isize = switch (outcome) {
                    .ok => sbi.SBI_SUCCESS,
                    .access_denied => sbi.SBI_ERR_DENIED,
                    .invalid_param => sbi.SBI_ERR_INVALID_PARAM,
                    .out_of_mem => sbi.SBI_ERR_FAILED,
                };
                ziguard.assert(
                    qst.apply_calls == 1 and qst.reply_err == exp_err and
                        qst.quorum_checks == @intFromBool(need_q),
                    "INV-QTA-005: authorized child SET_QUOTA maps exact result",
                );
            }
        }
    }

    ziguard.cover(fail_read);
    ziguard.cover(!fail_read and qargs.target_cid == guest.CID_PARENT);
    ziguard.cover(!fail_read and qargs.target_cid == guest.CID_SELF and
        !has_parent and sealed and exp_self_shrink and !quorum_ok);
    ziguard.cover(!fail_read and qargs.target_cid >= guest.CID_FIRST_CHILD and
        child_exists and sealed and voting_stake and !quorum_ok and
        qst.reply_err == sbi.SBI_ERR_DENIED);
    ziguard.cover(!fail_read and qargs.target_cid >= guest.CID_FIRST_CHILD and
        child_exists and sealed and is_steward and !quorum_ok and
        qst.reply_err == sbi.SBI_ERR_DENIED);
    ziguard.cover(qst.apply_calls == 1 and qst.reply_err == sbi.SBI_SUCCESS);
    ziguard.cover(qst.apply_calls == 1 and qst.reply_err == sbi.SBI_ERR_FAILED);
}
