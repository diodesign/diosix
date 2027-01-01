// Formal verification proofs for `DIOSIX.SEAL_CHARTER` and
// `DIOSIX.RATIFY_CHARTER` handlers (`hypervisor/core/sbi/charter.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const charter = hv.sbi_charter;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockState = struct {
    // Symbolic inputs & fault toggles
    containment_ok: bool = true,
    has_parent: bool = false,
    is_steward: bool = false,
    local_cid: usize = 2,
    snap_args: iface.CharterArgs = .{},
    in_args: iface.CharterArgs = .{},
    fail_write: bool = false,
    fail_read: bool = false,
    charter_sealed: bool = false,
    has_amend_quorum: bool = false,
    dma_pre: bool = false,
    dma_in_barrier: bool = false,
    has_global_root: bool = false,
    global_root_is_self: bool = true,
    global_root_ref_ok: bool = true,
    fail_capture_self: bool = false,
    fail_capture_root: bool = false,
    fail_seal_or_amend: bool = false,
    vote_ret: usize = 1,

    // Observed security & forwarding state
    enforce_calls: u8 = 0,
    enforce_a1: usize = 0,
    violations: u8 = 0,
    viol_fid: usize = 0,
    barrier_depth: i8 = 0,
    barrier_begins: u8 = 0,
    root_refs: i8 = 0,
    dma_calls: u8 = 0,
    revoke_calls: u8 = 0,
    revoke_under_barrier: bool = true,
    capture_calls: u8 = 0,
    capture_under_barrier: bool = true,
    quorum_checks: u8 = 0,
    quorum_cid: usize = 0,
    quorum_op: ?iface.CharterRatifyOp = null,
    seal_calls: u8 = 0,
    seal_under_barrier: bool = false,
    seal_is_root: bool = false,
    seal_is_steward: bool = false,
    seal_req: u16 = 0,
    seal_tot: u16 = 0,
    wrote_args: bool = false,
    wrote_a0: usize = 0,
    read_a0: usize = 0,
    vote_calls: u8 = 0,
    vote_cid: usize = 0,
    vote_arg: iface.PackedRatifyArg = .{
        .target_cid = 0,
        .op = .steward_default,
        .aux_cid = 0,
    },
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var st: MockState = .{};

const MockCharterOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn getGuest(vc: u8) u8 {
        ziguard.assert(vc == 1, "INV-CHR-001: vcore handle");
        return 1;
    }
    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn enforceSealContainment(g: u8, a1: usize) bool {
        ziguard.assert(g == 1, "INV-CHR-001: seal containment on caller");
        st.enforce_calls += 1;
        st.enforce_a1 = a1;
        return st.containment_ok;
    }
    pub fn enforceRatifyContainment(g: u8, a0: usize) bool {
        ziguard.assert(g == 1, "INV-CHR-001: ratify containment on caller");
        st.enforce_calls += 1;
        st.enforce_a1 = a0;
        return st.containment_ok;
    }
    pub fn hasParent(g: u8) bool {
        ziguard.assert(g == 1, "INV-CHR-001: hasParent on caller");
        return st.has_parent;
    }
    pub fn isSteward(g: u8) bool {
        ziguard.assert(g == 1, "INV-CHR-001: isSteward on caller");
        return st.is_steward;
    }
    pub fn localCid(g: u8) usize {
        ziguard.assert(g == 1, "INV-CHR-001: localCid on caller");
        return st.local_cid;
    }
    pub fn recordViolation(g: u8, fid: usize, _: usize) void {
        ziguard.assert(g == 1, "INV-CHR-001: violation on caller");
        st.violations += 1;
        st.viol_fid = fid;
    }
    pub fn snapshotArgs() iface.CharterArgs {
        return st.snap_args;
    }
    pub fn isCharterSealed() bool {
        return st.charter_sealed;
    }
    pub fn hasQuorumOp(cid: usize, op: iface.CharterRatifyOp) bool {
        st.quorum_checks += 1;
        st.quorum_cid = cid;
        st.quorum_op = op;
        return st.has_amend_quorum;
    }
    pub fn beginSealBarrier() void {
        st.barrier_depth += 1;
        st.barrier_begins += 1;
    }
    pub fn endSealBarrier() void {
        st.barrier_depth -= 1;
    }
    pub fn loadGlobalRootVm() ?u8 {
        if (!st.has_global_root) return null;
        return if (st.global_root_is_self) 1 else 2;
    }
    pub fn tryAcquireRef(g: u8) bool {
        ziguard.assert(g == 2, "INV-CHR-002: acquire distinct global root");
        if (!st.global_root_ref_ok) return false;
        st.root_refs += 1;
        return true;
    }
    pub fn releaseRef(g: u8) void {
        ziguard.assert(g == 2, "INV-CHR-002: release global root");
        st.root_refs -= 1;
    }
    pub fn writeCharterArgs(
        g: u8,
        a0: usize,
        out_args: iface.CharterArgs,
    ) anyerror!void {
        ziguard.assert(g == 1, "INV-CHR-001: writeCharterArgs on caller");
        st.wrote_a0 = a0;
        if (st.fail_write) return error.Fault;
        ziguard.assert(
            out_args.is_sealed == st.snap_args.is_sealed and
                out_args.failover_epoch == st.snap_args.failover_epoch,
            "INV-CHR-003: snapshot forwarded verbatim",
        );
        st.wrote_args = true;
    }
    pub fn readCharterArgs(g: u8, a0: usize) anyerror!iface.CharterArgs {
        ziguard.assert(g == 1, "INV-CHR-001: readCharterArgs on caller");
        st.read_a0 = a0;
        if (st.fail_read) return error.Fault;
        return st.in_args;
    }
    pub fn hasUnisolatedDmaGuest(g: u8) bool {
        ziguard.assert(g == 1, "INV-CHR-001: dma check on caller");
        st.dma_calls += 1;
        return if (st.barrier_depth == 0) st.dma_pre else st.dma_in_barrier;
    }
    pub fn revokeParentForeignMaps(g: u8) void {
        ziguard.assert(g == 1 or g == 2, "INV-CHR-004: revoke target");
        if (st.barrier_depth <= 0) st.revoke_under_barrier = false;
        st.revoke_calls += 1;
    }
    pub fn captureAllStewardsForRoot(g: u8) anyerror!void {
        ziguard.assert(g == 1 or g == 2, "INV-CHR-004: capture target");
        if (st.barrier_depth <= 0) st.capture_under_barrier = false;
        st.capture_calls += 1;
        if (g == 1 and st.fail_capture_self) return error.CaptureFailed;
        if (g == 2 and st.fail_capture_root) return error.CaptureFailed;
    }
    pub fn sealOrAmend(
        is_root: bool,
        is_steward: bool,
        args: iface.CharterArgs,
    ) charter.state.SealError!void {
        ziguard.assert(
            args.standby_replicas == st.in_args.standby_replicas,
            "INV-CHR-008: sealOrAmend forwards exact standby_replicas",
        );
        st.seal_calls += 1;
        st.seal_under_barrier = (st.barrier_depth == 1);
        st.seal_is_root = is_root;
        st.seal_is_steward = is_steward;
        st.seal_req = args.quorum_required;
        st.seal_tot = args.quorum_total;
        if (st.fail_seal_or_amend) return error.NeedQuorum;
    }
    pub fn recordVote(cid: usize, arg: iface.PackedRatifyArg) usize {
        st.vote_calls += 1;
        st.vote_cid = cid;
        st.vote_arg = arg;
        return st.vote_ret;
    }
};

pub export fn proof_charter_seal_and_ratify_handlers() void {
    // Part A: `handleSealCharterWith` full symbolic security & rollback proof.
    const a0 = ziguard.any(usize);
    const a1 = ziguard.any(usize);
    const c_ok = ziguard.any(bool);
    const has_p = ziguard.any(bool);
    const is_stew = ziguard.any(bool);
    const sealed = ziguard.any(bool);
    const has_q = ziguard.any(bool);
    const f_write = ziguard.any(bool);
    const f_read = ziguard.any(bool);
    const dma_pre = ziguard.any(bool);
    const dma_bar = ziguard.any(bool);
    const has_gr = ziguard.any(bool);
    const gr_self = ziguard.any(bool);
    const gr_ref = ziguard.any(bool);
    const f_cap_s = ziguard.any(bool);
    const f_cap_r = ziguard.any(bool);
    const f_seal = ziguard.any(bool);

    var in_args = iface.CharterArgs{
        .quorum_required = ziguard.anyRange(u16, 0, 64),
        .quorum_total = ziguard.anyRange(u16, 0, 64),
        .standby_replicas = ziguard.anyRange(u16, 0, 4),
    };
    const nz_hash = ziguard.any(bool);
    if (nz_hash) in_args.charter_hash[0] = 0xab;

    const snap = iface.CharterArgs{
        .is_sealed = if (sealed) 1 else 0,
        .failover_epoch = ziguard.any(u64),
    };

    st = .{
        .containment_ok = c_ok,
        .has_parent = has_p,
        .is_steward = is_stew,
        .snap_args = snap,
        .in_args = in_args,
        .fail_write = f_write,
        .fail_read = f_read,
        .charter_sealed = sealed,
        .has_amend_quorum = has_q,
        .dma_pre = dma_pre,
        .dma_in_barrier = dma_bar,
        .has_global_root = has_gr,
        .global_root_is_self = gr_self,
        .global_root_ref_ok = gr_ref,
        .fail_capture_self = f_cap_s,
        .fail_capture_root = f_cap_r,
        .fail_seal_or_amend = f_seal,
    };

    charter.handleSealCharterWith(MockCharterOps, 1, 1, a0, a1);

    ziguard.assert(
        st.replied and st.barrier_depth == 0 and st.root_refs == 0 and
            st.enforce_calls == 1 and st.enforce_a1 == a1,
        "INV-CHR-001: SEAL_CHARTER balances barrier/refs and checks policy",
    );

    const params_ok = in_args.quorum_required >= 1 and
        in_args.quorum_required <= in_args.quorum_total and
        in_args.quorum_total <= charter.MAX_STEWARD_QUORUM_TOTAL and nz_hash;
    const pre_auth_ok = if (!sealed)
        !has_p
    else
        (is_stew and has_q);

    if (!c_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.barrier_begins == 0 and
                st.seal_calls == 0 and st.revoke_calls == 0,
            "INV-CHR-002: containment deny stops SEAL_CHARTER immediately",
        );
    } else if (has_p and !is_stew) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.barrier_begins == 0 and
                st.seal_calls == 0 and
                (st.violations == (if (a1 != 0) @as(u8, 1) else 0)),
            "INV-CHR-002: non-steward child denied and trapped on write",
        );
    } else if (a1 == 0) {
        ziguard.assert(
            st.barrier_begins == 0 and st.seal_calls == 0 and
                st.revoke_calls == 0,
            "INV-CHR-003: query never enters barrier or mutates charter",
        );
        if (a0 != 0 and f_write) {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS,
                "INV-CHR-003: query write fault returns INVALID_ADDRESS",
            );
        } else {
            ziguard.assert(
                st.reply_err == sbi.SBI_SUCCESS and
                    st.reply_val == snap.is_sealed and
                    st.wrote_args == (a0 != 0),
                "INV-CHR-003: query returns exact sealed status",
            );
        }
    } else if (f_read) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                st.read_a0 == a0 and st.barrier_begins == 0,
            "INV-CHR-004: read fault returns INVALID_ADDRESS",
        );
    } else if (!params_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                st.barrier_begins == 0 and st.seal_calls == 0,
            "INV-CHR-004: invalid quorum/hash returns INVALID_PARAM",
        );
    } else if (!pre_auth_ok) {
        // Mutation test for Bug 1a: unauthorized seal/amend MUST NEVER
        // enter seal barrier, revoke foreign maps, or lock golden images!
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.barrier_begins == 0 and
                st.revoke_calls == 0 and st.capture_calls == 0 and
                st.seal_calls == 0,
            "INV-CHR-005: unauthorized seal/amend triggers zero side effects",
        );
        if (sealed and is_stew) {
            ziguard.assert(
                st.quorum_checks == 1 and st.quorum_cid == guest.CID_SELF and
                    st.quorum_op == .amend_charter,
                "INV-CHR-005: post-seal Steward checks amend_charter quorum",
            );
        }
    } else if (dma_pre or dma_bar) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.revoke_calls == 0 and
                st.capture_calls == 0 and st.seal_calls == 0,
            "INV-CHR-006: unisolated DMA blocks sealing before revoke/seal",
        );
    } else {
        const self_fail = !has_p and f_cap_s;
        const root_visit = !self_fail and has_gr and !gr_self and gr_ref;
        const root_fail = root_visit and f_cap_r;
        const exp_rev: u8 = @as(u8, @intFromBool(!has_p)) +
            @as(u8, @intFromBool(root_visit));
        ziguard.assert(
            st.barrier_begins == 1 and st.revoke_under_barrier and
                st.capture_under_barrier and st.revoke_calls == exp_rev,
            "INV-CHR-007: revoke/capture always execute inside seal barrier",
        );
        if (self_fail or root_fail) {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_FAILED and st.seal_calls == 0,
                "INV-CHR-007: golden capture failure aborts before sealOrAmend",
            );
        } else if (f_seal) {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_DENIED and st.seal_calls == 1 and
                    st.seal_under_barrier,
                "INV-CHR-008: sealOrAmend failure returns DENIED",
            );
        } else {
            ziguard.assert(
                st.reply_err == sbi.SBI_SUCCESS and st.reply_val == 1 and
                    st.seal_calls == 1 and st.seal_under_barrier and
                    st.seal_is_root == !has_p and
                    st.seal_is_steward == is_stew and
                    st.seal_req == in_args.quorum_required and
                    st.seal_tot == in_args.quorum_total,
                "INV-CHR-008: authorized seal/amend forwards exact parameters",
            );
        }
    }

    // Part B: `handleRatifyCharterWith` full symbolic proof.
    const r_a0 = ziguard.any(usize);
    const r_c_ok = ziguard.any(bool);
    const r_stew = ziguard.any(bool);
    const r_cid = ziguard.any(usize);
    const r_ret = ziguard.anyRange(usize, 0, 62);
    st = .{
        .containment_ok = r_c_ok,
        .is_steward = r_stew,
        .local_cid = r_cid,
        .vote_ret = r_ret,
    };
    charter.handleRatifyCharterWith(MockCharterOps, 1, 1, r_a0);
    const cid_ok = r_cid >= guest.CID_FIRST_CHILD and
        r_cid < charter.MAX_STEWARD_CID_EXCL;
    const raw_u64: u64 = @intCast(r_a0);
    const op_byte: u8 = @truncate(raw_u64 >> 32);
    const unpack_ok = (raw_u64 >> 56) == 0 and op_byte <= 8;

    ziguard.assert(
        st.replied and st.enforce_calls == 1,
        "INV-CHR-009: RATIFY_CHARTER enforces containment and replies",
    );
    if (!r_c_ok or !r_stew or !cid_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.vote_calls == 0,
            "INV-CHR-009: non-steward or OOB CID denied without voting",
        );
    } else if (!unpack_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.vote_calls == 0,
            "INV-CHR-009: malformed packed ratify arg rejected",
        );
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.reply_val == r_ret and
                st.vote_calls == 1 and st.vote_cid == r_cid and
                st.vote_arg.target_cid == @as(u32, @truncate(raw_u64)) and
                @backingInt(st.vote_arg.op) == op_byte and
                st.vote_arg.aux_cid == @as(u16, @truncate(raw_u64 >> 40)),
            "INV-CHR-009: valid ratify vote forwards exact decoded fields",
        );
    }

    ziguard.cover(c_ok and !has_p and a1 != 0 and !sealed and params_ok and
        !dma_pre and !dma_bar and !f_cap_s and !f_seal);
    ziguard.cover(c_ok and has_p and is_stew and a1 != 0 and !sealed and
        params_ok);
    ziguard.cover(c_ok and !has_p and !is_stew and a1 != 0 and sealed and
        params_ok);
    ziguard.cover(c_ok and has_p and is_stew and a1 != 0 and sealed and
        has_q and params_ok and !dma_pre and !dma_bar and !f_cap_r and !f_seal);
    ziguard.cover(r_c_ok and r_stew and cid_ok and unpack_ok);
    ziguard.cover(r_c_ok and r_stew and cid_ok and !unpack_ok);
}
