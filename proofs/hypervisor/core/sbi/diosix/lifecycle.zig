// Formal verification proofs for `DIOSIX.TERMINATE`, `DIOSIX.START`, and
// `launchPreparedChildWith` (`hypervisor/core/sbi/diosix/lifecycle.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const lifecycle = hv.sbi_diosix_lifecycle;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockState = struct {
    // Inputs / fault toggles
    containment_ok: bool = true,
    fail_read: bool = false,
    sargs: iface.StartArgs = .{ .child_id = 0, .entry_point = 0, .dtb_ptr = 0 },
    child_exists: bool = false,
    is_direct_child: bool = true,
    child_cid: usize = 2,
    child_arch: guest.TargetArch = .riscv64,
    sealed: bool = false,
    is_steward: bool = false,
    is_standby: bool = false,
    is_conf: bool = false,
    vcore_started: bool = false,
    pmp_unconf: bool = false,
    quorum_ok: bool = false,
    init_entry: usize = 0,
    init_dtb: usize = 0,
    fail_golden: bool = false,
    fail_queue: bool = false,
    expected_cid: usize = 0,
    expected_a0: usize = 0,

    // Observed state & security counters
    refs: i8 = 0,
    self_terminated: u8 = 0,
    self_exit_code: usize = 0,
    violations: u8 = 0,
    viol_fid: usize = 0,
    viol_detail: usize = 0,
    quorum_checks: u8 = 0,
    quorum_cid: usize = 0,
    quorum_op: ?iface.CharterRatifyOp = null,
    auto_reap: bool = true,
    child_terminated: u8 = 0,
    child_exit_code: usize = 0,
    child_deinited: u8 = 0,
    child_stopped: u8 = 0,
    tlb_inv: u8 = 0,
    conf_locking: bool = false,
    revoked_maps: u8 = 0,
    revoked_while_locked: bool = false,
    probed_blk: u8 = 0,
    golden_calls: u8 = 0,
    queue_calls: u8 = 0,
    fwd_entry: usize = 0,
    fwd_dtb: usize = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var st: MockState = .{};

const MockOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn enforceStartContainment(g: u8) bool {
        ziguard.assert(g == 1, "INV-LFC-001: containment checked on caller");
        return st.containment_ok;
    }
    pub fn readStartArgs(g: u8, a0: usize) anyerror!iface.StartArgs {
        ziguard.assert(
            g == 1 and a0 == st.expected_a0,
            "INV-LFC-001: StartArgs read from caller at exact a0",
        );
        if (st.fail_read) return error.Fault;
        return st.sargs;
    }
    pub fn acquireGuestByCid(g: u8, cid: usize) ?u8 {
        ziguard.assert(
            g == 1 and cid == st.expected_cid,
            "INV-LFC-001: acquire on caller forwards exact cid",
        );
        if (!st.child_exists) return null;
        st.refs += 1;
        return 2;
    }
    pub fn releaseRef(g: u8) void {
        ziguard.assert(g == 2, "INV-LFC-001: release acquired child");
        st.refs -= 1;
    }
    pub fn isDirectChild(p: u8, c: u8) bool {
        ziguard.assert(p == 1 and c == 2 and st.refs == 1, "INV-LFC-001: ref");
        return st.is_direct_child;
    }
    pub fn localCid(c: u8) usize {
        ziguard.assert(c == 2 and st.refs == 1, "INV-LFC-001: ref");
        return st.child_cid;
    }
    pub fn targetArch(c: u8) guest.TargetArch {
        ziguard.assert(c == 2 and st.refs == 1, "INV-LFC-001: ref");
        return st.child_arch;
    }
    pub fn isCharterSealed() bool {
        return st.sealed;
    }
    pub fn isSteward(c: u8) bool {
        ziguard.assert(c == 2, "INV-LFC-001: child handle");
        return st.is_steward;
    }
    pub fn isStandbyRoot(c: u8) bool {
        ziguard.assert(c == 2, "INV-LFC-001: child handle");
        return st.is_standby;
    }
    pub fn isConfidential(c: u8) bool {
        ziguard.assert(c == 2, "INV-LFC-001: child handle");
        return st.is_conf;
    }
    pub fn hasAnyVcoreStarted(c: u8) bool {
        ziguard.assert(c == 2, "INV-LFC-001: child handle");
        return st.vcore_started;
    }
    pub fn isUnconfiguredUntrustedPmp(c: u8) bool {
        ziguard.assert(c == 2, "INV-LFC-001: child handle");
        return st.pmp_unconf;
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
    pub fn recordViolation(_: u8, fid: usize, detail: usize) void {
        st.violations += 1;
        st.viol_fid = fid;
        st.viol_detail = detail;
    }
    pub fn terminateOrRestartSelf(g: u8, code: usize) void {
        ziguard.assert(g == 1, "INV-LFC-002: self terminate on caller");
        st.self_terminated += 1;
        st.self_exit_code = code;
    }
    pub fn setAutoReap(c: u8, v: bool) void {
        ziguard.assert(c == 2, "INV-LFC-002: auto_reap on child");
        st.auto_reap = v;
    }
    pub fn terminateWithCode(c: u8, code: usize) void {
        ziguard.assert(c == 2 and st.refs == 1, "INV-LFC-002: ref held");
        st.child_terminated += 1;
        st.child_exit_code = code;
    }
    pub fn deinitChild(c: u8) void {
        ziguard.assert(c == 2 and st.refs == 1, "INV-LFC-002: ref held");
        st.child_deinited += 1;
    }
    pub fn stopChild(c: u8) void {
        ziguard.assert(c == 2, "INV-LFC-003: stopChild");
        st.child_stopped += 1;
    }
    pub fn invalidateRemoteStage2Tlbs() void {
        st.tlb_inv += 1;
    }
    pub fn initialEntryPoint(c: u8) usize {
        ziguard.assert(c == 2, "INV-LFC-003: initialEntryPoint");
        return st.init_entry;
    }
    pub fn initialDtbPtr(c: u8) usize {
        ziguard.assert(c == 2, "INV-LFC-003: initialDtbPtr");
        return st.init_dtb;
    }
    pub fn setConfidentialLocking(c: u8, v: bool) void {
        ziguard.assert(c == 2, "INV-LFC-004: setConfidentialLocking");
        st.conf_locking = v;
    }
    pub fn revokeParentForeignMaps(p: u8, c: u8) void {
        ziguard.assert(p == 1 and c == 2, "INV-LFC-004: revoke parent->child");
        st.revoked_maps += 1;
        st.revoked_while_locked = st.conf_locking;
    }
    pub fn probeBackingFromBootRam(c: u8) void {
        ziguard.assert(c == 2, "INV-LFC-004: probeBacking");
        st.probed_blk += 1;
    }
    pub fn captureStewardGolden(c: u8, entry: usize, dtb: usize) anyerror!void {
        ziguard.assert(c == 2, "INV-LFC-004: captureStewardGolden");
        st.golden_calls += 1;
        st.fwd_entry = entry;
        st.fwd_dtb = dtb;
        if (st.fail_golden) return error.GoldenFailed;
    }
    pub fn tryResetAndQueuePrimary(c: u8, entry: usize, dtb: usize) bool {
        ziguard.assert(c == 2, "INV-LFC-004: tryResetAndQueuePrimary");
        st.queue_calls += 1;
        st.fwd_entry = entry;
        st.fwd_dtb = dtb;
        return !st.fail_queue;
    }
};

pub export fn proof_lifecycle_terminate_start_and_launch() void {
    // Part A: `handleTerminateWith` across full symbolic CID and role space.
    const t_cid = ziguard.any(usize);
    const exit_code = ziguard.any(usize);
    const t_exists = ziguard.any(bool);
    const t_steward = ziguard.any(bool);
    const t_standby = ziguard.any(bool);
    const t_quorum = ziguard.any(bool);

    st = .{
        .child_exists = t_exists,
        .is_steward = t_steward,
        .is_standby = t_standby,
        .quorum_ok = t_quorum,
        .expected_cid = t_cid,
    };
    lifecycle.handleTerminateWith(MockOps, 1, 1, 1, t_cid, exit_code);
    ziguard.assert(
        st.refs == 0,
        "INV-LFC-001: handleTerminateWith balances refcount on all paths",
    );
    if (t_cid == guest.CID_SELF) {
        ziguard.assert(
            st.self_terminated == 1 and st.self_exit_code == exit_code and
                st.child_terminated == 0,
            "INV-LFC-002: CID_SELF routes to terminateOrRestartSelf",
        );
    } else if (t_cid == guest.CID_PARENT) {
        ziguard.assert(
            st.violations == 1 and st.viol_fid == iface.DIOSIX.TERMINATE and
                st.replied and st.reply_err == sbi.SBI_ERR_DENIED and
                st.child_terminated == 0 and st.self_terminated == 0,
            "INV-LFC-002: CID_PARENT terminate traps and fails closed",
        );
    } else if (!t_exists) {
        ziguard.assert(
            st.replied and st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                st.child_terminated == 0,
            "INV-LFC-002: unknown child CID returns INVALID_PARAM",
        );
    } else if ((t_steward or t_standby) and !t_quorum) {
        ziguard.assert(
            st.quorum_checks == 1 and st.quorum_cid == t_cid and
                st.quorum_op == .root_terminate_steward and
                st.replied and st.reply_err == sbi.SBI_ERR_DENIED and
                st.child_terminated == 0 and st.child_deinited == 0,
            "INV-LFC-002: steward/standby terminate requires quorum",
        );
    } else {
        ziguard.assert(
            !st.auto_reap and st.child_terminated == 1 and
                st.child_exit_code == exit_code and st.child_deinited == 1 and
                st.replied and st.reply_err == sbi.SBI_SUCCESS,
            "INV-LFC-002: authorized child terminate reaps cleanly",
        );
    }

    // Part B: `handleStartWith` + `launchPreparedChildWith` end-to-end.
    const sargs = iface.StartArgs{
        .child_id = ziguard.any(u64),
        .entry_point = ziguard.any(u64),
        .dtb_ptr = ziguard.any(u64),
    };
    const c_ok = ziguard.any(bool);
    const f_read = ziguard.any(bool);
    const s_exists = ziguard.any(bool);
    const direct = ziguard.any(bool);
    const s_cid = ziguard.any(usize);
    const s_arch = ziguard.any(guest.TargetArch);
    const s_sealed = ziguard.any(bool);
    const s_steward = ziguard.any(bool);
    const s_standby = ziguard.any(bool);
    const s_conf = ziguard.any(bool);
    const s_started = ziguard.any(bool);
    const s_pmp = ziguard.any(bool);
    const init_e = ziguard.any(usize);
    const init_d = ziguard.any(usize);
    const f_gold = ziguard.any(bool);
    const f_queue = ziguard.any(bool);

    const start_a0 = ziguard.any(usize);
    st = .{
        .containment_ok = c_ok,
        .fail_read = f_read,
        .sargs = sargs,
        .child_exists = s_exists,
        .is_direct_child = direct,
        .child_cid = s_cid,
        .child_arch = s_arch,
        .sealed = s_sealed,
        .is_steward = s_steward,
        .is_standby = s_standby,
        .is_conf = s_conf,
        .vcore_started = s_started,
        .pmp_unconf = s_pmp,
        .init_entry = init_e,
        .init_dtb = init_d,
        .fail_golden = f_gold,
        .fail_queue = f_queue,
        .expected_cid = @intCast(sargs.child_id),
        .expected_a0 = start_a0,
    };
    lifecycle.handleStartWith(MockOps, 1, 1, 1, start_a0);

    ziguard.assert(
        st.refs == 0 and st.replied,
        "INV-LFC-003: handleStartWith balances refcount and replies",
    );
    if (!c_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.queue_calls == 0,
            "INV-LFC-003: containment deny blocks START",
        );
    } else if (f_read) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.queue_calls == 0,
            "INV-LFC-003: faulting StartArgs returns INVALID_ADDRESS",
        );
    } else if ((sargs.entry_point & 1) != 0 or (sargs.dtb_ptr & 3) != 0) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.queue_calls == 0,
            "INV-LFC-003: unaligned entry/dtb rejected with INVALID_PARAM",
        );
    } else if (!s_exists) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.queue_calls == 0,
            "INV-LFC-003: missing child returns INVALID_PARAM",
        );
    } else if (sargs.child_id < guest.CID_FIRST_CHILD or !direct) {
        ziguard.assert(
            st.violations == 1 and st.viol_fid == iface.DIOSIX.START and
                st.reply_err == sbi.SBI_ERR_DENIED and st.queue_calls == 0,
            "INV-LFC-003: non-child START traps and fails closed",
        );
    } else if (s_arch == .aarch64 or s_arch == .x86_64) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_NOT_SUPPORTED and st.queue_calls == 0,
            "INV-LFC-003: unsupported arch returns NOT_SUPPORTED",
        );
    } else if (((s_steward or s_standby) and s_sealed) or
        (s_conf and s_started) or s_pmp)
    {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.queue_calls == 0,
            "INV-LFC-003: sealed steward/started conf/unconf PMP denied",
        );
    } else {
        const rev = s_conf or s_steward or s_standby;
        const exp_e: usize = if (sargs.entry_point != 0)
            @intCast(sargs.entry_point)
        else
            init_e;
        const exp_d: usize = if (sargs.dtb_ptr != 0 or sargs.entry_point != 0)
            @intCast(sargs.dtb_ptr)
        else
            init_d;
        ziguard.assert(
            st.child_stopped == 1 and st.tlb_inv == 1 and st.probed_blk == 1,
            "INV-LFC-004: START stops child, shoots TLBs, probes backing",
        );
        if (rev) {
            ziguard.assert(
                st.revoked_maps == 1 and st.revoked_while_locked,
                "INV-LFC-004: foreign maps revoked under confidential_locking",
            );
        }
        if (s_steward and f_gold) {
            ziguard.assert(
                !st.conf_locking and st.reply_err == sbi.SBI_ERR_FAILED and
                    st.queue_calls == 0 and st.fwd_entry == exp_e and
                    st.fwd_dtb == exp_d,
                "INV-LFC-004: golden failure clears locking and returns FAILED",
            );
        } else if (f_queue) {
            ziguard.assert(
                !st.conf_locking and st.reply_err == sbi.SBI_ERR_DENIED and
                    st.queue_calls == 1 and st.fwd_entry == exp_e and
                    st.fwd_dtb == exp_d,
                "INV-LFC-004: queue failure clears locking and returns DENIED",
            );
        } else {
            ziguard.assert(
                st.conf_locking == rev and st.reply_err == sbi.SBI_SUCCESS and
                    st.reply_val == s_cid and st.fwd_entry == exp_e and
                    st.fwd_dtb == exp_d,
                "INV-LFC-004: START succeeds with exact entry/dtb/cid",
            );
        }
    }

    ziguard.cover(t_cid == guest.CID_SELF);
    ziguard.cover(t_cid == guest.CID_PARENT);
    ziguard.cover(t_cid >= guest.CID_FIRST_CHILD and t_exists and t_steward and
        !t_quorum);
    ziguard.cover(st.reply_err == sbi.SBI_ERR_FAILED and s_steward);
    ziguard.cover(st.reply_err == sbi.SBI_ERR_DENIED and st.queue_calls == 1);
    ziguard.cover(st.reply_err == sbi.SBI_SUCCESS and s_conf);
}
