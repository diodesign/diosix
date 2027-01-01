// Formal verification proofs for `DIOSIX.SNAPSHOT` dispatch, vCPU CSR control,
// save, and resume (`hypervisor/core/sbi/snapshot.zig` & `snapshot/arch.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const snap_abi = iface.snapshot;
const rarch = @import("interface").riscv;
const sbi = hv.sbi;
const guest = hv.guest;
const vcore = hv.vcore;
const snapshot = hv.sbi_snapshot;
const policy = hv.snapshot_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockState = struct {
    containment_ok: bool = true,
    fail_read: bool = false,
    expected_a0: usize = 0,
    expected_dst_gpa: usize = 0,
    args: snap_abi.SnapshotArgs = .{ .target_cid = 0, .op = 0 },
    child_exists: bool = false,
    direct_child: bool = false,
    has_parent: bool = true,
    sec: policy.ChildSecurityFlags = .{},
    cont_mode: iface.ContainmentMode = .normal,
    arch: guest.TargetArch = .riscv64,
    guest_state: guest.GuestState = .valid,
    vcore_count: usize = 1,
    vcore_states: [2]vcore.VirtualCoreState = .{ .stopped, .stopped },
    vcore_mepcs: [2]u64 = .{ 0, 0 },
    fail_alloc: bool = false,
    fail_copy: bool = false,

    refs: i8 = 0,
    live_allocs: i8 = 0,
    live_buf_zeroed: bool = false,
    destroyed_zeroed: u8 = 0,
    lifecycle_locked: bool = false,
    vcores_locked: bool = false,
    replied: bool = false,
    reply_err: isize = 0,
    violations: u8 = 0,
    viol_fid: usize = 0,
    stopped: u8 = 0,
    revoked: u8 = 0,
    saved_devices: u8 = 0,
    restored_devices: u8 = 0,
    queued_vcpus: u8 = 0,
};

var st: MockState = .{};

const MockOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;
    pub const ArchStatePtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, _: usize) void {
        st.replied = true;
        st.reply_err = err;
    }
    pub fn enforceSnapshotContainment(g: u8) bool {
        ziguard.assert(g == 1, "INV-SNP-010: containment on parent");
        return st.containment_ok;
    }
    pub fn readSnapshotArgs(g: u8, a0: usize) !snap_abi.SnapshotArgs {
        ziguard.assert(g == 1 and a0 == st.expected_a0, "INV-SNP-010: a0");
        if (st.fail_read) return error.Fault;
        return st.args;
    }
    pub fn acquireGuestByCid(g: u8, cid: usize) ?u8 {
        ziguard.assert(
            g == 1 and cid == st.args.target_cid,
            "INV-SNP-010: cid",
        );
        if (!st.child_exists) return null;
        st.refs += 1;
        return 2;
    }
    pub fn acquireParent(c: u8) ?u8 {
        ziguard.assert(c == 2, "INV-SNP-010: acquireParent on child");
        if (!st.has_parent) return null;
        st.refs += 1;
        return 1;
    }
    pub fn releaseRef(g: u8) void {
        ziguard.assert((g == 1 or g == 2) and st.refs > 0, "INV-SNP-010: ref");
        st.refs -= 1;
    }
    pub fn isDirectChild(p: u8, c: u8) bool {
        ziguard.assert(p == 1 and c == 2, "INV-SNP-010: direct child");
        return st.direct_child;
    }
    pub fn recordViolation(g: u8, fid: usize, cid: usize) void {
        ziguard.assert(
            g == 1 and fid == iface.DIOSIX.SNAPSHOT and
                cid == st.args.target_cid,
            "INV-SNP-010: violation forwards SNAPSHOT & target_cid",
        );
        st.violations += 1;
        st.viol_fid = fid;
    }
    pub fn securityFlags(c: u8) policy.ChildSecurityFlags {
        ziguard.assert(c == 2, "INV-SNP-010: security flags on child");
        return st.sec;
    }
    pub fn effectiveContainmentMode(c: u8) iface.ContainmentMode {
        ziguard.assert(c == 2, "INV-SNP-010: containment on child");
        return st.cont_mode;
    }
    pub fn targetArch(c: u8) guest.TargetArch {
        ziguard.assert(c == 2, "INV-SNP-010: targetArch on child");
        return st.arch;
    }
    pub fn loadGuestState(c: u8) guest.GuestState {
        ziguard.assert(c == 2 and st.lifecycle_locked, "INV-SNP-011: state");
        return st.guest_state;
    }
    pub fn getVcoreCount(c: u8) usize {
        ziguard.assert(c == 2, "INV-SNP-010: vcore count");
        return st.vcore_count;
    }
    pub fn vcoreIterCount(c: u8) usize {
        ziguard.assert(c == 2 and st.vcores_locked, "INV-SNP-011: vc lock");
        return @min(st.vcore_count, 2);
    }
    pub fn stopChild(c: u8) void {
        ziguard.assert(c == 2, "INV-SNP-011: stopChild");
        st.stopped += 1;
    }
    pub fn invalidateRemoteStage2Tlbs() void {}
    pub fn revokeParentForeignMaps(p: u8, c: u8) void {
        ziguard.assert(p == 1 and c == 2, "INV-SNP-011: revoke maps");
        st.revoked += 1;
    }
    pub fn lockLifecycle(c: u8) u8 {
        ziguard.assert(
            c == 2 and !st.lifecycle_locked and !st.vcores_locked,
            "INV-SNP-011: lifecycle_lock ordered before vcores_lock",
        );
        st.lifecycle_locked = true;
        return 1;
    }
    pub fn unlockLifecycle(c: u8, s: u8) void {
        ziguard.assert(
            c == 2 and s == 1 and st.lifecycle_locked and !st.vcores_locked,
            "INV-SNP-011: lifecycle_unlock after vcores_unlock",
        );
        st.lifecycle_locked = false;
    }
    pub fn lockVcores(c: u8) u8 {
        ziguard.assert(c == 2 and !st.vcores_locked, "INV-SNP-011: vcores");
        st.vcores_locked = true;
        return 2;
    }
    pub fn unlockVcores(c: u8, s: u8) void {
        ziguard.assert(
            c == 2 and s == 2 and st.vcores_locked,
            "INV-SNP-011: unlock",
        );
        st.vcores_locked = false;
    }
    pub fn createArchState(g: u8) !u8 {
        ziguard.assert(g == 1, "INV-SNP-011: createArchState");
        if (st.fail_alloc) return error.OutOfMemory;
        st.live_allocs += 1;
        st.live_buf_zeroed = false;
        return 1;
    }
    pub fn destroyArchStateZeroed(g: u8, p: u8) void {
        ziguard.assert(
            g == 1 and p == 1 and st.live_allocs == 1,
            "INV-SNP-011: zeroed",
        );
        st.live_buf_zeroed = true;
        st.live_allocs -= 1;
        st.destroyed_zeroed += 1;
    }
    pub fn copyArchStateToGuest(g: u8, dst_gpa: usize, p: u8) !void {
        ziguard.assert(
            g == 1 and p == 1 and dst_gpa == st.expected_dst_gpa,
            "INV-SNP-011: copyToGuest forwards exact dst_gpa",
        );
        if (st.fail_copy) return error.Fault;
    }
    pub fn copyArchStateFromGuest(g: u8, src_gpa: usize, p: u8) !void {
        ziguard.assert(
            g == 1 and p == 1 and src_gpa == st.expected_dst_gpa,
            "INV-SNP-011: copyFromGuest forwards exact src_gpa",
        );
        return error.Fault;
    }
    pub fn readTime() u64 {
        return 100;
    }
    pub fn hostSupportsGuestFp() bool {
        return false;
    }
    pub fn hostSupportsGuestVector() bool {
        return false;
    }
    pub fn loadInitialEntry(_: u8) u64 {
        return 0;
    }
    pub fn loadInitialDtb(_: u8) u64 {
        return 0;
    }
    pub fn setInitialEntryDtb(_: u8, _: u64, _: u64) void {}
    pub fn storeInitialEntryDtb(_: u8, _: u64, _: u64) void {}
    pub fn setSnapVcpuCount(_: u8, _: u32) void {}
    pub fn snapMagic(_: u8) u64 {
        return 0;
    }
    pub fn snapVersion(_: u8) u32 {
        return 0;
    }
    pub fn snapVcpuCount(_: u8) u32 {
        return 0;
    }
    pub fn snapInitialEntry(_: u8) u64 {
        return 0;
    }
    pub fn snapInitialDtb(_: u8) u64 {
        return 0;
    }
    pub fn snapVcpuMstatus(_: u8, _: usize) u64 {
        return 0;
    }
    pub fn snapVcpuHstatus(_: u8, _: usize) u64 {
        return 0;
    }
    pub fn snapVcpuHvip(_: u8, _: usize) u64 {
        return 0;
    }
    pub fn snapVcpuMepc(_: u8, _: usize) u64 {
        return 0;
    }
    pub fn snapVcpuRunnable(_: u8, _: usize) u8 {
        return 0;
    }
    pub fn snapVcpuTimerDelta(_: u8, _: usize) u64 {
        return 0;
    }
    pub fn vcoreStateAt(_: u8, idx: usize) vcore.VirtualCoreState {
        return st.vcore_states[idx];
    }
    pub fn vcoreMepcAt(_: u8, idx: usize) u64 {
        return st.vcore_mepcs[idx];
    }
    pub fn captureVcpu(_: u8, _: usize, _: u8, _: bool, _: u64) void {}
    pub fn validateDevices(_: u8, _: u8) bool {
        return false;
    }
    pub fn saveDevices(c: u8, p: u8) void {
        ziguard.assert(c == 2 and p == 1, "INV-SNP-011: saveDevices");
        st.saved_devices += 1;
    }
    pub fn restoreDevices(_: u8, _: u8) void {
        st.restored_devices += 1;
    }
    pub fn rekeyRng(_: u8) void {}
    pub fn applyRestoredVcpu(
        _: u8,
        _: usize,
        _: u8,
        _: snapshot.RestoredVcpuControl,
    ) void {}
    pub fn queueResumedVcpu(c: u8, idx: usize) void {
        ziguard.assert(
            c == 2 and st.lifecycle_locked and st.vcores_locked,
            "INV-SNP-013: queueResumedVcpu under both locks",
        );
        st.vcore_states[idx] = .ready;
        st.queued_vcpus += 1;
    }
};

pub export fn proof_snapshot_dispatch_and_vcpu_control() void {
    const mepc = ziguard.any(u64);
    const runnable = ziguard.any(u8);
    const delta = ziguard.any(u64);
    const now = ziguard.any(u64);
    const ctrl = snapshot.computeRestoredVcpuControl(
        ziguard.any(u64),
        ziguard.any(u64),
        ziguard.any(u64),
        mepc,
        runnable,
        delta,
        now,
        ziguard.any(bool),
        ziguard.any(bool),
    );
    const mpp = ctrl.mstatus & rarch.MSTATUS.MPP_MASK;
    ziguard.assert(
        (mpp == rarch.MSTATUS.MPP_USER or
            mpp == rarch.MSTATUS.MPP_SUPERVISOR) and
            (ctrl.mstatus & rarch.MSTATUS.MIE) == 0 and
            (ctrl.hstatus & rarch.HSTATUS.SPV) != 0 and
            (ctrl.hvip & ~(rarch.HVIP.VSSIP | rarch.HVIP.VSTIP |
                rarch.HVIP.VSEIP)) == 0 and
            ctrl.timer_target == (now +| delta) and
            ctrl.state == (if (runnable != 0 and mepc != 0)
                vcore.VirtualCoreState.ready
            else
                vcore.VirtualCoreState.stopped),
        "INV-SNP-010: computeRestoredVcpuControl enforces CSR/timer/state",
    );

    const sec = policy.ChildSecurityFlags{
        .is_confidential = ziguard.any(bool),
        .is_steward = ziguard.any(bool),
        .is_standby_root = ziguard.any(bool),
        .is_dma_trusted = ziguard.any(bool),
    };
    const a0 = ziguard.any(usize);
    const args = snap_abi.SnapshotArgs{
        .target_cid = ziguard.any(u64),
        .op = ziguard.any(u64),
        .data_ptr = ziguard.any(u64),
        .data_len = ziguard.any(u64),
    };
    const cont_ok = ziguard.any(bool);
    const fail_rd = ziguard.any(bool);
    const c_ex = ziguard.any(bool);
    const c_dir = ziguard.any(bool);
    const cmode = ziguard.any(iface.ContainmentMode);
    const arch = ziguard.any(guest.TargetArch);
    const vcnt = ziguard.anyRange(usize, 0, 10);
    st = .{
        .containment_ok = cont_ok,
        .fail_read = fail_rd,
        .expected_a0 = a0,
        .expected_dst_gpa = args.data_ptr,
        .args = args,
        .child_exists = c_ex,
        .direct_child = c_dir,
        .sec = sec,
        .cont_mode = cmode,
        .arch = arch,
        .vcore_count = vcnt,
    };
    snapshot.handleSnapshotWith(MockOps, 1, 1, 1, a0);
    ziguard.assert(
        st.refs == 0 and st.live_allocs == 0 and !st.lifecycle_locked and
            !st.vcores_locked and st.replied,
        "INV-SNP-010: handleSnapshotWith balances refs/allocs/locks & replies",
    );
    const no_eff = st.stopped == 0 and st.saved_devices == 0 and
        st.restored_devices == 0 and st.queued_vcpus == 0;
    const op_pause = args.op == @backingInt(snap_abi.SnapshotOp.pause);
    const op_res = args.op == @backingInt(snap_abi.SnapshotOp.resume_guest);
    const op_save = args.op == @backingInt(snap_abi.SnapshotOp.save_arch);
    const op_rest = args.op == @backingInt(snap_abi.SnapshotOp.restore_arch);
    const op_ok = op_pause or op_res or op_save or op_rest;
    const forb = sec.is_confidential or sec.is_steward or
        sec.is_standby_root or sec.is_dma_trusted;
    if (!cont_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and no_eff,
            "INV-SNP-010: containment denies snapshot",
        );
    } else if (fail_rd) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and no_eff,
            "INV-SNP-010: read fault returns INVALID_ADDRESS",
        );
    } else if (!op_ok or !c_ex) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and no_eff,
            "INV-SNP-010: invalid op or missing child returns INVALID_PARAM",
        );
    } else if (args.target_cid < guest.CID_FIRST_CHILD or !c_dir) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1 and
                no_eff,
            "INV-SNP-010: non-child or cid<2 denied and records violation",
        );
    } else if (forb or (cmode == .jail and (op_rest or op_res))) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and no_eff,
            "INV-SNP-010: protected or jailed-restore/resume denied",
        );
    } else if (arch != .riscv64 or vcnt == 0 or
        vcnt > snap_abi.MAX_SNAPSHOT_VCPUS)
    {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_NOT_SUPPORTED and no_eff,
            "INV-SNP-010: non-riscv64 or out-of-range vcore_count unsupported",
        );
    } else if (op_pause) {
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.stopped == 1,
            "INV-SNP-010: authorized pause stops child and succeeds",
        );
    } else if (op_res) {
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.revoked == 1,
            "INV-SNP-010: authorized resume revokes parent maps and succeeds",
        );
    }
    ziguard.cover(st.reply_err == sbi.SBI_SUCCESS and op_pause);
    ziguard.cover(st.violations == 1 and st.viol_fid == iface.DIOSIX.SNAPSHOT);
    ziguard.cover(st.reply_err == sbi.SBI_ERR_NOT_SUPPORTED);
    ziguard.cover(cont_ok and !fail_rd and !op_ok);
}

pub export fn proof_snapshot_save_and_resume() void {
    const s_ptr = ziguard.any(u64);
    const s_len = ziguard.any(u64);
    const s_sec = policy.ChildSecurityFlags{
        .is_confidential = ziguard.any(bool),
        .is_steward = ziguard.any(bool),
        .is_standby_root = ziguard.any(bool),
        .is_dma_trusted = ziguard.any(bool),
    };
    st = .{
        .expected_dst_gpa = s_ptr,
        .sec = s_sec,
        .vcore_count = ziguard.anyRange(usize, 1, 2),
        .vcore_states = .{
            if (ziguard.any(bool)) .ready else .stopped,
            .stopped,
        },
        .vcore_mepcs = .{ ziguard.any(u64), 0 },
        .fail_alloc = ziguard.any(bool),
        .fail_copy = ziguard.any(bool),
    };
    const s_rc = snapshot.saveChildArchStateWith(MockOps, 1, 2, s_ptr, s_len);
    ziguard.assert(
        st.live_allocs == 0 and !st.vcores_locked and !st.lifecycle_locked,
        "INV-SNP-011: saveChildArchStateWith balances allocs and locks",
    );
    const s_ovf = std.math.add(u64, s_ptr, s_len) == error.Overflow;
    const s_forb = s_sec.is_confidential or s_sec.is_steward or
        s_sec.is_standby_root or s_sec.is_dma_trusted;
    if (s_ptr == 0 or s_len != @sizeOf(snap_abi.SnapshotArchState) or s_ovf or
        s_forb)
    {
        ziguard.assert(
            st.stopped == 0 and st.saved_devices == 0 and
                s_rc != sbi.SBI_SUCCESS,
            "INV-SNP-011: invalid/overflow/forbidden save never stops child",
        );
    } else if (!st.fail_alloc) {
        ziguard.assert(
            st.destroyed_zeroed == 1 and st.live_buf_zeroed,
            "INV-SNP-011: save zeroizes snapshot buffer before free",
        );
    }

    const res_forb = ziguard.any(bool);
    const res_state = ziguard.any(guest.GuestState);
    const res_parent = ziguard.any(bool);
    const res_mepc = ziguard.any(u64);
    st = .{
        .sec = .{ .is_steward = res_forb },
        .has_parent = res_parent,
        .guest_state = res_state,
        .vcore_count = 1,
        .vcore_mepcs = .{ res_mepc, 0 },
    };
    const res_rc = snapshot.resumeChildVcpusWith(MockOps, 2);
    ziguard.assert(
        st.refs == 0 and !st.lifecycle_locked and !st.vcores_locked,
        "INV-SNP-013: resumeChildVcpusWith balances refs & locks",
    );
    if (res_forb or res_state != .valid) {
        ziguard.assert(
            res_rc == sbi.SBI_ERR_DENIED and st.queued_vcpus == 0,
            "INV-SNP-013: forbidden or dying child cannot resume",
        );
    } else {
        ziguard.assert(
            res_rc == sbi.SBI_SUCCESS and
                st.revoked == (if (res_parent) @as(u8, 1) else 0) and
                st.queued_vcpus == (if (res_mepc != 0) @as(u8, 1) else 0),
            "INV-SNP-013: valid resume revokes parent maps & queues mepc!=0",
        );
    }

    ziguard.cover(s_rc == sbi.SBI_SUCCESS);
    ziguard.cover(s_ovf and s_len == @sizeOf(snap_abi.SnapshotArchState));
    ziguard.cover(res_rc == sbi.SBI_SUCCESS and res_mepc != 0);
    ziguard.cover(res_rc == sbi.SBI_ERR_DENIED and res_state == .dying);
}
