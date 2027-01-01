// Formal verification proof for fail-closed `restoreChildArchStateWith`
// (`hypervisor/core/sbi/snapshot/arch.zig`).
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
const snapshot = hv.sbi_snapshot;
const policy = hv.snapshot_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockVcpu = struct {
    mstatus: u64 = 0,
    hstatus: u64 = 0,
    hvip: u64 = 0,
    mepc: u64 = 0,
    timer_delta: u64 = 0,
    is_runnable: u8 = 0,
};

const MockState = struct {
    expected_src_gpa: usize = 0,
    init_entry: u64 = 0,
    init_dtb: u64 = 0,
    sec_pre: policy.ChildSecurityFlags = .{},
    sec_post: policy.ChildSecurityFlags = .{},
    sec_checks: u8 = 0,
    guest_state: guest.GuestState = .valid,
    vcore_count: usize = 1,
    devices_valid: bool = true,
    fail_alloc: bool = false,
    fail_copy: bool = false,
    magic: u64 = snap_abi.SNAPSHOT_ARCH_MAGIC,
    version: u32 = snap_abi.SNAPSHOT_ARCH_VERSION,
    snap_vcpus: u32 = 1,
    vcpus: [2]MockVcpu = @splat(.{}),

    live_allocs: i8 = 0,
    copied_from_guest: bool = false,
    destroyed_zeroed: u8 = 0,
    lifecycle_locked: bool = false,
    vcores_locked: bool = false,
    revoked: u8 = 0,
    restored_devices: u8 = 0,
    rekeyed_rng: u8 = 0,
    stored_entry_dtb: u8 = 0,
    applied_vcpus: u8 = 0,
    queued_vcpus: u8 = 0,
    last_ctrl: snapshot.RestoredVcpuControl = .{
        .mstatus = 0,
        .hstatus = 0,
        .hvip = 0,
        .timer_target = 0,
        .state = .stopped,
    },
};

var st: MockState = .{};

const MockOps = struct {
    pub const GuestPtr = u8;
    pub const ArchStatePtr = u8;

    pub fn securityFlags(c: u8) policy.ChildSecurityFlags {
        ziguard.assert(c == 2, "INV-SNP-012: security flags on child");
        const i = st.sec_checks;
        st.sec_checks += 1;
        return if (i == 0) st.sec_pre else st.sec_post;
    }
    pub fn loadGuestState(c: u8) guest.GuestState {
        ziguard.assert(
            c == 2 and st.lifecycle_locked,
            "INV-SNP-012: guest state loaded under lifecycle_lock",
        );
        return st.guest_state;
    }
    pub fn getVcoreCount(c: u8) usize {
        ziguard.assert(c == 2, "INV-SNP-012: vcore count on child");
        return st.vcore_count;
    }
    pub fn vcoreIterCount(c: u8) usize {
        ziguard.assert(
            c == 2 and st.vcores_locked,
            "INV-SNP-012: vcore iteration under vcores_lock",
        );
        return @min(st.vcore_count, 2);
    }
    pub fn stopChild(c: u8) void {
        ziguard.assert(c == 2, "INV-SNP-012: stopChild");
    }
    pub fn invalidateRemoteStage2Tlbs() void {}
    pub fn revokeParentForeignMaps(p: u8, c: u8) void {
        ziguard.assert(p == 1 and c == 2, "INV-SNP-012: revoke parent maps");
        st.revoked += 1;
    }
    pub fn lockLifecycle(c: u8) u8 {
        ziguard.assert(
            c == 2 and !st.lifecycle_locked and !st.vcores_locked,
            "INV-SNP-012: lifecycle_lock ordered before vcores_lock",
        );
        st.lifecycle_locked = true;
        return 1;
    }
    pub fn unlockLifecycle(c: u8, s: u8) void {
        ziguard.assert(
            c == 2 and s == 1 and st.lifecycle_locked and !st.vcores_locked,
            "INV-SNP-012: lifecycle_unlock after vcores_unlock",
        );
        st.lifecycle_locked = false;
    }
    pub fn lockVcores(c: u8) u8 {
        ziguard.assert(
            c == 2 and !st.vcores_locked,
            "INV-SNP-012: vcores_lock",
        );
        st.vcores_locked = true;
        return 2;
    }
    pub fn unlockVcores(c: u8, s: u8) void {
        ziguard.assert(
            c == 2 and s == 2 and st.vcores_locked,
            "INV-SNP-012: vcores_unlock balanced",
        );
        st.vcores_locked = false;
    }
    pub fn createArchState(g: u8) !u8 {
        ziguard.assert(g == 1, "INV-SNP-012: createArchState");
        if (st.fail_alloc) return error.OutOfMemory;
        st.live_allocs += 1;
        st.copied_from_guest = false;
        return 1;
    }
    pub fn destroyArchStateZeroed(g: u8, p: u8) void {
        ziguard.assert(
            g == 1 and p == 1 and st.live_allocs == 1,
            "INV-SNP-012: destroy zeroed",
        );
        st.live_allocs -= 1;
        st.destroyed_zeroed += 1;
    }
    pub fn copyArchStateFromGuest(g: u8, src_gpa: usize, p: u8) !void {
        ziguard.assert(
            g == 1 and p == 1 and src_gpa == st.expected_src_gpa,
            "INV-SNP-012: copyFromGuest forwards exact src_gpa",
        );
        if (st.fail_copy) return error.Fault;
        st.copied_from_guest = true;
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
    pub fn storeInitialEntryDtb(c: u8, entry: u64, dtb: u64) void {
        ziguard.assert(
            c == 2 and st.lifecycle_locked and entry == st.init_entry and
                dtb == st.init_dtb,
            "INV-SNP-012: storeInitialEntryDtb forwards exact entry & dtb",
        );
        st.stored_entry_dtb += 1;
    }
    pub fn snapMagic(p: u8) u64 {
        ziguard.assert(
            p == 1 and st.copied_from_guest,
            "INV-SNP-012: snapMagic read after copy",
        );
        return st.magic;
    }
    pub fn snapVersion(p: u8) u32 {
        ziguard.assert(
            p == 1 and st.copied_from_guest,
            "INV-SNP-012: snapVersion read after copy",
        );
        return st.version;
    }
    pub fn snapVcpuCount(p: u8) u32 {
        ziguard.assert(
            p == 1 and st.copied_from_guest,
            "INV-SNP-012: snapVcpuCount read after copy",
        );
        return st.snap_vcpus;
    }
    pub fn snapInitialEntry(p: u8) u64 {
        ziguard.assert(p == 1 and st.copied_from_guest, "INV-SNP-012: entry");
        return st.init_entry;
    }
    pub fn snapInitialDtb(p: u8) u64 {
        ziguard.assert(p == 1 and st.copied_from_guest, "INV-SNP-012: dtb");
        return st.init_dtb;
    }
    pub fn snapVcpuMstatus(_: u8, idx: usize) u64 {
        return st.vcpus[idx].mstatus;
    }
    pub fn snapVcpuHstatus(_: u8, idx: usize) u64 {
        return st.vcpus[idx].hstatus;
    }
    pub fn snapVcpuHvip(_: u8, idx: usize) u64 {
        return st.vcpus[idx].hvip;
    }
    pub fn snapVcpuMepc(_: u8, idx: usize) u64 {
        return st.vcpus[idx].mepc;
    }
    pub fn snapVcpuRunnable(_: u8, idx: usize) u8 {
        return st.vcpus[idx].is_runnable;
    }
    pub fn snapVcpuTimerDelta(_: u8, idx: usize) u64 {
        return st.vcpus[idx].timer_delta;
    }
    pub fn validateDevices(c: u8, p: u8) bool {
        ziguard.assert(
            c == 2 and p == 1 and st.copied_from_guest,
            "INV-SNP-012: validateDevices called after copy",
        );
        return st.devices_valid;
    }
    pub fn restoreDevices(c: u8, p: u8) void {
        ziguard.assert(
            c == 2 and p == 1 and st.lifecycle_locked,
            "INV-SNP-012: restoreDevices under lifecycle_lock",
        );
        st.restored_devices += 1;
    }
    pub fn rekeyRng(c: u8) void {
        ziguard.assert(
            c == 2 and st.lifecycle_locked,
            "INV-SNP-012: DSX-011/031 DRBG rekey under lifecycle_lock",
        );
        st.rekeyed_rng += 1;
    }
    pub fn applyRestoredVcpu(
        c: u8,
        _: usize,
        p: u8,
        ctrl: snapshot.RestoredVcpuControl,
    ) void {
        ziguard.assert(
            c == 2 and p == 1 and st.lifecycle_locked and st.vcores_locked,
            "INV-SNP-012: applyRestoredVcpu under both locks",
        );
        st.last_ctrl = ctrl;
        st.applied_vcpus += 1;
        if (ctrl.state == .ready) st.queued_vcpus += 1;
    }
};

fn isAnyForbidden(f: policy.ChildSecurityFlags) bool {
    return f.is_confidential or f.is_steward or
        f.is_standby_root or f.is_dma_trusted;
}

pub export fn proof_snapshot_restore_child() void {
    const r_ptr = ziguard.any(u64);
    const r_len = ziguard.any(u64);
    const r_entry = ziguard.any(u64);
    const r_dtb = ziguard.any(u64);
    const r_magic = if (ziguard.any(bool))
        snap_abi.SNAPSHOT_ARCH_MAGIC
    else
        ziguard.any(u64);
    const r_ver = if (ziguard.any(bool))
        snap_abi.SNAPSHOT_ARCH_VERSION
    else
        ziguard.any(u32);
    const r_snap_vc = ziguard.any(u32);
    const r_child_vc = ziguard.anyRange(usize, 0, 10);
    const sec_pre = policy.ChildSecurityFlags{
        .is_confidential = ziguard.any(bool),
        .is_steward = ziguard.any(bool),
        .is_standby_root = ziguard.any(bool),
        .is_dma_trusted = ziguard.any(bool),
    };
    const sec_post = policy.ChildSecurityFlags{
        .is_confidential = ziguard.any(bool),
        .is_steward = ziguard.any(bool),
        .is_standby_root = ziguard.any(bool),
        .is_dma_trusted = ziguard.any(bool),
    };
    const r_state = ziguard.any(guest.GuestState);
    const r_dev_ok = ziguard.any(bool);

    st = .{
        .expected_src_gpa = r_ptr,
        .init_entry = r_entry,
        .init_dtb = r_dtb,
        .sec_pre = sec_pre,
        .sec_post = sec_post,
        .guest_state = r_state,
        .vcore_count = r_child_vc,
        .devices_valid = r_dev_ok,
        .fail_alloc = ziguard.any(bool),
        .fail_copy = ziguard.any(bool),
        .magic = r_magic,
        .version = r_ver,
        .snap_vcpus = r_snap_vc,
    };
    st.vcpus[0] = .{
        .mstatus = ziguard.any(u64),
        .hstatus = ziguard.any(u64),
        .hvip = ziguard.any(u64),
        .mepc = ziguard.any(u64),
        .timer_delta = ziguard.any(u64),
        .is_runnable = ziguard.any(u8),
    };

    const r_rc = snapshot.restoreChildArchStateWith(
        MockOps,
        1,
        2,
        r_ptr,
        r_len,
    );
    ziguard.assert(
        st.live_allocs == 0 and !st.lifecycle_locked and !st.vcores_locked,
        "INV-SNP-012: restoreChildArchStateWith balances allocs & locks",
    );
    const r_ovf = std.math.add(u64, r_ptr, r_len) == error.Overflow;
    if (r_rc != sbi.SBI_SUCCESS) {
        ziguard.assert(
            st.restored_devices == 0 and st.rekeyed_rng == 0 and
                st.stored_entry_dtb == 0 and st.applied_vcpus == 0 and
                st.queued_vcpus == 0,
            "INV-SNP-012: failed restore mutates ZERO device/RNG/vCPU state",
        );
    } else {
        const mpp = st.last_ctrl.mstatus & rarch.MSTATUS.MPP_MASK;
        ziguard.assert(
            r_ptr != 0 and r_len == @sizeOf(snap_abi.SnapshotArchState) and
                !r_ovf and r_magic == snap_abi.SNAPSHOT_ARCH_MAGIC and
                r_ver == snap_abi.SNAPSHOT_ARCH_VERSION and
                !isAnyForbidden(sec_pre) and !isAnyForbidden(sec_post) and
                r_state == .valid and r_dev_ok and r_snap_vc >= 1 and
                r_snap_vc <= snap_abi.MAX_SNAPSHOT_VCPUS and
                r_snap_vc == r_child_vc and st.revoked == 1 and
                st.restored_devices == 1 and st.rekeyed_rng == 1 and
                st.stored_entry_dtb == 1 and st.destroyed_zeroed == 1 and
                mpp != rarch.MSTATUS.MPP_MACHINE,
            "INV-SNP-012: valid restore checks header/bounds/flags & sanitizes",
        );
    }

    ziguard.cover(r_rc == sbi.SBI_SUCCESS);
    ziguard.cover(r_rc == sbi.SBI_ERR_INVALID_PARAM and
        r_snap_vc > snap_abi.MAX_SNAPSHOT_VCPUS and r_snap_vc == r_child_vc);
    ziguard.cover(r_rc == sbi.SBI_ERR_DENIED and r_state == .dying);
    ziguard.cover(r_rc == sbi.SBI_ERR_INVALID_ADDRESS and r_ovf);
}
