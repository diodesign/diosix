// Multi-step snapshot save/restore/resume/dying lifecycle proof
// (`hypervisor/core/sbi/snapshot.zig` & `snapshot/arch.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const snap_abi = iface.snapshot;
const sbi = hv.sbi;
const guest = hv.guest;
const vcore = hv.vcore;
const snapshot = hv.sbi_snapshot;
const policy = hv.snapshot_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const SeqState = struct {
    args: snap_abi.SnapshotArgs = .{ .target_cid = 2, .op = 0 },
    guest_state: guest.GuestState = .valid,
    devices_valid: bool = true,
    vcore_mepc: u64 = 0x8020_0000,
    vcore_state: vcore.VirtualCoreState = .ready,
    in_mepc: u64 = 0,
    refs: i8 = 0,
    live_allocs: i8 = 0,
    lifecycle_locked: bool = false,
    vcores_locked: bool = false,
    reply_err: isize = 0,
    restored_devices: u8 = 0,
    rekeyed_rng: u8 = 0,
    queued_vcpus: u8 = 0,
};

var st: SeqState = .{};

const SeqOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;
    pub const ArchStatePtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, _: usize) void {
        st.reply_err = err;
    }
    pub fn enforceSnapshotContainment(_: u8) bool {
        return true;
    }
    pub fn readSnapshotArgs(_: u8, _: usize) !snap_abi.SnapshotArgs {
        return st.args;
    }
    pub fn acquireGuestByCid(_: u8, _: usize) ?u8 {
        st.refs += 1;
        return 2;
    }
    pub fn acquireParent(_: u8) ?u8 {
        st.refs += 1;
        return 1;
    }
    pub fn releaseRef(_: u8) void {
        st.refs -= 1;
    }
    pub fn isDirectChild(_: u8, _: u8) bool {
        return true;
    }
    pub fn recordViolation(_: u8, _: usize, _: usize) void {}
    pub fn securityFlags(_: u8) policy.ChildSecurityFlags {
        return .{};
    }
    pub fn effectiveContainmentMode(_: u8) iface.ContainmentMode {
        return .normal;
    }
    pub fn targetArch(_: u8) guest.TargetArch {
        return .riscv64;
    }
    pub fn loadGuestState(_: u8) guest.GuestState {
        return st.guest_state;
    }
    pub fn getVcoreCount(_: u8) usize {
        return 1;
    }
    pub fn vcoreIterCount(_: u8) usize {
        return 1;
    }
    pub fn stopChild(_: u8) void {}
    pub fn invalidateRemoteStage2Tlbs() void {}
    pub fn revokeParentForeignMaps(_: u8, _: u8) void {}
    pub fn lockLifecycle(_: u8) u8 {
        st.lifecycle_locked = true;
        return 1;
    }
    pub fn unlockLifecycle(_: u8, _: u8) void {
        st.lifecycle_locked = false;
    }
    pub fn lockVcores(_: u8) u8 {
        st.vcores_locked = true;
        return 2;
    }
    pub fn unlockVcores(_: u8, _: u8) void {
        st.vcores_locked = false;
    }
    pub fn createArchState(_: u8) !u8 {
        st.live_allocs += 1;
        return 1;
    }
    pub fn destroyArchStateZeroed(_: u8, _: u8) void {
        st.live_allocs -= 1;
    }
    pub fn copyArchStateToGuest(_: u8, _: usize, _: u8) !void {}
    pub fn copyArchStateFromGuest(_: u8, _: usize, _: u8) !void {}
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
        return snap_abi.SNAPSHOT_ARCH_MAGIC;
    }
    pub fn snapVersion(_: u8) u32 {
        return snap_abi.SNAPSHOT_ARCH_VERSION;
    }
    pub fn snapVcpuCount(_: u8) u32 {
        return 1;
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
        return st.in_mepc;
    }
    pub fn snapVcpuRunnable(_: u8, _: usize) u8 {
        return 1;
    }
    pub fn snapVcpuTimerDelta(_: u8, _: usize) u64 {
        return 0;
    }
    pub fn vcoreStateAt(_: u8, _: usize) vcore.VirtualCoreState {
        return st.vcore_state;
    }
    pub fn vcoreMepcAt(_: u8, _: usize) u64 {
        return st.vcore_mepc;
    }
    pub fn captureVcpu(_: u8, _: usize, _: u8, _: bool, _: u64) void {}
    pub fn validateDevices(_: u8, _: u8) bool {
        return st.devices_valid;
    }
    pub fn saveDevices(_: u8, _: u8) void {}
    pub fn restoreDevices(_: u8, _: u8) void {
        st.restored_devices += 1;
    }
    pub fn rekeyRng(_: u8) void {
        st.rekeyed_rng += 1;
    }
    pub fn applyRestoredVcpu(
        _: u8,
        _: usize,
        _: u8,
        ctrl: snapshot.RestoredVcpuControl,
    ) void {
        st.vcore_mepc = st.in_mepc;
        st.vcore_state = ctrl.state;
        if (ctrl.state == .ready) st.queued_vcpus += 1;
    }
    pub fn queueResumedVcpu(_: u8, _: usize) void {
        st.vcore_state = .ready;
        st.queued_vcpus += 1;
    }
};

const SnapStep = enum(u8) {
    pause,
    save,
    restore_valid,
    restore_corrupt,
    resume_child,
    mark_dying,
};

pub export fn proof_snapshot_multi_step_lifecycle() void {
    const valid_len = @sizeOf(snap_abi.SnapshotArchState);
    st = .{};
    var saw_corrupt_no_mutate = false;
    var saw_dying_denied = false;

    for (0..4) |_| {
        const op = ziguard.any(SnapStep);
        const prev_mepc = st.vcore_mepc;
        const prev_dev = st.restored_devices;
        const prev_rng = st.rekeyed_rng;
        st.queued_vcpus = 0;

        switch (op) {
            .pause => {
                st.args = .{
                    .target_cid = 2,
                    .op = @backingInt(snap_abi.SnapshotOp.pause),
                };
                snapshot.handleSnapshotWith(SeqOps, 1, 1, 1, 0x8000);
            },
            .save => {
                st.args = .{
                    .target_cid = 2,
                    .op = @backingInt(snap_abi.SnapshotOp.save_arch),
                    .data_ptr = 0x8000_1000,
                    .data_len = valid_len,
                };
                snapshot.handleSnapshotWith(SeqOps, 1, 1, 1, 0x8000);
            },
            .restore_valid => {
                st.devices_valid = true;
                st.in_mepc = 0x8020_0004;
                st.args = .{
                    .target_cid = 2,
                    .op = @backingInt(snap_abi.SnapshotOp.restore_arch),
                    .data_ptr = 0x8000_1000,
                    .data_len = valid_len,
                };
                snapshot.handleSnapshotWith(SeqOps, 1, 1, 1, 0x8000);
                if (st.guest_state == .dying) {
                    ziguard.assert(
                        st.reply_err == sbi.SBI_ERR_DENIED and
                            st.restored_devices == prev_dev and
                            st.queued_vcpus == 0,
                        "INV-SNP-020: dying guest rejects restore",
                    );
                    saw_dying_denied = true;
                }
            },
            .restore_corrupt => {
                st.devices_valid = false;
                st.in_mepc = 0xdead_beef;
                st.args = .{
                    .target_cid = 2,
                    .op = @backingInt(snap_abi.SnapshotOp.restore_arch),
                    .data_ptr = 0x8000_1000,
                    .data_len = valid_len,
                };
                snapshot.handleSnapshotWith(SeqOps, 1, 1, 1, 0x8000);
                ziguard.assert(
                    st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                        st.vcore_mepc == prev_mepc and
                        st.restored_devices == prev_dev and
                        st.rekeyed_rng == prev_rng,
                    "INV-SNP-020: corrupt restore preserves live state",
                );
                saw_corrupt_no_mutate = true;
            },
            .resume_child => {
                st.args = .{
                    .target_cid = 2,
                    .op = @backingInt(snap_abi.SnapshotOp.resume_guest),
                };
                snapshot.handleSnapshotWith(SeqOps, 1, 1, 1, 0x8000);
                if (st.guest_state == .dying) {
                    ziguard.assert(
                        st.reply_err == sbi.SBI_ERR_DENIED and
                            st.queued_vcpus == 0,
                        "INV-SNP-020: dying guest rejects resume",
                    );
                    saw_dying_denied = true;
                }
            },
            .mark_dying => st.guest_state = .dying,
        }
        ziguard.assert(
            st.refs == 0 and st.live_allocs == 0 and !st.lifecycle_locked and
                !st.vcores_locked,
            "INV-SNP-020: multi-step resource & lock invariants",
        );
    }
    ziguard.cover(saw_corrupt_no_mutate);
    ziguard.cover(saw_dying_denied);
}
