// Parameterized save & restore architectural snapshot drivers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../../vcore.zig");
const sbi_core = @import("../../sbi.zig");
const policy = @import("policy.zig");
const snap_abi = @import("interface").sbi.snapshot;

pub const RestoredVcpuControl = struct {
    mstatus: u64,
    hstatus: u64,
    hvip: u64,
    timer_target: u64,
    state: vcore.VirtualCoreState,
};

/// Computes sanitized M/H-mode control CSRs, saturating timer deadline, and
/// runnable state for a restored vCPU snapshot record.
pub fn computeRestoredVcpuControl(
    saved_mstatus: u64,
    saved_hstatus: u64,
    saved_hvip: u64,
    saved_mepc: u64,
    saved_is_runnable: u8,
    saved_timer_delta: u64,
    now: u64,
    host_fp: bool,
    host_vec: bool,
) RestoredVcpuControl {
    const hvip_mask: u64 =
        riscv.HVIP.VSSIP | riscv.HVIP.VSTIP | riscv.HVIP.VSEIP;
    return .{
        .mstatus = policy.sanitizeMstatus(saved_mstatus, host_fp, host_vec),
        .hstatus = policy.sanitizeHstatus(saved_hstatus),
        .hvip = saved_hvip & hvip_mask,
        .timer_target = now +| saved_timer_delta,
        .state = if (saved_is_runnable != 0 and saved_mepc != 0)
            .ready
        else
            .stopped,
    };
}

pub fn isSnapshotForbiddenWith(comptime Ops: type, child: Ops.GuestPtr) bool {
    return policy.isSnapshotForbidden(Ops.securityFlags(child));
}

/// Saves architectural and virtual device state of `child` into `g`'s buffer.
pub fn saveChildArchStateWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    child: Ops.GuestPtr,
    data_ptr: u64,
    data_len: u64,
) isize {
    if (data_ptr == 0 or data_len != @sizeOf(snap_abi.SnapshotArchState)) {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }
    _ = std.math.add(u64, data_ptr, data_len) catch {
        return sbi_core.SBI_ERR_INVALID_ADDRESS;
    };
    const dst_gpa = std.math.cast(usize, data_ptr) orelse {
        return sbi_core.SBI_ERR_INVALID_ADDRESS;
    };
    if (isSnapshotForbiddenWith(Ops, child)) return sbi_core.SBI_ERR_DENIED;

    var run_mask: u8 = 0;
    var any_active = false;
    {
        const vs = Ops.lockVcores(child);
        defer Ops.unlockVcores(child, vs);
        const n = @min(Ops.vcoreIterCount(child), snap_abi.MAX_SNAPSHOT_VCPUS);
        for (0..n) |idx| {
            if (Ops.vcoreStateAt(child, idx) != .stopped) {
                run_mask |= @as(u8, 1) << @intCast(idx);
                any_active = true;
            }
        }
    }

    Ops.stopChild(child);
    Ops.invalidateRemoteStage2Tlbs();

    const arch_st = Ops.createArchState(g) catch return sbi_core.SBI_ERR_FAILED;
    defer Ops.destroyArchStateZeroed(g, arch_st);

    Ops.setInitialEntryDtb(
        arch_st,
        Ops.loadInitialEntry(child),
        Ops.loadInitialDtb(child),
    );
    const now = Ops.readTime();
    var saved_cnt: usize = 0;
    {
        const vs = Ops.lockVcores(child);
        defer Ops.unlockVcores(child, vs);
        const n = @min(Ops.vcoreIterCount(child), snap_abi.MAX_SNAPSHOT_VCPUS);
        for (0..n) |idx| {
            const was_runnable = if (any_active)
                ((run_mask & (@as(u8, 1) << @intCast(idx))) != 0)
            else
                (Ops.vcoreMepcAt(child, idx) != 0);
            Ops.captureVcpu(child, idx, arch_st, was_runnable, now);
            saved_cnt = idx + 1;
        }
    }
    Ops.setSnapVcpuCount(arch_st, @intCast(saved_cnt));
    Ops.saveDevices(child, arch_st);

    Ops.copyArchStateToGuest(g, dst_gpa, arch_st) catch {
        return sbi_core.SBI_ERR_INVALID_ADDRESS;
    };
    return sbi_core.SBI_SUCCESS;
}

/// Validates and atomically restores architectural and device state of `child`.
pub fn restoreChildArchStateWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    child: Ops.GuestPtr,
    data_ptr: u64,
    data_len: u64,
) isize {
    if (data_ptr == 0 or data_len != @sizeOf(snap_abi.SnapshotArchState)) {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }
    _ = std.math.add(u64, data_ptr, data_len) catch {
        return sbi_core.SBI_ERR_INVALID_ADDRESS;
    };
    const src_gpa = std.math.cast(usize, data_ptr) orelse {
        return sbi_core.SBI_ERR_INVALID_ADDRESS;
    };
    if (isSnapshotForbiddenWith(Ops, child)) return sbi_core.SBI_ERR_DENIED;

    const arch_st = Ops.createArchState(g) catch return sbi_core.SBI_ERR_FAILED;
    defer Ops.destroyArchStateZeroed(g, arch_st);

    Ops.copyArchStateFromGuest(g, src_gpa, arch_st) catch {
        return sbi_core.SBI_ERR_INVALID_ADDRESS;
    };
    const snap_vcpus = Ops.snapVcpuCount(arch_st);
    if (Ops.snapMagic(arch_st) != snap_abi.SNAPSHOT_ARCH_MAGIC or
        Ops.snapVersion(arch_st) != snap_abi.SNAPSHOT_ARCH_VERSION or
        snap_vcpus == 0 or
        snap_vcpus > snap_abi.MAX_SNAPSHOT_VCPUS or
        snap_vcpus != Ops.getVcoreCount(child) or
        !Ops.validateDevices(child, arch_st))
    {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }

    Ops.stopChild(child);
    Ops.invalidateRemoteStage2Tlbs();
    Ops.revokeParentForeignMaps(g, child);

    const ls = Ops.lockLifecycle(child);
    defer Ops.unlockLifecycle(child, ls);
    if (isSnapshotForbiddenWith(Ops, child) or
        Ops.loadGuestState(child) != .valid)
    {
        return sbi_core.SBI_ERR_DENIED;
    }
    const cur_vcnt = Ops.getVcoreCount(child);
    if (cur_vcnt == 0 or cur_vcnt > snap_abi.MAX_SNAPSHOT_VCPUS or
        snap_vcpus != cur_vcnt)
    {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }

    Ops.storeInitialEntryDtb(
        child,
        Ops.snapInitialEntry(arch_st),
        Ops.snapInitialDtb(arch_st),
    );
    const now = Ops.readTime();
    Ops.restoreDevices(child, arch_st);
    // DSX-011/DSX-031: Rekey per-VM DRBG on snapshot restore / live-clone so
    // cloned VMs never share cryptographic output streams.
    Ops.rekeyRng(child);

    const host_fp = Ops.hostSupportsGuestFp();
    const host_vec = Ops.hostSupportsGuestVector();
    const vs = Ops.lockVcores(child);
    defer Ops.unlockVcores(child, vs);
    const n = @min(Ops.vcoreIterCount(child), snap_vcpus);
    for (0..n) |idx| {
        const ctrl = computeRestoredVcpuControl(
            Ops.snapVcpuMstatus(arch_st, idx),
            Ops.snapVcpuHstatus(arch_st, idx),
            Ops.snapVcpuHvip(arch_st, idx),
            Ops.snapVcpuMepc(arch_st, idx),
            Ops.snapVcpuRunnable(arch_st, idx),
            Ops.snapVcpuTimerDelta(arch_st, idx),
            now,
            host_fp,
            host_vec,
        );
        Ops.applyRestoredVcpu(child, idx, arch_st, ctrl);
    }
    return sbi_core.SBI_SUCCESS;
}

test "sbi/snapshot/arch module declarations" {
    std.testing.refAllDecls(@This());
}
