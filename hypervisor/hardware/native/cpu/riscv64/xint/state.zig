// Virtual core hardware state synchronization and physical core idle loop.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../../../../core/hal.zig");
const riscv = @import("../mod.zig");
pub const fp = @import("fp.zig");
const interrupt = @import("interrupt.zig");
const external = @import("interrupt/external.zig");
const mmio = @import("mmio.zig");
const guest_mod = @import("../../../../../core/guest.zig");
const passthrough = @import("../../../../../core/passthrough.zig");
const pcore = @import("../../../../../core/pcore.zig");
const vcore = @import("../../../../../core/vcore.zig");
const scheduler = @import("../../../../../core/scheduler.zig");
const status = @import("../../../../../core/status.zig");
const config = @import("config");

pub const IdlePreflight = struct {
    park_stopping: bool,
    clear_msip: bool,
    handle_delegated_meip: bool,
};
pub const IdleWaitPlan = struct { should_pause: bool, wait_timer: u64 };
pub const IdleWakeResult = struct {
    wake: bool,
    set_pending_vseip: bool = false,
    set_hvip_vseip: bool = false,
    set_hvip_vstip: bool = false,
    clear_timer_scheduled: bool = false,
    min_timer: u64,
};
pub const SyncNativeResult = struct { old_hgatp: usize, hvip_val: usize };

/// Masks physical interrupts and marks `pcpu` parked before entering halt.
pub fn prepareCorePark(pcpu: *riscv.CpuContext) void {
    riscv.writeMie(0);
    @atomicStore(bool, &pcpu.is_parked, true, .release);
}

pub fn parkStoppingCore(pcpu: *riscv.CpuContext) noreturn {
    if (riscv.CLINT.msip(pcpu.hardware_hart_id)) |ptr| ptr.* = 0;
    prepareCorePark(pcpu);
    while (true) riscv.pause();
}

/// Captures GPRs, `mepc`, `mstatus`, and H/S guest CSRs from hardware into
/// `dst_ctx`, `ms`, and `gs`, enforcing `HSTATUS.SPV` and accurate `SPVP`.
pub fn saveNativeStateFromHardware(
    dst_ctx: *riscv.ThreadContext,
    src_ctx: *const riscv.ThreadContext,
    ms: *riscv.MachineState,
    gs: *riscv.GuestState,
    pc: usize,
    is_native: bool,
) void {
    dst_ctx.* = src_ctx.*;
    ms.mepc = pc;
    ms.mstatus = riscv.readMstatus();

    if (is_native) {
        if (riscv.hasHExtension()) {
            var hstatus = riscv.readHstatus() | riscv.HSTATUS.SPV;
            hstatus = if (riscv.getPreviousPrivilege() == .supervisor)
                hstatus | riscv.HSTATUS.SPVP
            else
                hstatus & ~@as(usize, riscv.HSTATUS.SPVP);
            riscv.writeHstatus(hstatus);
            ms.hstatus = hstatus;
            ms.hvip = riscv.readHvip();
            riscv.saveVsState(gs);
        } else riscv.saveSState(gs);
    }
}

/// Save the interrupted guest virtual core's architectural state from physical
/// hardware CSRs into `vc`.
pub fn saveGuestStateFromHardware(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    pc: usize,
) void {
    saveNativeStateFromHardware(
        vc.getNativeContext(),
        context,
        vc.getNativeMachine(),
        vc.getNativeGuestState(),
        pc,
        vc.exec_path == .native,
    );
    saveFpAndVectorState(vc);
}

pub const saveFpAndVectorState = fp.saveFpAndVectorState;
pub const restoreFpAndVectorState = fp.restoreFpAndVectorState;

/// Classifies the top-of-idle-loop preflight checks for host shutdown, MSIP,
/// and delegated machine external IRQs.
pub fn classifyIdlePreflight(
    host_stopping: bool,
    pre_mip: usize,
    has_delegated_irqs: bool,
) IdlePreflight {
    if (host_stopping) {
        return .{
            .park_stopping = true,
            .clear_msip = false,
            .handle_delegated_meip = false,
        };
    }
    const meip = (pre_mip & riscv.MIP.MEIP) != 0;
    return .{
        .park_stopping = false,
        .clear_msip = (pre_mip & riscv.MIP.MSIP) != 0,
        .handle_delegated_meip = meip and has_delegated_irqs,
    };
}

/// Returns true iff a passthrough root guest owns a pending physical ext IRQ.
pub inline fn isRootExternalPending(has_pt_root: bool, post_mip: usize) bool {
    return has_pt_root and (post_mip & (riscv.MIP.SEIP | riscv.MIP.MEIP)) != 0;
}

/// Computes the initial idle-loop timer bound without wraparound overflow.
pub inline fn initialIdleTimer(now_time: u64, has_blocked_vcores: bool) u64 {
    return if (has_blocked_vcores)
        now_time +| riscv.TIMESLICE_TICKS
    else
        riscv.TIMER_INFINITY;
}

/// Programs physical `mie` and computes the saturating sleep timer before WFI;
/// refuses to pause when an MSIP IPI is already pending in `mip`.
pub fn prepareIdleWaitHardware(
    mip_now: usize,
    ext_pending: bool,
    has_pt_root: bool,
    has_global_root: bool,
    has_delegated_irqs: bool,
    now_time: u64,
    min_timer: u64,
) IdleWaitPlan {
    if ((mip_now & riscv.MIP.MSIP) != 0) {
        return .{ .should_pause = false, .wait_timer = min_timer };
    }
    const base_mie = external.computeBasePhysicalMie(
        false,
        has_pt_root,
        has_global_root,
    );
    var wait_timer = min_timer;
    if (ext_pending) {
        riscv.writeMie(base_mie & external.externalIrqMask(has_delegated_irqs));
        const ext_poll = external.nextExtPollTarget(now_time);
        if (ext_poll < wait_timer) wait_timer = ext_poll;
    } else riscv.writeMie(base_mie);
    return .{ .should_pause = true, .wait_timer = wait_timer };
}

pub fn runIdleLoop(pcpu: *riscv.CpuContext) void {
    while (pcpu.loadActiveVcore() == null) {
        const pre = classifyIdlePreflight(
            pcore.host_stopping.load(.acquire),
            riscv.readMip(),
            passthrough.hasActiveDelegatedIrqs(),
        );
        if (pre.park_stopping) parkStoppingCore(pcpu);

        if (pre.clear_msip) {
            if (riscv.CLINT.msip(pcpu.hardware_hart_id)) |ptr| ptr.* = 0;
        }
        pcore.serviceLocalStage2Shootdown();
        if (pre.handle_delegated_meip) {
            _ = passthrough.handleMachineExternalIrq(pcpu);
        }
        const ext_pending = isRootExternalPending(
            interrupt.passthroughRootGuest() != null,
            riscv.readMip(),
        );
        if (ext_pending) _ = interrupt.deliverRootExternalIrq(pcpu);

        const now_time = riscv.readTime();
        status.maybeEmit(now_time);
        const b_prev = pcpu.blocked_lock.lock();
        var min_timer = initialIdleTimer(
            now_time,
            pcpu.blocked_queue.start != null,
        );
        var it = pcpu.blocked_queue.start;

        while (it) |node| {
            const next_it = node.next;
            const vc: *vcore.VirtualCore = @ptrCast(@alignCast(node.contents));
            const g_valid = vc.getGuest().loadState() == .valid;
            const wfi_blk = @atomicLoad(bool, &vc.wfi_blocked, .acquire);
            const stopped = vc.getState() == .stopped;
            if (interrupt.classifyBlockedVCore(
                wfi_blk,
                stopped,
                g_valid,
                false,
            ) == .drop_stale) {
                pcpu.blocked_queue.remove(node);
                vc.setBlockedCpu(null);
                if (!g_valid) vc.setState(.stopped);
                it = next_it;
                continue;
            }
            if (checkIdleVCoreWake(vc, now_time, &min_timer)) {
                pcpu.blocked_queue.remove(node);
                vc.setBlockedCpu(null);
                @atomicStore(bool, &vc.wfi_blocked, false, .seq_cst);
                vc.setState(.ready);
                scheduler.queue(vc);
            }
            it = next_it;
        }
        pcpu.blocked_lock.unlock(b_prev);

        scheduler.schedule();
        if (pcpu.loadActiveVcore() != null) break;

        const plan = prepareIdleWaitHardware(
            riscv.readMip(),
            ext_pending,
            interrupt.passthroughRootGuest() != null,
            guest_mod.loadGlobalRootVm() != null,
            passthrough.hasActiveDelegatedIrqs(),
            now_time,
            min_timer,
        );
        if (plan.should_pause) {
            riscv.setTimer(status.clampTimer(plan.wait_timer));
            riscv.pause();
        }
    }
}

/// Evaluates whether a blocked native vCore must wake due to IPI, passthrough
/// vs virtual device external IRQ, pending `hvip`, or expired timer.
pub fn evalIdleNativeVCoreWake(
    pending_ipi: bool,
    pending_vseip: bool,
    has_host_passthrough: bool,
    hw_mip: usize,
    has_pending_device_irq: bool,
    hvip: usize,
    timer_scheduled: bool,
    timer_target: u64,
    gs: *const riscv.GuestState,
    sw_vstip: bool,
    now_time: u64,
    cur_min_timer: u64,
) IdleWakeResult {
    var out = IdleWakeResult{ .wake = false, .min_timer = cur_min_timer };
    if (pending_ipi or pending_vseip) {
        out.wake = true;
        return out;
    }

    if (has_host_passthrough) {
        if ((hw_mip & (riscv.MIP.SEIP | riscv.MIP.MEIP)) != 0) {
            out.wake = true;
            out.set_pending_vseip = true;
            return out;
        }
    } else if (has_pending_device_irq) {
        out.wake = true;
        out.set_hvip_vseip = true;
        return out;
    }

    const timer_armed = interrupt.isGuestTimerArmed(gs);
    const virt_mask: usize = riscv.HVIP.VSSIP | riscv.HVIP.VSEIP |
        (if (timer_armed) riscv.HVIP.VSTIP else 0);
    if ((hvip & virt_mask) != 0) {
        out.wake = true;
        return out;
    }

    if (timer_scheduled) {
        if (now_time >= timer_target) {
            out.wake = true;
            out.clear_timer_scheduled = true;
            if (sw_vstip) out.set_hvip_vstip = true;
            return out;
        } else if (timer_target < out.min_timer) {
            out.min_timer = timer_target;
        }
    }
    if (timer_armed) {
        if (now_time >= gs.vstimecmp) {
            out.wake = true;
            if (sw_vstip) out.set_hvip_vstip = true;
            return out;
        } else if (gs.vstimecmp < out.min_timer) {
            out.min_timer = gs.vstimecmp;
        }
    }
    return out;
}

pub fn checkIdleVCoreWake(
    vc: *vcore.VirtualCore,
    now_time: u64,
    min_timer: *u64,
) bool {
    const p_ipi = @atomicLoad(bool, &vc.pending_ipi, .acquire);
    const p_vseip = vc.pending_vseip.load(.acquire);
    if (vc.exec_path == .native) {
        const has_pt = vc.guest.hasHostPassthrough();
        const hw_mip: usize = if (has_pt) riscv.readMip() else 0;
        const dev_irq = !has_pt and
            mmio.hasPendingDeviceIrqForHart(vc.guest, vc.id);
        const res = evalIdleNativeVCoreWake(
            p_ipi,
            p_vseip,
            has_pt,
            hw_mip,
            dev_irq,
            vc.getNativeMachine().hvip,
            vc.timer_scheduled,
            vc.timer_target,
            vc.getNativeGuestState(),
            config.legacy_cpu or !riscv.riscv_supports_sstc,
            now_time,
            min_timer.*,
        );
        min_timer.* = res.min_timer;
        if (res.set_pending_vseip) vc.pending_vseip.store(true, .release);
        if (res.set_hvip_vseip) vc.getNativeMachine().hvip |= riscv.HVIP.VSEIP;
        if (res.set_hvip_vstip) vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
        if (res.clear_timer_scheduled) vc.timer_scheduled = false;
        return res.wake;
    }

    if (p_ipi or p_vseip) return true;
    if (vc.exec_path == .emulated) {
        return interrupt.checkEmulatedTimer(vc, now_time, min_timer);
    }
    return false;
}

/// Folds atomic pending IPI and VSEIP state into `hvip` with level-triggered
/// semantics for host-passthrough guests and OR-merge semantics for virtual.
pub fn foldGuestPendingIrqs(
    hvip_in: usize,
    pending_ipi: bool,
    has_host_passthrough: bool,
    pending_vseip: bool,
) usize {
    var hvip = hvip_in;
    if (pending_ipi) hvip |= riscv.HVIP.VSSIP;
    if (has_host_passthrough) {
        hvip = if (pending_vseip)
            hvip | riscv.HVIP.VSEIP
        else
            hvip & ~@as(usize, riscv.HVIP.VSEIP);
    } else if (pending_vseip) {
        hvip |= riscv.HVIP.VSEIP;
    }
    return hvip;
}

/// Sanitizes guest `mstatus`/`vsstatus`, writes `mepc`/`mstatus`, and for
/// H-extension hosts programs `hstatus`, `hgatp`, and `hvip` before `mie`.
pub fn syncNativeEntryCsrs(
    ms: *riscv.MachineState,
    gs: *riscv.GuestState,
    now: u64,
    sw_vstip: bool,
) SyncNativeResult {
    ms.mstatus = fp.sanitizeGuestMstatus(ms.mstatus);
    gs.vsstatus = fp.sanitizeGuestSstatus(gs.vsstatus);
    riscv.writeMepc(ms.mepc);
    riscv.writeMstatus(ms.mstatus);

    if (!riscv.hasHExtension()) {
        return .{ .old_hgatp = 0, .hvip_val = ms.hvip };
    }

    const old_hgatp = riscv.readHgatp();
    riscv.writeHstatus(ms.hstatus);
    riscv.writeHgatp(ms.hgatp);

    var hvip_val: usize = ms.hvip;
    if (!sw_vstip) {
        hvip_val &= ~@as(usize, riscv.HVIP.VSTIP);
    } else if (gs.vstimecmp != 0 and gs.vstimecmp != riscv.TIMER_INFINITY) {
        hvip_val = if (now >= gs.vstimecmp)
            hvip_val | riscv.HVIP.VSTIP
        else
            hvip_val & ~@as(usize, riscv.HVIP.VSTIP);
    }
    ms.hvip = hvip_val;
    riscv.writeHvip(hvip_val);
    return .{ .old_hgatp = old_hgatp, .hvip_val = hvip_val };
}

/// Programs H-mode delegation and VS CSRs strictly AFTER `writeMie` (so
/// `writeMie` cannot clear aliased `mie[10,6,2]`/`vsie`), or updates S-mode
/// `mip.STIP`/`SSIP` and S CSRs on non-H hosts without touching M-mode bits.
pub fn syncNativeGuestCsrs(
    ms: *const riscv.MachineState,
    gs: *const riscv.GuestState,
    now: u64,
) void {
    if (riscv.hasHExtension()) {
        riscv.writeHedeleg(ms.hedeleg);
        riscv.writeHideleg(ms.hideleg);
        riscv.writeHcounteren(riscv.MCOUNTEREN.DEFAULT_COUNTERS);
        riscv.restoreVsState(gs);
        return;
    }
    var mip_val = riscv.readMip();
    mip_val = if ((ms.hvip & riscv.HVIP.VSTIP) != 0)
        mip_val | riscv.MIP.STIP
    else
        mip_val & ~@as(usize, riscv.MIP.STIP);
    mip_val = if ((ms.hvip & riscv.HVIP.VSSIP) != 0)
        mip_val | riscv.MIP.SSIP
    else
        mip_val & ~@as(usize, riscv.MIP.SSIP);
    if (gs.vstimecmp != 0 and gs.vstimecmp != riscv.TIMER_INFINITY) {
        mip_val = if (now >= gs.vstimecmp)
            mip_val | riscv.MIP.STIP
        else
            mip_val & ~@as(usize, riscv.MIP.STIP);
    }
    riscv.writeMip(mip_val);
    riscv.restoreSState(gs);
}

/// Executes `hfence.gvma` (H-ext when `hgatp` changed without VMID isolation)
/// or `sfence.vma` (non-H) whenever a local shootdown has not already flushed.
pub fn finishGuestTlbSync(
    shootdown_flushed: bool,
    old_hgatp: usize,
    new_hgatp: u64,
    vmid: u16,
) void {
    if (riscv.hasHExtension()) {
        const vmid_isolated = vmid != 0 and hal.getHgatpVmidMax() > 0;
        if (!shootdown_flushed and new_hgatp != old_hgatp and !vmid_isolated) {
            riscv.hfenceGvma();
        }
    } else if (!shootdown_flushed) riscv.sfenceVma();
}

/// Synchronize the virtual core's architectural state to physical hardware CSRs
/// before returning to guest mode via `mret`.
pub fn syncGuestStateToHardware(vc: *vcore.VirtualCore) void {
    const ms = vc.getNativeMachine();
    const gs = vc.getNativeGuestState();

    const p_ipi = @atomicRmw(bool, &vc.pending_ipi, .Xchg, false, .acq_rel);
    const has_pt = vc.guest.hasHostPassthrough();
    if (!has_pt) mmio.syncVirtualIrqs(vc, vc.guest);
    const p_vseip = if (has_pt)
        vc.pending_vseip.load(.acquire)
    else
        vc.pending_vseip.swap(false, .acq_rel);
    ms.hvip = foldGuestPendingIrqs(ms.hvip, p_ipi, has_pt, p_vseip);

    if (riscv.hasHExtension() and vc.guest.space.mode == .h_paging) {
        const g = vc.guest;
        ms.hgatp = if (g.space.paging) |*p| p.hgatp(g.vmid) else 0;
    }

    const now = riscv.readTime();
    const synced = syncNativeEntryCsrs(
        ms,
        gs,
        now,
        config.legacy_cpu or !riscv.riscv_supports_sstc,
    );
    restoreFpAndVectorState(vc);

    if (riscv.hasHExtension()) {
        var hvip_val = synced.hvip_val;
        interrupt.programHardwareTimerAndMie(vc, &hvip_val);
    }

    syncNativeGuestCsrs(ms, gs, now);
    finishGuestTlbSync(
        pcore.serviceLocalStage2ShootdownChecked(),
        synced.old_hgatp,
        ms.hgatp,
        vc.guest.vmid,
    );
}

test {
    _ = fp;
    std.testing.refAllDecls(@This());
    _ = @import("state/tests.zig");
}
