// Asynchronous physical interrupt handling and virtual injection on RISC-V.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const debug = @import("../../../../../core/debug.zig");
const riscv = @import("../mod.zig");
const xint = @import("../xint.zig");
const pcore = @import("../../../../../core/pcore.zig");
const vcore = @import("../../../../../core/vcore.zig");
const scheduler = @import("../../../../../core/scheduler.zig");
const status = @import("../../../../../core/status.zig");
const passthrough = @import("../../../../../core/passthrough.zig");
const config = @import("config");

pub const external = @import("interrupt/external.zig");
pub const passthroughRootGuest = external.passthroughRootGuest;
pub const basePhysicalMie = external.basePhysicalMie;
pub const clearClaimedExternalIrq = external.clearClaimedExternalIrq;
pub const deliverRootExternalIrq = external.deliverRootExternalIrq;
pub const handleExternalInterrupt = external.handleExternalInterrupt;
pub const programHardwareTimerAndMie = external.programHardwareTimerAndMie;

const GUEST_STIE_MASK: u64 = riscv.MIP.STIP | riscv.HVIP.VSTIP;

pub const AsyncIrqAction = enum {
    timer,
    software_ipi,
    machine_external,
    supervisor_external,
    unhandled,
};
pub const PassthroughExtAction = enum {
    fallback_root_external,
    schedule_woken_child,
    none,
};
pub const TimerEval = struct { expired: bool, next_timer: u64 };
pub const NativeTimerEval = struct {
    inject_vstip: bool = false,
    clear_scheduled: bool = false,
    wake: bool = false,
    next_timer: u64,
};
pub const BlockedVCoreAction = enum { drop_stale, wake_ready, keep_blocked };
pub const SwiInjectResult = struct { hvip: usize, got_guest_ipi: bool };

pub inline fn isGuestTimerArmed(gs: *const riscv.GuestState) bool {
    return (gs.vsie & GUEST_STIE_MASK) != 0 and
        gs.vstimecmp != 0 and
        gs.vstimecmp != riscv.TIMER_INFINITY;
}

/// Classifies an asynchronous M-mode interrupt cause into its dispatch route.
pub fn classifyAsyncIrq(cause: xint.Cause) AsyncIrqAction {
    return switch (cause) {
        .machine_timer, .supervisor_timer => .timer,
        .machine_swi => .software_ipi,
        .machine_interrupt => .machine_external,
        .supervisor_interrupt => .supervisor_external,
        else => .unhandled,
    };
}

/// Decides post-delegated-PLIC routing for a machine external interrupt.
pub fn classifyPassthroughExtFallback(
    handled: bool,
    woke_child: bool,
    has_active_vcore: bool,
) PassthroughExtAction {
    if (!handled) return .fallback_root_external;
    if (woke_child and !has_active_vcore) return .schedule_woken_child;
    return .none;
}

/// Evaluates an emulated vCore timer against host `now` and guest `offset`.
pub fn evalEmulatedTimer(
    scheduled: bool,
    now: u64,
    offset: u64,
    target: u64,
    cur_next: u64,
) TimerEval {
    if (!scheduled) return .{ .expired = false, .next_timer = cur_next };
    const guest_now = now -| offset;
    if (now >= offset and guest_now >= target) {
        return .{ .expired = true, .next_timer = cur_next };
    }
    const host_target = target +| offset;
    const next = if (host_target < cur_next) host_target else cur_next;
    return .{ .expired = false, .next_timer = next };
}

/// Evaluates a native vCore's scheduled and `vstimecmp` timers against `now`.
pub fn evalNativeTimer(
    now: u64,
    timer_scheduled: bool,
    timer_target: u64,
    gs: *const riscv.GuestState,
    sw_vstip: bool,
    check_sstc_wake: bool,
    cur_next: u64,
) NativeTimerEval {
    var out = NativeTimerEval{ .next_timer = cur_next };
    if (timer_scheduled) {
        if (now >= timer_target) {
            out.clear_scheduled = true;
            if (sw_vstip) out.inject_vstip = true;
            out.wake = true;
        } else if (timer_target < out.next_timer) {
            out.next_timer = timer_target;
        }
    }

    const should_check_vstimecmp =
        if (check_sstc_wake) !out.wake else sw_vstip;
    if (should_check_vstimecmp and isGuestTimerArmed(gs)) {
        if (now >= gs.vstimecmp) {
            if (sw_vstip) out.inject_vstip = true;
            out.wake = true;
        } else if (gs.vstimecmp < out.next_timer) {
            out.next_timer = gs.vstimecmp;
        }
    }
    return out;
}

/// Triages a blocked vCore node: stopped or invalid guests fail closed to
/// `.drop_stale` so terminated vCores are never resurrected onto a run queue.
pub fn classifyBlockedVCore(
    wfi_blocked: bool,
    is_stopped: bool,
    guest_valid: bool,
    wake_signal: bool,
) BlockedVCoreAction {
    if (!wfi_blocked or is_stopped or !guest_valid) return .drop_stale;
    return if (wake_signal) .wake_ready else .keep_blocked;
}

/// Folds pending IPI and VSEIP signals into `hvip` and writes `hvip` (H-ext)
/// or `mip.SSIP` only (non-H) without touching M-mode pending bits.
pub fn injectSwiToHardware(
    hvip_in: usize,
    pending_ipi: bool,
    fold_vseip: bool,
) SwiInjectResult {
    var hvip = hvip_in;
    if (pending_ipi) hvip |= riscv.HVIP.VSSIP;
    if (fold_vseip) hvip |= riscv.HVIP.VSEIP;

    if (riscv.hasHExtension()) {
        riscv.writeHvip(hvip);
    } else {
        const ssip_bit: usize =
            if ((hvip & riscv.HVIP.VSSIP) != 0) riscv.MIP.SSIP else 0;
        riscv.writeMip(riscv.readMip() | ssip_bit);
    }
    return .{ .hvip = hvip, .got_guest_ipi = pending_ipi };
}

/// Decides whether a timer interrupt must trigger `scheduler.schedule()`.
pub fn shouldRescheduleOnTimer(
    has_active: bool,
    woke_any: bool,
    run_queue_count: usize,
    active_has_pt: bool,
    now: u64,
    last_dispatched: u64,
) bool {
    if (!has_active) return true;
    const elapsed = now -% last_dispatched;
    const local_waiting = run_queue_count > 0 and !active_has_pt;
    return local_waiting or
        (woke_any and run_queue_count > 0) or
        elapsed >= riscv.TIMESLICE_TICKS;
}

/// Decides whether a software interrupt (IPI) must trigger rescheduling.
pub fn shouldRescheduleOnSwi(
    has_active: bool,
    active_stopped_or_invalid: bool,
    woke_blocked: bool,
    run_queue_count: usize,
    active_has_pt: bool,
    now: u64,
    last_dispatched: u64,
    got_guest_ipi: bool,
    within_pcpu_quota: bool,
) bool {
    if (!has_active or active_stopped_or_invalid) return true;
    const elapsed = now -% last_dispatched;
    const local_waiting = run_queue_count > 0 and !active_has_pt;
    return woke_blocked or
        local_waiting or
        elapsed >= riscv.TIMESLICE_TICKS or
        (!got_guest_ipi and !within_pcpu_quota);
}

/// Handle an asynchronous interrupt trapped to M-mode.
pub fn handleInterrupt(irq: xint.IRQ, context: *riscv.ThreadContext) void {
    _ = context;
    const pcpu = pcore.this();

    switch (classifyAsyncIrq(irq.cause)) {
        .timer => handleTimerInterrupt(pcpu),
        .software_ipi => handleSoftwareInterrupt(pcpu),
        .machine_external => {
            const res = passthrough.handleMachineExternalIrq(pcpu);
            switch (classifyPassthroughExtFallback(
                res.handled,
                res.woke_child,
                pcpu.loadActiveVcore() != null,
            )) {
                .fallback_root_external => handleExternalInterrupt(pcpu),
                .schedule_woken_child => {
                    if (!builtin.is_test) scheduler.schedule();
                },
                .none => {},
            }
        },
        .supervisor_external => handleExternalInterrupt(pcpu),
        .unhandled => {
            debug.printf(
                "Unhandled interrupt: 0x{x}\n",
                .{@backingInt(irq.cause)},
            );
        },
    }
}

fn handleTimerInterrupt(pcpu: *riscv.CpuContext) void {
    riscv.setTimer(riscv.TIMER_INFINITY);
    status.maybeEmit(riscv.readTime());
    var next_timer: u64 = riscv.TIMER_INFINITY;
    var woke_any = false;

    if (!clearClaimedExternalIrq(pcpu)) {
        if (deliverRootExternalIrq(pcpu)) woke_any = true;
        const ext_poll = external.nextExtPollTarget(riscv.readTime());
        if (ext_poll < next_timer) next_timer = ext_poll;
    }

    if (pcpu.loadActiveVcore()) |opaque_vc| {
        const vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        updateActiveVCoreTimer(vc, &next_timer);
    }
    if (wakeExpiredBlockedVCores(pcpu, &next_timer)) woke_any = true;
    riscv.setTimer(status.clampTimer(next_timer));

    if (pcpu.loadActiveVcore()) |opaque_vc| {
        const active_vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        if (active_vc.exec_path == .emulated) {
            active_vc.exec_path.emulated.preempt_pending.store(true, .release);
        }
        const disp =
            @atomicLoad(u64, &active_vc.last_dispatched_time, .acquire);
        const rqc = @atomicLoad(usize, &pcpu.run_queue_count, .acquire);
        const pt = active_vc.guest.hasHostPassthrough();
        if (shouldRescheduleOnTimer(
            true,
            woke_any,
            rqc,
            pt,
            riscv.readTime(),
            disp,
        )) scheduler.schedule();
    } else if (shouldRescheduleOnTimer(false, woke_any, 0, false, 0, 0)) {
        scheduler.schedule();
    }
}

/// Evaluates an emulated vCore's scheduled guest-time timer against host `now`
/// using `vcpu.time_offset` (or `guest.emu_time_offset`). Sets `STIP`
/// atomically on expiration; otherwise updates `next_timer` with host ticks.
pub fn checkEmulatedTimer(
    vc: *vcore.VirtualCore,
    now: u64,
    next_timer: *u64,
) bool {
    const offset: u64 = if (vc.exec_path.emulated.vcpu) |v|
        @atomicLoad(u64, &v.time_offset, .acquire)
    else
        vc.guest.emu_time_offset.load(.acquire);
    const res = evalEmulatedTimer(
        vc.timer_scheduled,
        now,
        offset,
        vc.timer_target,
        next_timer.*,
    );
    next_timer.* = res.next_timer;
    if (res.expired) {
        if (vc.exec_path.emulated.vcpu) |v| {
            v.setMipBit(riscv.MIP.STIP_BIT);
        }
        vc.timer_scheduled = false;
        return true;
    }
    return false;
}

fn updateActiveVCoreTimer(vc: *vcore.VirtualCore, next_timer: *u64) void {
    const now = riscv.readTime();
    if (vc.exec_path == .emulated) {
        _ = checkEmulatedTimer(vc, now, next_timer);
        return;
    }
    const sw_vstip = config.legacy_cpu or !riscv.riscv_supports_sstc;
    const res = evalNativeTimer(
        now,
        vc.timer_scheduled,
        vc.timer_target,
        vc.getNativeGuestState(),
        sw_vstip,
        false,
        next_timer.*,
    );
    next_timer.* = res.next_timer;
    if (res.clear_scheduled) vc.timer_scheduled = false;
    if (res.inject_vstip) vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
}

pub fn wakeExpiredBlockedVCores(
    pcpu: *riscv.CpuContext,
    next_timer: *u64,
) bool {
    const b_timer_prev = pcpu.blocked_lock.lock();
    defer pcpu.blocked_lock.unlock(b_timer_prev);

    var woke_any = false;
    var it = pcpu.blocked_queue.start;
    while (it) |node| {
        const next_it = node.next;
        const vc: *vcore.VirtualCore = @ptrCast(@alignCast(node.contents));

        const g_valid = vc.getGuest().loadState() == .valid;
        const wfi_blk = @atomicLoad(bool, &vc.wfi_blocked, .acquire);
        const stopped = vc.getState() == .stopped;
        if (classifyBlockedVCore(wfi_blk, stopped, g_valid, false) ==
            .drop_stale)
        {
            pcpu.blocked_queue.remove(node);
            vc.setBlockedCpu(null);
            if (!g_valid) vc.setState(.stopped);
            it = next_it;
            continue;
        }

        const now = riscv.readTime();
        var wake = false;
        if (vc.exec_path == .emulated) {
            wake = checkEmulatedTimer(vc, now, next_timer);
        } else {
            const sw_vstip = config.legacy_cpu or !riscv.riscv_supports_sstc;
            const res = evalNativeTimer(
                now,
                vc.timer_scheduled,
                vc.timer_target,
                vc.getNativeGuestState(),
                sw_vstip,
                true,
                next_timer.*,
            );
            next_timer.* = res.next_timer;
            if (res.clear_scheduled) vc.timer_scheduled = false;
            if (res.inject_vstip) {
                vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
            }
            wake = res.wake;
        }

        if (classifyBlockedVCore(wfi_blk, stopped, g_valid, wake) ==
            .wake_ready)
        {
            pcpu.blocked_queue.remove(node);
            vc.setBlockedCpu(null);
            @atomicStore(bool, &vc.wfi_blocked, false, .seq_cst);
            @atomicStore(vcore.VirtualCoreState, &vc.state, .ready, .seq_cst);
            scheduler.queue(vc);
            woke_any = true;
        }

        it = next_it;
    }
    return woke_any;
}

pub fn handleSoftwareInterrupt(pcpu: *riscv.CpuContext) void {
    if (riscv.CLINT.msip(pcpu.hardware_hart_id)) |ptr| {
        ptr.* = 0;
    }
    pcore.serviceLocalStage2Shootdown();

    var woke_blocked = false;
    const b_swi_prev = pcpu.blocked_lock.lock();
    var it = pcpu.blocked_queue.start;
    while (it) |node| {
        const next_it = node.next;
        const vc: *vcore.VirtualCore = @ptrCast(@alignCast(node.contents));

        const g_valid = vc.getGuest().loadState() == .valid;
        const wfi_blk = @atomicLoad(bool, &vc.wfi_blocked, .acquire);
        const stopped = vc.getState() == .stopped;
        const wake_sig = @atomicLoad(bool, &vc.pending_ipi, .acquire) or
            vc.pending_vseip.load(.acquire);
        switch (classifyBlockedVCore(wfi_blk, stopped, g_valid, wake_sig)) {
            .drop_stale => {
                pcpu.blocked_queue.remove(node);
                vc.setBlockedCpu(null);
                if (!g_valid) vc.setState(.stopped);
            },
            .wake_ready => {
                pcpu.blocked_queue.remove(node);
                vc.setBlockedCpu(null);
                @atomicStore(bool, &vc.wfi_blocked, false, .seq_cst);
                @atomicStore(
                    vcore.VirtualCoreState,
                    &vc.state,
                    .ready,
                    .seq_cst,
                );
                scheduler.queue(vc);
                woke_blocked = true;
            },
            .keep_blocked => {},
        }
        it = next_it;
    }
    pcpu.blocked_lock.unlock(b_swi_prev);

    if (pcpu.loadActiveVcore()) |opaque_vc| {
        const active_vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        const bad_active = active_vc.getState() == .stopped or
            active_vc.getGuest().loadState() != .valid;
        if (bad_active) {
            scheduler.schedule();
            return;
        }
        var got_guest_ipi = false;
        if (active_vc.exec_path == .emulated) {
            active_vc.exec_path.emulated.preempt_pending.store(true, .release);
        } else {
            const p_ipi = @atomicRmw(
                bool,
                &active_vc.pending_ipi,
                .Xchg,
                false,
                .acq_rel,
            );
            const fold_vseip = if (active_vc.guest.hasHostPassthrough())
                active_vc.pending_vseip.load(.acquire)
            else
                active_vc.pending_vseip.swap(false, .acq_rel);
            const inj = injectSwiToHardware(
                active_vc.getNativeMachine().hvip,
                p_ipi,
                fold_vseip,
            );
            active_vc.getNativeMachine().hvip = inj.hvip;
            got_guest_ipi = inj.got_guest_ipi;
        }
        active_vc.servicePendingGuestFences();
        const now = riscv.readTime();
        const disp =
            @atomicLoad(u64, &active_vc.last_dispatched_time, .acquire);
        const rqc = @atomicLoad(usize, &pcpu.run_queue_count, .acquire);
        const pt = active_vc.guest.hasHostPassthrough();
        const in_q = scheduler.isWithinPcpuQuota(active_vc.guest, now);
        if (shouldRescheduleOnSwi(
            true,
            false,
            woke_blocked,
            rqc,
            pt,
            now,
            disp,
            got_guest_ipi,
            in_q,
        )) scheduler.schedule();
    } else if (shouldRescheduleOnSwi(
        false,
        false,
        woke_blocked,
        0,
        false,
        0,
        0,
        false,
        true,
    )) scheduler.schedule();
}

test {
    std.testing.refAllDecls(@This());
    _ = external;
    _ = @import("interrupt/tests.zig");
}
