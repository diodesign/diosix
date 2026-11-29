// Asynchronous physical interrupt handling and virtual injection on RISC-V.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const debug = @import("../../../../../core/debug.zig");
const passthrough = @import("../../../../../core/passthrough.zig");
const riscv = @import("../mod.zig");
const xint = @import("../xint.zig");
const pcore = @import("../../../../../core/pcore.zig");
const vcore = @import("../../../../../core/vcore.zig");
const scheduler = @import("../../../../../core/scheduler.zig");
const status = @import("../../../../../core/status.zig");
const config = @import("config");

pub const external = @import("interrupt/external.zig");
pub const passthroughRootGuest = external.passthroughRootGuest;
pub const basePhysicalMie = external.basePhysicalMie;
pub const clearClaimedExternalIrq = external.clearClaimedExternalIrq;
pub const deliverRootExternalIrq = external.deliverRootExternalIrq;
pub const handleExternalInterrupt = external.handleExternalInterrupt;
pub const programHardwareTimerAndMie = external.programHardwareTimerAndMie;

const GUEST_STIE_MASK: u64 = riscv.MIP.STIP | riscv.HVIP.VSTIP;

pub inline fn isGuestTimerArmed(gs: *const riscv.GuestState) bool {
    return (gs.vsie & GUEST_STIE_MASK) != 0 and
        gs.vstimecmp != 0 and
        gs.vstimecmp != riscv.TIMER_INFINITY;
}

/// Handle an asynchronous interrupt trapped to M-mode.
pub fn handleInterrupt(irq: xint.IRQ, context: *riscv.ThreadContext) void {
    _ = context;
    const pcpu = pcore.this();

    switch (irq.cause) {
        .machine_timer, .supervisor_timer => handleTimerInterrupt(pcpu),
        .machine_swi => handleSoftwareInterrupt(pcpu),
        .machine_interrupt => {
            const res = passthrough.handleMachineExternalIrq(pcpu);
            if (!res.handled) {
                handleExternalInterrupt(pcpu);
            } else if (!builtin.is_test and res.woke_child and
                pcpu.active_vcore == null)
            {
                scheduler.schedule();
            }
        },
        .supervisor_interrupt => handleExternalInterrupt(pcpu),
        else => {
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
        const ext_poll = riscv.readTime() + riscv.EXT_IRQ_POLL_TICKS;
        if (ext_poll < next_timer) next_timer = ext_poll;
    }

    // 1. Deliver to the active vCore if applicable.
    if (pcpu.active_vcore) |opaque_vc| {
        const vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        updateActiveVCoreTimer(vc, &next_timer);
    }

    // 2. Deliver to any blocked vCores whose timers expired.
    if (wakeExpiredBlockedVCores(pcpu, &next_timer)) woke_any = true;

    riscv.setTimer(status.clampTimer(next_timer));

    // Signal preemption to emulated vCPU or reschedule on timeslice/wake.
    if (pcpu.active_vcore) |opaque_vc| {
        const active_vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        if (active_vc.exec_path == .emulated) {
            active_vc.exec_path.emulated.preempt_pending = true;
        }
        const elapsed = riscv.readTime() -% active_vc.last_dispatched_time;
        const rqc = @atomicLoad(usize, &pcpu.run_queue_count, .acquire);
        const local_waiting = rqc > 0 and !active_vc.guest.has_host_passthrough;
        if (local_waiting or
            (woke_any and rqc > 0) or
            elapsed >= riscv.TIMESLICE_TICKS)
        {
            scheduler.schedule();
        }
    } else {
        scheduler.schedule();
    }
}

fn updateActiveVCoreTimer(vc: *vcore.VirtualCore, next_timer: *u64) void {
    const now = riscv.readTime();
    if (vc.timer_scheduled) {
        if (now >= vc.timer_target) {
            if (vc.exec_path == .native and !riscv.riscv_supports_sstc) {
                vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
            }
            vc.timer_scheduled = false;
        } else if (vc.timer_target < next_timer.*) {
            next_timer.* = vc.timer_target;
        }
    }

    if (vc.exec_path == .native) {
        const gs = vc.getNativeGuestState();
        if (!riscv.riscv_supports_sstc and isGuestTimerArmed(gs)) {
            if (now >= gs.vstimecmp) {
                vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
            } else if (gs.vstimecmp < next_timer.*) {
                next_timer.* = gs.vstimecmp;
            }
        }
    }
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

        if (!@atomicLoad(bool, &vc.wfi_blocked, .acquire) or
            @atomicLoad(vcore.VirtualCoreState, &vc.state, .acquire) ==
                .stopped or
            vc.getGuest().state != .valid)
        {
            pcpu.blocked_queue.remove(node);
            vc.setBlockedCpu(null);
            if (vc.getGuest().state != .valid) {
                @atomicStore(
                    vcore.VirtualCoreState,
                    &vc.state,
                    .stopped,
                    .seq_cst,
                );
            }
            it = next_it;
            continue;
        }

        const now = riscv.readTime();
        var wake = false;
        if (vc.timer_scheduled) {
            if (now >= vc.timer_target) {
                if (vc.exec_path == .native and
                    (config.legacy_cpu or !riscv.riscv_supports_sstc))
                {
                    vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
                } else if (vc.exec_path == .emulated) {
                    if (vc.exec_path.emulated.vcpu) |v| {
                        v.mip |= riscv.MIP.STIP;
                    }
                }
                vc.timer_scheduled = false;
                wake = true;
            } else if (vc.timer_target < next_timer.*) {
                next_timer.* = vc.timer_target;
            }
        }

        if (!wake and vc.exec_path == .native) {
            const gs = vc.getNativeGuestState();
            if (isGuestTimerArmed(gs)) {
                if (now >= gs.vstimecmp) {
                    if (config.legacy_cpu or !riscv.riscv_supports_sstc) {
                        vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
                    }
                    wake = true;
                } else if (gs.vstimecmp < next_timer.*) {
                    next_timer.* = gs.vstimecmp;
                }
            }
        }

        if (wake) {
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

fn handleSoftwareInterrupt(pcpu: *riscv.CpuContext) void {
    if (riscv.CLINT.msip(pcpu.hardware_hart_id)) |ptr| {
        ptr.* = 0;
    }
    if (pcpu.takeGstageDirty()) {
        if (riscv.hasHExtension()) riscv.hfenceGvma();
    }

    var woke_blocked = false;
    const b_swi_prev = pcpu.blocked_lock.lock();
    var it = pcpu.blocked_queue.start;
    while (it) |node| {
        const next_it = node.next;
        const vc: *vcore.VirtualCore = @ptrCast(@alignCast(node.contents));

        if (!@atomicLoad(bool, &vc.wfi_blocked, .acquire) or
            @atomicLoad(vcore.VirtualCoreState, &vc.state, .acquire) ==
                .stopped or
            vc.getGuest().state != .valid)
        {
            pcpu.blocked_queue.remove(node);
            vc.setBlockedCpu(null);
            if (vc.getGuest().state != .valid) {
                @atomicStore(
                    vcore.VirtualCoreState,
                    &vc.state,
                    .stopped,
                    .seq_cst,
                );
            }
            it = next_it;
            continue;
        }

        if (@atomicLoad(bool, &vc.pending_ipi, .acquire)) {
            pcpu.blocked_queue.remove(node);
            vc.setBlockedCpu(null);
            @atomicStore(bool, &vc.wfi_blocked, false, .seq_cst);
            @atomicStore(vcore.VirtualCoreState, &vc.state, .ready, .seq_cst);
            scheduler.queue(vc);
            woke_blocked = true;
        }
        it = next_it;
    }
    pcpu.blocked_lock.unlock(b_swi_prev);

    if (pcpu.active_vcore) |opaque_vc| {
        const active_vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        if (active_vc.state == .stopped or
            active_vc.getGuest().state != .valid)
        {
            scheduler.schedule();
            return;
        }
        var got_guest_ipi = false;
        if (active_vc.exec_path == .emulated) {
            active_vc.exec_path.emulated.preempt_pending = true;
        } else {
            if (@atomicRmw(
                bool,
                &active_vc.pending_ipi,
                .Xchg,
                false,
                .acq_rel,
            )) {
                active_vc.getNativeMachine().hvip |= riscv.HVIP.VSSIP;
                got_guest_ipi = true;
            }
            if (riscv.hasHExtension()) {
                riscv.writeHvip(active_vc.getNativeMachine().hvip);
            } else {
                const ssip_bit: usize =
                    if ((active_vc.getNativeMachine().hvip &
                        riscv.HVIP.VSSIP) != 0)
                        riscv.MIP.SSIP
                    else
                        0;
                riscv.writeMip(riscv.readMip() | ssip_bit);
            }
        }
        const now = riscv.readTime();
        const elapsed = now -% active_vc.last_dispatched_time;
        const local_waiting =
            @atomicLoad(usize, &pcpu.run_queue_count, .acquire) > 0 and
            !active_vc.guest.has_host_passthrough;
        if (woke_blocked or
            local_waiting or
            elapsed >= riscv.TIMESLICE_TICKS or
            (!got_guest_ipi and
                !scheduler.isWithinPcpuQuota(active_vc.guest, now)))
        {
            scheduler.schedule();
        }
    } else {
        scheduler.schedule();
    }
}

test {
    std.testing.refAllDecls(@This());
    _ = external;
}
