// Asynchronous physical interrupt handling and virtual injection on RISC-V.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const passthrough = @import("../../../../../core/passthrough.zig");
const main = @import("../../../../../main.zig");
const debug = @import("../../../../../core/debug.zig");
const riscv = @import("../mod.zig");
const xint = @import("../xint.zig");
const pcore = @import("../../../../../core/pcore.zig");
const vcore = @import("../../../../../core/vcore.zig");
const scheduler = @import("../../../../../core/scheduler.zig");
const status = @import("../../../../../core/status.zig");
const config = @import("config");

const EXT_IRQ_MIP_MASK: usize = riscv.MIP.SEIP | riscv.MIP.MEIP;
const GUEST_STIE_MASK: u64 = riscv.MIP.STIP | riscv.HVIP.VSTIP;

pub inline fn isGuestTimerArmed(gs: *const riscv.GuestState) bool {
    return (gs.vsie & GUEST_STIE_MASK) != 0 and
        gs.vstimecmp != 0 and
        gs.vstimecmp != riscv.TIMER_INFINITY;
}

/// Check if a physical PLIC external interrupt has been claimed and deasserted,
/// clearing `VSEIP` and re-enabling physical external interrupts if so.
pub fn clearClaimedExternalIrq(pcpu: *riscv.CpuContext) bool {
    const mip_val = riscv.readMip();
    if ((mip_val & EXT_IRQ_MIP_MASK) != 0) return false;

    if (pcpu.active_vcore) |opaque_vc| {
        const vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        if (vc.guest.has_host_passthrough) {
            vc.getNativeMachine().hvip &= ~@as(usize, riscv.HVIP.VSEIP);
            if (riscv.hasHExtension()) {
                riscv.writeHvip(vc.getNativeMachine().hvip);
            }
        }
    }
    if (main.global_root_vm) |g| {
        if (g.findVcore(pcpu.hardware_hart_id)) |vc| {
            vc.getNativeMachine().hvip &= ~@as(usize, riscv.HVIP.VSEIP);
        }
    }
    riscv.writeMie(riscv.MIE.ALL_PHYSICAL);
    return true;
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
        const local_waiting = pcpu.run_queue_count > 0 and
            !active_vc.guest.has_host_passthrough;
        if (local_waiting or
            (woke_any and pcpu.run_queue_count > 0) or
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
    if (riscv.hasHExtension()) {
        riscv.hfenceGvma();
    }
    pcpu.gstage_dirty = true;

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
        const local_waiting = pcpu.run_queue_count > 0 and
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

pub fn deliverRootExternalIrq(pcpu: *riscv.CpuContext) bool {
    var woke = false;
    var target_vcore: ?*vcore.VirtualCore = null;
    if (main.global_root_vm) |g| {
        target_vcore = g.findVcore(pcpu.hardware_hart_id);
    } else if (pcpu.active_vcore) |opaque_vc| {
        const vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        if (vc.guest.has_host_passthrough) target_vcore = vc;
    }

    if (target_vcore) |tvc| {
        tvc.getNativeMachine().hvip |= riscv.HVIP.VSEIP;
        if (tvc.tryWake()) {
            tvc.setBlockedCpu(null);
            scheduler.queue(tvc);
            woke = true;
        }

        if (pcpu.active_vcore) |opaque_vc| {
            const active_vc: *vcore.VirtualCore =
                @ptrCast(@alignCast(opaque_vc));
            if (active_vc == tvc) {
                if (riscv.hasHExtension()) {
                    riscv.writeHvip(riscv.readHvip() | riscv.HVIP.VSEIP);
                }
            } else if (active_vc.exec_path == .emulated) {
                active_vc.exec_path.emulated.preempt_pending = true;
            }
        }

        if (tvc.getRunningCpu()) |cpu| {
            if (cpu != pcpu.cpu_core_id) {
                pcore.sendIpiToCpu(cpu);
            }
        }
    }

    // Mask SEIE (and MEIE when no passthrough IRQs exist) until handled.
    const ext_mask: usize = if (passthrough.hasActiveDelegatedIrqs())
        ~@as(usize, riscv.MIE.SEIE)
    else
        ~@as(usize, riscv.MIE.MEIE | riscv.MIE.SEIE);
    riscv.writeMie(riscv.readMie() & ext_mask);
    return woke;
}

fn handleExternalInterrupt(pcpu: *riscv.CpuContext) void {
    const woke = deliverRootExternalIrq(pcpu);
    riscv.setTimer(riscv.readTime() + riscv.EXT_IRQ_POLL_TICKS);

    if (pcpu.active_vcore) |opaque_vc| {
        const active_vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        if (woke and !active_vc.guest.has_host_passthrough) {
            scheduler.schedule();
        }
    } else {
        scheduler.schedule();
    }
}

/// Program the physical hardware timer and external interrupt mask before
/// returning to a guest virtual core.
pub fn programHardwareTimerAndMie(
    vc: *vcore.VirtualCore,
    hvip_val: *usize,
) void {
    var ext_irq_pending = false;
    if (main.global_root_vm) |root_g| {
        if (root_g.findVcore(pcore.this().hardware_hart_id)) |target_vc| {
            if ((target_vc.getNativeMachine().hvip & riscv.HVIP.VSEIP) != 0) {
                ext_irq_pending = true;
            }
        }
    }
    const root_ext_pending = ext_irq_pending or
        (vc.guest.has_host_passthrough and
            (hvip_val.* & riscv.HVIP.VSEIP) != 0);
    if (!root_ext_pending) {
        riscv.writeMie(riscv.MIE.ALL_PHYSICAL);
    } else if (passthrough.hasActiveDelegatedIrqs()) {
        const mask = ~@as(usize, riscv.MIE.SEIE);
        riscv.writeMie(riscv.MIE.ALL_PHYSICAL & mask);
    } else {
        const mask = ~@as(usize, riscv.MIE.MEIE | riscv.MIE.SEIE);
        riscv.writeMie(riscv.MIE.ALL_PHYSICAL & mask);
    }

    var next_timer: u64 = riscv.TIMER_INFINITY;
    const now = riscv.readTime();
    const gs = vc.getNativeGuestState();
    if (isGuestTimerArmed(gs)) {
        if (now >= gs.vstimecmp) {
            if (config.legacy_cpu or !riscv.riscv_supports_sstc) {
                hvip_val.* |= riscv.HVIP.VSTIP;
                riscv.writeHvip(hvip_val.*);
            }
        } else if (config.legacy_cpu or !riscv.riscv_supports_sstc) {
            if (gs.vstimecmp < next_timer) next_timer = gs.vstimecmp;
        }
    }

    _ = wakeExpiredBlockedVCores(pcore.this(), &next_timer);

    if (ext_irq_pending or (hvip_val.* & riscv.HVIP.VSEIP) != 0) {
        const ext_poll_target = now + riscv.EXT_IRQ_POLL_TICKS;
        if (ext_poll_target < next_timer) next_timer = ext_poll_target;
    }

    const disp = @atomicLoad(u64, &vc.last_dispatched_time, .monotonic);
    const slice_base = if (disp > 0 and disp <= now) disp else now;
    const raw_slice_target = slice_base +% riscv.TIMESLICE_TICKS;
    const timeslice_target =
        if (raw_slice_target > now) raw_slice_target else now +| 1;
    if (next_timer == riscv.TIMER_INFINITY or next_timer > timeslice_target) {
        next_timer = timeslice_target;
    }
    riscv.setTimer(status.clampTimer(next_timer));
}

test "interrupt: clearClaimedExternalIrq re-enables MIE" {
    std.testing.refAllDecls(@This());
    riscv.initMockHardware();
    riscv.writeMip(0);
    riscv.writeMie(0);
    const cleared = clearClaimedExternalIrq(pcore.this());
    try std.testing.expect(cleared);
    try std.testing.expectEqual(riscv.MIE.ALL_PHYSICAL, riscv.readMie());
}
