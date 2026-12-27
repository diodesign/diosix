// Asynchronous physical interrupt handling and virtual injection on RISC-V.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const debug = @import("../../../../../core/debug.zig");
const hal = @import("../../../../../core/hal.zig");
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
                pcpu.loadActiveVcore() == null)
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
    if (pcpu.loadActiveVcore()) |opaque_vc| {
        const vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        updateActiveVCoreTimer(vc, &next_timer);
    }

    // 2. Deliver to any blocked vCores whose timers expired.
    if (wakeExpiredBlockedVCores(pcpu, &next_timer)) woke_any = true;

    riscv.setTimer(status.clampTimer(next_timer));

    // Signal preemption to emulated vCPU or reschedule on timeslice/wake.
    if (pcpu.loadActiveVcore()) |opaque_vc| {
        const active_vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        if (active_vc.exec_path == .emulated) {
            active_vc.exec_path.emulated.preempt_pending.store(true, .release);
        }
        const disp =
            @atomicLoad(u64, &active_vc.last_dispatched_time, .acquire);
        const elapsed = riscv.readTime() -% disp;
        const rqc = @atomicLoad(usize, &pcpu.run_queue_count, .acquire);
        const local_waiting = rqc > 0 and !active_vc.guest.hasHostPassthrough();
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

/// Evaluates an emulated vCore's scheduled guest-time timer against host `now`
/// using `vcpu.time_offset` (or `guest.emu_time_offset`). Sets `STIP`
/// atomically on expiration; otherwise updates `next_timer` with host ticks.
pub fn checkEmulatedTimer(
    vc: *vcore.VirtualCore,
    now: u64,
    next_timer: *u64,
) bool {
    if (!vc.timer_scheduled) return false;
    const offset: u64 = if (vc.exec_path.emulated.vcpu) |v|
        @atomicLoad(u64, &v.time_offset, .acquire)
    else
        vc.guest.emu_time_offset.load(.acquire);
    const guest_now = now -| offset;
    if (now >= offset and guest_now >= vc.timer_target) {
        if (vc.exec_path.emulated.vcpu) |v| {
            v.setMipBit(riscv.MIP.STIP_BIT);
        }
        vc.timer_scheduled = false;
        return true;
    }
    const host_target = vc.timer_target +| offset;
    if (host_target < next_timer.*) {
        next_timer.* = host_target;
    }
    return false;
}

fn updateActiveVCoreTimer(vc: *vcore.VirtualCore, next_timer: *u64) void {
    const now = riscv.readTime();
    if (vc.exec_path == .emulated) {
        _ = checkEmulatedTimer(vc, now, next_timer);
        return;
    }
    if (vc.timer_scheduled) {
        if (now >= vc.timer_target) {
            if (!riscv.riscv_supports_sstc) {
                vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
            }
            vc.timer_scheduled = false;
        } else if (vc.timer_target < next_timer.*) {
            next_timer.* = vc.timer_target;
        }
    }

    const gs = vc.getNativeGuestState();
    if (!riscv.riscv_supports_sstc and isGuestTimerArmed(gs)) {
        if (now >= gs.vstimecmp) {
            vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
        } else if (gs.vstimecmp < next_timer.*) {
            next_timer.* = gs.vstimecmp;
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

        const g_valid = vc.getGuest().loadState() == .valid;
        if (!@atomicLoad(bool, &vc.wfi_blocked, .acquire) or
            vc.getState() == .stopped or !g_valid)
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
            if (checkEmulatedTimer(vc, now, next_timer)) wake = true;
        } else if (vc.timer_scheduled) {
            if (now >= vc.timer_target) {
                if (config.legacy_cpu or !riscv.riscv_supports_sstc) {
                    vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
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
    pcore.serviceLocalStage2Shootdown();

    var woke_blocked = false;
    const b_swi_prev = pcpu.blocked_lock.lock();
    var it = pcpu.blocked_queue.start;
    while (it) |node| {
        const next_it = node.next;
        const vc: *vcore.VirtualCore = @ptrCast(@alignCast(node.contents));

        const g_valid = vc.getGuest().loadState() == .valid;
        if (!@atomicLoad(bool, &vc.wfi_blocked, .acquire) or
            vc.getState() == .stopped or !g_valid)
        {
            pcpu.blocked_queue.remove(node);
            vc.setBlockedCpu(null);
            if (!g_valid) vc.setState(.stopped);
            it = next_it;
            continue;
        }

        if (@atomicLoad(bool, &vc.pending_ipi, .acquire) or
            vc.pending_vseip.load(.acquire))
        {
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

    if (pcpu.loadActiveVcore()) |opaque_vc| {
        const active_vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        if (active_vc.getState() == .stopped or
            active_vc.getGuest().loadState() != .valid)
        {
            scheduler.schedule();
            return;
        }
        var got_guest_ipi = false;
        if (active_vc.exec_path == .emulated) {
            active_vc.exec_path.emulated.preempt_pending.store(true, .release);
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
            const fold_vseip = if (active_vc.guest.hasHostPassthrough())
                active_vc.pending_vseip.load(.acquire)
            else
                active_vc.pending_vseip.swap(false, .acq_rel);
            if (fold_vseip) {
                active_vc.getNativeMachine().hvip |= riscv.HVIP.VSEIP;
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
        active_vc.servicePendingGuestFences();
        const now = riscv.readTime();
        const disp =
            @atomicLoad(u64, &active_vc.last_dispatched_time, .acquire);
        const elapsed = now -% disp;
        const local_waiting =
            @atomicLoad(usize, &pcpu.run_queue_count, .acquire) > 0 and
            !active_vc.guest.hasHostPassthrough();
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

test "DSX-074 & DSX-006: MSIP services RFENCE with IPI and Stage-2 ack" {
    std.testing.refAllDecls(@This());
    _ = external;
    const testing = std.testing;
    const physmem = @import("../../../../../core/physmem.zig");
    const guest_mod = @import("../../../../../core/guest.zig");

    riscv.initMockHardware();
    pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    defer {
        pcore.this().storeActiveVcore(null);
        riscv.initMockHardware();
        pcore.resetForTest();
    }

    var phys_test = try physmem.initForTest(testing.allocator, 256);
    defer phys_test.deinit();

    const g = try guest_mod.createGuest(
        testing.allocator,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g.deinit();

    var vc = vcore.VirtualCore.init(0, g, 0x8000_0000, 0x8000_1000, .normal);
    vc.setState(.running);
    @atomicStore(u64, &vc.last_dispatched_time, 100, .release);
    riscv.test_time = 100;
    const pcpu = pcore.this();
    pcore.registerStaticCore(0, 0, pcpu);
    pcpu.storeActiveVcore(&vc);
    pcpu.run_queue_count = 0;

    // Simultaneous pending_ipi + pending_vfence + pending_fence_i must
    // execute both fences even when got_guest_ipi short-circuits scheduling.
    vc.pending_ipi = true;
    vc.pending_vfence.store(true, .release);
    vc.pending_fence_i.store(true, .release);
    vcore.test_hfence_vvma_count = 0;
    vcore.test_fence_i_count = 0;
    hal.mock.state.hfence_gvma_all_count.store(0, .release);
    const next_gen = pcore.tlb_shootdown_gen.fetchAdd(1, .acq_rel) + 1;
    pcpu.markGstageDirty();

    handleSoftwareInterrupt(pcpu);

    try testing.expect((vc.getNativeMachine().hvip & riscv.HVIP.VSSIP) != 0);
    try testing.expect(!vc.pending_vfence.load(.acquire));
    try testing.expect(!vc.pending_fence_i.load(.acquire));
    try testing.expectEqual(@as(usize, 1), vcore.test_hfence_vvma_count);
    try testing.expectEqual(@as(usize, 1), vcore.test_fence_i_count);
    try testing.expectEqual(
        @as(usize, 1),
        hal.mock.state.hfence_gvma_all_count.load(.acquire),
    );
    try testing.expectEqual(next_gen, pcore.getTlbAckGen(pcpu).load(.acquire));

    // Non-H-extension MSIP must also advance tlb_ack_gen and execute sfence.
    hal.mock.state.misa = riscv.csr.MISA_MXL_64 | riscv.IsaExtension.gc;
    const sf_before = hal.mock.state.sfence_vma_count.load(.acquire);
    const non_h_gen = pcore.tlb_shootdown_gen.fetchAdd(1, .acq_rel) + 1;
    pcpu.markGstageDirty();
    handleSoftwareInterrupt(pcpu);
    try testing.expectEqual(non_h_gen, pcore.getTlbAckGen(pcpu).load(.acquire));
    try testing.expect(
        hal.mock.state.sfence_vma_count.load(.acquire) > sf_before,
    );
}

test "DSX-026: wakeExpiredBlockedVCores uses guest time & atomic STIP" {
    const testing = std.testing;
    const physmem = @import("../../../../../core/physmem.zig");
    const guest_mod = @import("../../../../../core/guest.zig");
    const emu_core = @import("../../../../../core/emulation.zig");
    const state_mod = @import("state.zig");

    riscv.initMockHardware();
    pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    const saved_emu_t = @import("emulation").vcpu.test_host_time;
    defer {
        @import("emulation").vcpu.test_host_time = saved_emu_t;
        pcore.this().storeActiveVcore(null);
        riscv.initMockHardware();
        pcore.resetForTest();
    }

    var phys_test = try physmem.initForTest(testing.allocator, 256);
    defer phys_test.deinit();

    const g = try guest_mod.createGuest(
        testing.allocator,
        false,
        false,
        null,
        0x8000_0000,
        0x8000_0000,
        0x10_000,
        .riscv32,
    );
    defer g.deinit();

    @import("emulation").vcpu.test_host_time = 10_000;
    const vc = try g.addVcore(0, 0x8000_0000, 0x8000_1000, .normal, null);
    try emu_core.init(vc);
    defer emu_core.deinit(vc);

    const v = vc.exec_path.emulated.vcpu.?;
    try testing.expectEqual(@as(u64, 10_000), v.loadTimeOffset());

    // Guest arms timer at guest tick 500 (= host tick 10_500).
    vc.timer_target = 500;
    vc.timer_scheduled = true;
    const pcpu = pcore.this();
    pcore.registerStaticCore(0, 0, pcpu);
    vc.setState(.blocked);
    vc.blocked_node.contents = vc;
    pcpu.blocked_queue.pushStart(&vc.blocked_node);
    vc.setBlockedCpu(pcpu.cpu_core_id);
    @atomicStore(bool, &vc.wfi_blocked, true, .seq_cst);

    // Host tick 10_200 > 500 (raw), but guest tick is 200 < 500: must NOT wake.
    riscv.test_time = 10_200;
    var next_t: u64 = riscv.TIMER_INFINITY;
    try testing.expect(!wakeExpiredBlockedVCores(pcpu, &next_t));
    try testing.expectEqual(@as(u64, 10_500), next_t);
    try testing.expect(vc.timer_scheduled);
    try testing.expectEqual(
        @as(u32, 0),
        @atomicLoad(u32, &v.mip, .seq_cst) &
            @as(u32, @truncate(riscv.MIP.STIP)),
    );

    var idle_next: u64 = riscv.TIMER_INFINITY;
    try testing.expect(!state_mod.checkIdleVCoreWake(vc, 10_200, &idle_next));
    try testing.expectEqual(@as(u64, 10_500), idle_next);

    // At host tick 10_500 (guest tick 500): expires, wakes, sets STIP.
    riscv.test_time = 10_500;
    next_t = riscv.TIMER_INFINITY;
    try testing.expect(wakeExpiredBlockedVCores(pcpu, &next_t));
    try testing.expect(!vc.timer_scheduled);
    try testing.expectEqual(vcore.VirtualCoreState.ready, vc.getState());
    try testing.expect(
        (@atomicLoad(u32, &v.mip, .seq_cst) &
            @as(u32, @truncate(riscv.MIP.STIP))) != 0,
    );
}
