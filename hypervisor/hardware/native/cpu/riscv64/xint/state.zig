// Virtual core hardware state synchronization and physical core idle loop.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../../../../core/hal.zig");
const riscv = @import("../mod.zig");
pub const fp = @import("fp.zig");
const interrupt = @import("interrupt.zig");
const mmio = @import("mmio.zig");
const passthrough = @import("../../../../../core/passthrough.zig");
const pcore = @import("../../../../../core/pcore.zig");
const vcore = @import("../../../../../core/vcore.zig");
const scheduler = @import("../../../../../core/scheduler.zig");
const status = @import("../../../../../core/status.zig");
const config = @import("config");

pub fn parkStoppingCore(pcpu: *riscv.CpuContext) noreturn {
    if (riscv.CLINT.msip(pcpu.hardware_hart_id)) |ptr| {
        ptr.* = 0;
    }
    riscv.writeMie(0);
    @atomicStore(bool, &pcpu.is_parked, true, .release);
    while (true) {
        riscv.pause();
    }
}

/// Save the interrupted guest virtual core's architectural state from physical
/// hardware CSRs into `vc`.
pub fn saveGuestStateFromHardware(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    pc: usize,
) void {
    @memcpy(vc.getNativeContext(), context);
    vc.getNativeMachine().mepc = pc;
    vc.getNativeMachine().mstatus = riscv.readMstatus();

    saveFpAndVectorState(vc);
    if (vc.exec_path == .native) {
        if (riscv.hasHExtension()) {
            var hstatus = riscv.readHstatus() | riscv.HSTATUS.SPV;
            if (riscv.getPreviousPrivilege() == .supervisor) {
                hstatus |= riscv.HSTATUS.SPVP;
            } else {
                hstatus &= ~@as(usize, riscv.HSTATUS.SPVP);
            }
            riscv.writeHstatus(hstatus);
            vc.getNativeMachine().hstatus = hstatus;
            vc.getNativeMachine().hvip = riscv.readHvip();
            riscv.saveVsState(vc.getNativeGuestState());
        } else {
            riscv.saveSState(vc.getNativeGuestState());
        }
    }
}

pub const saveFpAndVectorState = fp.saveFpAndVectorState;
pub const restoreFpAndVectorState = fp.restoreFpAndVectorState;

pub fn runIdleLoop(pcpu: *riscv.CpuContext) void {
    while (pcpu.loadActiveVcore() == null) {
        if (pcore.host_stopping.load(.acquire)) {
            parkStoppingCore(pcpu);
        }

        const mip_now = riscv.readMip();
        if ((mip_now & riscv.MIP.MSIP) != 0) {
            if (riscv.CLINT.msip(pcpu.hardware_hart_id)) |ptr| {
                ptr.* = 0;
            }
        }
        pcore.serviceLocalStage2Shootdown();
        if ((mip_now & riscv.MIP.MEIP) != 0 and
            passthrough.hasActiveDelegatedIrqs())
        {
            _ = passthrough.handleMachineExternalIrq(pcpu);
        }
        const post_mip = riscv.readMip();
        const ext_pending = interrupt.passthroughRootGuest() != null and
            ((post_mip & (riscv.MIP.SEIP | riscv.MIP.MEIP)) != 0);
        if (ext_pending) {
            _ = interrupt.deliverRootExternalIrq(pcpu);
        }

        const now_time = riscv.readTime();
        status.maybeEmit(now_time);
        const timeslice_limit = now_time +% riscv.TIMESLICE_TICKS;
        const b_prev = pcpu.blocked_lock.lock();
        var min_timer: u64 = if (pcpu.blocked_queue.start != null)
            timeslice_limit
        else
            riscv.TIMER_INFINITY;
        var it = pcpu.blocked_queue.start;

        while (it) |node| {
            const next_it = node.next;
            const vc: *vcore.VirtualCore =
                @ptrCast(@alignCast(node.contents));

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

        if ((riscv.readMip() & riscv.MIP.MSIP) == 0) {
            const base_mie = interrupt.basePhysicalMie(false);
            if (ext_pending) {
                const ext_mask: usize =
                    if (passthrough.hasActiveDelegatedIrqs())
                        ~@as(usize, riscv.MIE.SEIE)
                    else
                        ~@as(usize, riscv.MIE.MEIE | riscv.MIE.SEIE);
                riscv.writeMie(base_mie & ext_mask);
                const ext_poll = now_time + riscv.EXT_IRQ_POLL_TICKS;
                if (ext_poll < min_timer) min_timer = ext_poll;
            } else {
                riscv.writeMie(base_mie);
            }
            riscv.setTimer(status.clampTimer(min_timer));
            riscv.pause();
        }
    }
}

pub fn checkIdleVCoreWake(
    vc: *vcore.VirtualCore,
    now_time: u64,
    min_timer: *u64,
) bool {
    if (@atomicLoad(bool, &vc.pending_ipi, .acquire)) return true;
    if (vc.pending_vseip.load(.acquire)) return true;

    if (vc.exec_path == .native) {
        if (vc.guest.hasHostPassthrough()) {
            const blocked_mip = riscv.readMip();
            if ((blocked_mip & (riscv.MIP.SEIP | riscv.MIP.MEIP)) != 0) {
                vc.pending_vseip.store(true, .release);
                return true;
            }
        } else if (mmio.hasPendingDeviceIrqForHart(vc.guest, vc.id)) {
            vc.getNativeMachine().hvip |= riscv.HVIP.VSEIP;
            return true;
        }
        const gs = vc.getNativeGuestState();
        const timer_armed = interrupt.isGuestTimerArmed(gs);
        const virt_mask: usize = riscv.HVIP.VSSIP | riscv.HVIP.VSEIP |
            (if (timer_armed) riscv.HVIP.VSTIP else 0);
        if ((vc.getNativeMachine().hvip & virt_mask) != 0) return true;

        if (vc.timer_scheduled) {
            if (now_time >= vc.timer_target) {
                vc.timer_scheduled = false;
                if (config.legacy_cpu or !riscv.riscv_supports_sstc) {
                    vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
                }
                return true;
            } else if (vc.timer_target < min_timer.*) {
                min_timer.* = vc.timer_target;
            }
        }
        if (timer_armed) {
            if (now_time >= gs.vstimecmp) {
                if (config.legacy_cpu or !riscv.riscv_supports_sstc) {
                    vc.getNativeMachine().hvip |= riscv.HVIP.VSTIP;
                }
                return true;
            } else if (gs.vstimecmp < min_timer.*) {
                min_timer.* = gs.vstimecmp;
            }
        }
        return false;
    }

    if (vc.exec_path == .emulated) {
        return interrupt.checkEmulatedTimer(vc, now_time, min_timer);
    }

    return false;
}

/// Synchronize the virtual core's architectural state to physical hardware CSRs
/// before returning to guest mode via `mret`.
pub fn syncGuestStateToHardware(vc: *vcore.VirtualCore) void {
    const ms = vc.getNativeMachine();
    const gs = vc.getNativeGuestState();

    if (@atomicRmw(bool, &vc.pending_ipi, .Xchg, false, .acq_rel)) {
        ms.hvip |= riscv.HVIP.VSSIP;
    }
    if (vc.guest.hasHostPassthrough()) {
        if (vc.pending_vseip.load(.acquire)) {
            ms.hvip |= riscv.HVIP.VSEIP;
        } else {
            ms.hvip &= ~@as(usize, riscv.HVIP.VSEIP);
        }
    } else {
        mmio.syncVirtualIrqs(vc, vc.guest);
        if (vc.pending_vseip.swap(false, .acq_rel)) {
            ms.hvip |= riscv.HVIP.VSEIP;
        }
    }

    ms.mstatus = fp.sanitizeGuestMstatus(ms.mstatus);
    gs.vsstatus = fp.sanitizeGuestSstatus(gs.vsstatus);
    riscv.writeMepc(ms.mepc);
    riscv.writeMstatus(ms.mstatus);
    restoreFpAndVectorState(vc);

    if (riscv.hasHExtension()) {
        if (vc.guest.space.mode == .h_paging) {
            ms.hgatp = if (vc.guest.space.paging) |*p|
                p.hgatp(vc.guest.vmid)
            else
                0;
        }
        const old_hgatp = riscv.readHgatp();
        riscv.writeHstatus(ms.hstatus);
        riscv.writeHgatp(ms.hgatp);

        var hvip_val: usize = ms.hvip;
        if (!config.legacy_cpu and riscv.riscv_supports_sstc) {
            hvip_val &= ~@as(usize, riscv.HVIP.VSTIP);
        } else if (gs.vstimecmp != 0 and
            gs.vstimecmp != riscv.TIMER_INFINITY)
        {
            if (riscv.readTime() >= gs.vstimecmp) {
                hvip_val |= riscv.HVIP.VSTIP;
            } else {
                hvip_val &= ~@as(usize, riscv.HVIP.VSTIP);
            }
        }

        ms.hvip = hvip_val;
        riscv.writeHvip(hvip_val);

        interrupt.programHardwareTimerAndMie(vc, &hvip_val);

        riscv.writeHedeleg(ms.hedeleg);
        riscv.writeHideleg(ms.hideleg);
        riscv.writeHcounteren(riscv.MCOUNTEREN.DEFAULT_COUNTERS);
        riscv.restoreVsState(gs);
        const vmid_isolated =
            vc.guest.vmid != 0 and hal.getHgatpVmidMax() > 0;
        const flushed = pcore.serviceLocalStage2ShootdownChecked();
        if (!flushed and ms.hgatp != old_hgatp and !vmid_isolated) {
            riscv.hfenceGvma();
        }
    } else {
        var mip_val = riscv.readMip();
        if ((ms.hvip & riscv.HVIP.VSTIP) != 0) {
            mip_val |= riscv.MIP.STIP;
        } else {
            mip_val &= ~@as(usize, riscv.MIP.STIP);
        }

        if ((ms.hvip & riscv.HVIP.VSSIP) != 0) {
            mip_val |= riscv.MIP.SSIP;
        } else {
            mip_val &= ~@as(usize, riscv.MIP.SSIP);
        }

        if (gs.vstimecmp != 0 and gs.vstimecmp != riscv.TIMER_INFINITY) {
            if (riscv.readTime() >= gs.vstimecmp) {
                mip_val |= riscv.MIP.STIP;
            } else {
                mip_val &= ~@as(usize, riscv.MIP.STIP);
            }
        }

        riscv.writeMip(mip_val);
        riscv.restoreSState(gs);
        if (!pcore.serviceLocalStage2ShootdownChecked()) {
            riscv.sfenceVma();
        }
    }
}

test "state: save and restore hstatus, FP, and Vector registers per vCore" {
    _ = fp;
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    riscv.initMockHardware();
    const physmem = @import("../../../../../core/physmem.zig");
    var phys_test = try physmem.initForTest(testing.allocator, 2048);
    defer phys_test.deinit();
    const guest_mod = @import("../../../../../core/guest.zig");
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

    var vc0 = vcore.VirtualCore.init(0, g, 0x80000000, 0x80001000, .normal);
    var vc1 = vcore.VirtualCore.init(1, g, 0x80000000, 0x80001000, .normal);
    var ctx = std.mem.zeroes(riscv.ThreadContext);
    riscv.writeMstatus(riscv.MSTATUS.MPP_SUPERVISOR);
    riscv.writeHstatus(riscv.HSTATUS.SPV);

    const hw_fp = &riscv.mock.mock_hw_fp_state;
    const hw_vec = &riscv.mock.mock_hw_vec_state;
    hw_fp.fregs[0] = 0x3ff0000000000000;
    hw_fp.fregs[31] = 0x400921fb54442d18;
    hw_fp.fcsr = 0x1f;
    hw_vec.vregs[0] = 0xa5;
    hw_vec.vregs[1023] = 0x5a;
    hw_vec.vl = 64;
    hw_vec.vtype = 0xd3; // e32, m8, ta, ma (vill=0)
    hw_vec.vcsr = 0x3;
    hw_vec.vstart = 4;

    saveGuestStateFromHardware(&vc0, &ctx, 0x80002000);
    const exp_hstatus: u64 = riscv.HSTATUS.SPV | riscv.HSTATUS.SPVP;
    try testing.expectEqual(exp_hstatus, vc0.getNativeMachine().hstatus);

    syncGuestStateToHardware(&vc1);
    try testing.expectEqual(@as(u64, 0), hw_fp.fregs[0]);
    try testing.expectEqual(riscv.VTYPE_VILL_BIT, hw_vec.vtype);

    hw_fp.fregs[0] = 0xdeadbeefcafebabe;
    hw_vec.vl = 16;
    hw_vec.vtype = 0xc8;
    saveGuestStateFromHardware(&vc1, &ctx, 0x80003000);

    syncGuestStateToHardware(&vc0);
    try testing.expectEqual(@as(u64, 0x3ff0000000000000), hw_fp.fregs[0]);
    try testing.expectEqual(@as(u64, 0x400921fb54442d18), hw_fp.fregs[31]);
    try testing.expectEqual(@as(u64, 0x1f), hw_fp.fcsr);
    try testing.expectEqual(@as(u8, 0xa5), hw_vec.vregs[0]);
    try testing.expectEqual(@as(u8, 0x5a), hw_vec.vregs[1023]);
    try testing.expectEqual(@as(u64, 64), hw_vec.vl);
    try testing.expectEqual(@as(u64, 0xd3), hw_vec.vtype);
    try testing.expectEqual(@as(u64, 0x3), hw_vec.vcsr);
    try testing.expectEqual(@as(u64, 4), hw_vec.vstart);

    // Fresh emulated vCore receives wiped hardware FP/Vector state; preempted
    // emulated FP/Vector state is preserved across native switches.
    const emu_g = try guest_mod.createGuest(
        testing.allocator,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv32,
    );
    defer emu_g.deinit();
    var vc_emu = vcore.VirtualCore.init(0, emu_g, 0x80000000, 0, .normal);
    restoreFpAndVectorState(&vc_emu);
    try testing.expectEqual(@as(u64, 0), hw_fp.fregs[0]);
    try testing.expectEqual(riscv.VTYPE_VILL_BIT, hw_vec.vtype);

    hw_fp.fregs[0] = 0x1122334455667788;
    saveGuestStateFromHardware(&vc_emu, &ctx, 0x80004000);
    syncGuestStateToHardware(&vc0);
    try testing.expectEqual(@as(u64, 0x3ff0000000000000), hw_fp.fregs[0]);
    restoreFpAndVectorState(&vc_emu);
    try testing.expectEqual(@as(u64, 0x1122334455667788), hw_fp.fregs[0]);

    // Hardware VMID isolation avoids unscoped hfence.gvma on clean switches.
    const g2 = try guest_mod.createGuest(
        testing.allocator,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g2.deinit();
    var vc_g2 = vcore.VirtualCore.init(0, g2, 0x80000000, 0x80001000, .normal);
    const all_cnt = &hal.mock.state.hfence_gvma_all_count;
    all_cnt.store(0, .release);
    _ = pcore.this().takeGstageDirty();
    try testing.expect(g.vmid != 0 and g2.vmid != 0 and g.vmid != g2.vmid);
    syncGuestStateToHardware(&vc_g2);
    syncGuestStateToHardware(&vc0);
    try testing.expectEqual(@as(usize, 0), all_cnt.load(.acquire));

    pcore.this().markGstageDirty();
    syncGuestStateToHardware(&vc_g2);
    try testing.expectEqual(@as(usize, 1), all_cnt.load(.acquire));

    hal.setHgatpVmidMax(0);
    syncGuestStateToHardware(&vc0);
    try testing.expectEqual(@as(usize, 2), all_cnt.load(.acquire));

    // Non-H-extension syncGuestStateToHardware must advance tlb_ack_gen.
    hal.mock.state.misa = riscv.csr.MISA_MXL_64 | riscv.IsaExtension.gc;
    defer hal.mock.reset();
    const non_h_gen = pcore.tlb_shootdown_gen.fetchAdd(1, .acq_rel) + 1;
    syncGuestStateToHardware(&vc0);
    try testing.expectEqual(
        non_h_gen,
        pcore.getTlbAckGen(pcore.this()).load(.acquire),
    );

    // GAP-008: non-passthrough pending_vseip folds cleanly into hvip.
    hal.mock.reset();
    vc0.getNativeMachine().hvip = riscv.HVIP.VSSIP;
    vc0.pending_vseip.store(true, .release);
    syncGuestStateToHardware(&vc0);
    try testing.expectEqual(
        @as(u64, riscv.HVIP.VSSIP | riscv.HVIP.VSEIP),
        vc0.getNativeMachine().hvip,
    );
    try testing.expect(!vc0.pending_vseip.load(.acquire));
}
