// External and passthrough PLIC interrupt routing for RISC-V vCores.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const config = @import("config");
const guest_mod = @import("../../../../../../core/guest.zig");
const passthrough = @import("../../../../../../core/passthrough.zig");
const physmem = @import("../../../../../../core/physmem.zig");
const pcore = @import("../../../../../../core/pcore.zig");
const vcore = @import("../../../../../../core/vcore.zig");
const scheduler = @import("../../../../../../core/scheduler.zig");
const status = @import("../../../../../../core/status.zig");
const riscv = @import("../../mod.zig");
const interrupt = @import("../interrupt.zig");

const EXT_IRQ_MIP_MASK: usize = riscv.MIP.SEIP | riscv.MIP.MEIP;

/// Returns `global_root_vm` only while it owns host passthrough devices.
/// Promoted standby roots run with virtual/delegated PLICs instead.
pub inline fn passthroughRootGuest() ?*guest_mod.Guest {
    const g = guest_mod.loadGlobalRootVm() orelse return null;
    if (g.loadState() != .valid or !g.hasHostPassthrough()) return null;
    return g;
}

/// Returns the baseline physical MIE bits allowed on this hart. Once a
/// virtual-PLIC promoted root replaces a passthrough root, keep SEIE masked
/// so orphaned physical PLIC interrupts cannot starve virtual VSEIP.
pub inline fn basePhysicalMie(active_has_passthrough: bool) usize {
    if (active_has_passthrough or passthroughRootGuest() != null or
        guest_mod.loadGlobalRootVm() == null)
    {
        return riscv.MIE.ALL_PHYSICAL;
    }
    return riscv.MIE.ALL_PHYSICAL & ~@as(usize, riscv.MIE.SEIE);
}

/// Check if a physical PLIC external interrupt has been claimed and deasserted,
/// clearing `VSEIP` and re-enabling physical external interrupts if so.
pub fn clearClaimedExternalIrq(pcpu: *riscv.CpuContext) bool {
    const active_vc: ?*vcore.VirtualCore =
        if (pcpu.loadActiveVcore()) |opaque_vc|
            @ptrCast(@alignCast(opaque_vc))
        else
            null;
    const active_has_pt = if (active_vc) |vc|
        vc.guest.hasHostPassthrough()
    else
        false;
    const pt_root = passthroughRootGuest();
    const has_pt_owner = active_has_pt or pt_root != null;
    const mip_val = riscv.readMip();

    if (!has_pt_owner and guest_mod.loadGlobalRootVm() != null) {
        if ((mip_val & riscv.MIP.MEIP) != 0 and
            passthrough.hasActiveDelegatedIrqs())
        {
            _ = passthrough.handleMachineExternalIrq(pcpu);
        }
        riscv.writeMie(basePhysicalMie(false));
        return true;
    }

    if ((mip_val & EXT_IRQ_MIP_MASK) != 0) return false;

    if (active_vc) |vc| {
        if (active_has_pt) {
            vc.pending_vseip.store(false, .release);
            vc.getNativeMachine().hvip &= ~@as(usize, riscv.HVIP.VSEIP);
            if (riscv.hasHExtension()) {
                riscv.writeHvip(vc.getNativeMachine().hvip);
            }
        }
    }
    if (pt_root) |g| {
        if (g.findVcore(pcpu.hardware_hart_id)) |vc| {
            vc.pending_vseip.store(false, .release);
            if (active_vc == vc) {
                vc.getNativeMachine().hvip &= ~@as(usize, riscv.HVIP.VSEIP);
            }
        }
    }
    riscv.writeMie(basePhysicalMie(active_has_pt));
    return true;
}

pub fn deliverRootExternalIrq(pcpu: *riscv.CpuContext) bool {
    const pt_root = passthroughRootGuest();
    const active_vc: ?*vcore.VirtualCore =
        if (pcpu.loadActiveVcore()) |opaque_vc|
            @ptrCast(@alignCast(opaque_vc))
        else
            null;
    const active_has_pt = if (active_vc) |vc|
        vc.guest.hasHostPassthrough()
    else
        false;

    if (pt_root == null and !active_has_pt and
        guest_mod.loadGlobalRootVm() != null)
    {
        if ((riscv.readMip() & riscv.MIP.MEIP) != 0 and
            passthrough.hasActiveDelegatedIrqs())
        {
            const res = passthrough.handleMachineExternalIrq(pcpu);
            riscv.writeMie(basePhysicalMie(false));
            return res.woke_child;
        }
        riscv.writeMie(basePhysicalMie(false));
        return false;
    }

    var woke = false;
    var target_vcore: ?*vcore.VirtualCore = null;
    if (pt_root) |g| {
        target_vcore = g.findVcore(pcpu.hardware_hart_id);
    } else if (active_vc) |vc| {
        if (active_has_pt) target_vcore = vc;
    }

    if (target_vcore) |tvc| {
        // DSX-083: Publish VSEIP atomically; only touch `hvip` on the owning
        // hart so concurrent saveGuestStateFromHardware never loses bits.
        tvc.pending_vseip.store(true, .release);
        if (tvc.tryWake()) {
            tvc.setBlockedCpu(null);
            scheduler.queue(tvc);
            woke = true;
        }

        if (active_vc) |avc| {
            if (avc == tvc) {
                tvc.getNativeMachine().hvip |= riscv.HVIP.VSEIP;
                if (riscv.hasHExtension()) {
                    riscv.writeHvip(riscv.readHvip() | riscv.HVIP.VSEIP);
                }
            } else if (avc.exec_path == .emulated) {
                avc.exec_path.emulated.preempt_pending.store(true, .release);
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

pub fn handleExternalInterrupt(pcpu: *riscv.CpuContext) void {
    const woke = deliverRootExternalIrq(pcpu);
    riscv.setTimer(riscv.readTime() + riscv.EXT_IRQ_POLL_TICKS);

    if (pcpu.loadActiveVcore()) |opaque_vc| {
        const active_vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
        if (woke and !active_vc.guest.hasHostPassthrough()) {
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
    const pt_root = passthroughRootGuest();
    var ext_irq_pending = false;
    if (pt_root) |root_g| {
        if (root_g.findVcore(pcore.this().hardware_hart_id)) |target_vc| {
            if (target_vc.pending_vseip.load(.acquire)) {
                ext_irq_pending = true;
            }
        }
    }
    const active_has_pt = vc.guest.hasHostPassthrough();
    const root_ext_pending = ext_irq_pending or
        (active_has_pt and (hvip_val.* & riscv.HVIP.VSEIP) != 0);
    const base_mie = basePhysicalMie(active_has_pt);
    if (!root_ext_pending) {
        riscv.writeMie(base_mie);
    } else if (passthrough.hasActiveDelegatedIrqs()) {
        const mask = ~@as(usize, riscv.MIE.SEIE);
        riscv.writeMie(base_mie & mask);
    } else {
        const mask = ~@as(usize, riscv.MIE.MEIE | riscv.MIE.SEIE);
        riscv.writeMie(base_mie & mask);
    }

    var next_timer: u64 = riscv.TIMER_INFINITY;
    const now = riscv.readTime();
    const gs = vc.getNativeGuestState();

    if (interrupt.isGuestTimerArmed(gs)) {
        if (now >= gs.vstimecmp) {
            if (config.legacy_cpu or !riscv.riscv_supports_sstc) {
                hvip_val.* |= riscv.HVIP.VSTIP;
                riscv.writeHvip(hvip_val.*);
            }
        } else if (config.legacy_cpu or !riscv.riscv_supports_sstc) {
            if (gs.vstimecmp < next_timer) next_timer = gs.vstimecmp;
        }
    }

    _ = interrupt.wakeExpiredBlockedVCores(pcore.this(), &next_timer);

    if (root_ext_pending) {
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

test "external: clearClaimedExternalIrq re-enables MIE" {
    std.testing.refAllDecls(@This());
    riscv.initMockHardware();
    riscv.writeMip(0);
    riscv.writeMie(0);
    const cleared = clearClaimedExternalIrq(pcore.this());
    try std.testing.expect(cleared);
    try std.testing.expectEqual(riscv.MIE.ALL_PHYSICAL, riscv.readMie());
}

test "external: promoted standby preserves VSEIP and masks orphaned SEIE" {
    const testing = std.testing;
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(testing.allocator, 2048);
    defer phys_test.deinit();

    const standby = try guest_mod.createGuest(
        testing.allocator,
        true,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer standby.deinit();
    const vc0 = try standby.addVcore(
        0,
        0x8020_0000,
        0x8100_0000,
        .normal,
        null,
    );

    guest_mod.storeGlobalRootVm(standby);
    defer guest_mod.storeGlobalRootVm(null);

    vc0.getNativeMachine().hvip = riscv.HVIP.VSEIP;
    riscv.writeMip(riscv.MIP.SEIP);
    riscv.writeMie(riscv.MIE.ALL_PHYSICAL);

    try testing.expect(clearClaimedExternalIrq(pcore.this()));
    try testing.expectEqual(
        @as(usize, riscv.HVIP.VSEIP),
        vc0.getNativeMachine().hvip & riscv.HVIP.VSEIP,
    );
    const expected_mie = riscv.MIE.ALL_PHYSICAL & ~@as(usize, riscv.MIE.SEIE);
    try testing.expectEqual(expected_mie, riscv.readMie());

    vc0.getNativeMachine().hvip = 0;
    try testing.expect(!deliverRootExternalIrq(pcore.this()));
    try testing.expectEqual(@as(usize, 0), vc0.getNativeMachine().hvip);
    try testing.expectEqual(expected_mie, riscv.readMie());
}

test "DSX-083: cross-hart external IRQ uses atomic pending_vseip" {
    const testing = std.testing;
    const state = @import("../state.zig");
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(testing.allocator, 2048);
    defer phys_test.deinit();

    const root = try guest_mod.createGuest(
        testing.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const vc0 = try root.addVcore(0, 0x8020_0000, 0x8100_0000, .normal, null);
    guest_mod.storeGlobalRootVm(root);
    defer guest_mod.storeGlobalRootVm(null);

    // Simulate vc0 running on remote hart 1 while hart 0 delivers external IRQ.
    vc0.setRunningCpu(1);
    vc0.getNativeMachine().hvip = riscv.HVIP.VSSIP;
    pcore.this().storeActiveVcore(null);
    pcore.this().hardware_hart_id = 0;
    pcore.dispatch.resetTestIpiCounters();

    _ = deliverRootExternalIrq(pcore.this());
    // Remote vc0's machine.hvip must NOT be mutated directly off-hart; instead
    // pending_vseip is set atomically and an IPI is sent to CPU 1.
    try testing.expect(vc0.pending_vseip.load(.acquire));
    try testing.expectEqual(
        @as(u64, riscv.HVIP.VSSIP),
        vc0.getNativeMachine().hvip,
    );
    try testing.expect(pcore.dispatch.test_ipi_sent_count > 0);

    // When owning hart runs syncGuestStateToHardware, VSEIP merges cleanly
    // without losing VSSIP.
    state.syncGuestStateToHardware(vc0);
    try testing.expectEqual(
        @as(u64, riscv.HVIP.VSSIP | riscv.HVIP.VSEIP),
        vc0.getNativeMachine().hvip,
    );

    // Clearing claimed IRQ drops pending_vseip; syncGuestStateToHardware clears
    // VSEIP while keeping VSSIP intact.
    riscv.writeMip(0);
    try testing.expect(clearClaimedExternalIrq(pcore.this()));
    try testing.expect(!vc0.pending_vseip.load(.acquire));
    state.syncGuestStateToHardware(vc0);
    try testing.expectEqual(
        @as(u64, riscv.HVIP.VSSIP),
        vc0.getNativeMachine().hvip,
    );
}
