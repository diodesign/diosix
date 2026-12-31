// External and passthrough PLIC interrupt routing for RISC-V vCores.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const config = @import("config");
const guest_mod = @import("../../../../../../core/guest.zig");
const passthrough = @import("../../../../../../core/passthrough.zig");
const pcore = @import("../../../../../../core/pcore.zig");
const vcore = @import("../../../../../../core/vcore.zig");
const scheduler = @import("../../../../../../core/scheduler.zig");
const status = @import("../../../../../../core/status.zig");
const riscv = @import("../../mod.zig");
const interrupt = @import("../interrupt.zig");

const EXT_IRQ_MIP_MASK: usize = riscv.MIP.SEIP | riscv.MIP.MEIP;

pub const ClearClaimOutcome = struct {
    cleared: bool,
    dispatch_delegated_meip: bool = false,
    clear_active_vseip: bool = false,
    clear_root_vseip: bool = false,
    new_active_hvip: usize = 0,
};

pub const DeliverRootOutcome = struct {
    promoted_non_pt_root: bool = false,
    dispatch_delegated_meip: bool = false,
    publish_pending_vseip: bool = false,
    update_active_hvip: bool = false,
    new_active_hvip: usize = 0,
    preempt_active_emulated: bool = false,
    send_remote_ipi_cpu: ?usize = null,
};

/// Returns true iff a root guest is valid and owns physical host passthrough.
pub inline fn isPassthroughRootEligible(
    has_root: bool,
    state_valid: bool,
    has_host_passthrough: bool,
) bool {
    return has_root and state_valid and has_host_passthrough;
}

/// Computes the baseline physical MIE bits allowed on this hart. Once a
/// virtual-PLIC promoted root replaces a passthrough root, keep SEIE masked
/// so orphaned physical PLIC interrupts cannot starve virtual VSEIP.
pub inline fn computeBasePhysicalMie(
    active_has_passthrough: bool,
    has_pt_root: bool,
    has_global_root: bool,
) usize {
    if (active_has_passthrough or has_pt_root or !has_global_root) {
        return riscv.MIE.ALL_PHYSICAL;
    }
    return riscv.MIE.ALL_PHYSICAL & ~@as(usize, riscv.MIE.SEIE);
}

/// Returns the MIE bitmask that suppresses pending physical external IRQs
/// while preserving MEIE whenever delegated child PLIC IRQs are active.
pub inline fn externalIrqMask(has_active_delegated_irqs: bool) usize {
    return if (has_active_delegated_irqs)
        ~@as(usize, riscv.MIE.SEIE)
    else
        ~@as(usize, riscv.MIE.MEIE | riscv.MIE.SEIE);
}

/// Computes the saturating poll deadline for a pending external interrupt.
pub inline fn nextExtPollTarget(now: u64) u64 {
    return now +| riscv.EXT_IRQ_POLL_TICKS;
}

/// Returns `global_root_vm` only while it owns host passthrough devices.
/// Promoted standby roots run with virtual/delegated PLICs instead.
pub inline fn passthroughRootGuest() ?*guest_mod.Guest {
    const g = guest_mod.loadGlobalRootVm() orelse return null;
    if (!isPassthroughRootEligible(
        true,
        g.loadState() == .valid,
        g.hasHostPassthrough(),
    )) return null;
    return g;
}

/// Returns the baseline physical MIE bits allowed on this hart.
pub inline fn basePhysicalMie(active_has_passthrough: bool) usize {
    return computeBasePhysicalMie(
        active_has_passthrough,
        passthroughRootGuest() != null,
        guest_mod.loadGlobalRootVm() != null,
    );
}

/// Evaluates physical PLIC deassertion against hardware `mip`, updates `hvip`
/// and `mie`, and preserves virtual-PLIC `VSEIP` on promoted standby roots.
pub fn evalClearClaimedExternalIrq(
    active_has_pt: bool,
    has_pt_root: bool,
    has_global_root: bool,
    has_delegated_irqs: bool,
    active_hvip: usize,
) ClearClaimOutcome {
    const has_pt_owner = active_has_pt or has_pt_root;
    const mip_val = riscv.readMip();

    if (!has_pt_owner and has_global_root) {
        const dispatch_meip = (mip_val & riscv.MIP.MEIP) != 0 and
            has_delegated_irqs;
        riscv.writeMie(computeBasePhysicalMie(false, false, true));
        return .{
            .cleared = true,
            .dispatch_delegated_meip = dispatch_meip,
            .new_active_hvip = active_hvip,
        };
    }

    if ((mip_val & EXT_IRQ_MIP_MASK) != 0) {
        return .{ .cleared = false, .new_active_hvip = active_hvip };
    }

    var out = ClearClaimOutcome{
        .cleared = true,
        .clear_active_vseip = active_has_pt,
        .clear_root_vseip = has_pt_root,
        .new_active_hvip = active_hvip,
    };
    if (active_has_pt) {
        out.new_active_hvip = active_hvip & ~@as(usize, riscv.HVIP.VSEIP);
        if (riscv.hasHExtension()) {
            riscv.writeHvip(out.new_active_hvip);
        }
    }
    riscv.writeMie(
        computeBasePhysicalMie(active_has_pt, has_pt_root, has_global_root),
    );
    return out;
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
    const active_hvip: usize = if (active_vc) |vc|
        if (vc.exec_path == .native) vc.getNativeMachine().hvip else 0
    else
        0;

    const out = evalClearClaimedExternalIrq(
        active_has_pt,
        pt_root != null,
        guest_mod.loadGlobalRootVm() != null,
        passthrough.hasActiveDelegatedIrqs(),
        active_hvip,
    );
    if (out.dispatch_delegated_meip) {
        _ = passthrough.handleMachineExternalIrq(pcpu);
    }
    if (!out.cleared) return false;

    if (out.clear_active_vseip) {
        if (active_vc) |vc| {
            vc.pending_vseip.store(false, .release);
            vc.getNativeMachine().hvip = out.new_active_hvip;
        }
    }
    if (out.clear_root_vseip) {
        if (pt_root) |g| {
            if (g.findVcore(pcpu.hardware_hart_id)) |vc| {
                vc.pending_vseip.store(false, .release);
                if (active_vc == vc) {
                    vc.getNativeMachine().hvip &= ~@as(usize, riscv.HVIP.VSEIP);
                }
            }
        }
    }
    return true;
}

/// Evaluates root external IRQ delivery, cross-hart DSX-083 VSEIP publishing,
/// and physical MIE masking directly against hardware CSRs.
pub fn evalDeliverRootExternalIrq(
    has_pt_root: bool,
    active_has_pt: bool,
    has_global_root: bool,
    has_delegated_irqs: bool,
    has_target: bool,
    target_is_active: bool,
    active_is_emulated: bool,
    target_running_cpu: ?usize,
    this_cpu_id: usize,
    active_hvip: usize,
) DeliverRootOutcome {
    if (!has_pt_root and !active_has_pt and has_global_root) {
        const dispatch_meip = (riscv.readMip() & riscv.MIP.MEIP) != 0 and
            has_delegated_irqs;
        riscv.writeMie(computeBasePhysicalMie(false, false, true));
        return .{
            .promoted_non_pt_root = true,
            .dispatch_delegated_meip = dispatch_meip,
            .new_active_hvip = active_hvip,
        };
    }

    var out = DeliverRootOutcome{ .new_active_hvip = active_hvip };
    const can_target = has_target and (has_pt_root or active_has_pt);
    if (can_target) {
        out.publish_pending_vseip = true;
        if (target_is_active) {
            out.update_active_hvip = true;
            out.new_active_hvip = active_hvip | riscv.HVIP.VSEIP;
            if (riscv.hasHExtension()) {
                riscv.writeHvip(riscv.readHvip() | riscv.HVIP.VSEIP);
            }
        } else if (active_is_emulated) {
            out.preempt_active_emulated = true;
        }
        if (target_running_cpu) |cpu| {
            if (cpu != this_cpu_id) out.send_remote_ipi_cpu = cpu;
        }
    }

    riscv.writeMie(riscv.readMie() & externalIrqMask(has_delegated_irqs));
    return out;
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
    var target_vcore: ?*vcore.VirtualCore = null;
    if (pt_root) |g| {
        target_vcore = g.findVcore(pcpu.hardware_hart_id);
    } else if (active_vc) |vc| {
        if (active_has_pt) target_vcore = vc;
    }

    const active_is_emu = if (active_vc) |vc|
        vc.exec_path == .emulated
    else
        false;
    const target_is_active = target_vcore != null and active_vc == target_vcore;
    const active_hvip: usize = if (target_is_active)
        target_vcore.?.getNativeMachine().hvip
    else
        0;

    const out = evalDeliverRootExternalIrq(
        pt_root != null,
        active_has_pt,
        guest_mod.loadGlobalRootVm() != null,
        passthrough.hasActiveDelegatedIrqs(),
        target_vcore != null,
        target_is_active,
        active_is_emu,
        if (target_vcore) |tvc| tvc.getRunningCpu() else null,
        pcpu.cpu_core_id,
        active_hvip,
    );
    if (out.promoted_non_pt_root) {
        if (out.dispatch_delegated_meip) {
            return passthrough.handleMachineExternalIrq(pcpu).woke_child;
        }
        return false;
    }

    var woke = false;
    if (out.publish_pending_vseip) {
        const tvc = target_vcore.?;
        // DSX-083: Publish VSEIP atomically; only touch `hvip` on the owning
        // hart so concurrent saveGuestStateFromHardware never loses bits.
        tvc.pending_vseip.store(true, .release);
        if (tvc.tryWake()) {
            tvc.setBlockedCpu(null);
            scheduler.queue(tvc);
            woke = true;
        }
        if (out.update_active_hvip) {
            tvc.getNativeMachine().hvip = out.new_active_hvip;
        } else if (out.preempt_active_emulated) {
            active_vc.?.exec_path.emulated.preempt_pending.store(
                true,
                .release,
            );
        }
        if (out.send_remote_ipi_cpu) |cpu| pcore.sendIpiToCpu(cpu);
    }
    return woke;
}

/// Decides whether an external interrupt must invoke `scheduler.schedule()`.
pub fn shouldRescheduleOnExternal(
    has_active: bool,
    woke: bool,
    active_has_pt: bool,
) bool {
    return !has_active or (woke and !active_has_pt);
}

pub fn handleExternalInterrupt(pcpu: *riscv.CpuContext) void {
    const woke = deliverRootExternalIrq(pcpu);
    riscv.setTimer(nextExtPollTarget(riscv.readTime()));

    const active_vc: ?*vcore.VirtualCore =
        if (pcpu.loadActiveVcore()) |opaque_vc|
            @ptrCast(@alignCast(opaque_vc))
        else
            null;
    const active_has_pt = if (active_vc) |vc|
        vc.guest.hasHostPassthrough()
    else
        false;
    if (shouldRescheduleOnExternal(active_vc != null, woke, active_has_pt)) {
        scheduler.schedule();
    }
}

/// Programs physical `mie` and injects software `HVIP.VSTIP` (or returns the
/// earliest guest `vstimecmp` deadline) before entering guest mode.
pub fn applyExternalMieAndGuestTimer(
    root_ext_pending: bool,
    active_has_pt: bool,
    has_pt_root: bool,
    has_global_root: bool,
    has_delegated_irqs: bool,
    now: u64,
    gs: *const riscv.GuestState,
    sw_vstip: bool,
    hvip_val: *usize,
) u64 {
    const base_mie = computeBasePhysicalMie(
        active_has_pt,
        has_pt_root,
        has_global_root,
    );
    if (!root_ext_pending) {
        riscv.writeMie(base_mie);
    } else {
        riscv.writeMie(base_mie & externalIrqMask(has_delegated_irqs));
    }

    var next_timer: u64 = riscv.TIMER_INFINITY;
    if (interrupt.isGuestTimerArmed(gs)) {
        if (now >= gs.vstimecmp) {
            if (sw_vstip) {
                hvip_val.* |= riscv.HVIP.VSTIP;
                riscv.writeHvip(hvip_val.*);
            }
        } else if (sw_vstip) {
            if (gs.vstimecmp < next_timer) next_timer = gs.vstimecmp;
        }
    }
    return next_timer;
}

/// Clamps `cur_next` against the saturating external-IRQ poll interval and
/// the current vCore's wraparound-safe timeslice ceiling.
pub fn computeNextHardwareTimer(
    now: u64,
    cur_next: u64,
    root_ext_pending: bool,
    last_dispatched: u64,
) u64 {
    var next_timer = cur_next;
    if (root_ext_pending) {
        const ext_poll_target = nextExtPollTarget(now);
        if (ext_poll_target < next_timer) next_timer = ext_poll_target;
    }

    const slice_base = if (last_dispatched > 0 and last_dispatched <= now)
        last_dispatched
    else
        now;
    const raw_slice_target = slice_base +% riscv.TIMESLICE_TICKS;
    const timeslice_target =
        if (raw_slice_target > now) raw_slice_target else now +| 1;
    if (next_timer == riscv.TIMER_INFINITY or next_timer > timeslice_target) {
        next_timer = timeslice_target;
    }
    return next_timer;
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
    const now = riscv.readTime();
    var next_timer = applyExternalMieAndGuestTimer(
        root_ext_pending,
        active_has_pt,
        pt_root != null,
        guest_mod.loadGlobalRootVm() != null,
        passthrough.hasActiveDelegatedIrqs(),
        now,
        vc.getNativeGuestState(),
        config.legacy_cpu or !riscv.riscv_supports_sstc,
        hvip_val,
    );

    _ = interrupt.wakeExpiredBlockedVCores(pcore.this(), &next_timer);

    const disp = @atomicLoad(u64, &vc.last_dispatched_time, .monotonic);
    next_timer = computeNextHardwareTimer(
        now,
        next_timer,
        root_ext_pending,
        disp,
    );
    riscv.setTimer(status.clampTimer(next_timer));
}

test {
    std.testing.refAllDecls(@This());
}
