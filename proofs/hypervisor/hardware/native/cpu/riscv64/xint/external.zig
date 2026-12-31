// Formal verification proofs for RISC-V PLIC external and passthrough
// interrupt routing, MIE masking, DSX-083 cross-hart VSEIP isolation, and
// hardware timer clamping (`xint/interrupt/external.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const xint_ext = hv.xint_external;
const xint_irq = hv.xint_interrupt;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_xint_external_policy_and_timers() void {
    // 1. Passthrough root eligibility fails closed (INV-TRP-014).
    const has_root = ziguard.any(bool);
    const root_valid = ziguard.any(bool);
    const root_pt = ziguard.any(bool);
    const pt_ok = xint_ext.isPassthroughRootEligible(
        has_root,
        root_valid,
        root_pt,
    );
    ziguard.assert(
        pt_ok == (has_root and root_valid and root_pt),
        "INV-TRP-014: invalid or non-PT root fails closed for passthrough",
    );

    // 2. Baseline physical MIE & external IRQ masks (INV-TRP-014).
    const active_pt = ziguard.any(bool);
    const has_pt_root = ziguard.any(bool);
    const has_global_root = ziguard.any(bool);
    const base_mie = xint_ext.computeBasePhysicalMie(
        active_pt,
        has_pt_root,
        has_global_root,
    );
    const core_mie = riscv.MIE.MSIE | riscv.MIE.MTIE | riscv.MIE.MEIE;
    ziguard.assert(
        (base_mie & ~@as(usize, riscv.MIE.ALL_PHYSICAL)) == 0 and
            (base_mie & core_mie) == core_mie,
        "INV-TRP-014: base MIE enables core physical IRQs and no extra bits",
    );
    const promoted_standby = has_global_root and !has_pt_root and !active_pt;
    ziguard.assert(
        ((base_mie & riscv.MIE.SEIE) == 0) == promoted_standby,
        "INV-TRP-014: promoted standby root masks orphaned physical SEIE",
    );

    const has_deleg = ziguard.any(bool);
    const ext_mask = xint_ext.externalIrqMask(has_deleg);
    ziguard.assert(
        (ext_mask & riscv.MIE.SEIE) == 0 and
            (ext_mask & (riscv.MIE.MSIE | riscv.MIE.MTIE)) ==
                (riscv.MIE.MSIE | riscv.MIE.MTIE) and
            ((ext_mask & riscv.MIE.MEIE) != 0) == has_deleg,
        "INV-TRP-014: ext IRQ mask clears SEIE and keeps MEIE iff delegated",
    );

    // 3. Saturating external poll & hardware timer deadline (INV-TRP-015).
    const now = ziguard.any(u64);
    const poll = xint_ext.nextExtPollTarget(now);
    ziguard.assert(
        poll >= now,
        "INV-TRP-015: nextExtPollTarget saturates monotonically without wrap",
    );

    const cur_next = ziguard.any(u64);
    const ext_pend = ziguard.any(bool);
    const last_disp = ziguard.any(u64);
    const next_hw = xint_ext.computeNextHardwareTimer(
        now,
        cur_next,
        ext_pend,
        last_disp,
    );
    ziguard.assert(
        next_hw <= cur_next,
        "INV-TRP-015: computeNextHardwareTimer never loosens cur_next",
    );
    if (ext_pend) {
        ziguard.assert(
            next_hw <= poll,
            "INV-TRP-015: pending ext IRQ caps hardware timer to poll target",
        );
    }
    ziguard.assert(
        next_hw <= now +| riscv.TIMESLICE_TICKS,
        "INV-TRP-015: hardware timer never exceeds saturating timeslice cap",
    );
    if (now < riscv.TIMER_INFINITY - riscv.TIMESLICE_TICKS) {
        ziguard.assert(
            next_hw < riscv.TIMER_INFINITY,
            "INV-TRP-015: pre-saturation host time yields finite timer tick",
        );
    }

    // 4. External reschedule policy protects passthrough root (INV-TRP-015).
    const has_active = ziguard.any(bool);
    const woke = ziguard.any(bool);
    const resched = xint_ext.shouldRescheduleOnExternal(
        has_active,
        woke,
        active_pt,
    );
    if (!has_active) {
        ziguard.assert(
            resched,
            "INV-TRP-015: idle hart always reschedules after external IRQ",
        );
    } else if (active_pt) {
        ziguard.assert(
            !resched,
            "INV-TRP-015: active host-passthrough vCore is not preempted",
        );
    } else {
        ziguard.assert(
            resched == woke,
            "INV-TRP-015: non-passthrough active vCore reschedules iff woke",
        );
    }

    ziguard.cover(pt_ok);
    ziguard.cover(promoted_standby);
    ziguard.cover(has_deleg and (ext_mask & riscv.MIE.MEIE) != 0);
    ziguard.cover(!has_deleg and (ext_mask & riscv.MIE.MEIE) == 0);
    ziguard.cover(now > riscv.TIMER_INFINITY - riscv.EXT_IRQ_POLL_TICKS and
        poll == riscv.TIMER_INFINITY);
    ziguard.cover(now < riscv.TIMER_INFINITY and
        now > riscv.TIMER_INFINITY - riscv.TIMESLICE_TICKS and
        next_hw == now + 1);
    ziguard.cover(has_active and active_pt and woke and !resched);
}

pub export fn proof_xint_external_clear_and_deliver_hal() void {
    // 1. Direct HAL proof of evalClearClaimedExternalIrq (INV-TRP-016).
    hal.proof.initHavoc();
    const init_mip = ziguard.any(usize);
    const init_mie = ziguard.any(usize);
    hal.writeMip(init_mip);
    hal.writeMie(init_mie);

    const active_pt = ziguard.any(bool);
    const has_pt_root = ziguard.any(bool);
    const has_global_root = ziguard.any(bool);
    const has_deleg = ziguard.any(bool);
    const active_hvip = ziguard.any(usize);
    const has_h = riscv.hasHExtension();

    const clr = xint_ext.evalClearClaimedExternalIrq(
        active_pt,
        has_pt_root,
        has_global_root,
        has_deleg,
        active_hvip,
    );
    const promoted_standby = !active_pt and !has_pt_root and has_global_root;
    const ext_asserted = (init_mip & (riscv.MIP.SEIP | riscv.MIP.MEIP)) != 0;

    if (promoted_standby) {
        ziguard.assert(
            clr.cleared and !clr.clear_active_vseip and !clr.clear_root_vseip,
            "INV-TRP-016: promoted standby preserves virtual-PLIC VSEIP",
        );
        ziguard.assert(
            clr.new_active_hvip == active_hvip and
                (hal.proof.state.csr_written_mask & hal.proof.CsrBit.hvip) == 0,
            "INV-TRP-016: promoted standby never mutates guest hvip",
        );
        ziguard.assert(
            hal.proof.state.mie_csr ==
                (riscv.MIE.ALL_PHYSICAL & ~@as(usize, riscv.MIE.SEIE)) and
                clr.dispatch_delegated_meip ==
                    (((init_mip & riscv.MIP.MEIP) != 0) and has_deleg),
            "INV-TRP-016: promoted standby masks SEIE and routes deleg MEIP",
        );
    } else if (ext_asserted) {
        ziguard.assert(
            !clr.cleared and hal.proof.state.mie_csr == init_mie and
                (hal.proof.state.csr_written_mask & hal.proof.CsrBit.hvip) == 0,
            "INV-TRP-016: asserted SEIP/MEIP keeps IRQ pending and MIE masked",
        );
    } else {
        const want_mie = xint_ext.computeBasePhysicalMie(
            active_pt,
            has_pt_root,
            has_global_root,
        );
        ziguard.assert(
            clr.cleared and clr.clear_active_vseip == active_pt and
                clr.clear_root_vseip == has_pt_root and
                hal.proof.state.mie_csr == want_mie,
            "INV-TRP-016: deasserted ext IRQ clears VSEIP and restores MIE",
        );
        if (active_pt) {
            const want_hvip = active_hvip & ~@as(usize, riscv.HVIP.VSEIP);
            ziguard.assert(
                clr.new_active_hvip == want_hvip and
                    (!has_h or hal.proof.state.hvip == want_hvip),
                "INV-TRP-016: clearing VSEIP preserves VSSIP and VSTIP bits",
            );
        }
    }

    // 2. Direct HAL proof of evalDeliverRootExternalIrq (INV-TRP-017).
    hal.proof.initHavoc();
    const d_mip = ziguard.any(usize);
    const d_mie = ziguard.any(usize);
    const d_hw_hvip = ziguard.any(usize);
    hal.writeMip(d_mip);
    hal.writeMie(d_mie);
    hal.writeHvip(d_hw_hvip);

    const has_target = ziguard.any(bool);
    const target_is_active = ziguard.any(bool);
    const active_is_emu = ziguard.any(bool);
    const has_run_cpu = ziguard.any(bool);
    const run_cpu_id = ziguard.any(usize);
    const this_cpu_id = ziguard.any(usize);
    const target_run_cpu: ?usize = if (has_run_cpu) run_cpu_id else null;
    const d_has_h = riscv.hasHExtension();

    const del = xint_ext.evalDeliverRootExternalIrq(
        has_pt_root,
        active_pt,
        has_global_root,
        has_deleg,
        has_target,
        target_is_active,
        active_is_emu,
        target_run_cpu,
        this_cpu_id,
        active_hvip,
    );
    if (promoted_standby) {
        ziguard.assert(
            del.promoted_non_pt_root and !del.publish_pending_vseip and
                !del.update_active_hvip and del.send_remote_ipi_cpu == null,
            "INV-TRP-017: promoted standby never delivers root ext VSEIP",
        );
        ziguard.assert(
            hal.proof.state.hvip == d_hw_hvip and
                hal.proof.state.mie_csr ==
                    (riscv.MIE.ALL_PHYSICAL & ~@as(usize, riscv.MIE.SEIE)),
            "INV-TRP-017: promoted standby keeps hvip untouched and masks SEIE",
        );
    } else {
        const can_target = has_target and (has_pt_root or active_pt);
        ziguard.assert(
            !del.promoted_non_pt_root and
                del.publish_pending_vseip == can_target,
            "INV-TRP-017: only passthrough-owned targets receive root VSEIP",
        );
        if (can_target and target_is_active) {
            ziguard.assert(
                del.update_active_hvip and
                    del.new_active_hvip == (active_hvip | riscv.HVIP.VSEIP) and
                    (!d_has_h or
                        hal.proof.state.hvip == (d_hw_hvip | riscv.HVIP.VSEIP)),
                "INV-TRP-017: on-hart target updates active hvip with VSEIP",
            );
        } else {
            ziguard.assert(
                !del.update_active_hvip and hal.proof.state.hvip == d_hw_hvip,
                "INV-TRP-017: off-hart delivery never mutates hvip (DSX-083)",
            );
        }
        const want_ipi = can_target and has_run_cpu and
            run_cpu_id != this_cpu_id;
        ziguard.assert(
            (del.send_remote_ipi_cpu != null) == want_ipi,
            "INV-TRP-017: remote IPI requested iff target runs on other hart",
        );
        const mask = xint_ext.externalIrqMask(has_deleg);
        ziguard.assert(
            hal.proof.state.mie_csr == (d_mie & mask) and
                (hal.proof.state.mie_csr & ~d_mie) == 0,
            "INV-TRP-017: delivery masks MIE monotonically without enabling",
        );
    }

    // 3. Direct HAL proof of applyExternalMieAndGuestTimer (INV-TRP-017).
    hal.proof.initHavoc();
    var gs = std.mem.zeroes(riscv.GuestState);
    gs.vsie = ziguard.any(u64);
    gs.vstimecmp = ziguard.any(u64);
    const now = ziguard.any(u64);
    const sw_vstip = ziguard.any(bool);
    const root_ext_pend = ziguard.any(bool);
    var hvip_val = ziguard.any(usize);
    const init_hvip_val = hvip_val;

    const next_t = xint_ext.applyExternalMieAndGuestTimer(
        root_ext_pend,
        active_pt,
        has_pt_root,
        has_global_root,
        has_deleg,
        now,
        &gs,
        sw_vstip,
        &hvip_val,
    );
    const base_mie = xint_ext.computeBasePhysicalMie(
        active_pt,
        has_pt_root,
        has_global_root,
    );
    const exp_mie = if (root_ext_pend)
        base_mie & xint_ext.externalIrqMask(has_deleg)
    else
        base_mie;
    ziguard.assert(
        hal.proof.state.mie_csr == exp_mie,
        "INV-TRP-017: program Mie enforces exact ext-pending mask policy",
    );
    const armed = xint_irq.isGuestTimerArmed(&gs);
    if (armed and now >= gs.vstimecmp and sw_vstip) {
        ziguard.assert(
            hvip_val == (init_hvip_val | riscv.HVIP.VSTIP) and
                hal.proof.state.hvip == hvip_val and
                next_t == riscv.TIMER_INFINITY,
            "INV-TRP-017: expired sw guest timer injects and writes VSTIP",
        );
    } else if (armed and now < gs.vstimecmp and sw_vstip) {
        ziguard.assert(
            hvip_val == init_hvip_val and next_t == gs.vstimecmp,
            "INV-TRP-017: armed future sw guest timer schedules vstimecmp",
        );
    } else {
        ziguard.assert(
            hvip_val == init_hvip_val and next_t == riscv.TIMER_INFINITY,
            "INV-TRP-017: Sstc or unarmed timer never writes sw VSTIP",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(promoted_standby and clr.dispatch_delegated_meip);
    ziguard.cover(!promoted_standby and ext_asserted and !clr.cleared);
    ziguard.cover(!promoted_standby and !ext_asserted and active_pt and has_h);
    ziguard.cover(!promoted_standby and has_pt_root and has_target and
        !target_is_active and has_run_cpu and run_cpu_id != this_cpu_id);
    ziguard.cover(!has_pt_root and !active_pt and !has_global_root and
        has_target and !del.publish_pending_vseip);
    ziguard.cover(armed and now >= gs.vstimecmp and sw_vstip);
    ziguard.cover(armed and now >= gs.vstimecmp and !sw_vstip);
}
