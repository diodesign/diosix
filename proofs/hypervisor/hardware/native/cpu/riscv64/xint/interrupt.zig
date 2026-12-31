// Formal verification proofs for RISC-V M-mode asynchronous interrupt
// classification, blocked-vCore triage, emulated/native timers, and SWI
// virtual interrupt injection (`xint/interrupt.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const xint_irq = hv.xint_interrupt;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_xint_interrupt_dispatch_and_triage() void {
    // 1. Total asynchronous IRQ classification (INV-TRP-010).
    const raw_cause = ziguard.any(usize);
    const cause = riscv.toCause(raw_cause);
    const route = xint_irq.classifyAsyncIrq(cause);

    switch (cause) {
        .machine_timer, .supervisor_timer => ziguard.assert(
            route == .timer,
            "INV-TRP-010: M/S timer causes dispatch exclusively to .timer",
        ),
        .machine_swi => ziguard.assert(
            route == .software_ipi,
            "INV-TRP-010: machine_swi dispatches exclusively to .software_ipi",
        ),
        .machine_interrupt => ziguard.assert(
            route == .machine_external,
            "INV-TRP-010: machine_interrupt routes to .machine_external",
        ),
        .supervisor_interrupt => ziguard.assert(
            route == .supervisor_external,
            "INV-TRP-010: supervisor_interrupt routes to .supervisor_external",
        ),
        else => ziguard.assert(
            route == .unhandled,
            "INV-TRP-010: all other causes fail closed to .unhandled",
        ),
    }

    // 2. Machine-external passthrough fallback isolation (INV-TRP-010).
    const handled = ziguard.any(bool);
    const woke_child = ziguard.any(bool);
    const has_active = ziguard.any(bool);
    const pt_act = xint_irq.classifyPassthroughExtFallback(
        handled,
        woke_child,
        has_active,
    );
    if (!handled) {
        ziguard.assert(
            pt_act == .fallback_root_external,
            "INV-TRP-010: unhandled MEIP falls back to root external handler",
        );
    } else if (woke_child and !has_active) {
        ziguard.assert(
            pt_act == .schedule_woken_child,
            "INV-TRP-010: handled MEIP waking child on idle hart schedules",
        );
    } else {
        ziguard.assert(
            pt_act == .none,
            "INV-TRP-010: handled MEIP never leaks to root external handler",
        );
    }

    // 3. Fail-closed blocked vCore triage (INV-TRP-011).
    const wfi_blocked = ziguard.any(bool);
    const is_stopped = ziguard.any(bool);
    const guest_valid = ziguard.any(bool);
    const wake_sig = ziguard.any(bool);
    const blk = xint_irq.classifyBlockedVCore(
        wfi_blocked,
        is_stopped,
        guest_valid,
        wake_sig,
    );
    if (!wfi_blocked or is_stopped or !guest_valid) {
        ziguard.assert(
            blk == .drop_stale,
            "INV-TRP-011: stopped/invalid/unblocked vCore never resurrects",
        );
    } else if (wake_sig) {
        ziguard.assert(
            blk == .wake_ready,
            "INV-TRP-011: live blocked vCore with wake signal becomes ready",
        );
    } else {
        ziguard.assert(
            blk == .keep_blocked,
            "INV-TRP-011: live blocked vCore without signal stays blocked",
        );
    }

    // 4. Wraparound-safe timer and SWI reschedule policies (INV-TRP-012).
    const woke_any = ziguard.any(bool);
    const rq_count = ziguard.any(usize);
    const active_has_pt = ziguard.any(bool);
    const now = ziguard.any(u64);
    const last_disp = ziguard.any(u64);
    const elapsed = now -% last_disp;
    const slice_exp = elapsed >= riscv.TIMESLICE_TICKS;

    const r_tmr = xint_irq.shouldRescheduleOnTimer(
        has_active,
        woke_any,
        rq_count,
        active_has_pt,
        now,
        last_disp,
    );
    if (!has_active) {
        ziguard.assert(
            r_tmr,
            "INV-TRP-012: idle hart always reschedules on timer interrupt",
        );
    } else {
        const want_tmr = (rq_count > 0 and !active_has_pt) or
            (woke_any and rq_count > 0) or slice_exp;
        ziguard.assert(
            r_tmr == want_tmr,
            "INV-TRP-012: timer reschedule matches queue, wake, and slice",
        );
    }

    const bad_active = ziguard.any(bool);
    const got_ipi = ziguard.any(bool);
    const in_quota = ziguard.any(bool);
    const r_swi = xint_irq.shouldRescheduleOnSwi(
        has_active,
        bad_active,
        woke_any,
        rq_count,
        active_has_pt,
        now,
        last_disp,
        got_ipi,
        in_quota,
    );
    if (!has_active or bad_active) {
        ziguard.assert(
            r_swi,
            "INV-TRP-012: idle or stopped active vCore reschedules on SWI",
        );
    } else {
        const want_swi = woke_any or (rq_count > 0 and !active_has_pt) or
            slice_exp or (!got_ipi and !in_quota);
        ziguard.assert(
            r_swi == want_swi,
            "INV-TRP-012: SWI reschedule respects IPI fastpath and quota",
        );
    }

    ziguard.cover(route == .timer);
    ziguard.cover(route == .software_ipi);
    ziguard.cover(route == .machine_external);
    ziguard.cover(route == .supervisor_external);
    ziguard.cover(route == .unhandled);
    ziguard.cover(pt_act == .fallback_root_external);
    ziguard.cover(pt_act == .schedule_woken_child);
    ziguard.cover(pt_act == .none);
    ziguard.cover(blk == .drop_stale and wake_sig);
    ziguard.cover(blk == .wake_ready);
    ziguard.cover(blk == .keep_blocked);
    ziguard.cover(has_active and now < last_disp and slice_exp);
    ziguard.cover(has_active and !bad_active and got_ipi and !in_quota and
        !r_swi);
}

pub export fn proof_xint_interrupt_timers_and_swi_hal() void {
    hal.proof.initHavoc();

    // 1. Guest timer armed predicate (INV-TRP-013).
    var gs = std.mem.zeroes(riscv.GuestState);
    gs.vsie = ziguard.any(u64);
    gs.vstimecmp = ziguard.any(u64);
    const armed = xint_irq.isGuestTimerArmed(&gs);
    const stie_on = (gs.vsie & (riscv.MIP.STIP | riscv.HVIP.VSTIP)) != 0;
    const cmp_valid = gs.vstimecmp != 0 and
        gs.vstimecmp != riscv.TIMER_INFINITY;
    ziguard.assert(
        armed == (stie_on and cmp_valid),
        "INV-TRP-013: isGuestTimerArmed requires STIE/VSTIE and valid cmp",
    );

    // 2. Emulated guest-time timer evaluation (INV-TRP-013).
    const sched = ziguard.any(bool);
    const now = ziguard.any(u64);
    const offset = ziguard.any(u64);
    const target = ziguard.any(u64);
    const cur_next = ziguard.any(u64);
    const emu = xint_irq.evalEmulatedTimer(
        sched,
        now,
        offset,
        target,
        cur_next,
    );
    ziguard.assert(
        emu.next_timer <= cur_next,
        "INV-TRP-013: evalEmulatedTimer monotonically tightens next_timer",
    );
    if (!sched or now < offset) {
        ziguard.assert(
            !emu.expired,
            "INV-TRP-013: unscheduled or pre-epoch emulated timer never fires",
        );
    } else {
        ziguard.assert(
            emu.expired == ((now - offset) >= target),
            "INV-TRP-013: emulated timer fires iff guest time >= target",
        );
    }
    if (sched and !emu.expired) {
        const sat_target = target +| offset;
        ziguard.assert(
            emu.next_timer <= sat_target,
            "INV-TRP-013: pending emulated timer clamps saturating host tick",
        );
    }

    // 3. Native timer evaluation across Sstc and software paths (INV-TRP-013).
    const sw_vstip = ziguard.any(bool);
    const chk_sstc = ziguard.any(bool);
    const nat = xint_irq.evalNativeTimer(
        now,
        sched,
        target,
        &gs,
        sw_vstip,
        chk_sstc,
        cur_next,
    );
    ziguard.assert(
        nat.next_timer <= cur_next,
        "INV-TRP-013: evalNativeTimer monotonically tightens next_timer",
    );
    if (!sw_vstip) {
        ziguard.assert(
            !nat.inject_vstip,
            "INV-TRP-013: Sstc-enabled host never injects software HVIP.VSTIP",
        );
    }
    ziguard.assert(
        nat.clear_scheduled == (sched and now >= target),
        "INV-TRP-013: clear_scheduled matches scheduled timer expiration",
    );
    if (chk_sstc and !sw_vstip and !sched and armed and now >= gs.vstimecmp) {
        ziguard.assert(
            nat.wake and !nat.inject_vstip,
            "INV-TRP-013: WFI-blocked Sstc vCore wakes without sw VSTIP",
        );
    }

    // 4. Direct HAL proof of SWI virtual IRQ injection (INV-TRP-013).
    const init_mip = ziguard.any(usize);
    hal.writeMip(init_mip);
    const hvip_in = ziguard.any(usize);
    const p_ipi = ziguard.any(bool);
    const f_vseip = ziguard.any(bool);
    const has_h = riscv.hasHExtension();
    const inj = xint_irq.injectSwiToHardware(hvip_in, p_ipi, f_vseip);

    ziguard.assert(
        inj.got_guest_ipi == p_ipi,
        "INV-TRP-013: injectSwiToHardware reports exact pending_ipi status",
    );
    const other_hvip = ~@as(usize, riscv.HVIP.VSSIP | riscv.HVIP.VSEIP);
    ziguard.assert(
        (inj.hvip & other_hvip) == (hvip_in & other_hvip),
        "INV-TRP-013: SWI injection preserves VSTIP and unrelated hvip bits",
    );
    ziguard.assert(
        ((inj.hvip & riscv.HVIP.VSSIP) != 0) ==
            (((hvip_in & riscv.HVIP.VSSIP) != 0) or p_ipi) and
            ((inj.hvip & riscv.HVIP.VSEIP) != 0) ==
                (((hvip_in & riscv.HVIP.VSEIP) != 0) or f_vseip),
        "INV-TRP-013: SWI injection sets exact VSSIP and VSEIP bits",
    );
    if (has_h) {
        ziguard.assert(
            (hal.proof.state.csr_written_mask & hal.proof.CsrBit.hvip) != 0 and
                hal.proof.state.hvip == inj.hvip and
                hal.proof.state.mip_csr == init_mip,
            "INV-TRP-013: H-ext SWI writes hvip without modifying mip",
        );
    } else {
        const non_ssip = ~@as(usize, riscv.MIP.SSIP);
        const want_ssip = ((init_mip & riscv.MIP.SSIP) != 0) or
            ((inj.hvip & riscv.HVIP.VSSIP) != 0);
        const mip_now = hal.proof.state.mip_csr;
        ziguard.assert(
            (hal.proof.state.csr_written_mask & hal.proof.CsrBit.hvip) == 0 and
                (mip_now & non_ssip) == (init_mip & non_ssip) and
                ((mip_now & riscv.MIP.SSIP) != 0) == want_ssip,
            "INV-TRP-013: non-H SWI updates mip.SSIP only, never M-mode bits",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(armed);
    ziguard.cover(!armed and gs.vstimecmp == riscv.TIMER_INFINITY);
    ziguard.cover(sched and now < offset and target == 0);
    ziguard.cover(sched and !emu.expired and
        target > riscv.TIMER_INFINITY - offset);
    ziguard.cover(chk_sstc and !sw_vstip and !sched and armed and
        now >= gs.vstimecmp);
    ziguard.cover(has_h and p_ipi and f_vseip);
    ziguard.cover(!has_h and p_ipi and (init_mip & riscv.MIP.SSIP) == 0);
}
