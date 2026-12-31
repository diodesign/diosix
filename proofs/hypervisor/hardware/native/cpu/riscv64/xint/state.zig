// Formal verification proofs for RISC-V vCore hardware state save/sync,
// CSR sanitization, TLB isolation, and M-mode idle/park safety
// (`xint/state.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const xint_ext = hv.xint_external;
const xint_fp = hv.xint_fp;
const xint_irq = hv.xint_interrupt;
const xint_state = hv.xint_state;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_xint_state_idle_and_park_hal() void {
    hal.proof.initHavoc();

    // 1. Direct HAL proof of prepareCorePark (INV-TRP-018).
    const cpu = riscv.getCPUContext();
    cpu.is_parked = false;
    hal.writeMie(ziguard.any(usize));
    xint_state.prepareCorePark(cpu);
    ziguard.assert(
        hal.proof.state.mie_csr == 0 and cpu.is_parked,
        "INV-TRP-018: prepareCorePark disables all MIE bits and marks parked",
    );

    // 2. Idle preflight fail-closed shutdown priority (INV-TRP-018).
    const host_stopping = ziguard.any(bool);
    const pre_mip = ziguard.any(usize);
    const has_deleg = ziguard.any(bool);
    const pre = xint_state.classifyIdlePreflight(
        host_stopping,
        pre_mip,
        has_deleg,
    );
    if (host_stopping) {
        ziguard.assert(
            pre.park_stopping and !pre.clear_msip and
                !pre.handle_delegated_meip,
            "INV-TRP-018: host_stopping takes strict priority over idle IRQs",
        );
    } else {
        ziguard.assert(
            !pre.park_stopping and
                pre.clear_msip == ((pre_mip & riscv.MIP.MSIP) != 0) and
                pre.handle_delegated_meip ==
                    (((pre_mip & riscv.MIP.MEIP) != 0) and has_deleg),
            "INV-TRP-018: running preflight decodes MSIP and deleg MEIP",
        );
    }

    const has_pt_root = ziguard.any(bool);
    const post_mip = ziguard.any(usize);
    const ext_pend = xint_state.isRootExternalPending(has_pt_root, post_mip);
    ziguard.assert(
        ext_pend == (has_pt_root and
            (post_mip & (riscv.MIP.SEIP | riscv.MIP.MEIP)) != 0),
        "INV-TRP-018: root external pending requires active passthrough root",
    );

    const now_time = ziguard.any(u64);
    const has_blk = ziguard.any(bool);
    const init_t = xint_state.initialIdleTimer(now_time, has_blk);
    if (has_blk) {
        const sat_t = now_time +| riscv.TIMESLICE_TICKS;
        ziguard.assert(
            init_t >= now_time and init_t == sat_t,
            "INV-TRP-018: blocked idle timer saturates without wraparound",
        );
    } else {
        ziguard.assert(
            init_t == riscv.TIMER_INFINITY,
            "INV-TRP-018: empty blocked queue uses TIMER_INFINITY",
        );
    }

    // 3. Direct HAL proof of prepareIdleWaitHardware (INV-TRP-018).
    hal.proof.initHavoc();
    const wait_mip = ziguard.any(usize);
    const init_mie = ziguard.any(usize);
    hal.writeMie(init_mie);
    const has_global_root = ziguard.any(bool);
    const min_timer = ziguard.any(u64);
    const plan = xint_state.prepareIdleWaitHardware(
        wait_mip,
        ext_pend,
        has_pt_root,
        has_global_root,
        has_deleg,
        now_time,
        min_timer,
    );
    if ((wait_mip & riscv.MIP.MSIP) != 0) {
        ziguard.assert(
            !plan.should_pause and plan.wait_timer == min_timer and
                hal.proof.state.mie_csr == init_mie,
            "INV-TRP-018: pending MSIP prevents idle WFI pause and MIE write",
        );
    } else {
        const base_mie = xint_ext.computeBasePhysicalMie(
            false,
            has_pt_root,
            has_global_root,
        );
        const want_mie = if (ext_pend)
            base_mie & xint_ext.externalIrqMask(has_deleg)
        else
            base_mie;
        ziguard.assert(
            plan.should_pause and hal.proof.state.mie_csr == want_mie and
                plan.wait_timer <= min_timer,
            "INV-TRP-018: idle pause programs exact MIE and monotonic timer",
        );
        if (ext_pend) {
            ziguard.assert(
                plan.wait_timer <= xint_ext.nextExtPollTarget(now_time),
                "INV-TRP-018: pending ext IRQ caps idle sleep to poll target",
            );
        }
    }

    // 4. Native blocked-vCore wake isolation (INV-TRP-019).
    const p_ipi = ziguard.any(bool);
    const p_vseip = ziguard.any(bool);
    const has_pt = ziguard.any(bool);
    const hw_mip = ziguard.any(usize);
    const dev_irq = ziguard.any(bool);
    const hvip = ziguard.any(usize);
    const t_sched = ziguard.any(bool);
    const t_target = ziguard.any(u64);
    var gs = std.mem.zeroes(riscv.GuestState);
    gs.vsie = ziguard.any(u64);
    gs.vstimecmp = ziguard.any(u64);
    const sw_vstip = ziguard.any(bool);

    const w = xint_state.evalIdleNativeVCoreWake(
        p_ipi,
        p_vseip,
        has_pt,
        hw_mip,
        dev_irq,
        hvip,
        t_sched,
        t_target,
        &gs,
        sw_vstip,
        now_time,
        min_timer,
    );
    ziguard.assert(
        w.min_timer <= min_timer,
        "INV-TRP-019: evalIdleNativeVCoreWake monotonically tightens timer",
    );
    if (!has_pt) {
        ziguard.assert(
            !w.set_pending_vseip,
            "INV-TRP-019: physical SEIP/MEIP never leaks to non-PT guest",
        );
    } else {
        ziguard.assert(
            !w.set_hvip_vseip,
            "INV-TRP-019: passthrough guest never merges virtual-PLIC IRQ",
        );
    }
    if (!sw_vstip) {
        ziguard.assert(
            !w.set_hvip_vstip,
            "INV-TRP-019: Sstc idle wake never injects software HVIP.VSTIP",
        );
    }
    const armed = xint_irq.isGuestTimerArmed(&gs);
    if (!p_ipi and !p_vseip and !has_pt and !dev_irq and
        (hvip & (riscv.HVIP.VSSIP | riscv.HVIP.VSEIP)) == 0 and
        !t_sched and !armed)
    {
        ziguard.assert(
            !w.wake,
            "INV-TRP-019: stale VSTIP with unarmed timer never wakes vCore",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(pre.park_stopping);
    ziguard.cover(!plan.should_pause);
    ziguard.cover(plan.should_pause and ext_pend);
    ziguard.cover(has_blk and
        now_time > riscv.TIMER_INFINITY - riscv.TIMESLICE_TICKS);
    ziguard.cover(w.set_pending_vseip);
    ziguard.cover(w.set_hvip_vseip);
    ziguard.cover(!w.wake and (hvip & riscv.HVIP.VSTIP) != 0 and !armed);
    ziguard.cover(w.wake and w.clear_timer_scheduled and w.set_hvip_vstip);
}

pub export fn proof_xint_state_save_and_sync_hal() void {
    // 1. Direct HAL proof of saveNativeStateFromHardware (INV-TRP-020).
    hal.proof.initHavoc();
    riscv.riscv_supports_senvcfg = ziguard.any(bool);
    riscv.riscv_supports_sstc = ziguard.any(bool);

    const hw_mstatus = ziguard.any(usize);
    const hw_hstatus = ziguard.any(usize);
    const hw_hvip = ziguard.any(usize);
    const hw_vsstatus = ziguard.any(u64);
    const hw_sstatus = ziguard.any(u64);
    const hw_senvcfg = ziguard.any(u64);
    hal.writeMstatus(hw_mstatus);
    hal.writeHstatus(hw_hstatus);
    hal.writeHvip(hw_hvip);
    hal.writeVsstatus(hw_vsstatus);
    hal.writeSstatus(hw_sstatus);
    hal.writeSenvcfg(hw_senvcfg);

    var src_ctx: riscv.ThreadContext = @splat(0);
    const probe_idx = ziguard.anyRange(usize, 0, 31);
    const probe_val = ziguard.any(u64);
    src_ctx[probe_idx] = probe_val;
    var dst_ctx: riscv.ThreadContext = @splat(0);
    var ms = std.mem.zeroes(riscv.MachineState);
    var gs = std.mem.zeroes(riscv.GuestState);
    const init_gs_vsstatus = ziguard.any(u64);
    gs.vsstatus = init_gs_vsstatus;
    const pc = ziguard.any(usize);
    const is_native = ziguard.any(bool);
    const has_h = riscv.hasHExtension();
    const prev_priv = riscv.getPreviousPrivilege();

    xint_state.saveNativeStateFromHardware(
        &dst_ctx,
        &src_ctx,
        &ms,
        &gs,
        pc,
        is_native,
    );

    ziguard.assert(
        dst_ctx[probe_idx] == probe_val and ms.mepc == pc and
            ms.mstatus == hw_mstatus,
        "INV-TRP-020: save captures GPR context, mepc, and mstatus verbatim",
    );
    if (is_native and has_h) {
        const want_spvp = prev_priv == .supervisor;
        ziguard.assert(
            (ms.hstatus & riscv.HSTATUS.SPV) != 0 and
                ((ms.hstatus & riscv.HSTATUS.SPVP) != 0) == want_spvp and
                hal.proof.state.hstatus == ms.hstatus,
            "INV-TRP-020: H-ext save enforces SPV and exact SPVP privilege",
        );
        ziguard.assert(
            ms.hvip == hw_hvip and gs.vsstatus == hw_vsstatus,
            "INV-TRP-020: H-ext save captures hvip and vsstatus",
        );
        if (riscv.riscv_supports_senvcfg) {
            ziguard.assert(
                gs.vsenvcfg == riscv.sanitizeVsenvcfg(hw_senvcfg),
                "INV-TRP-020: save sanitizes guest vsenvcfg per WARL mask",
            );
        }
    } else if (is_native and !has_h) {
        ziguard.assert(
            hal.proof.state.hstatus == hw_hstatus and
                gs.vsstatus == hw_sstatus,
            "INV-TRP-020: non-H save captures sstatus without writing hstatus",
        );
    } else {
        ziguard.assert(
            hal.proof.state.hstatus == hw_hstatus and
                gs.vsstatus == init_gs_vsstatus,
            "INV-TRP-020: emulated save never overwrites hstatus or GuestState",
        );
    }

    // 2. Pending virtual IRQ folding semantics (INV-TRP-020).
    const hvip_in = ziguard.any(usize);
    const p_ipi = ziguard.any(bool);
    const has_pt = ziguard.any(bool);
    const p_vseip = ziguard.any(bool);
    const folded = xint_state.foldGuestPendingIrqs(
        hvip_in,
        p_ipi,
        has_pt,
        p_vseip,
    );
    const other_mask = ~@as(usize, riscv.HVIP.VSSIP | riscv.HVIP.VSEIP);
    ziguard.assert(
        (folded & other_mask) == (hvip_in & other_mask) and
            ((folded & riscv.HVIP.VSSIP) != 0) ==
                (((hvip_in & riscv.HVIP.VSSIP) != 0) or p_ipi),
        "INV-TRP-020: foldGuestPendingIrqs preserves VSTIP and merges VSSIP",
    );
    if (has_pt) {
        ziguard.assert(
            ((folded & riscv.HVIP.VSEIP) != 0) == p_vseip,
            "INV-TRP-020: passthrough guest uses level-triggered VSEIP",
        );
    } else {
        ziguard.assert(
            ((folded & riscv.HVIP.VSEIP) != 0) ==
                (((hvip_in & riscv.HVIP.VSEIP) != 0) or p_vseip),
            "INV-TRP-020: virtual guest preserves existing VSEIP on OR-merge",
        );
    }

    // 3. Direct HAL proof of syncNativeStateToHardware & TLB (INV-TRP-021).
    hal.proof.initHavoc();
    riscv.riscv_guest_fs_supported = ziguard.any(bool);
    riscv.riscv_guest_vs_supported = ziguard.any(bool);
    riscv.riscv_host_vlenb = ziguard.any(usize);
    riscv.riscv_supports_senvcfg = ziguard.any(bool);
    riscv.riscv_supports_sstc = ziguard.any(bool);

    const old_hgatp = ziguard.any(usize);
    const init_mip = ziguard.any(usize);
    hal.writeHgatp(old_hgatp);
    hal.writeMip(init_mip);

    var sms = std.mem.zeroes(riscv.MachineState);
    sms.mepc = ziguard.any(u64);
    sms.mstatus = ziguard.any(u64);
    sms.hstatus = ziguard.any(u64);
    sms.hgatp = ziguard.any(u64);
    sms.hvip = ziguard.any(u64);
    sms.hedeleg = ziguard.any(u64);
    sms.hideleg = ziguard.any(u64);
    const init_hvip = sms.hvip;

    var sgs = std.mem.zeroes(riscv.GuestState);
    sgs.vsstatus = ziguard.any(u64);
    sgs.vstimecmp = ziguard.any(u64);
    sgs.vsenvcfg = ziguard.any(u64);

    const now = ziguard.any(u64);
    const sw_vstip = ziguard.any(bool);
    const s_has_h = riscv.hasHExtension();
    const want_mstatus = xint_fp.sanitizeGuestMstatus(sms.mstatus);
    const want_vsstatus = xint_fp.sanitizeGuestSstatus(sgs.vsstatus);

    const synced = xint_state.syncNativeEntryCsrs(
        &sms,
        &sgs,
        now,
        sw_vstip,
    );
    xint_state.syncNativeGuestCsrs(&sms, &sgs, now);

    ziguard.assert(
        sms.mstatus == want_mstatus and sgs.vsstatus == want_vsstatus and
            hal.proof.state.mepc == sms.mepc and
            hal.proof.state.mstatus == want_mstatus,
        "INV-TRP-021: sync sanitizes mstatus/vsstatus and writes mepc/mstatus",
    );
    if (s_has_h) {
        ziguard.assert(
            synced.old_hgatp == old_hgatp and
                hal.proof.state.hstatus == sms.hstatus and
                hal.proof.state.hgatp == sms.hgatp and
                hal.proof.state.hedeleg == sms.hedeleg and
                hal.proof.state.hideleg == sms.hideleg and
                hal.proof.state.hcounteren == riscv.MCOUNTEREN.DEFAULT_COUNTERS,
            "INV-TRP-021: H-ext sync programs hstatus/hgatp/deleg/hcounteren",
        );
        const non_vstip = ~@as(usize, riscv.HVIP.VSTIP);
        ziguard.assert(
            hal.proof.state.hvip == synced.hvip_val and
                sms.hvip == synced.hvip_val and
                (synced.hvip_val & non_vstip) == (init_hvip & non_vstip),
            "INV-TRP-021: H-ext sync writes hvip preserving non-VSTIP bits",
        );
        if (!sw_vstip) {
            ziguard.assert(
                (synced.hvip_val & riscv.HVIP.VSTIP) == 0,
                "INV-TRP-021: Sstc sync always clears software HVIP.VSTIP",
            );
        } else if (sgs.vstimecmp != 0 and
            sgs.vstimecmp != riscv.TIMER_INFINITY)
        {
            ziguard.assert(
                ((synced.hvip_val & riscv.HVIP.VSTIP) != 0) ==
                    (now >= sgs.vstimecmp),
                "INV-TRP-021: sw timer sync sets VSTIP iff now >= vstimecmp",
            );
        }
        if (riscv.riscv_supports_senvcfg) {
            ziguard.assert(
                hal.proof.state.senvcfg == riscv.sanitizeVsenvcfg(sgs.vsenvcfg),
                "INV-TRP-021: H-ext sync restores WARL-sanitized vsenvcfg",
            );
        }
    } else {
        const non_s_irq = ~@as(usize, riscv.MIP.STIP | riscv.MIP.SSIP);
        ziguard.assert(
            (hal.proof.state.mip_csr & non_s_irq) == (init_mip & non_s_irq) and
                hal.proof.state.sstatus == want_vsstatus,
            "INV-TRP-021: non-H sync never modifies M-mode or SEIP mip bits",
        );
    }

    // 4. Stage-2 / S-mode TLB flush isolation (INV-TRP-021).
    const flushed = ziguard.any(bool);
    const vmid = ziguard.any(u16);
    const vmid_max = hal.getHgatpVmidMax();
    xint_state.finishGuestTlbSync(flushed, synced.old_hgatp, sms.hgatp, vmid);
    if (s_has_h) {
        const need_hf = !flushed and sms.hgatp != old_hgatp and
            !(vmid != 0 and vmid_max > 0);
        ziguard.assert(
            (hal.proof.state.hfence_gvma_all_count == 1) == need_hf and
                hal.proof.state.sfence_vma_count == 0,
            "INV-TRP-021: H-ext sync issues hfence.gvma iff unisolated switch",
        );
    } else {
        ziguard.assert(
            (hal.proof.state.sfence_vma_count == 1) == !flushed and
                hal.proof.state.hfence_gvma_all_count == 0,
            "INV-TRP-021: non-H sync issues sfence.vma iff not yet flushed",
        );
    }

    ziguard.assert(
        hal.proof.state.irq_depth == 0 and
            hal.proof.state.irq_disable_count ==
                hal.proof.state.irq_restore_count and
            hal.proof.state.mie == ((want_mstatus & riscv.MSTATUS.MIE) != 0),
        "INV-TRP-021: save/sync keeps IRQ lock depth zero and MIE synced",
    );

    ziguard.cover(is_native and has_h and prev_priv == .supervisor);
    ziguard.cover(is_native and has_h and prev_priv == .user);
    ziguard.cover(!is_native);
    ziguard.cover(has_pt and !p_vseip and (hvip_in & riscv.HVIP.VSEIP) != 0);
    ziguard.cover(!has_pt and !p_vseip and (hvip_in & riscv.HVIP.VSEIP) != 0);
    ziguard.cover(s_has_h and !flushed and sms.hgatp != old_hgatp and
        vmid == 0);
    ziguard.cover(s_has_h and !flushed and sms.hgatp != old_hgatp and
        vmid != 0 and vmid_max > 0);
    ziguard.cover(!s_has_h and !flushed);
}
