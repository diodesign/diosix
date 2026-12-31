// Formal verification proofs for RISC-V M-mode trap CSR configuration,
// trap decoding, probe-recovery isolation, trap-loop induction, and
// reschedule policy (`hypervisor/hardware/native/cpu/riscv64/xint.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const xint = hv.xint;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_xint_configure_and_cpu_features() void {
    hal.proof.initHavoc();

    // 1. Direct proof of `configureTrapCsrs` via `.proof` HAL.
    const init_mstatus = ziguard.any(usize);
    hal.writeMstatus(init_mstatus);
    xint.configureTrapCsrs();

    ziguard.assert(
        hal.proof.state.mideleg == 0,
        "INV-TRP-002: configureTrapCsrs keeps all physical IRQs in M-mode",
    );
    ziguard.assert(
        hal.proof.state.mie_csr == riscv.MIE.ALL_PHYSICAL,
        "INV-TRP-002: configureTrapCsrs enables exact ALL_PHYSICAL MIE mask",
    );
    ziguard.assert(
        hal.proof.state.mcounteren == riscv.MCOUNTEREN.DEFAULT_COUNTERS,
        "INV-TRP-002: configureTrapCsrs installs DEFAULT_COUNTERS mcounteren",
    );
    const req_ms = riscv.MSTATUS.VS_DIRTY | riscv.MSTATUS.FS_DIRTY |
        riscv.MSTATUS.TW;
    ziguard.assert(
        (hal.proof.state.mstatus & req_ms) == req_ms and
            (hal.proof.state.mstatus & ~req_ms) == (init_mstatus & ~req_ms),
        "INV-TRP-002: configureTrapCsrs sets VS/FS/TW and preserves other bits",
    );

    // 2. Direct proof of `initCpuFeatures` across all host feature combos.
    hal.proof.initHavoc();
    const sstc = ziguard.any(bool);
    const smstateen = ziguard.any(bool);
    const guest_vs = ziguard.any(bool);
    const guest_fs = ziguard.any(bool);
    const init_mideleg = ziguard.any(usize);

    riscv.riscv_supports_sstc = sstc;
    riscv.riscv_supports_smstateen = smstateen;
    riscv.riscv_guest_vs_supported = guest_vs;
    riscv.riscv_guest_fs_supported = guest_fs;
    hal.writeMideleg(init_mideleg);

    const has_h = riscv.hasHExtension();
    xint.initCpuFeatures();

    const virt_sip = riscv.HVIP.VSSIP | riscv.HVIP.VSTIP | riscv.HVIP.VSEIP;
    const phys_sip = riscv.MIP.SSIP | riscv.MIP.STIP | riscv.MIP.SEIP;
    ziguard.assert(
        (hal.proof.state.mideleg & phys_sip) == 0,
        "INV-TRP-003: initCpuFeatures keeps physical S-IRQs in M-mode",
    );
    ziguard.assert(
        (hal.proof.state.mideleg & virt_sip) == virt_sip,
        "INV-TRP-003: initCpuFeatures delegates virtual S-IRQs to VS-mode",
    );
    const other_mideleg = ~(phys_sip | virt_sip);
    ziguard.assert(
        (hal.proof.state.mideleg & other_mideleg) ==
            (init_mideleg & other_mideleg),
        "INV-TRP-003: initCpuFeatures preserves unrelated mideleg bits",
    );

    const want_envcfg = riscv.ENVCFG.CACHE_OPS_ALL |
        (if (sstc) riscv.ENVCFG.STCE else 0);
    ziguard.assert(
        (hal.proof.state.csr_written_mask & hal.proof.CsrBit.menvcfg) != 0 and
            hal.proof.state.menvcfg == want_envcfg,
        "INV-TRP-003: initCpuFeatures programs menvcfg with exact STCE gate",
    );
    if (has_h) {
        ziguard.assert(
            (hal.proof.state.csr_written_mask & hal.proof.CsrBit.henvcfg) !=
                0 and hal.proof.state.henvcfg == want_envcfg,
            "INV-TRP-003: H-ext host mirrors envcfg into henvcfg",
        );
    } else {
        ziguard.assert(
            (hal.proof.state.csr_written_mask & hal.proof.CsrBit.henvcfg) == 0,
            "INV-TRP-003: non-H host never writes henvcfg",
        );
    }

    var want_guest_st = riscv.STATEEN.BASE_FEATURES;
    if (!guest_vs) want_guest_st &= ~@as(usize, riscv.STATEEN.V);
    if (!guest_fs) want_guest_st &= ~@as(usize, riscv.STATEEN.FCSR);

    if (smstateen) {
        if (has_h) {
            ziguard.assert(
                hal.proof.state.mstateen0 ==
                    (riscv.STATEEN.BASE_FEATURES | riscv.STATEEN.SE0) and
                    hal.proof.state.hstateen0 == want_guest_st,
                "INV-TRP-003: H-ext Smstateen gates guest V/FCSR in hstateen0",
            );
        } else {
            ziguard.assert(
                hal.proof.state.mstateen0 ==
                    (want_guest_st | riscv.STATEEN.SE0) and
                    hal.proof.state.hstateen0_write_count == 0,
                "INV-TRP-003: non-H Smstateen gates V/FCSR in mstateen0 only",
            );
        }
    } else {
        ziguard.assert(
            (hal.proof.state.csr_written_mask & hal.proof.CsrBit.mstateen0) ==
                0 and hal.proof.state.hstateen0_write_count == 0,
            "INV-TRP-003: absent Smstateen never touches stateen0 CSRs",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(has_h and smstateen and sstc and !guest_vs);
    ziguard.cover(!has_h and smstateen and !guest_fs);
    ziguard.cover(!smstateen and !sstc);
    ziguard.cover((init_mideleg & phys_sip) != 0);
}

pub export fn proof_xint_decode_probe_and_reschedule() void {
    // 1. Total IRQ decoding and classification.
    const mcause = ziguard.any(usize);
    const mepc = ziguard.any(usize);
    const sp = ziguard.any(usize);
    const mtval = ziguard.any(usize);
    const raw_priv = ziguard.anyRange(u2, 0, 3);
    const prev_priv = std.enums.fromInt(riscv.PrivilegeMode, raw_priv) orelse
        .user;

    const irq = xint.decodeIrq(mcause, mepc, sp, mtval, prev_priv);
    const is_irq = (mcause & riscv.Cause.INTERRUPT_BIT) != 0;

    ziguard.assert(
        (irq.irq_type == .interrupt) == is_irq and
            (irq.severity == .non_fatal) == is_irq,
        "INV-TRP-004: decodeIrq classifies interrupts non-fatal, exc fatal",
    );
    ziguard.assert(
        irq.cause == riscv.toCause(mcause) and
            irq.privilege_mode == prev_priv and
            irq.pc == mepc and irq.sp == sp and irq.val == mtval,
        "INV-TRP-004: decodeIrq preserves cause, privilege, pc, sp, and mtval",
    );

    // 2. Machine probe trap recovery strictly isolated to M-mode non-ECALL.
    const probing = ziguard.any(bool);
    const recover = xint.shouldRecoverMachineProbe(probing, prev_priv, mcause);
    if (!probing or prev_priv != .machine or is_irq or
        irq.cause == .machine_environment_call)
    {
        ziguard.assert(
            !recover,
            "INV-TRP-004: probe recovery never swallows guest, IRQ, or ECALL",
        );
    } else {
        ziguard.assert(
            recover,
            "INV-TRP-004: active M-mode non-ECALL exception recovers probe",
        );
    }

    // 3. RISC-V instruction parcel length decoder (2 vs 4 bytes).
    const parcel = ziguard.any(u16);
    const step = xint.probeStepBytes(parcel);
    const is_32 = (parcel & riscv.Instr.INSN_32BIT_MASK) ==
        riscv.Instr.INSN_32BIT_MASK;
    ziguard.assert(
        step == (if (is_32) @as(usize, 4) else @as(usize, 2)),
        "INV-TRP-004: probeStepBytes returns 4 for 32-bit and 2 for RVC",
    );

    // 4. Wraparound-safe reschedule policy.
    const is_stopped = ziguard.any(bool);
    const woke_blocked = ziguard.any(bool);
    const rq_count = ziguard.any(usize);
    const has_pt = ziguard.any(bool);
    const now = ziguard.any(u64);
    const last_disp = ziguard.any(u64);

    const resched = xint.shouldRescheduleAfterTrap(
        is_stopped,
        woke_blocked,
        rq_count,
        has_pt,
        now,
        last_disp,
    );
    const elapsed = now -% last_disp;
    const slice_exp = elapsed >= riscv.TIMESLICE_TICKS;
    if (is_stopped or woke_blocked or slice_exp or
        (rq_count > 0 and !has_pt))
    {
        ziguard.assert(
            resched,
            "INV-TRP-005: stopped, woken, expired, or non-PT waiting resched",
        );
    } else {
        ziguard.assert(
            !resched,
            "INV-TRP-005: passthrough or idle queue stays on current vCore",
        );
    }

    ziguard.cover(is_irq);
    ziguard.cover(!is_irq and irq.cause == .unknown);
    ziguard.cover(recover);
    ziguard.cover(probing and prev_priv != .machine and !recover);
    ziguard.cover(step == 2);
    ziguard.cover(step == 4);
    ziguard.cover(now < last_disp and slice_exp);
    ziguard.cover(has_pt and rq_count > 0 and !resched);
}

pub export fn proof_xint_trap_loop_inductive() void {
    const cpu = riscv.getCPUContext();
    cpu.last_trap_pc = ziguard.any(usize);
    cpu.last_trap_val = ziguard.any(usize);
    const prev_loop = ziguard.anyRange(usize, 0, xint.TRAP_LOOP_HARD_LIMIT);
    const prev_traps = ziguard.anyRange(usize, 0, xint.MAX_TRAP_LOGS);
    cpu.trap_loop_count = prev_loop;
    cpu.trap_count = prev_traps;

    const mcause = ziguard.any(usize);
    const mepc = ziguard.any(usize);
    const mtval = ziguard.any(usize);
    const raw_priv = ziguard.anyRange(u2, 0, 3);
    const prev_priv = std.enums.fromInt(riscv.PrivilegeMode, raw_priv) orelse
        .user;
    const active_stopped = ziguard.any(bool);

    const irq = xint.decodeIrq(mcause, mepc, 0, mtval, prev_priv);
    const same_site = cpu.last_trap_pc == irq.pc and
        cpu.last_trap_val == irq.val;
    const is_ecall = xint.isEcallCause(irq.cause);
    const is_irq = irq.irq_type == .interrupt;

    const action = xint.stepTrapLoop(cpu, irq, active_stopped);

    // 1-inductive bounds preservation: counters never overflow or exceed cap.
    ziguard.assert(
        cpu.trap_loop_count <= xint.TRAP_LOOP_HARD_LIMIT,
        "INV-TRP-006: stepTrapLoop inductively preserves trap_loop_count cap",
    );
    ziguard.assert(
        cpu.trap_count <= xint.MAX_TRAP_LOGS and cpu.trap_count >= prev_traps,
        "INV-TRP-006: stepTrapLoop keeps trap_count monotonic and bounded",
    );

    const countable = prev_priv != .machine and !active_stopped and
        !is_ecall and !is_irq and same_site;
    if (!countable) {
        ziguard.assert(
            action == .none,
            "INV-TRP-006: M-mode, stopped, ECALL, IRQ, or new site never kills",
        );
        if (!is_ecall and !is_irq) {
            ziguard.assert(
                cpu.trap_loop_count == 0,
                "INV-TRP-006: non-matching exception resets trap_loop_count",
            );
        }
    } else if (prev_loop == xint.TRAP_LOOP_HARD_LIMIT) {
        ziguard.assert(
            action == .terminate_guest and cpu.trap_loop_count == 0,
            "INV-TRP-006: hard limit triggers terminate_guest and resets count",
        );
    } else if (prev_loop + 1 > xint.TRAP_LOOP_WARN_THRESHOLD) {
        ziguard.assert(
            action == .warn and cpu.trap_loop_count == prev_loop + 1,
            "INV-TRP-006: repeated traps above warn threshold emit warning",
        );
    } else {
        ziguard.assert(
            action == .none and cpu.trap_loop_count == prev_loop + 1,
            "INV-TRP-006: below warn threshold increments count silently",
        );
    }

    ziguard.cover(action == .terminate_guest);
    ziguard.cover(action == .warn);
    ziguard.cover(prev_priv == .machine and action == .none);
    ziguard.cover(is_ecall and action == .none);
    ziguard.cover(is_irq and action == .none);
    ziguard.cover(prev_traps == xint.MAX_TRAP_LOGS and
        cpu.trap_count == xint.MAX_TRAP_LOGS);
}
