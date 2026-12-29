// Formal proofs for RV32 VCpu CSR isolation and exception injection
// (INV-EMU-003).
//
// Proves `vcpu/csr.zig` (`isFcsrFrmValid`, `hostSafeFcsr`, `readCsr`,
// `writeCsr`, `injectException`) on real `VCpu` state.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const riscv = @import("interface").riscv;
const emu = @import("emulation");
const VCpu = emu.VCpu;
const csr = emu.vcpu_csr;

pub const panic = ziguard.panic;

pub export fn proof_vcpu_fcsr_sanitization() void {
    const raw = ziguard.any(u32);
    const valid = csr.isFcsrFrmValid(raw);
    const safe = csr.hostSafeFcsr(raw);
    const frm = (raw >> csr.FCSR_FRM_SHIFT) & csr.FCSR_FRM_MASK;

    ziguard.assert(
        valid == (frm <= csr.FCSR_FRM_MAX_VALID),
        "INV-EMU-003: isFcsrFrmValid accepts only frm in 0..4",
    );
    ziguard.assert(
        (safe & ~csr.FCSR_MASK) == 0,
        "INV-EMU-003: hostSafeFcsr clears all bits above bit 7",
    );
    ziguard.assert(
        csr.isFcsrFrmValid(safe),
        "INV-EMU-003: hostSafeFcsr always yields a valid rounding mode",
    );
    ziguard.assert(
        (safe & csr.FCSR_FFLAGS_MASK) == (raw & csr.FCSR_FFLAGS_MASK),
        "INV-EMU-003: hostSafeFcsr preserves fflags bits 0..4 verbatim",
    );
    ziguard.assert(
        csr.hostSafeFcsr(safe) == safe,
        "INV-EMU-003: hostSafeFcsr is idempotent",
    );
    if (valid) {
        ziguard.assert(
            safe == (raw & csr.FCSR_MASK),
            "INV-EMU-003: valid frm is preserved modulo FCSR_MASK",
        );
    } else {
        ziguard.assert(
            ((safe >> csr.FCSR_FRM_SHIFT) & csr.FCSR_FRM_MASK) == 0,
            "INV-EMU-003: reserved frm 5..7 is cleared to RNE (0)",
        );
    }

    ziguard.cover(valid and frm == 4);
    ziguard.cover(!valid and frm == 5);
    ziguard.cover(!valid and frm == 7 and (raw & csr.FCSR_FFLAGS_MASK) != 0);
}

pub export fn proof_vcpu_csr_read_write_isolation() void {
    var cpu = VCpu{};
    cpu.mstatus = ziguard.any(u32);
    cpu.misa = ziguard.any(u32);
    cpu.mideleg = ziguard.any(u32);
    cpu.mie = ziguard.any(u32);
    cpu.mip = ziguard.any(u32);
    cpu.vstimecmp = csr.TIMER_INFINITY;

    const val = ziguard.any(u32);

    // 1. MSTATUS write always masks VS (and FS when F/D disabled).
    cpu.writeCsr(riscv.CSR.MSTATUS, val);
    const ms_read = cpu.readCsr(riscv.CSR.MSTATUS);
    const vs_mask: u32 = @truncate(riscv.MSTATUS.VS_MASK);
    ziguard.assert(
        (ms_read & vs_mask) == 0,
        "INV-EMU-003: MSTATUS.VS is hardwired zero on RV32 VCpu",
    );
    if ((cpu.misa & csr.MISA_FD_MASK) == 0) {
        ziguard.assert(
            (ms_read & csr.MSTATUS_FS_MASK_U32) == 0,
            "INV-EMU-003: MSTATUS.FS is zero when misa F and D are clear",
        );
    }

    // 2. SSTATUS write never modifies M-mode bits outside SSTATUS_WRITABLE_MASK
    // and never exposes VS or disabled FS bits.
    const before_sstatus = cpu.mstatus;
    const sval = ziguard.any(u32);
    cpu.writeCsr(riscv.CSR.SSTATUS, sval);
    ziguard.assert(
        (cpu.mstatus & ~csr.SSTATUS_WRITABLE_MASK) ==
            (before_sstatus & ~csr.SSTATUS_WRITABLE_MASK),
        "INV-EMU-003: SSTATUS write preserves all non-S-mode mstatus bits",
    );
    const ss_read = cpu.readCsr(riscv.CSR.SSTATUS);
    ziguard.assert(
        (ss_read & ~csr.SSTATUS_WRITABLE_MASK) == 0 and
            (ss_read & vs_mask) == 0,
        "INV-EMU-003: SSTATUS read exposes only writable S-mode status bits",
    );

    // 3. SIP write can only toggle mideleg & SSIP; all other mip bits hold.
    const mip_before = cpu.mip;
    const sip_val = ziguard.any(u32);
    cpu.writeCsr(riscv.CSR.SIP, sip_val);
    const sip_mask = cpu.mideleg & csr.SIP_WRITABLE_MASK;
    ziguard.assert(
        (cpu.mip & ~sip_mask) == (mip_before & ~sip_mask),
        "INV-EMU-003: SIP write cannot mutate non-SSIP or undelegated bits",
    );
    ziguard.assert(
        (cpu.mip & sip_mask) == (sip_val & sip_mask),
        "INV-EMU-003: SIP write updates delegated SSIP bit accurately",
    );
    const sip_read = cpu.readCsr(riscv.CSR.SIP);
    ziguard.assert(
        (sip_read & ~cpu.mideleg) == 0,
        "INV-EMU-003: SIP read never leaks undelegated interrupt bits",
    );

    // 4. SIE write mutates only delegated mie bits and keeps sie synchronized.
    const mie_before = cpu.mie;
    const sie_val = ziguard.any(u32);
    cpu.writeCsr(riscv.CSR.SIE, sie_val);
    ziguard.assert(
        (cpu.mie & ~cpu.mideleg) == (mie_before & ~cpu.mideleg),
        "INV-EMU-003: SIE write never mutates undelegated mie bits",
    );
    ziguard.assert(
        cpu.sie == (cpu.mie & cpu.mideleg) and
            cpu.readCsr(riscv.CSR.SIE) == cpu.sie,
        "INV-EMU-003: SIE stays synchronized with mie & mideleg",
    );

    // 5. MEPC and SEPC always enforce 2-byte IALIGN=16 alignment (bit 0 == 0).
    const epc_val = ziguard.any(u32);
    cpu.writeCsr(riscv.CSR.MEPC, epc_val);
    cpu.writeCsr(riscv.CSR.SEPC, epc_val);
    ziguard.assert(
        (cpu.readCsr(riscv.CSR.MEPC) & 1) == 0 and
            (cpu.readCsr(riscv.CSR.SEPC) & 1) == 0,
        "INV-EMU-003: MEPC and SEPC clear bit 0 for IALIGN=16 alignment",
    );

    // 6. STIMECMP / STIMECMPH preserve the opposite 32-bit half cleanly.
    const lo = ziguard.any(u32);
    const hi = ziguard.any(u32);
    cpu.writeCsr(riscv.CSR.STIMECMP, lo);
    cpu.writeCsr(riscv.CSR.STIMECMPH, hi);
    ziguard.assert(
        cpu.readCsr(riscv.CSR.STIMECMP) == lo and
            cpu.readCsr(riscv.CSR.STIMECMPH) == hi,
        "INV-EMU-003: STIMECMP and STIMECMPH round-trip 64-bit deadline",
    );

    ziguard.cover((cpu.misa & csr.MISA_FD_MASK) == 0 and
        (val & csr.MSTATUS_FS_MASK_U32) != 0);
    ziguard.cover(sip_mask != 0 and (sip_val & sip_mask) != 0);
    ziguard.cover(sip_mask == 0 and sip_val != 0);
    ziguard.cover((epc_val & 1) == 1);
}

pub export fn proof_vcpu_inject_exception() void {
    var cpu = VCpu{};
    const priv_sel = ziguard.anyRange(u8, 0, 2);
    const orig_priv: u8 = switch (priv_sel) {
        0 => emu.PRIV_USER,
        1 => emu.PRIV_SUPERVISOR,
        else => emu.PRIV_MACHINE,
    };
    cpu.privilege_mode = orig_priv;
    cpu.softtlb.privilege_mode = orig_priv;
    cpu.mstatus = ziguard.any(u32);
    cpu.medeleg = ziguard.any(u32);
    cpu.mideleg = ziguard.any(u32);
    cpu.mtvec = ziguard.any(u32);
    cpu.stvec = ziguard.any(u32);
    cpu.mepc = ziguard.any(u32);
    cpu.sepc = ziguard.any(u32);
    cpu.load_res_addr = ziguard.any(u64);

    const orig_mstatus = cpu.mstatus;
    const orig_mepc = cpu.mepc;
    const orig_sepc = cpu.sepc;

    const cause = ziguard.any(u32);
    const fault_pc = ziguard.any(u32);
    const tval = ziguard.any(u32);

    cpu.injectException(cause, fault_pc, tval);

    // Reservation is always invalidated on trap entry.
    ziguard.assert(
        cpu.load_res_addr == 0,
        "INV-EMU-003: injectException clears load_res_addr unconditionally",
    );
    ziguard.assert(
        cpu.softtlb.privilege_mode == cpu.privilege_mode,
        "INV-EMU-003: SoftTlb privilege_mode stays synced with VCpu",
    );

    const is_irq = (cause & csr.CAUSE_INTERRUPT_RV32) != 0;
    const code = cause & csr.CAUSE_CODE_MASK_RV32;
    const expect_s = if (orig_priv < emu.PRIV_MACHINE and code < 32) blk: {
        const bit = @as(u32, 1) << @truncate(code);
        break :blk if (is_irq)
            (cpu.mideleg & bit) != 0
        else
            (cpu.medeleg & bit) != 0;
    } else false;

    if (orig_priv == emu.PRIV_MACHINE) {
        ziguard.assert(
            !expect_s and cpu.privilege_mode == emu.PRIV_MACHINE,
            "INV-EMU-003: M-mode traps never delegate to S-mode",
        );
    }

    if (expect_s) {
        ziguard.assert(
            cpu.privilege_mode == emu.PRIV_SUPERVISOR,
            "INV-EMU-003: delegated trap enters S-mode",
        );
        ziguard.assert(
            cpu.sepc == fault_pc and cpu.scause == cause and
                cpu.stval == tval and cpu.mepc == orig_mepc,
            "INV-EMU-003: delegated trap sets S-CSRs and preserves mepc",
        );
        const sie_bit: u32 = @truncate(riscv.MSTATUS.SIE);
        const spie_bit: u32 = @truncate(riscv.MSTATUS.SPIE);
        const spp_bit: u32 = @truncate(riscv.MSTATUS.SPP);
        ziguard.assert(
            (cpu.mstatus & sie_bit) == 0,
            "INV-EMU-003: delegated trap disables SIE",
        );
        ziguard.assert(
            ((cpu.mstatus & spie_bit) != 0) == ((orig_mstatus & sie_bit) != 0),
            "INV-EMU-003: delegated trap copies previous SIE into SPIE",
        );
        const want_spp = @as(u32, orig_priv & 1) << riscv.SSTATUS.SPP_SHIFT;
        ziguard.assert(
            (cpu.mstatus & spp_bit) == want_spp,
            "INV-EMU-003: delegated trap records previous privilege in SPP",
        );
        const base = cpu.stvec & ~csr.TVEC_MODE_MASK;
        const mode = cpu.stvec & csr.TVEC_MODE_MASK;
        const want_pc = if (is_irq and mode == csr.TVEC_MODE_VECTORED)
            base +% (4 *% code)
        else
            base;
        ziguard.assert(
            cpu.pc == want_pc,
            "INV-EMU-003: delegated trap computes exact stvec target PC",
        );
    } else {
        ziguard.assert(
            cpu.privilege_mode == emu.PRIV_MACHINE,
            "INV-EMU-003: non-delegated trap enters M-mode",
        );
        ziguard.assert(
            cpu.mepc == fault_pc and cpu.mcause == cause and
                cpu.mtval == tval and cpu.sepc == orig_sepc,
            "INV-EMU-003: M-mode trap sets M-CSRs and preserves sepc",
        );
        const mie_bit: u32 = @truncate(riscv.MSTATUS.MIE);
        const mpie_bit: u32 = @truncate(riscv.MSTATUS.MPIE);
        const mpp_mask: u32 = @truncate(riscv.MSTATUS.MPP_MASK);
        ziguard.assert(
            (cpu.mstatus & mie_bit) == 0,
            "INV-EMU-003: M-mode trap disables MIE",
        );
        ziguard.assert(
            ((cpu.mstatus & mpie_bit) != 0) == ((orig_mstatus & mie_bit) != 0),
            "INV-EMU-003: M-mode trap copies previous MIE into MPIE",
        );
        const want_mpp =
            @as(u32, orig_priv & emu.PRIV_MACHINE) << riscv.MSTATUS.MPP_SHIFT;
        ziguard.assert(
            (cpu.mstatus & mpp_mask) == want_mpp,
            "INV-EMU-003: M-mode trap records previous privilege in MPP",
        );
        const base = cpu.mtvec & ~csr.TVEC_MODE_MASK;
        const mode = cpu.mtvec & csr.TVEC_MODE_MASK;
        const want_pc = if (is_irq and mode == csr.TVEC_MODE_VECTORED)
            base +% (4 *% code)
        else
            base;
        ziguard.assert(
            cpu.pc == want_pc,
            "INV-EMU-003: M-mode trap computes exact mtvec target PC",
        );
    }

    ziguard.cover(expect_s and is_irq and
        (cpu.stvec & csr.TVEC_MODE_MASK) == csr.TVEC_MODE_VECTORED);
    ziguard.cover(expect_s and !is_irq and orig_priv == emu.PRIV_USER);
    ziguard.cover(!expect_s and orig_priv == emu.PRIV_MACHINE);
    ziguard.cover(!expect_s and orig_priv == emu.PRIV_SUPERVISOR and
        code >= 32);
}
