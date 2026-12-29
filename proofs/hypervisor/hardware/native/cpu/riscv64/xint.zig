// Formal proofs for RISC-V M-mode trap, CSR, and FP/V isolation (INV-TRP-001).
//
// Proves `xint/csr.zig` (`isEmulatedCsr`, `isReadOnlyCsrAccess`,
// `isValidZkrSeedAccess`, `isValidCsrFunct3`), `xint/exception.zig`
// (`requiredStage2Perm`), and `xint/fp.zig` (`sanitizeGuestMstatus`,
// `sanitizeGuestSstatus`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const sv39x4 = hv.sv39x4;
const xint_csr = hv.xint_csr;
const xint_exc = hv.xint_exception;
const xint_fp = hv.xint_fp;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_xint_csr_allowlist_and_zkr_rules() void {
    const csr = ziguard.any(usize);
    const emu = xint_csr.isEmulatedCsr(csr);

    const in_allowlist = switch (csr) {
        riscv.CSR.SEED,
        riscv.CSR.SIREG_LEGACY,
        riscv.CSR.VSISELECT_LEGACY,
        riscv.CSR.VSIREG_LEGACY,
        riscv.CSR.SISELECT,
        riscv.CSR.SIREG,
        riscv.CSR.VSISELECT,
        riscv.CSR.VSIREG,
        riscv.CSR.SISELECTH,
        riscv.CSR.SIREGH,
        riscv.CSR.VSISELECTH,
        riscv.CSR.VSIREGH,
        riscv.CSR.SENVCFG,
        riscv.CSR.STIMECMP,
        => true,
        else => false,
    };
    ziguard.assert(
        emu == in_allowlist,
        "INV-TRP-001: isEmulatedCsr matches exact 14-CSR allowlist",
    );
    if (emu) {
        ziguard.assert(
            csr <= riscv.Instr.CSR_MASK,
            "INV-TRP-001: emulated CSR fits within 12-bit architectural range",
        );
        ziguard.assert(
            csr != riscv.CSR.MSTATUS and csr != riscv.CSR.MISA and
                csr != riscv.CSR.MHARTID and csr != riscv.CSR.MTVEC and
                csr != riscv.CSR.MEPC and csr != riscv.CSR.MCAUSE,
            "INV-TRP-001: privileged M-mode CSRs are never in emulated list",
        );
    }

    const funct3 = ziguard.any(usize);
    const rs1 = ziguard.any(usize);
    const valid_f3 = xint_csr.isValidCsrFunct3(funct3);
    const ro = xint_csr.isReadOnlyCsrAccess(funct3, rs1);
    const seed_ok = xint_csr.isValidZkrSeedAccess(funct3, rs1);

    const want_valid_f3 = (funct3 == riscv.Instr.FUNCT3_CSRRW) or
        (funct3 == riscv.Instr.FUNCT3_CSRRS) or
        (funct3 == riscv.Instr.FUNCT3_CSRRC) or
        (funct3 == riscv.Instr.FUNCT3_CSRRWI) or
        (funct3 == riscv.Instr.FUNCT3_CSRRSI) or
        (funct3 == riscv.Instr.FUNCT3_CSRRCI);
    ziguard.assert(
        valid_f3 == want_valid_f3,
        "INV-TRP-001: isValidCsrFunct3 accepts only the 6 Zicsr encodings",
    );
    ziguard.assert(
        !(ro and seed_ok),
        "INV-TRP-001: Zkr SEED access and read-only access are disjoint",
    );
    ziguard.assert(
        seed_ok == (valid_f3 and !ro),
        "INV-TRP-001: valid Zicsr encodings partition into read-only vs SEED",
    );
    if (!valid_f3) {
        ziguard.assert(
            !ro and !seed_ok,
            "INV-TRP-001: invalid funct3 fails closed for RO and SEED checks",
        );
    }
    if (funct3 == riscv.Instr.FUNCT3_CSRRW or
        funct3 == riscv.Instr.FUNCT3_CSRRWI)
    {
        ziguard.assert(
            !ro and seed_ok,
            "INV-TRP-001: CSRRW/CSRRWI are always write accesses",
        );
    }

    ziguard.cover(emu and csr == riscv.CSR.SEED);
    ziguard.cover(!emu and csr == riscv.CSR.MSTATUS);
    ziguard.cover(valid_f3 and ro and rs1 == 0);
    ziguard.cover(valid_f3 and seed_ok and rs1 != 0);
    ziguard.cover(!valid_f3 and funct3 == 0);
}

pub export fn proof_xint_required_stage2_perm_total() void {
    const raw_cause = ziguard.any(usize);
    const cause = riscv.toCause(raw_cause);
    const perm = xint_exc.requiredStage2Perm(cause);

    switch (cause) {
        .guest_instruction_page_fault => ziguard.assert(
            perm == sv39x4.PTEFlags.execute,
            "INV-TRP-001: guest instruction fault requires execute perm",
        ),
        .guest_load_page_fault => ziguard.assert(
            perm == sv39x4.PTEFlags.read,
            "INV-TRP-001: guest load fault requires read perm",
        ),
        .guest_store_page_fault => ziguard.assert(
            perm == sv39x4.PTEFlags.write,
            "INV-TRP-001: guest store fault requires write perm",
        ),
        else => ziguard.assert(
            perm == 0,
            "INV-TRP-001: non-G-stage fault causes return zero Stage-2 perm",
        ),
    }

    const rwx = sv39x4.PTEFlags.read | sv39x4.PTEFlags.write |
        sv39x4.PTEFlags.execute;
    ziguard.assert(
        (perm & ~rwx) == 0,
        "INV-TRP-001: requiredStage2Perm never sets non-RWX PTE flags",
    );
    ziguard.assert(
        @popCount(perm) <= 1,
        "INV-TRP-001: requiredStage2Perm requests at most one permission bit",
    );

    ziguard.cover(cause == .guest_instruction_page_fault);
    ziguard.cover(cause == .guest_load_page_fault);
    ziguard.cover(cause == .guest_store_page_fault);
    ziguard.cover(perm == 0);
}

pub export fn proof_xint_fp_vector_status_sanitization() void {
    hal.proof.initHavoc();

    // Symbolically configure host capability flags and VLEN width alongside
    // the havocked `misa` register in `hal.proof.state.misa`.
    riscv.riscv_guest_fs_supported = ziguard.any(bool);
    riscv.riscv_guest_vs_supported = ziguard.any(bool);
    riscv.riscv_host_vlenb = ziguard.any(usize);

    const val = ziguard.any(u64);
    const ms = xint_fp.sanitizeGuestMstatus(val);
    const ss = xint_fp.sanitizeGuestSstatus(val);

    const fp_ok = xint_fp.hostSupportsGuestFp();
    const vec_ok = xint_fp.hostSupportsGuestVector();
    const fs_mask: u64 = riscv.MSTATUS.FS_MASK;
    const vs_mask: u64 = riscv.MSTATUS.VS_MASK;
    const tw_bit: u64 = riscv.MSTATUS.TW;

    // 1. MSTATUS.TW is always enforced; unrelated bits are preserved verbatim.
    ziguard.assert(
        (ms & tw_bit) == tw_bit,
        "INV-TRP-001: sanitizeGuestMstatus always sets MSTATUS.TW",
    );
    const preserved_m_mask = ~(fs_mask | vs_mask | tw_bit);
    ziguard.assert(
        (ms & preserved_m_mask) == (val & preserved_m_mask),
        "INV-TRP-001: sanitizeGuestMstatus preserves unrelated control bits",
    );
    const preserved_s_mask = ~(fs_mask | vs_mask);
    ziguard.assert(
        (ss & preserved_s_mask) == (val & preserved_s_mask),
        "INV-TRP-001: sanitizeGuestSstatus preserves unrelated status bits",
    );

    // 2. Unsupported FP or Vector extensions MUST be forced Off (0) in both
    // mstatus and vsstatus/sstatus (DSX-032: e.g. VLEN > 256 or missing misa).
    if (!fp_ok) {
        ziguard.assert(
            (ms & fs_mask) == 0 and (ss & fs_mask) == 0,
            "INV-TRP-001: unsupported host FP clears FS to Off in both CSRs",
        );
    } else {
        ziguard.assert(
            (ms & fs_mask) == riscv.MSTATUS.FS_DIRTY and
                (ss & fs_mask) == (val & fs_mask),
            "INV-TRP-001: supported host FP sets FS_DIRTY and keeps sstatus FS",
        );
    }

    if (!vec_ok) {
        ziguard.assert(
            (ms & vs_mask) == 0 and (ss & vs_mask) == 0,
            "INV-TRP-001: unsupported host RVV clears VS to Off in both CSRs",
        );
    } else {
        ziguard.assert(
            (ms & vs_mask) == riscv.MSTATUS.VS_DIRTY and
                (ss & vs_mask) == (val & vs_mask),
            "INV-TRP-001: host RVV sets VS_DIRTY and preserves sstatus VS",
        );
    }

    // 3. VLEN > MAX_VLEN_BYTES (32 bytes = VLEN 256) or vlenb == 0 must
    // unconditionally disable VS even if misa.V and guest_vs_supported are set.
    if (riscv.riscv_host_vlenb == 0 or
        riscv.riscv_host_vlenb > riscv.MAX_VLEN_BYTES)
    {
        ziguard.assert(
            !vec_ok and (ms & vs_mask) == 0 and (ss & vs_mask) == 0,
            "INV-TRP-001: out-of-range vlenb unconditionally disables VS",
        );
    }

    // 4. Both sanitizers are idempotent.
    ziguard.assert(
        xint_fp.sanitizeGuestMstatus(ms) == ms and
            xint_fp.sanitizeGuestSstatus(ss) == ss,
        "INV-TRP-001: guest mstatus/sstatus sanitizers are idempotent",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(!fp_ok and !vec_ok and (val & (fs_mask | vs_mask)) != 0);
    ziguard.cover(fp_ok and !vec_ok and
        riscv.riscv_host_vlenb > riscv.MAX_VLEN_BYTES);
    ziguard.cover(fp_ok and vec_ok);
}
