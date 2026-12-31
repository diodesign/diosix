// Formal verification proofs for RISC-V CPU state, WARL sanitization, and
// hardware feature-audit probes (`hardware/native/cpu/riscv64/mod.zig`).
//
// Proves `sanitizeVsenvcfg`, `CpuContext.loadActiveVcore`,
// `CpuContext.storeActiveVcore`, `CpuContext.markGstageDirty`,
// `CpuContext.takeGstageDirty`, `getCPUContext`, `readTime`, `evalSstcProbe`,
// `evalHgatpProbe`, and `evalMstatusMpvProbe` directly via `.proof` HAL.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_riscv_sanitize_vsenvcfg_warl() void {
    const val = ziguard.any(u64);
    const out = riscv.sanitizeVsenvcfg(val);

    const safe_mask = riscv.VSENVCFG_GUEST_SAFE_MASK;
    const cbie_mask: u64 = riscv.ENVCFG.CBIE_MASK;
    const cbie_reserved: u64 = @as(u64, 0b10) << riscv.ENVCFG.CBIE_SHIFT;

    ziguard.assert(
        (out & ~safe_mask) == 0,
        "INV-CPU-001: sanitizeVsenvcfg strips all bits outside guest-safe mask",
    );
    ziguard.assert(
        (out & cbie_mask) != cbie_reserved,
        "INV-CPU-001: sanitizeVsenvcfg clears reserved CBIE 0b10 WARL encoding",
    );

    const non_cbie_safe = safe_mask & ~cbie_mask;
    ziguard.assert(
        (out & non_cbie_safe) == (val & non_cbie_safe),
        "INV-CPU-001: sanitizeVsenvcfg preserves FIOM, CBCFE, and CBZE bits",
    );
    if ((val & cbie_mask) == cbie_reserved) {
        ziguard.assert(
            (out & cbie_mask) == 0,
            "INV-CPU-001: reserved CBIE 0b10 transitions cleanly to 0b00",
        );
    } else {
        ziguard.assert(
            (out & cbie_mask) == (val & cbie_mask),
            "INV-CPU-001: valid CBIE encodings (00, 01, 11) are preserved",
        );
    }

    ziguard.assert(
        riscv.sanitizeVsenvcfg(out) == out,
        "INV-CPU-001: sanitizeVsenvcfg is idempotent",
    );

    ziguard.cover((val & cbie_mask) == cbie_reserved);
    ziguard.cover((val & cbie_mask) == cbie_mask);
    ziguard.cover((val & ~safe_mask) != 0 and out != 0);
    ziguard.cover(val == 0);
}

pub export fn proof_riscv_cpu_context_and_time() void {
    hal.proof.initHavoc();

    const ctx = riscv.getCPUContext();
    var sentinel: u64 = 0;
    const set_nonnull = ziguard.any(bool);
    const want_ptr: ?*anyopaque = if (set_nonnull)
        @ptrCast(&sentinel)
    else
        null;

    ctx.storeActiveVcore(want_ptr);
    ziguard.assert(
        ctx.loadActiveVcore() == want_ptr,
        "INV-CPU-002: CpuContext active_vcore atomic store/load roundtrips",
    );

    ctx.gstage_dirty = false;
    ziguard.assert(
        !ctx.takeGstageDirty(),
        "INV-CPU-002: takeGstageDirty returns false when clean",
    );
    ctx.markGstageDirty();
    ziguard.assert(
        ctx.takeGstageDirty(),
        "INV-CPU-002: markGstageDirty sets dirty flag observed once",
    );
    ziguard.assert(
        !ctx.takeGstageDirty(),
        "INV-CPU-002: takeGstageDirty atomically clears flag on consume",
    );

    const t = riscv.readTime();
    hal.proof.assertQuiescent();

    ziguard.cover(set_nonnull);
    ziguard.cover(!set_nonnull);
    ziguard.cover(t == 0);
    ziguard.cover(t != 0);
}

pub export fn proof_riscv_audit_feature_probes() void {
    // 1. Sstc probe fail-closed contract.
    const failed = ziguard.any(bool);
    const mip_clear = ziguard.any(usize);
    const mip_set = ziguard.any(usize);
    const sstc_ok = riscv.evalSstcProbe(failed, mip_clear, mip_set);

    const want_sstc = !failed and
        (mip_clear & riscv.MIP.STIP) == 0 and
        (mip_set & riscv.MIP.STIP) != 0;
    ziguard.assert(
        sstc_ok == want_sstc,
        "INV-CPU-003: evalSstcProbe requires trap-free STIP clear-then-set",
    );
    if (failed) {
        ziguard.assert(
            !sstc_ok,
            "INV-CPU-003: trapped Sstc probe fails closed",
        );
    }

    // 2. H-extension hgatp SV39x4 write/readback & VMID extraction.
    const read_hgatp = ziguard.any(u64);
    const hgatp_res = riscv.evalHgatpProbe(read_hgatp);
    const base_ok =
        (read_hgatp & ~riscv.HGATP_VMID_MASK) == riscv.HGATP_PROBE_BASE;
    var hgatp_ok = false;
    var vmid_val: u16 = 0;
    if (hgatp_res) |vmid_max| {
        hgatp_ok = true;
        vmid_val = vmid_max;
        const expected_vmid: u16 = @intCast(
            (read_hgatp & riscv.HGATP_VMID_MASK) >> riscv.HGATP_VMID_SHIFT,
        );
        ziguard.assert(
            base_ok and vmid_max == expected_vmid and vmid_max <= 0x3fff,
            "INV-CPU-003: evalHgatpProbe validates SV39x4 base and 14-bit VMID",
        );
    } else |err| {
        ziguard.assert(
            !base_ok and err == error.HardwareIncompatible,
            "INV-CPU-003: mismatched hgatp mode or PPN fails closed",
        );
    }

    // 3. H-extension mstatus.MPV writability probe.
    const mstatus_v = ziguard.any(usize);
    var mpv_ok = false;
    if (riscv.evalMstatusMpvProbe(mstatus_v)) |_| {
        mpv_ok = true;
        ziguard.assert(
            (mstatus_v & riscv.MSTATUS.MPV) != 0,
            "INV-CPU-003: evalMstatusMpvProbe accepts only when MPV sticks",
        );
    } else |err| {
        ziguard.assert(
            (mstatus_v & riscv.MSTATUS.MPV) == 0 and
                err == error.HardwareIncompatible,
            "INV-CPU-003: stuck-zero mstatus.MPV fails closed",
        );
    }

    ziguard.cover(sstc_ok);
    ziguard.cover(failed and !sstc_ok);
    ziguard.cover(!failed and !sstc_ok);
    ziguard.cover(hgatp_ok and vmid_val == 0);
    ziguard.cover(hgatp_ok and vmid_val == 0x3fff);
    ziguard.cover(!hgatp_ok);
    ziguard.cover(mpv_ok);
    ziguard.cover(!mpv_ok);
}
