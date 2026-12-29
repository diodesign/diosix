// Formal proofs for SoftTlb bare-mode bounds, clamped direct-mapping regions,
// and Sv32 PTE permission/superpage resolution (INV-EMU-005).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const riscv = @import("interface").riscv;
const emu = @import("emulation");
const stlb = emu.softtlb;
const walk = emu.softtlb_walk;
const Bus = emu.Bus;
const SmallTlb = stlb.SoftTlbCap(4, 4, 2, 2);
const PTE = stlb.PTE;

pub const panic = ziguard.panic;

pub export fn proof_softtlb_fallback_and_clamped_bounds() void {
    var tlb = SmallTlb{};
    tlb.guest_gpa_base = ziguard.any(usize);
    tlb.guest_hpa_base = ziguard.any(usize);
    tlb.guest_ram_size = ziguard.any(usize);
    tlb.privilege_mode = ziguard.anyRange(u8, 0, 3);
    tlb.mstatus = ziguard.any(u32);

    // 1. fallbackIdentity allows only guest RAM or registered MMIO.
    const vaddr = ziguard.any(u32);
    const in_ram = tlb.guest_hpa_base > 0 and
        @as(usize, vaddr) >= tlb.guest_gpa_base and
        (@as(usize, vaddr) - tlb.guest_gpa_base) < tlb.guest_ram_size;
    const is_mmio = Bus.isMmioAddr(vaddr);

    const fb = walk.fallbackIdentity(&tlb, vaddr);
    if (in_ram) {
        const want = tlb.guest_hpa_base +%
            (@as(usize, vaddr) - tlb.guest_gpa_base);
        ziguard.assert(
            fb != null and fb.? == want,
            "INV-EMU-005: fallbackIdentity maps in-bounds guest RAM to HPA",
        );
    } else if (is_mmio) {
        ziguard.assert(
            fb != null and fb.? == @as(usize, vaddr),
            "INV-EMU-005: fallbackIdentity maps registered MMIO by identity",
        );
    } else {
        ziguard.assert(
            fb == null,
            "INV-EMU-005: fallbackIdentity rejects non-RAM non-MMIO addrs",
        );
    }

    // 2. computeClampedRegionEnd strictly prevents 32-bit wrap & OOB HPA.
    const vstart = ziguard.any(u32);
    const gpa_start = ziguard.any(usize);
    const max_span = ziguard.any(usize);
    const clamped = walk.computeClampedRegionEnd(
        &tlb,
        vstart,
        gpa_start,
        max_span,
    );
    if (clamped) |b| {
        const span: usize = b.vend - vstart;
        ziguard.assert(
            b.vend > vstart,
            "INV-EMU-005: computeClampedRegionEnd never wraps 32-bit vend",
        );
        ziguard.assert(
            span <= max_span,
            "INV-EMU-005: clamped span never exceeds requested max_span",
        );
        ziguard.assert(
            tlb.guest_hpa_base > 0 and b.hstart >= tlb.guest_hpa_base,
            "INV-EMU-005: clamped hstart lies within guest host RAM base",
        );
        const hpa_off = b.hstart - tlb.guest_hpa_base;
        ziguard.assert(
            hpa_off + span <= tlb.guest_ram_size,
            "INV-EMU-005: clamped host span stays inside guest_ram_size",
        );
    }

    ziguard.cover(in_ram and fb != null);
    ziguard.cover(!in_ram and is_mmio and fb != null);
    ziguard.cover(!in_ram and !is_mmio and fb == null);
    ziguard.cover(clamped != null and clamped.?.vend == 0xffff_ffff);
    ziguard.cover(clamped == null);
}

pub export fn proof_softtlb_direct_mapping_region() void {
    var tlb = SmallTlb{};
    tlb.guest_gpa_base = ziguard.any(usize);
    tlb.guest_hpa_base = ziguard.any(usize);
    tlb.guest_ram_size = ziguard.any(usize);
    tlb.satp = ziguard.any(u32);
    tlb.mstatus = ziguard.any(u32);
    const priv_sel = ziguard.anyRange(u8, 0, 2);
    tlb.privilege_mode = switch (priv_sel) {
        0 => riscv.PRIV_USER,
        1 => riscv.PRIV_SUPERVISOR,
        else => riscv.PRIV_MACHINE,
    };

    const vaddr = ziguard.any(u32);
    const slot = (vaddr >> stlb.SV32_VPN1_SHIFT) & (SmallTlb.MAX_REGIONS - 1);
    tlb.contiguous_regions[slot] = .{
        .vaddr_start = ziguard.any(u32),
        .vaddr_end = ziguard.any(u32),
        .hpa_start = ziguard.any(usize),
        .flags = ziguard.any(u8),
        .valid = ziguard.any(bool),
    };

    const reg = walk.getDirectMappingRegion(&tlb, vaddr);
    if (tlb.isMprvActive()) {
        ziguard.assert(
            reg == null,
            "INV-EMU-005: getDirectMappingRegion fails closed under MPRV",
        );
    }
    if (reg) |r| {
        ziguard.assert(
            vaddr >= r.vaddr_start and vaddr < r.vaddr_end,
            "INV-EMU-005: returned direct region strictly contains vaddr",
        );
        ziguard.assert(
            tlb.guest_hpa_base > 0 and r.hpa_start >= tlb.guest_hpa_base,
            "INV-EMU-005: direct region hpa_start >= guest_hpa_base",
        );
        const span: usize = r.vaddr_end - r.vaddr_start;
        const hpa_off = r.hpa_start - tlb.guest_hpa_base;
        ziguard.assert(
            hpa_off + span <= tlb.guest_ram_size,
            "INV-EMU-005: direct region host span fits within guest RAM",
        );
        const vstart_sext = @as(i64, @as(i32, @bitCast(r.vaddr_start)));
        const recon: u64 = @bitCast(vstart_sext +% r.delta);
        ziguard.assert(
            recon == @as(u64, r.hpa_start),
            "INV-EMU-005: direct region delta reconstructs exact hpa_start",
        );
    }

    const satp_mode = (tlb.satp >> stlb.SV32_SATP_MODE_SHIFT) & 1;
    ziguard.cover(tlb.isMprvActive() and reg == null);
    ziguard.cover(!tlb.isMprvActive() and satp_mode == 0 and reg != null);
    ziguard.cover(!tlb.isMprvActive() and satp_mode == 1 and
        tlb.privilege_mode != riscv.PRIV_MACHINE and reg != null);
    ziguard.cover(!tlb.isMprvActive() and satp_mode == 1 and reg == null);
}

pub export fn proof_softtlb_sv32_pte_resolution() void {
    const vaddr = ziguard.any(u32);
    const pte1 = ziguard.any(u32);
    const pte0 = ziguard.any(u32);

    const next_gpa = walk.decodeSv32NextTableGpa(vaddr, pte1);
    const leaf = walk.resolveSv32Leaf(vaddr, pte1, pte0);

    // Invalid PTE1 (V==0 or reserved R=0,W=1) is always rejected.
    if (!PTE.isValid(pte1)) {
        ziguard.assert(
            next_gpa == null and leaf == null,
            "INV-EMU-005: invalid Sv32 L1 PTE always fails translation",
        );
    }

    // Non-leaf PTE1 with reserved U/A/D bits set is always rejected.
    if (PTE.isValid(pte1) and PTE.isPointer(pte1) and
        (pte1 & PTE.NON_LEAF_RESERVED_MASK) != 0)
    {
        ziguard.assert(
            next_gpa == null and leaf == null,
            "INV-EMU-005: non-leaf PTE with reserved U/A/D bits rejected",
        );
    }

    // Misaligned 4 MiB superpage (PPN[0] != 0) is always rejected.
    if (PTE.isValid(pte1) and !PTE.isPointer(pte1) and
        (pte1 & stlb.SV32_PTE_PPN0_MASK) != 0)
    {
        ziguard.assert(
            leaf == null,
            "INV-EMU-005: Sv32 superpage with non-zero PPN[0] rejected",
        );
    }

    if (next_gpa) |ng| {
        ziguard.assert(
            (ng & 3) == 0 and ng < (@as(u64, 1) << 34),
            "INV-EMU-005: Sv32 L0 PTE GPA is 4B-aligned within 34-bit PA",
        );
    }

    if (leaf) |res| {
        ziguard.assert(
            res.gpa < (@as(u64, 1) << 34),
            "INV-EMU-005: resolved Sv32 leaf GPA fits in 34-bit PA space",
        );
        ziguard.assert(
            (res.flags & PTE.V) != 0 and (res.flags & PTE.RWX) != 0,
            "INV-EMU-005: resolved leaf always has V=1 and non-zero RWX",
        );
        ziguard.assert(
            !((res.flags & PTE.R) == 0 and (res.flags & PTE.W) != 0),
            "INV-EMU-005: resolved leaf never has reserved W-only perms",
        );
        if (res.superpage_ppn1) |sp| {
            ziguard.assert(
                (sp & stlb.SV32_SUPERPAGE_MASK) == 0 and
                    (res.gpa & stlb.SV32_SUPERPAGE_MASK) ==
                        (vaddr & stlb.SV32_SUPERPAGE_MASK),
                "INV-EMU-005: superpage GPA preserves 22-bit superpage offset",
            );
        } else {
            ziguard.assert(
                (res.gpa & stlb.PAGE_OFFSET_MASK) ==
                    (vaddr & stlb.PAGE_OFFSET_MASK),
                "INV-EMU-005: 4 KiB leaf GPA preserves 12-bit page offset",
            );
        }
    }

    // Privilege/SUM/MXR permission projection consistency.
    var tlb = SmallTlb{};
    const priv_sel = ziguard.anyRange(u8, 0, 2);
    tlb.privilege_mode = switch (priv_sel) {
        0 => riscv.PRIV_USER,
        1 => riscv.PRIV_SUPERVISOR,
        else => riscv.PRIV_MACHINE,
    };
    tlb.mstatus = ziguard.any(u32);
    const raw_flags = ziguard.any(u8) & @as(u8, @truncate(PTE.FLAGS_MASK));
    const eff = tlb.effectiveEntryFlags(raw_flags);

    const can_r = tlb.checkPrivilegeFlags(raw_flags, false, false);
    const can_w = tlb.checkPrivilegeFlags(raw_flags, true, false);
    const can_x = tlb.checkPrivilegeFlags(raw_flags, false, true);
    ziguard.assert(
        ((eff & PTE.R) != 0) == can_r,
        "INV-EMU-005: effectiveEntryFlags R matches checkPrivilegeFlags",
    );
    ziguard.assert(
        ((eff & PTE.W) != 0) == can_w,
        "INV-EMU-005: effectiveEntryFlags W matches checkPrivilegeFlags",
    );
    ziguard.assert(
        ((eff & PTE.X) != 0) == can_x,
        "INV-EMU-005: effectiveEntryFlags X matches checkPrivilegeFlags",
    );
    if (tlb.privilege_mode == riscv.PRIV_SUPERVISOR and
        (raw_flags & PTE.U) != 0)
    {
        ziguard.assert(
            (eff & PTE.X) == 0,
            "INV-EMU-005: S-mode can never execute U-mode pages",
        );
        if ((tlb.mstatus & riscv.MSTATUS.SUM) == 0) {
            ziguard.assert(
                (eff & (PTE.R | PTE.W)) == 0,
                "INV-EMU-005: S-mode with SUM=0 cannot read/write U pages",
            );
        }
    }

    ziguard.cover(leaf != null and leaf.?.superpage_ppn1 != null);
    ziguard.cover(leaf != null and leaf.?.superpage_ppn1 == null);
    ziguard.cover(PTE.isValid(pte1) and !PTE.isPointer(pte1) and leaf == null);
    ziguard.cover(PTE.isValid(pte1) and PTE.isPointer(pte1) and
        next_gpa == null);
}
