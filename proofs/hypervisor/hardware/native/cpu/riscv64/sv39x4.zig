// Formal verification proofs for RISC-V SV39x4 Stage-2 MMU helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const sv39x4 = @import("hv").sv39x4;

pub const panic = ziguard.panic;

const PAGE_OFFSET_MASK: usize = (@as(usize, 1) << sv39x4.PAGE_SHIFT) - 1;
const MAX_HPA_56BIT: usize = @as(usize, 1) << 56;
const HGATP_PPN_MASK: u64 = (@as(u64, 1) << sv39x4.HGATP_VMID_SHIFT) - 1;
const HGATP_VMID_MASK: u64 = @as(u64, 0xffff) << sv39x4.HGATP_VMID_SHIFT;
const HGATP_MODE_MASK: u64 = @as(u64, 0xf) << sv39x4.HGATP_MODE_SHIFT;

pub export fn proof_pte_hpa_roundtrip() void {
    const hpa = ziguard.any(usize);
    const flags = ziguard.any(u64) & sv39x4.PTE_FLAGS_MASK;
    ziguard.assume(hpa < MAX_HPA_56BIT);
    ziguard.assume((hpa & PAGE_OFFSET_MASK) == 0);

    const pte = sv39x4.hpaToPte(hpa);
    ziguard.assert(
        (pte & sv39x4.PTE_FLAGS_MASK) == 0,
        "INV-MMU-001: hpaToPte leaves low flag bits clear",
    );
    ziguard.assert(
        sv39x4.pteToHpa(pte) == hpa,
        "INV-MMU-001: pteToHpa(hpaToPte(h)) == h",
    );
    ziguard.assert(
        sv39x4.pteToHpa(pte | flags) == hpa,
        "INV-MMU-001: PTE flag bits do not corrupt HPA round-trip",
    );

    ziguard.cover(hpa == 0 and flags == 0);
    ziguard.cover(hpa != 0 and flags != 0);
}

pub export fn proof_get_idx_bounds_and_decomposition() void {
    const gpa = ziguard.any(usize);
    const idx2 = sv39x4.getIdx(gpa, 2);
    const idx1 = sv39x4.getIdx(gpa, 1);
    const idx0 = sv39x4.getIdx(gpa, 0);

    ziguard.assert(
        idx2 < sv39x4.ROOT_ENTRIES,
        "INV-MMU-001: root index < ROOT_ENTRIES",
    );
    ziguard.assert(
        idx1 < sv39x4.LEVEL_ENTRIES,
        "INV-MMU-001: level 1 index < LEVEL_ENTRIES",
    );
    ziguard.assert(
        idx0 < sv39x4.LEVEL_ENTRIES,
        "INV-MMU-001: level 0 index < LEVEL_ENTRIES",
    );

    if (gpa < sv39x4.MAX_GPA) {
        const reconstructed = (idx2 << sv39x4.VPN2_SHIFT) |
            (idx1 << sv39x4.VPN1_SHIFT) |
            (idx0 << sv39x4.VPN0_SHIFT);
        ziguard.assert(
            reconstructed == (gpa & ~PAGE_OFFSET_MASK),
            "INV-MMU-001: indices reconstruct page-aligned GPA",
        );
    }

    ziguard.cover(gpa < sv39x4.MAX_GPA and idx2 == sv39x4.ROOT_ENTRIES - 1);
    ziguard.cover(gpa < sv39x4.MAX_GPA and idx1 == sv39x4.LEVEL_ENTRIES - 1);
    ziguard.cover(gpa >= sv39x4.MAX_GPA);
}

pub export fn proof_hgatp_bitfields_disjoint() void {
    const root_phys = ziguard.any(usize);
    const vmid = ziguard.any(u16);
    ziguard.assume(root_phys < MAX_HPA_56BIT);
    ziguard.assume((root_phys & PAGE_OFFSET_MASK) == 0);

    const pt = sv39x4.PageTable{ .root_phys = root_phys };
    const val = pt.hgatp(vmid);

    ziguard.assert(
        (HGATP_MODE_MASK & HGATP_VMID_MASK) == 0 and
            (HGATP_MODE_MASK & HGATP_PPN_MASK) == 0 and
            (HGATP_VMID_MASK & HGATP_PPN_MASK) == 0,
        "INV-MMU-001: hgatp field masks are pairwise disjoint",
    );
    ziguard.assert(
        (val >> sv39x4.HGATP_MODE_SHIFT) == sv39x4.HGATP_MODE_SV39X4,
        "INV-MMU-001: hgatp mode encodes SV39x4",
    );
    const dec_vmid: u16 = @truncate(val >> sv39x4.HGATP_VMID_SHIFT);
    ziguard.assert(
        dec_vmid == vmid,
        "INV-MMU-001: hgatp VMID field preserved without overlap",
    );
    const dec_ppn = val & HGATP_PPN_MASK;
    const dec_root: usize = @intCast(dec_ppn << sv39x4.PAGE_SHIFT);
    ziguard.assert(
        dec_root == root_phys,
        "INV-MMU-001: hgatp PPN field preserved without overlap",
    );

    ziguard.cover(vmid == 0 and root_phys == 0);
    ziguard.cover(vmid == 0xffff and root_phys != 0);
}
