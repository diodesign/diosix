// Formal verification proofs for RISC-V SV39x4 Stage-2 MMU helpers & mapPage.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const physmem = hv.physmem;
const window = hv.physmem_window;
const riscv = hv.riscv;
const sv39x4 = hv.sv39x4;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_OFFSET_MASK: usize = (@as(usize, 1) << sv39x4.PAGE_SHIFT) - 1;
const MAX_HPA_56BIT: usize = @as(usize, 1) << 56;
const HGATP_PPN_MASK: u64 = (@as(u64, 1) << sv39x4.HGATP_VMID_SHIFT) - 1;
const HGATP_VMID_MASK: u64 = @as(u64, 0xffff) << sv39x4.HGATP_VMID_SHIFT;
const HGATP_MODE_MASK: u64 = @as(u64, 0xf) << sv39x4.HGATP_MODE_SHIFT;

const PROOF_HV_BASE: usize = 0x8000_0000;
const PROOF_HV_SIZE: usize = 0x20_0000;
const PROOF_META_BASE: usize = 0x8020_0000;
const PROOF_META_SIZE: usize = 0x2_0000;
const PROOF_CARVEOUT_SIZE: usize = 0x22_0000;
const PROOF_RAM_BASE: usize = 0x8022_0000;
const PROOF_BANK0_SIZE: usize = 0x07de_0000;
const PROOF_HOLE_BASE: usize = 0x8800_0000;
const PROOF_HOLE_END: usize = 0x8900_0000;
const PROOF_BANK1_SIZE: usize = 0x0700_0000;
const PROOF_RAM_SIZE: usize = 0x0fde_0000;
const PROOF_UART_BASE: usize = 0x1000_0000;
const PROOF_CLINT_BASE: usize = 0x0200_0000;
const PROOF_FINISHER_BASE: usize = 0x0010_0000;
const PROOF_IOMMU_BASE: usize = 0x0301_0000;
const PROOF_PLIC_BASE: usize = 0x0c00_0000;

fn setupProofPlatform(deny_base: ?usize) void {
    physmem.phys_mem_state = .{
        .has_h_extension = true,
        .region_count = 2,
        .ram_base = PROOF_RAM_BASE,
        .ram_size = PROOF_RAM_SIZE,
        .hv_region = .{ .base = PROOF_HV_BASE, .size = PROOF_HV_SIZE },
        .meta_region = .{ .base = PROOF_META_BASE, .size = PROOF_META_SIZE },
        .mmode_carveout = .{
            .base = PROOF_HV_BASE,
            .size = PROOF_CARVEOUT_SIZE,
        },
    };
    physmem.phys_mem_state.regions[0] = .{
        .base = PROOF_RAM_BASE,
        .size = PROOF_BANK0_SIZE,
    };
    physmem.phys_mem_state.regions[1] = .{
        .base = PROOF_HOLE_END,
        .size = PROOF_BANK1_SIZE,
    };

    riscv.uart_base = PROOF_UART_BASE;
    riscv.uart_size = 0x1000;
    riscv.clint_base = PROOF_CLINT_BASE;
    riscv.clint_size = 0x1_0000;
    riscv.test_device_base = PROOF_FINISHER_BASE;
    riscv.test_device_size = 0x1000;
    riscv.iommu_base = PROOF_IOMMU_BASE;
    riscv.iommu_size = 0x1000;
    riscv.plic_base = PROOF_PLIC_BASE;
    riscv.plic_size = 0x0400_0000;
    sv39x4.fault.resetHostPlicContextMap();
    if (deny_base) |db| {
        sv39x4.fault.setHostMmioDenylist(&.{.{ .base = db, .size = 0x1000 }});
    } else {
        sv39x4.fault.resetHostMmioDenylist();
    }
}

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

pub export fn proof_sparse_frame_coherence() void {
    const idx_a = ziguard.anyRange(u16, 0, window.ROOT_ENTRIES - 1);
    const idx_b = ziguard.anyRange(u16, 0, window.ROOT_ENTRIES - 1);
    const v1 = ziguard.any(u64);
    const v2 = ziguard.any(u64);
    const v3 = ziguard.any(u64);

    var frame: window.proof.SparseFrame = .{};
    ziguard.assert(
        frame.read(idx_a) == 0 and frame.read(idx_b) == 0,
        "INV-MMU-002: fresh SparseFrame reads 0 without allocating slots",
    );

    frame.write(idx_a, v1);
    ziguard.assert(
        frame.read(idx_a) == v1,
        "INV-MMU-002: SparseFrame read reflects prior write at same index",
    );
    if (idx_a != idx_b) {
        ziguard.assert(
            frame.read(idx_b) == 0,
            "INV-MMU-002: SparseFrame write does not alias distinct index",
        );
    }

    frame.write(idx_b, v2);
    ziguard.assert(
        frame.read(idx_b) == v2,
        "INV-MMU-002: SparseFrame second write updates target index",
    );
    if (idx_a != idx_b) {
        ziguard.assert(
            frame.read(idx_a) == v1,
            "INV-MMU-002: SparseFrame second write preserves first index",
        );
    }

    frame.ptrMut(idx_a).* = v3;
    ziguard.assert(
        frame.read(idx_a) == v3,
        "INV-MMU-002: SparseFrame ptrMut write updates target index",
    );
    if (idx_a != idx_b) {
        ziguard.assert(
            frame.read(idx_b) == v2,
            "INV-MMU-002: SparseFrame ptrMut write preserves distinct index",
        );
    } else {
        ziguard.assert(
            frame.read(idx_b) == v3,
            "INV-MMU-002: SparseFrame ptrMut write aliases identical index",
        );
    }

    ziguard.cover(idx_a == idx_b and v1 != v3);
    ziguard.cover(idx_a != idx_b and v1 != 0 and v2 != 0);
}

pub export fn proof_map_page_shields() void {
    hal.proof.initHavoc();
    window.proof.reset();

    const deny_page = ziguard.anyRange(usize, 0, 255);
    const deny_base: usize = 0x0100_0000 + (deny_page << sv39x4.PAGE_SHIFT);
    setupProofPlatform(deny_base);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const gpa = ziguard.any(usize);
    const hpa = ziguard.any(usize);
    const flags = ziguard.any(u64);
    const is_trusted = ziguard.any(bool);

    const res = pt.mapPage(gpa, hpa, flags, is_trusted);
    if (res) |_| {
        ziguard.assert(
            gpa < sv39x4.MAX_GPA and hpa < sv39x4.MAX_HPA,
            "INV-MMU-002: mapPage accepts only in-range GPA and 56-bit HPA",
        );
        ziguard.assert(
            (gpa & PAGE_OFFSET_MASK) == 0 and (hpa & PAGE_OFFSET_MASK) == 0,
            "INV-MMU-002: mapPage accepts only 4 KiB aligned GPA and HPA",
        );
        ziguard.assert(
            sv39x4.isValidLeafFlags(flags),
            "INV-MMU-002: mapPage enforces valid non-reserved leaf flags",
        );
        ziguard.assert(
            !physmem.isHypervisorMemory(hpa, window.PAGE_SIZE),
            "INV-MMU-002: mapPage never maps hypervisor carveout memory",
        );
        ziguard.assert(
            !sv39x4.isHostCriticalMmio(hpa, window.PAGE_SIZE) and
                hpa != deny_base,
            "INV-MMU-002: mapPage blocks all 6 host-critical MMIO categories",
        );
        if (!is_trusted) {
            ziguard.assert(
                hpa >= PROOF_RAM_BASE and
                    physmem.isRam(hpa, window.PAGE_SIZE),
                "INV-MMU-002: untrusted mapPage restricts HPA strictly to RAM",
            );
        }
        if (physmem.isRam(hpa, window.PAGE_SIZE)) {
            ziguard.assert(
                !window.proof.isAllocatedTableFrame(hpa),
                "INV-MMU-002: mapped RAM leaf is disjoint from table frames",
            );
        }
        const pte = pt.walkRead(gpa) catch unreachable;
        ziguard.assert(
            (pte & sv39x4.PTEFlags.valid) != 0 and
                (pte >> 54) == 0 and
                sv39x4.pteToHpa(pte) == hpa,
            "INV-MMU-002: installed PTE encodes exact HPA with clean top bits",
        );
        ziguard.assert(
            (pte & sv39x4.PTEFlags.rwx) != 0 and
                !((pte & sv39x4.PTEFlags.write) != 0 and
                    (pte & sv39x4.PTEFlags.read) == 0),
            "INV-MMU-002: installed PTE has valid non-reserved RWX bits",
        );
    } else |err| {
        if (gpa >= sv39x4.MAX_GPA or hpa >= sv39x4.MAX_HPA) {
            ziguard.assert(
                err == sv39x4.SV39x4Error.InvalidAddress,
                "INV-MMU-002: out-of-range GPA or HPA returns InvalidAddress",
            );
        } else if ((gpa & PAGE_OFFSET_MASK) != 0 or
            (hpa & PAGE_OFFSET_MASK) != 0)
        {
            ziguard.assert(
                err == sv39x4.SV39x4Error.InvalidAlignment,
                "INV-MMU-002: unaligned GPA or HPA returns InvalidAlignment",
            );
        } else if (!sv39x4.isValidLeafFlags(flags)) {
            ziguard.assert(
                err == sv39x4.SV39x4Error.InvalidFlags,
                "INV-MMU-002: invalid or reserved flags return InvalidFlags",
            );
        } else {
            ziguard.assert(
                err == error.AccessDenied,
                "INV-MMU-002: blocked HV or MMIO HPA returns AccessDenied",
            );
        }
    }
    hal.proof.assertQuiescent();

    const mapped_ok = if (res) |_| true else |_| false;
    ziguard.cover(mapped_ok and !is_trusted);
    ziguard.cover(mapped_ok and is_trusted and hpa < PROOF_RAM_BASE);
    ziguard.cover(!mapped_ok and !is_trusted and
        hpa >= PROOF_HOLE_BASE and hpa < PROOF_HOLE_END);
    ziguard.cover(!mapped_ok and is_trusted and hpa == PROOF_HV_BASE);
    ziguard.cover(!mapped_ok and is_trusted and hpa == deny_base);
    ziguard.cover(!mapped_ok and !sv39x4.isValidLeafFlags(flags));
    ziguard.cover(!mapped_ok and hpa >= sv39x4.MAX_HPA);
}

pub export fn proof_map_page_no_overwrite() void {
    hal.proof.initHavoc();
    window.proof.reset();
    setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const gpa = @as(usize, ziguard.any(u29)) << sv39x4.PAGE_SHIFT;
    const hpa1 = ziguard.any(usize) & ~PAGE_OFFSET_MASK;
    const hpa2 = ziguard.any(usize) & ~PAGE_OFFSET_MASK;
    const f1 = ziguard.any(u64);
    const f2 = ziguard.any(u64);
    ziguard.assume(hpa1 >= PROOF_RAM_BASE and hpa1 < PROOF_HOLE_BASE);
    ziguard.assume(hpa2 >= PROOF_RAM_BASE and hpa2 < PROOF_HOLE_BASE);
    ziguard.assume(sv39x4.isValidLeafFlags(f1));
    ziguard.assume(sv39x4.isValidLeafFlags(f2));

    pt.mapPage(gpa, hpa1, f1, false) catch unreachable;
    const pte1 = pt.walkRead(gpa) catch unreachable;
    const refs_after_1 = window.proof.arena.leaf_ref_bumps;

    const remap = pt.mapPage(gpa, hpa2, f2, false);
    const same_perm = (f1 & sv39x4.PTE_PERM_COMPARE_MASK) ==
        (f2 & sv39x4.PTE_PERM_COMPARE_MASK);
    if (hpa1 == hpa2 and same_perm) {
        ziguard.assert(
            if (remap) |_| true else |_| false,
            "INV-MMU-002: identical HPA and permissions remap is idempotent",
        );
    } else {
        const is_overlap = if (remap) |_|
            false
        else |e|
            e == sv39x4.SV39x4Error.MappingOverlap;
        ziguard.assert(
            is_overlap,
            "INV-MMU-002: HPA or permission mismatch returns MappingOverlap",
        );
    }
    const pte_after = pt.walkRead(gpa) catch unreachable;
    ziguard.assert(
        pte_after == pte1 and
            window.proof.arena.leaf_ref_bumps == refs_after_1,
        "INV-MMU-002: remap never mutates existing leaf or double-bumps refs",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(hpa1 != hpa2);
    ziguard.cover(hpa1 == hpa2 and !same_perm);
    ziguard.cover(hpa1 == hpa2 and same_perm);
}

pub export fn proof_map_page_oom() void {
    hal.proof.initHavoc();
    window.proof.reset();
    setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const gpa = @as(usize, ziguard.any(u29)) << sv39x4.PAGE_SHIFT;
    const hpa = ziguard.any(usize) & ~PAGE_OFFSET_MASK;
    ziguard.assume(hpa >= PROOF_RAM_BASE and hpa < PROOF_HOLE_BASE);

    const fail_k = ziguard.anyRange(u8, 0, 2);
    window.proof.setFailAfter(fail_k);
    const oom_res = pt.mapPage(gpa, hpa, sv39x4.PTEFlags.leaf_rw_user, false);
    window.proof.setFailAfter(null);

    if (fail_k < 2) {
        ziguard.assert(
            if (oom_res) |_| false else |e| e == error.OutOfMemory,
            "INV-MMU-002: table allocation failure returns OutOfMemory",
        );
        const leaf = pt.walkRead(gpa) catch 0;
        ziguard.assert(
            (leaf & sv39x4.PTEFlags.valid) == 0,
            "INV-MMU-002: failed OOM mapPage installs no valid leaf PTE",
        );
        ziguard.assert(
            window.proof.arena.leaf_ref_bumps == 0,
            "INV-MMU-002: failed OOM mapPage never bumps leaf refcount",
        );
    } else {
        ziguard.assert(
            if (oom_res) |_| true else |_| false,
            "INV-MMU-002: mapPage succeeds when both table allocs succeed",
        );
        const leaf = pt.walkRead(gpa) catch unreachable;
        ziguard.assert(
            sv39x4.pteToHpa(leaf) == hpa and
                window.proof.arena.leaf_ref_bumps == 1,
            "INV-MMU-002: successful mapPage installs leaf and bumps ref once",
        );
    }
    hal.proof.assertQuiescent();

    ziguard.cover(fail_k == 0);
    ziguard.cover(fail_k == 1);
    ziguard.cover(fail_k == 2);
}

pub export fn proof_map_page_megapage_overlap() void {
    hal.proof.initHavoc();
    window.proof.reset();
    setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const base_gpa: usize = 0x8040_0000;
    const base_hpa: usize = 0x8040_0000;
    const l1_hpa = window.proof.allocTablePage() catch unreachable;
    const idx2 = sv39x4.getIdx(base_gpa, 2);
    const idx1 = sv39x4.getIdx(base_gpa, 1);
    window.proof.seedRootPte(
        pt.root_phys,
        idx2,
        sv39x4.hpaToPte(l1_hpa) | sv39x4.PTEFlags.valid,
    );
    const l1_flags = sv39x4.PTEFlags.leaf_rw_user;
    const seeded_l1 = sv39x4.hpaToPte(base_hpa) | l1_flags;
    window.proof.seedTablePte(l1_hpa, idx1, seeded_l1);

    const sub_page = ziguard.anyRange(usize, 0, sv39x4.MEGAPAGE_PAGES - 1);
    const gpa = base_gpa + (sub_page << sv39x4.PAGE_SHIFT);
    const hpa = ziguard.any(usize) & ~PAGE_OFFSET_MASK;
    const req_flags = ziguard.any(u64);
    ziguard.assume(hpa >= PROOF_RAM_BASE and hpa < PROOF_HOLE_BASE);
    ziguard.assume(sv39x4.isValidLeafFlags(req_flags));

    const res = pt.mapPage(gpa, hpa, req_flags, false);
    const cov_hpa = base_hpa + (sub_page << sv39x4.PAGE_SHIFT);
    const same_perm = (seeded_l1 & sv39x4.PTE_PERM_COMPARE_MASK) ==
        (req_flags & sv39x4.PTE_PERM_COMPARE_MASK);
    if (hpa == cov_hpa and same_perm) {
        ziguard.assert(
            if (res) |_| true else |_| false,
            "INV-MMU-003: exact HPA and permission match on L1 is idempotent",
        );
    } else {
        ziguard.assert(
            if (res) |_| false else |e| e == sv39x4.SV39x4Error.MappingOverlap,
            "INV-MMU-003: L1 megapage mismatch returns MappingOverlap",
        );
    }
    ziguard.assert(
        window.PhysMem.default.readTablePte(l1_hpa, idx1) == seeded_l1,
        "INV-MMU-003: mapPage never mutates covering L1 megapage leaf",
    );

    // Corrupted Level-2 1 GiB leaf must be rejected without mutation.
    const l2_bad_gpa: usize = 3 << sv39x4.VPN2_SHIFT;
    const l2_bad_pte = sv39x4.hpaToPte(base_hpa) | sv39x4.PTEFlags.leaf_rw_user;
    window.proof.seedRootPte(pt.root_phys, 3, l2_bad_pte);
    const l2_res = pt.mapPage(l2_bad_gpa, base_hpa, l1_flags, false);
    ziguard.assert(
        if (l2_res) |_| false else |e| e == sv39x4.SV39x4Error.MappingOverlap,
        "INV-MMU-003: corrupted L2 leaf returns MappingOverlap",
    );
    ziguard.assert(
        window.PhysMem.default.readRootPte(pt.root_phys, 3) == l2_bad_pte,
        "INV-MMU-003: corrupted L2 leaf remains unmutated on error",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(hpa == cov_hpa and same_perm);
    ziguard.cover(hpa != cov_hpa);
    ziguard.cover(hpa == cov_hpa and !same_perm);
}
