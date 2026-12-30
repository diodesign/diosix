// Formal proofs for Sv39x4 mapMegapage, unmapPage, split guard, & unmapRange.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const common = @import("models").sv39x4.Platform(hv);
const hal = hv.hal;
const physmem = hv.physmem;
const window = hv.physmem_window;
const sv39x4 = hv.sv39x4;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SHIFT = sv39x4.PAGE_SHIFT;
const PAGE_SIZE = window.PAGE_SIZE;
const MEGA_SIZE = sv39x4.MEGAPAGE_SIZE;
const MEGA_MASK = sv39x4.MEGAPAGE_OFFSET_MASK;
const MEGA_SHIFT: u6 = sv39x4.VPN1_SHIFT;

pub export fn proof_map_megapage_shields() void {
    hal.proof.initHavoc();
    window.proof.reset();

    const deny_pg = ziguard.anyRange(usize, 0, 255);
    const deny_base: usize = 0x0100_0000 + (deny_pg << PAGE_SHIFT);
    common.setupProofPlatform(deny_base);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const gpa = ziguard.any(usize);
    const hpa = ziguard.any(usize);
    const flags = ziguard.any(u64);
    const is_trusted = ziguard.any(bool);

    const res = pt.mapMegapage(gpa, hpa, flags, is_trusted);
    const mapped_ok = if (res) |_| true else |_| false;
    const gpa_end = std.math.add(usize, gpa, MEGA_SIZE) catch
        (sv39x4.MAX_GPA + 1);
    const hpa_end = std.math.add(usize, hpa, MEGA_SIZE) catch
        (sv39x4.MAX_HPA + 1);

    if (res) |_| {
        ziguard.assert(
            gpa < sv39x4.MAX_GPA and gpa_end <= sv39x4.MAX_GPA and
                hpa < sv39x4.MAX_HPA and hpa_end <= sv39x4.MAX_HPA,
            "INV-MMU-003: mapMegapage accepts only in-range 2 MiB spans",
        );
        ziguard.assert(
            (gpa & MEGA_MASK) == 0 and (hpa & MEGA_MASK) == 0,
            "INV-MMU-003: mapMegapage enforces 2 MiB GPA and HPA alignment",
        );
        ziguard.assert(
            sv39x4.isValidLeafFlags(flags),
            "INV-MMU-003: mapMegapage enforces valid non-reserved leaf flags",
        );
        ziguard.assert(
            !physmem.isHypervisorMemory(hpa, MEGA_SIZE),
            "INV-MMU-003: mapMegapage never overlaps hypervisor carveout",
        );
        ziguard.assert(
            !sv39x4.isHostCriticalMmio(hpa, MEGA_SIZE),
            "INV-MMU-003: mapMegapage blocks all 6 host-critical MMIO spans",
        );
        if (!is_trusted) {
            ziguard.assert(
                hpa >= common.PROOF_RAM_BASE and
                    physmem.isRam(hpa, MEGA_SIZE),
                "INV-MMU-003: untrusted mapMegapage stays strictly inside RAM",
            );
            ziguard.assert(
                !(hpa < common.PROOF_HOLE_END and
                    hpa_end > common.PROOF_HOLE_BASE),
                "INV-MMU-003: untrusted mapMegapage blocks inter-bank hole",
            );
        }
        const lw = pt.walkLeaf(gpa) catch unreachable;
        ziguard.assert(
            lw.page_mask == MEGA_MASK and
                (lw.pte & sv39x4.PTEFlags.valid) != 0 and
                sv39x4.pteToHpa(lw.pte) == hpa,
            "INV-MMU-003: mapMegapage installs exact L1 2 MiB leaf PTE",
        );
    } else |err| {
        if (gpa >= sv39x4.MAX_GPA or gpa_end > sv39x4.MAX_GPA or
            hpa >= sv39x4.MAX_HPA or hpa_end > sv39x4.MAX_HPA)
        {
            ziguard.assert(
                err == sv39x4.SV39x4Error.InvalidAddress,
                "INV-MMU-003: out-of-range megapage returns InvalidAddress",
            );
        } else if ((gpa & MEGA_MASK) != 0 or (hpa & MEGA_MASK) != 0) {
            ziguard.assert(
                err == sv39x4.SV39x4Error.InvalidAlignment,
                "INV-MMU-003: unaligned megapage returns InvalidAlignment",
            );
        } else if (!sv39x4.isValidLeafFlags(flags)) {
            ziguard.assert(
                err == sv39x4.SV39x4Error.InvalidFlags,
                "INV-MMU-003: invalid megapage flags return InvalidFlags",
            );
        } else {
            ziguard.assert(
                err == error.AccessDenied,
                "INV-MMU-003: shielded megapage span returns AccessDenied",
            );
        }
    }
    hal.proof.assertQuiescent();

    const hits_hole = hpa < common.PROOF_HOLE_END and
        hpa_end > common.PROOF_HOLE_BASE;
    ziguard.cover(mapped_ok and !is_trusted and hpa >= common.PROOF_HOLE_END);
    ziguard.cover(mapped_ok and is_trusted and hpa < common.PROOF_RAM_BASE);
    ziguard.cover(!mapped_ok and !is_trusted and hits_hole and
        (hpa & MEGA_MASK) == 0);
    ziguard.cover(!mapped_ok and is_trusted and hpa == common.PROOF_HV_BASE);
    ziguard.cover(!mapped_ok and is_trusted and
        hpa <= deny_base and hpa_end > deny_base);
    ziguard.cover(!mapped_ok and (gpa & MEGA_MASK) != 0);
}

pub export fn proof_map_megapage_no_overwrite() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const gpa = @as(usize, ziguard.any(u20)) << MEGA_SHIFT;
    const hpa1: usize = 0x8040_0000 +
        (@as(usize, ziguard.anyRange(u8, 0, 30)) << MEGA_SHIFT);
    const hpa2: usize = 0x8040_0000 +
        (@as(usize, ziguard.anyRange(u8, 0, 30)) << MEGA_SHIFT);
    const f1 = ziguard.any(u64);
    const f2 = ziguard.any(u64);
    const seed_l0 = ziguard.any(bool);
    // ASSUME(precondition): Seeded megapage leaf uses valid non-reserved flags.
    ziguard.assume(sv39x4.isValidLeafFlags(f1));
    // ASSUME(precondition): Remap request uses valid leaf flags to reach check.
    ziguard.assume(sv39x4.isValidLeafFlags(f2));

    const l1_hpa = window.proof.allocTablePage() catch unreachable;
    const idx2 = sv39x4.getIdx(gpa, 2);
    const idx1 = sv39x4.getIdx(gpa, 1);
    window.proof.seedRootPte(
        pt.root_phys,
        idx2,
        sv39x4.hpaToPte(l1_hpa) | sv39x4.PTEFlags.valid,
    );
    const seeded = if (seed_l0) blk: {
        const l0_hpa = window.proof.allocTablePage() catch unreachable;
        break :blk sv39x4.hpaToPte(l0_hpa) | sv39x4.PTEFlags.valid;
    } else blk: {
        const d: u64 = if ((f1 & sv39x4.PTEFlags.write) != 0)
            sv39x4.PTEFlags.dirty
        else
            0;
        break :blk sv39x4.hpaToPte(hpa1) | f1 |
            sv39x4.PTEFlags.valid | sv39x4.PTEFlags.accessed | d;
    };
    window.proof.seedTablePte(l1_hpa, idx1, seeded);

    const remap = pt.mapMegapage(gpa, hpa2, f2, false);
    const same_p = (f1 & sv39x4.PTE_PERM_COMPARE_MASK) ==
        (f2 & sv39x4.PTE_PERM_COMPARE_MASK);
    if (!seed_l0 and hpa1 == hpa2 and same_p) {
        ziguard.assert(
            if (remap) |_| true else |_| false,
            "INV-MMU-003: identical megapage remap is idempotent",
        );
    } else {
        ziguard.assert(
            if (remap) |_|
                false
            else |e|
                e == sv39x4.SV39x4Error.MappingOverlap,
            "INV-MMU-003: mismatch or L0 collision returns MappingOverlap",
        );
    }
    ziguard.assert(
        window.PhysMem.default.readTablePte(l1_hpa, idx1) == seeded and
            window.proof.arena.leaf_ref_bumps == 0,
        "INV-MMU-003: megapage remap never mutates L1 PTE or double-bumps",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(!seed_l0 and hpa1 == hpa2 and same_p);
    ziguard.cover(!seed_l0 and hpa1 != hpa2);
    ziguard.cover(!seed_l0 and hpa1 == hpa2 and !same_p);
    ziguard.cover(seed_l0);
}

pub export fn proof_map_megapage_oom() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const gpa = @as(usize, ziguard.any(u20)) << MEGA_SHIFT;
    const hpa: usize = 0x8040_0000 +
        (@as(usize, ziguard.anyRange(u8, 0, 30)) << MEGA_SHIFT);
    const fail_k = ziguard.anyRange(u8, 0, 1);

    window.proof.setFailAfter(fail_k);
    const res = pt.mapMegapage(gpa, hpa, sv39x4.PTEFlags.leaf_rw_user, false);
    window.proof.setFailAfter(null);

    if (fail_k == 0) {
        ziguard.assert(
            if (res) |_| false else |e| e == error.OutOfMemory,
            "INV-MMU-003: mapMegapage L1 OOM returns OutOfMemory",
        );
        ziguard.assert(
            pt.isMegapageSlotEmpty(gpa) and
                window.proof.arena.leaf_ref_bumps == 0,
            "INV-MMU-003: failed OOM mapMegapage leaves slot empty and 0 refs",
        );
    } else {
        ziguard.assert(
            if (res) |_| true else |_| false,
            "INV-MMU-003: mapMegapage succeeds when L1 allocation succeeds",
        );
        const lw = pt.walkLeaf(gpa) catch unreachable;
        ziguard.assert(
            sv39x4.pteToHpa(lw.pte) == hpa and
                window.proof.arena.leaf_ref_bumps == sv39x4.MEGAPAGE_PAGES,
            "INV-MMU-003: mapMegapage installs leaf and bumps 512 refs",
        );
    }
    hal.proof.assertQuiescent();

    ziguard.cover(fail_k == 0);
    ziguard.cover(fail_k == 1);
}

pub export fn proof_unmap_page_and_split_guard() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const idx_a = ziguard.anyRange(usize, 0, 3);
    const idx_b = ziguard.anyRange(usize, 0, 3);
    // ASSUME(precondition): Seed two distinct L0 slots to check preservation.
    ziguard.assume(idx_a != idx_b);
    const g1 = idx_a << PAGE_SHIFT;
    const g2 = idx_b << PAGE_SHIFT;
    const h1 = common.PROOF_RAM_BASE + (idx_a << PAGE_SHIFT);
    const h2 = common.PROOF_RAM_BASE + (idx_b << PAGE_SHIFT);

    // Seed L2->L1->L0 tables with two valid 4 KiB RAM leaves and one 2 MiB
    // L1 megapage in a disjoint L2 slot (idx2 = 1).
    const l1_0 = window.proof.allocTablePage() catch unreachable;
    const l0_0 = window.proof.allocTablePage() catch unreachable;
    window.proof.seedRootPte(
        pt.root_phys,
        0,
        sv39x4.hpaToPte(l1_0) | sv39x4.PTEFlags.valid,
    );
    window.proof.seedTablePte(
        l1_0,
        0,
        sv39x4.hpaToPte(l0_0) | sv39x4.PTEFlags.valid,
    );
    const pte1 = sv39x4.hpaToPte(h1) | sv39x4.PTEFlags.leaf_rw_user;
    const pte2 = sv39x4.hpaToPte(h2) | sv39x4.PTEFlags.leaf_ro_user;
    window.proof.seedTablePte(l0_0, idx_a, pte1);
    window.proof.seedTablePte(l0_0, idx_b, pte2);
    window.proof.arena.leaf_ref_bumps = 2;

    const mg_gpa: usize = 0x4000_0000;
    const mg_hpa: usize = 0x8040_0000;
    const l1_mg = window.proof.allocTablePage() catch unreachable;
    window.proof.seedRootPte(
        pt.root_phys,
        sv39x4.getIdx(mg_gpa, 2),
        sv39x4.hpaToPte(l1_mg) | sv39x4.PTEFlags.valid,
    );
    const mg_pte = sv39x4.hpaToPte(mg_hpa) | sv39x4.PTEFlags.leaf_rw_user;
    window.proof.seedTablePte(l1_mg, 0, mg_pte);

    const case = ziguard.anyRange(u8, 0, 3);
    const target_gpa: usize = switch (case) {
        0 => g1,
        1 => 0x10_0000, // unmapped GPA
        2 => sv39x4.MAX_GPA, // out-of-range GPA
        else => mg_gpa + PAGE_SIZE, // L1 megapage under split OOM
    };
    if (case == 3) window.proof.setFailAfter(0);
    pt.unmapPage(target_gpa);
    window.proof.setFailAfter(null);

    if (case == 0) {
        const pte1_after = pt.walkRead(g1) catch unreachable;
        ziguard.assert(
            (pte1_after & sv39x4.PTEFlags.valid) == 0 and
                window.proof.arena.leaf_ref_drops == 1,
            "INV-MMU-004: unmapPage clears leaf PTE and drops 1 ref cleanly",
        );
    } else if (case == 3) {
        ziguard.assert(
            window.PhysMem.default.readTablePte(l1_mg, 0) == mg_pte and
                window.proof.arena.leaf_ref_drops == 0,
            "INV-MMU-004: L1 megapage unmapPage fails safely on split OOM",
        );
    } else {
        ziguard.assert(
            window.proof.arena.leaf_ref_drops == 0,
            "INV-MMU-004: unmapPage on unmapped/OOB GPA drops 0 refs",
        );
    }
    ziguard.assert(
        (pt.walkRead(g2) catch unreachable) == pte2 and
            window.proof.arena.leaf_ref_drops <=
                window.proof.arena.leaf_ref_bumps,
        "INV-MMU-004: unmapPage preserves unrelated mappings without underflow",
    );

    const sub_idx = ziguard.anyRange(usize, 0, sv39x4.LEVEL_ENTRIES - 1);
    const sub_pte = sv39x4.megapage.splitMegapageEntry(mg_pte, sub_idx);
    ziguard.assert(
        sv39x4.pteToHpa(sub_pte) == mg_hpa + (sub_idx << PAGE_SHIFT) and
            (sub_pte & sv39x4.PTE_FLAGS_MASK) ==
                (mg_pte & sv39x4.PTE_FLAGS_MASK),
        "INV-MMU-004: splitMegapageEntry preserves sub-page HPA and flags",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(case == 0);
    ziguard.cover(case == 1);
    ziguard.cover(case == 2);
    ziguard.cover(case == 3);
    ziguard.cover(sub_idx == sv39x4.LEVEL_ENTRIES - 1);
}

pub export fn proof_unmap_range_and_overflow() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const g1: usize = 0x1000;
    const g2: usize = 0x4000;
    const mg_gpa: usize = 0x4000_0000;
    const mg_hpa: usize = 0x8040_0000;

    const l1_0 = window.proof.allocTablePage() catch unreachable;
    const l0_0 = window.proof.allocTablePage() catch unreachable;
    window.proof.seedRootPte(
        pt.root_phys,
        0,
        sv39x4.hpaToPte(l1_0) | sv39x4.PTEFlags.valid,
    );
    window.proof.seedTablePte(
        l1_0,
        0,
        sv39x4.hpaToPte(l0_0) | sv39x4.PTEFlags.valid,
    );
    const pte1 =
        sv39x4.hpaToPte(common.PROOF_RAM_BASE) | sv39x4.PTEFlags.leaf_rw_user;
    const pte2 = sv39x4.hpaToPte(common.PROOF_RAM_BASE + PAGE_SIZE) |
        sv39x4.PTEFlags.leaf_ro_user;
    window.proof.seedTablePte(l0_0, 1, pte1);
    window.proof.seedTablePte(l0_0, 4, pte2);

    const l1_mg = window.proof.allocTablePage() catch unreachable;
    window.proof.seedRootPte(
        pt.root_phys,
        sv39x4.getIdx(mg_gpa, 2),
        sv39x4.hpaToPte(l1_mg) | sv39x4.PTEFlags.valid,
    );
    window.proof.seedTablePte(
        l1_mg,
        0,
        sv39x4.hpaToPte(mg_hpa) | sv39x4.PTEFlags.leaf_rw_user,
    );
    window.proof.arena.leaf_ref_bumps = 2 + sv39x4.MEGAPAGE_PAGES;

    const mode = ziguard.anyRange(u8, 0, 4);
    const u_gpa: usize = switch (mode) {
        0 => mg_gpa,
        1 => g1 + 0x100,
        2 => g2,
        3 => sv39x4.MAX_GPA - PAGE_SIZE,
        else => sv39x4.MAX_GPA,
    };
    const u_size: usize = switch (mode) {
        0 => MEGA_SIZE,
        1 => PAGE_SIZE - 0x100,
        2 => 0,
        3 => std.math.maxInt(usize),
        else => PAGE_SIZE,
    };

    pt.unmapRange(u_gpa, u_size);

    ziguard.assert(
        (pt.walkRead(g2) catch unreachable) == pte2 and
            window.proof.arena.leaf_ref_drops <=
                window.proof.arena.leaf_ref_bumps,
        "INV-MMU-004: unmapRange never corrupts g2 or underflows refs",
    );
    if (mode == 0) {
        ziguard.assert(
            pt.isMegapageSlotEmpty(mg_gpa) and
                window.proof.arena.leaf_ref_drops == sv39x4.MEGAPAGE_PAGES,
            "INV-MMU-004: unmapRange clears 2 MiB megapage & drops 512 refs",
        );
    } else if (mode == 1) {
        const g1_pte = pt.walkRead(g1) catch unreachable;
        ziguard.assert(
            (g1_pte & sv39x4.PTEFlags.valid) == 0 and
                window.proof.arena.leaf_ref_drops == 1,
            "INV-MMU-004: unmapRange clears unaligned 4 KiB page & drops 1 ref",
        );
    } else {
        ziguard.assert(
            window.proof.arena.leaf_ref_drops == 0,
            "INV-MMU-004: zero/overflow/OOB unmapRange never panics or drops",
        );
    }
    hal.proof.assertQuiescent();

    ziguard.cover(mode == 0);
    ziguard.cover(mode == 1);
    ziguard.cover(mode == 2);
    ziguard.cover(mode == 3);
    ziguard.cover(mode == 4);
}
