// RISC-V Sv39x4 Stage-2 2 MiB Megapage (VPN[1] Leaf) Management Helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../../../../../core/physmem.zig");
const window = @import("../../../../../core/physmem/window.zig");
const sv = @import("../sv39x4.zig");

const PhysMem = window.PhysMem;

pub const MEGAPAGE_ORDER: u8 = 9;
pub const MEGAPAGE_PAGES: usize = 1 << MEGAPAGE_ORDER; // 512 x 4 KiB
pub const MEGAPAGE_SIZE: usize = physmem.PageSize << MEGAPAGE_ORDER; // 2 MiB
pub const MEGAPAGE_OFFSET_MASK: usize = MEGAPAGE_SIZE - 1;

pub const LeafWalk = struct {
    pte: sv.PTE,
    page_mask: usize,
};

fn getIdx(gpa: usize, level: u8) usize {
    return switch (level) {
        2 => (gpa >> sv.VPN2_SHIFT) & sv.ROOT_VPN_MASK,
        1 => (gpa >> sv.VPN1_SHIFT) & sv.VPN_MASK,
        0 => (gpa >> sv.VPN0_SHIFT) & sv.VPN_MASK,
        else => unreachable,
    };
}

/// Decrements buddy refcounts across 1 (4 KiB) or 512 (2 MiB) managed RAM
/// pages backing a Stage-2 leaf entry, skipping static Root VM RAM.
pub fn releaseLeafRefs(pt: *const sv.PageTable, hpa: usize, level: u8) void {
    const mem = PhysMem.default;
    const pages: usize = if (level == 1) MEGAPAGE_PAGES else 1;
    for (0..pages) |k| {
        const sub = hpa + (k * physmem.PageSize);
        if (!pt.isStaticRootHpa(sub) and
            physmem.isRam(sub, physmem.PageSize) and
            physmem.isManaged(sub))
        {
            mem.decLeafRef(sub);
        }
    }
}

/// Walks Stage-2 tables for `gpa`, stopping cleanly at Level-1 2 MiB leaves.
pub fn walkLeaf(pt: *const sv.PageTable, gpa: usize) !LeafWalk {
    if (pt.root_phys == 0 or gpa >= sv.MAX_GPA) {
        return sv.SV39x4Error.WalkFailed;
    }
    const mem = PhysMem.default;
    const r_pte = mem.readRootPte(pt.root_phys, getIdx(gpa, 2));
    if ((r_pte & sv.PTEFlags.valid) == 0 or (r_pte & sv.PTEFlags.rwx) != 0) {
        return sv.SV39x4Error.WalkFailed;
    }
    const l1_pte = mem.readTablePte(sv.pteToHpa(r_pte), getIdx(gpa, 1));
    if ((l1_pte & sv.PTEFlags.valid) == 0) return sv.SV39x4Error.WalkFailed;
    if ((l1_pte & sv.PTEFlags.rwx) != 0) {
        return .{ .pte = l1_pte, .page_mask = MEGAPAGE_OFFSET_MASK };
    }
    return .{
        .pte = mem.readTablePte(sv.pteToHpa(l1_pte), getIdx(gpa, 0)),
        .page_mask = physmem.PageSize - 1,
    };
}

/// Returns true iff `gpa` is 2 MiB-aligned and its Level-1 PTE is unmapped.
pub fn isMegapageSlotEmpty(pt: *const sv.PageTable, gpa: usize) bool {
    if (pt.root_phys == 0 or (gpa & MEGAPAGE_OFFSET_MASK) != 0) return false;
    const end = std.math.add(usize, gpa, MEGAPAGE_SIZE) catch return false;
    if (end > sv.MAX_GPA) return false;

    const mem = PhysMem.default;
    const r_pte = mem.readRootPte(pt.root_phys, getIdx(gpa, 2));
    if ((r_pte & sv.PTEFlags.valid) == 0) return true;
    if ((r_pte & sv.PTEFlags.rwx) != 0) return false;
    const l1_pte = mem.readTablePte(sv.pteToHpa(r_pte), getIdx(gpa, 1));
    return (l1_pte & sv.PTEFlags.valid) == 0;
}

/// Splits a valid 2 MiB Level-1 leaf into 512 x 4 KiB Level-0 PTEs.
/// Preserves existing page refcounts identically (1 per sub-page).
pub fn splitMegapageAtLevel1(l1_pte_ptr: *sv.PTE) !usize {
    const old_pte = l1_pte_ptr.*;
    if ((old_pte & sv.PTEFlags.valid) == 0 or
        (old_pte & sv.PTEFlags.rwx) == 0)
    {
        return sv.SV39x4Error.WalkFailed;
    }
    const mem = PhysMem.default;
    const l0_phys = try mem.allocTablePage();
    const base_hpa = sv.pteToHpa(old_pte);
    const attr = old_pte & sv.PTE_FLAGS_MASK;
    for (0..sv.LEVEL_ENTRIES) |k| {
        const entry = sv.hpaToPte(base_hpa + (k * physmem.PageSize)) | attr;
        mem.writeTablePte(l0_phys, k, entry);
    }
    l1_pte_ptr.* = sv.hpaToPte(l0_phys) | sv.PTEFlags.valid;
    return l0_phys;
}

/// Returns the Level-0 page table slice for `gpa`, allocating tables or
/// splitting a covering 2 MiB leaf if needed.
pub fn ensureLevel0Table(pt: *sv.PageTable, gpa: usize) ![*]sv.PTE {
    if (pt.root_phys == 0 or gpa >= sv.MAX_GPA) {
        return sv.SV39x4Error.WalkFailed;
    }
    const mem = PhysMem.default;
    const idx2 = getIdx(gpa, 2);
    var r_pte = mem.readRootPte(pt.root_phys, idx2);
    if ((r_pte & sv.PTEFlags.valid) == 0) {
        const l1_phys = try mem.allocTablePage();
        r_pte = sv.hpaToPte(l1_phys) | sv.PTEFlags.valid;
        mem.writeRootPte(pt.root_phys, idx2, r_pte);
    } else if ((r_pte & sv.PTEFlags.rwx) != 0) {
        return sv.SV39x4Error.MappingOverlap;
    }

    const l1_hpa = sv.pteToHpa(r_pte);
    const idx1 = getIdx(gpa, 1);
    var l1_pte = mem.readTablePte(l1_hpa, idx1);
    if ((l1_pte & sv.PTEFlags.valid) == 0) {
        const l0_phys = try mem.allocTablePage();
        l1_pte = sv.hpaToPte(l0_phys) | sv.PTEFlags.valid;
        mem.writeTablePte(l1_hpa, idx1, l1_pte);
    } else if ((l1_pte & sv.PTEFlags.rwx) != 0) {
        const l1_ptr = mem.tablePtePtrMut(l1_hpa, idx1);
        _ = try splitMegapageAtLevel1(l1_ptr);
        l1_pte = mem.readTablePte(l1_hpa, idx1);
    }
    return @as([*]sv.PTE, @ptrFromInt(sv.pteToHpa(l1_pte)));
}

/// Maps one 2 MiB Stage-2 megapage (`VPN[1]` leaf) after enforcing full-span
/// hypervisor, UART, and untrusted MMIO shields.
pub fn mapMegapage(
    pt: *sv.PageTable,
    gpa: usize,
    hpa: usize,
    flags: u64,
    is_trusted: bool,
) !void {
    if (gpa >= sv.MAX_GPA or hpa >= sv.MAX_HPA) {
        return sv.SV39x4Error.InvalidAddress;
    }
    const gpa_end = std.math.add(usize, gpa, MEGAPAGE_SIZE) catch
        return sv.SV39x4Error.InvalidAddress;
    const hpa_end = std.math.add(usize, hpa, MEGAPAGE_SIZE) catch
        return sv.SV39x4Error.InvalidAddress;
    if (gpa_end > sv.MAX_GPA or hpa_end > sv.MAX_HPA) {
        return sv.SV39x4Error.InvalidAddress;
    }
    if ((gpa & MEGAPAGE_OFFSET_MASK) != 0 or
        (hpa & MEGAPAGE_OFFSET_MASK) != 0)
    {
        return sv.SV39x4Error.InvalidAlignment;
    }
    if (!sv.isValidLeafFlags(flags)) return sv.SV39x4Error.InvalidFlags;

    if (physmem.isHypervisorMemory(hpa, MEGAPAGE_SIZE) or
        sv.policy.isHostCriticalMmio(hpa, MEGAPAGE_SIZE))
    {
        return error.AccessDenied;
    }
    if (!is_trusted and
        (hpa < physmem.getRamBase() or
            physmem.isMmio(hpa, MEGAPAGE_SIZE) or
            !physmem.isRam(hpa, MEGAPAGE_SIZE)))
    {
        return error.AccessDenied;
    }

    const dirty_flag: u64 =
        if ((flags & sv.PTEFlags.write) != 0) sv.PTEFlags.dirty else 0;
    const new_pte = sv.hpaToPte(hpa) | flags |
        sv.PTEFlags.valid | sv.PTEFlags.accessed | dirty_flag;

    const mem = PhysMem.default;
    const idx2 = getIdx(gpa, 2);
    const r_pte = mem.readRootPte(pt.root_phys, idx2);
    const l1_hpa: usize = if ((r_pte & sv.PTEFlags.valid) == 0) blk: {
        const l1_phys = try mem.allocTablePage();
        mem.writeRootPte(
            pt.root_phys,
            idx2,
            sv.hpaToPte(l1_phys) | sv.PTEFlags.valid,
        );
        break :blk l1_phys;
    } else if ((r_pte & sv.PTEFlags.rwx) != 0) {
        return sv.SV39x4Error.MappingOverlap;
    } else sv.pteToHpa(r_pte);

    const idx1 = getIdx(gpa, 1);
    const cur_l1 = mem.readTablePte(l1_hpa, idx1);
    if ((cur_l1 & sv.PTEFlags.valid) != 0) {
        if ((cur_l1 & sv.PTEFlags.rwx) != 0 and
            sv.pteToHpa(cur_l1) == hpa and
            (cur_l1 & sv.PTE_PERM_COMPARE_MASK) ==
                (new_pte & sv.PTE_PERM_COMPARE_MASK))
        {
            return;
        }
        return sv.SV39x4Error.MappingOverlap;
    }

    mem.writeTablePte(l1_hpa, idx1, new_pte);

    for (0..MEGAPAGE_PAGES) |k| {
        const sub = hpa + (k * physmem.PageSize);
        if (!pt.isStaticRootHpa(sub) and
            physmem.isRam(sub, physmem.PageSize) and
            physmem.isManaged(sub))
        {
            mem.incLeafRef(sub);
        }
    }
}

/// Unmaps a full 2 MiB Level-1 leaf at `gpa` and releases all 512 refcounts.
/// Returns false when `gpa` is unaligned or backed by a Level-0 table.
pub fn tryUnmapMegapage(pt: *sv.PageTable, gpa: usize) bool {
    if (pt.root_phys == 0 or (gpa & MEGAPAGE_OFFSET_MASK) != 0) return false;
    const end = std.math.add(usize, gpa, MEGAPAGE_SIZE) catch return false;
    if (end > sv.MAX_GPA) return false;

    const mem = PhysMem.default;
    const r_pte = mem.readRootPte(pt.root_phys, getIdx(gpa, 2));
    if ((r_pte & sv.PTEFlags.valid) == 0 or (r_pte & sv.PTEFlags.rwx) != 0) {
        return false;
    }
    const l1_hpa = sv.pteToHpa(r_pte);
    const idx1 = getIdx(gpa, 1);
    const l1_pte = mem.readTablePte(l1_hpa, idx1);
    if ((l1_pte & sv.PTEFlags.valid) == 0 or
        (l1_pte & sv.PTEFlags.rwx) == 0)
    {
        return false;
    }
    const hpa = sv.pteToHpa(l1_pte);
    mem.writeTablePte(l1_hpa, idx1, 0);
    releaseLeafRefs(pt, hpa, 1);
    return true;
}

/// Allocates and maps one 2 MiB anonymous DRAM megapage covering `gpa`.
/// Returns false cleanly (falling back to 4 KiB demand paging) on OOM,
/// misalignment, boundary overrun, or overlap with existing sub-pages.
pub fn tryResolveAnonMegapage(
    pt: *sv.PageTable,
    gpa: usize,
    dram_limit: usize,
    is_trusted: bool,
) !bool {
    if (pt.root_base_hpa != 0 or pt.root_base_gpa == 0 or
        (pt.root_base_gpa & MEGAPAGE_OFFSET_MASK) != 0 or
        gpa < pt.root_base_gpa)
    {
        return false;
    }
    const gpa_2m = std.mem.alignBackward(usize, gpa, MEGAPAGE_SIZE);
    if ((gpa_2m - pt.root_base_gpa) + MEGAPAGE_SIZE > dram_limit or
        !isMegapageSlotEmpty(pt, gpa_2m))
    {
        return false;
    }
    const hpa = physmem.allocContiguousPages(MEGAPAGE_PAGES) catch return false;
    if ((hpa & MEGAPAGE_OFFSET_MASK) != 0) {
        releaseLeafRefs(pt, hpa, 1);
        return false;
    }
    mapMegapage(pt, gpa_2m, hpa, sv.PTEFlags.leaf_rwx_user, is_trusted) catch {
        releaseLeafRefs(pt, hpa, 1);
        return false;
    };
    releaseLeafRefs(pt, hpa, 1);
    return true;
}

test "Sv39x4 2 MiB megapage map, walkLeaf, split on unmap, and shields" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    var phys_test = try physmem.initForTest(testing.allocator, 1088);
    defer phys_test.deinit();

    const aligned_hpa = try physmem.allocContiguousPages(MEGAPAGE_PAGES);
    try testing.expectEqual(@as(usize, 0), aligned_hpa % MEGAPAGE_SIZE);
    defer for (0..MEGAPAGE_PAGES) |idx| {
        physmem.decrementPageRef(aligned_hpa + (idx * physmem.PageSize));
    };

    var pt = try sv.PageTable.init(0, 0, 0);
    defer pt.deinit();

    const gpa_base: usize = 0xe000_0000;
    const rwx = sv.PTEFlags.leaf_rwx_user;
    try pt.mapMegapage(gpa_base, aligned_hpa, rwx, false);

    // Every sub-page gained +1 refcount and translates with 2 MiB page_mask.
    try testing.expectEqual(@as(u32, 2), physmem.getPageRef(aligned_hpa));
    try testing.expectEqual(
        @as(u32, 2),
        physmem.getPageRef(aligned_hpa + (511 * physmem.PageSize)),
    );
    const lw_mid = try pt.walkLeaf(gpa_base + 0x12_3456);
    try testing.expectEqual(MEGAPAGE_OFFSET_MASK, lw_mid.page_mask);
    try testing.expectEqual(
        aligned_hpa + 0x12_3456,
        sv.pteToHpa(lw_mid.pte) + ((gpa_base + 0x12_3456) & lw_mid.page_mask),
    );

    // Idempotent 4 KiB remap inside a matching 2 MiB leaf succeeds; mismatch
    // raises MappingOverlap.
    try pt.mapPage(gpa_base + 0x2000, aligned_hpa + 0x2000, rwx, false);
    try testing.expectError(
        sv.SV39x4Error.MappingOverlap,
        pt.mapPage(gpa_base + 0x2000, aligned_hpa + 0x3000, rwx, false),
    );

    // Unmapping one 4 KiB page inside the megapage splits it into 512 Level-0
    // PTEs while preserving the other 511 pages and releasing only page 10.
    const split_idx: usize = 10;
    pt.unmapPage(gpa_base + (split_idx * physmem.PageSize));
    try testing.expectEqual(
        @as(u32, 1),
        physmem.getPageRef(aligned_hpa + (split_idx * physmem.PageSize)),
    );
    try testing.expectEqual(@as(u32, 2), physmem.getPageRef(aligned_hpa));
    const lw_after = try pt.walkLeaf(gpa_base);
    try testing.expectEqual(physmem.PageSize - 1, lw_after.page_mask);

    // Unaligned or hypervisor-overlapping megapages are rejected cleanly.
    try testing.expectError(
        sv.SV39x4Error.InvalidAlignment,
        pt.mapMegapage(gpa_base + 0x40_1000, aligned_hpa, rwx, true),
    );
    try testing.expectError(
        error.AccessDenied,
        pt.mapMegapage(0xa000_0000, 0x8000_0000, rwx, false),
    );

    // Whole 2 MiB tryUnmapMegapage drops all 512 refs at once.
    const gpa2: usize = 0xe020_0000;
    try testing.expect(pt.isMegapageSlotEmpty(gpa2));
    try pt.mapMegapage(gpa2, aligned_hpa, rwx, false);
    try testing.expect(!pt.isMegapageSlotEmpty(gpa2));
    const before_ref = physmem.getPageRef(aligned_hpa);
    try testing.expect(pt.tryUnmapMegapage(gpa2));
    try testing.expectEqual(before_ref - 1, physmem.getPageRef(aligned_hpa));
    try testing.expect(pt.isMegapageSlotEmpty(gpa2));
}

test "Sv39x4 resolveFaultPages 2 MiB anonymous demand paging and fallback" {
    const testing = std.testing;
    var phys_test = try physmem.initForTest(testing.allocator, 2048);
    defer phys_test.deinit();

    const initial_free = physmem.phys_mem_state.free_pages;
    {
        var pt = try sv.PageTable.init(0x8000_0000, 0, 0x40_0000);
        defer pt.deinit();

        const rw_p = sv.PTEFlags.read | sv.PTEFlags.write;
        const mapped_2m = try pt.resolveFaultPages(
            0x8005_4000,
            false,
            rw_p,
            true,
        );
        try testing.expectEqual(MEGAPAGE_PAGES, mapped_2m);
        const leaf_2m = try pt.walkLeaf(0x8005_4000);
        try testing.expectEqual(MEGAPAGE_OFFSET_MASK, leaf_2m.page_mask);

        const mapped_a = try pt.resolveFaultPages(
            0x8020_4000,
            false,
            rw_p,
            false,
        );
        try testing.expectEqual(@as(usize, 1), mapped_a);
        const mapped_b = try pt.resolveFaultPages(
            0x8020_8000,
            false,
            rw_p,
            true,
        );
        try testing.expectEqual(@as(usize, 1), mapped_b);
        const leaf_4k = try pt.walkLeaf(0x8020_8000);
        try testing.expectEqual(physmem.PageSize - 1, leaf_4k.page_mask);
        _ = try pt.walkLeaf(0x8020_4000);
    }
    try testing.expectEqual(initial_free, physmem.phys_mem_state.free_pages);
}
