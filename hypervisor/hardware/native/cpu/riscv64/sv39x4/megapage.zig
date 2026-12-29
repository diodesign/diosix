// RISC-V Sv39x4 Stage-2 2 MiB Megapage (VPN[1] Leaf) Management Helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../../../../core/hal.zig");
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

fn ceilPage(addr: usize) usize {
    const mask = physmem.PageSize - 1;
    const cap = std.math.maxInt(usize) & ~mask;
    return if (addr > cap) cap else (addr + mask) & ~mask;
}

const StaticSpan = struct { has: bool, lo: usize, hi: usize };

fn spanPages(lo: usize, hi: usize, st: StaticSpan) usize {
    if (lo >= hi) return 0;
    var pages = (hi - lo) >> sv.PAGE_SHIFT;
    if (st.has) {
        const ov_lo: usize = @max(lo, st.lo);
        const ov_hi: usize = @min(hi, st.hi);
        if (ov_hi > ov_lo) pages -|= (ov_hi - ov_lo) >> sv.PAGE_SHIFT;
    }
    return pages;
}

fn clipReg(reg: physmem.Region, eff_lo: usize, eff_hi: usize) [2]usize {
    const mask = ~(physmem.PageSize - 1);
    const hi: usize = @min(eff_hi, reg.end() & mask);
    return .{ @max(eff_lo, ceilPage(reg.base)), hi };
}

fn countMultiRegions(
    st: *const physmem.PhysMemState,
    reg_n: usize,
    eff_lo: usize,
    eff_hi: usize,
    ss: StaticSpan,
) u32 {
    var spans: [physmem.max_regions][2]usize = undefined;
    var n: usize = 0;
    for (0..reg_n) |i| {
        const c = clipReg(st.regions[i], eff_lo, eff_hi);
        if (c[0] >= c[1]) continue;
        spans[n] = c;
        n += 1;
    }
    if (n == 0) return 0;
    var i: usize = 1;
    while (i < n) : (i += 1) {
        const key = spans[i];
        var j: usize = i;
        while (j > 0 and spans[j - 1][0] > key[0]) : (j -= 1) {
            spans[j] = spans[j - 1];
        }
        spans[j] = key;
    }
    var total: usize = 0;
    var cur = spans[0];
    for (1..n + 1) |k| {
        if (k < n and spans[k][0] <= cur[1]) {
            cur[1] = @max(cur[1], spans[k][1]);
            continue;
        }
        total += spanPages(cur[0], cur[1], ss);
        if (k < n) cur = spans[k];
    }
    return @intCast(@min(total, MEGAPAGE_PAGES));
}

/// Exact count of managed, non-static-Root RAM sub-pages in a 2 MiB span
/// `[hpa, hpa + MEGAPAGE_SIZE)` with interval deduplication so overlapping
/// regions never double-count. Matches the dense 512-page loop.
pub fn countManagedMegapagePages(pt: *const sv.PageTable, hpa: usize) u32 {
    if ((hpa & (physmem.PageSize - 1)) != 0) return 0;
    const span_hi = std.math.add(usize, hpa, MEGAPAGE_SIZE) catch return 0;
    const st = &physmem.phys_mem_state;
    if (st.ram_size == 0 or st.region_count == 0) return 0;
    const eff_lo: usize = @max(hpa, ceilPage(st.ram_base));
    const eff_hi: usize = @min(span_hi, ceilPage(st.ram_base +| st.ram_size));
    if (eff_lo >= eff_hi) return 0;

    const rb = pt.root_base_hpa;
    const has_s = rb != 0 and pt.root_range_size != 0;
    const s_hi = if (has_s) ceilPage(rb +| pt.root_range_size) else 0;
    const ss = StaticSpan{ .has = has_s, .lo = ceilPage(rb), .hi = s_hi };
    const reg_n: usize = @min(st.region_count, physmem.max_regions);
    if (reg_n <= 2) {
        const c0 = clipReg(st.regions[0], eff_lo, eff_hi);
        const v0 = c0[0] < c0[1];
        if (reg_n == 1) {
            const p = if (v0) spanPages(c0[0], c0[1], ss) else 0;
            return @intCast(@min(p, MEGAPAGE_PAGES));
        }
        const c1 = clipReg(st.regions[1], eff_lo, eff_hi);
        const v1 = c1[0] < c1[1];
        const tot: usize = if (!v0 and !v1) 0 else if (!v1)
            spanPages(c0[0], c0[1], ss)
        else if (!v0)
            spanPages(c1[0], c1[1], ss)
        else if (c0[0] <= c1[1] and c1[0] <= c0[1])
            spanPages(@min(c0[0], c1[0]), @max(c0[1], c1[1]), ss)
        else
            spanPages(c0[0], c0[1], ss) + spanPages(c1[0], c1[1], ss);
        return @intCast(@min(tot, MEGAPAGE_PAGES));
    }
    return countMultiRegions(st, reg_n, eff_lo, eff_hi, ss);
}

fn updateLeafRefs(
    pt: *const sv.PageTable,
    hpa: usize,
    level: u8,
    comptime is_inc: bool,
) void {
    const mem = PhysMem.default;
    if (comptime hal.backend == .proof) {
        if (level == 1) {
            const n = countManagedMegapagePages(pt, hpa);
            if (n > 0) {
                if (is_inc) {
                    window.proof.arena.leaf_ref_bumps +|= n;
                } else {
                    window.proof.arena.leaf_ref_drops +|= n;
                }
                window.proof.arena.last_ref_hpa = hpa;
            }
            return;
        }
    }
    const pages: usize = if (level == 1) MEGAPAGE_PAGES else 1;
    for (0..pages) |k| {
        const sub = hpa + (k * physmem.PageSize);
        if (!pt.isStaticRootHpa(sub) and
            physmem.isRam(sub, physmem.PageSize) and
            physmem.isManaged(sub))
        {
            if (is_inc) mem.incLeafRef(sub) else mem.decLeafRef(sub);
        }
    }
}

/// Increments buddy refcounts across 1 (4 KiB) or 512 (2 MiB) managed RAM
/// pages backing a Stage-2 leaf entry, skipping static Root VM RAM.
pub fn acquireLeafRefs(pt: *const sv.PageTable, hpa: usize, level: u8) void {
    updateLeafRefs(pt, hpa, level, true);
}

/// Decrements buddy refcounts across 1 (4 KiB) or 512 (2 MiB) managed RAM
/// pages backing a Stage-2 leaf entry, skipping static Root VM RAM.
pub fn releaseLeafRefs(pt: *const sv.PageTable, hpa: usize, level: u8) void {
    updateLeafRefs(pt, hpa, level, false);
}

/// Computes the `sub_idx`-th Level-0 4 KiB PTE produced when splitting a 2 MiB
/// Level-1 megapage leaf `old_pte` (`sub_idx < LEVEL_ENTRIES`).
pub fn splitMegapageEntry(old_pte: sv.PTE, sub_idx: usize) sv.PTE {
    const base_hpa = sv.pteToHpa(old_pte);
    const attr = old_pte & sv.PTE_FLAGS_MASK;
    return sv.hpaToPte(base_hpa + (sub_idx * physmem.PageSize)) | attr;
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
    for (0..sv.LEVEL_ENTRIES) |k| {
        mem.writeTablePte(l0_phys, k, splitMegapageEntry(old_pte, k));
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
    acquireLeafRefs(pt, hpa, 1);
}

/// Unmaps `[gpa, gpa + size)` using whole 2 MiB clears when aligned and 4 KiB
/// unmaps otherwise. Safely handles zero size, unaligned GPAs, `>= MAX_GPA`,
/// and `gpa + size` overflow without panic or wraparound.
pub fn unmapRange(pt: *sv.PageTable, gpa: usize, size: usize) void {
    if (pt.root_phys == 0 or size == 0 or gpa >= sv.MAX_GPA) return;
    const raw_end = std.math.add(usize, gpa, size) catch sv.MAX_GPA;
    const end: usize = @min(raw_end, sv.MAX_GPA);
    var cur = std.mem.alignBackward(usize, gpa, physmem.PageSize);
    while (cur < end) {
        const rem = end - cur;
        if ((cur & MEGAPAGE_OFFSET_MASK) == 0 and
            rem >= MEGAPAGE_SIZE and
            tryUnmapMegapage(pt, cur))
        {
            cur = std.math.add(usize, cur, MEGAPAGE_SIZE) catch break;
        } else {
            pt.unmapPage(cur);
            cur = std.math.add(usize, cur, physmem.PageSize) catch break;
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
    const t = std.testing;
    const P = physmem.PageSize;
    var phys_test = try physmem.initForTest(t.allocator, 1088);
    defer phys_test.deinit();

    const hpa = try physmem.allocContiguousPages(MEGAPAGE_PAGES);
    try t.expectEqual(@as(usize, 0), hpa % MEGAPAGE_SIZE);
    defer for (0..MEGAPAGE_PAGES) |i| physmem.decrementPageRef(hpa + (i * P));

    var pt = try sv.PageTable.init(0, 0, 0);
    defer pt.deinit();

    const gpa: usize = 0xe000_0000;
    const rwx = sv.PTEFlags.leaf_rwx_user;
    try pt.mapMegapage(gpa, hpa, rwx, false);

    // Every sub-page gained +1 refcount and translates with 2 MiB page_mask.
    try t.expectEqual(@as(u32, 2), physmem.getPageRef(hpa));
    try t.expectEqual(@as(u32, 2), physmem.getPageRef(hpa + (511 * P)));
    const lw_mid = try pt.walkLeaf(gpa + 0x12_3456);
    try t.expectEqual(MEGAPAGE_OFFSET_MASK, lw_mid.page_mask);
    try t.expectEqual(
        hpa + 0x12_3456,
        sv.pteToHpa(lw_mid.pte) + ((gpa + 0x12_3456) & lw_mid.page_mask),
    );

    // Idempotent 4 KiB remap succeeds; mismatch raises MappingOverlap.
    try pt.mapPage(gpa + 0x2000, hpa + 0x2000, rwx, false);
    try t.expectError(
        sv.SV39x4Error.MappingOverlap,
        pt.mapPage(gpa + 0x2000, hpa + 0x3000, rwx, false),
    );

    // Unmapping 4 KiB page inside megapage splits into 512 Level-0 PTEs.
    const split_idx: usize = 10;
    pt.unmapPage(gpa + (split_idx * P));
    try t.expectEqual(@as(u32, 1), physmem.getPageRef(hpa + (split_idx * P)));
    try t.expectEqual(@as(u32, 2), physmem.getPageRef(hpa));
    try t.expectEqual(P - 1, (try pt.walkLeaf(gpa)).page_mask);

    // Unaligned or hypervisor-overlapping megapages are rejected cleanly.
    try t.expectError(
        sv.SV39x4Error.InvalidAlignment,
        pt.mapMegapage(gpa + 0x40_1000, hpa, rwx, true),
    );
    try t.expectError(
        error.AccessDenied,
        pt.mapMegapage(0xa000_0000, 0x8000_0000, rwx, false),
    );

    // Whole 2 MiB unmapRange drops all 512 refs at once.
    const gpa2: usize = 0xe020_0000;
    try t.expect(pt.isMegapageSlotEmpty(gpa2));
    try pt.mapMegapage(gpa2, hpa, rwx, false);
    try t.expect(!pt.isMegapageSlotEmpty(gpa2));
    const cnt = countManagedMegapagePages(&pt, hpa);
    try t.expectEqual(@as(u32, MEGAPAGE_PAGES), cnt);
    const before_ref = physmem.getPageRef(hpa);
    pt.unmapRange(gpa2, MEGAPAGE_SIZE);
    try t.expectEqual(before_ref - 1, physmem.getPageRef(hpa));
    try t.expect(pt.isMegapageSlotEmpty(gpa2));
    pt.unmapRange(sv.MAX_GPA, P);
    pt.unmapRange(gpa2, 0);
}
