// Pure GAP-001 foreign-map aperture, range, and flag validation kernel.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sbi = @import("interface").sbi;

pub const PAGE_SIZE: usize = 0x1000;
pub const MAX_GPA: usize = 1 << 41;
pub const DIOSIX_CHILD_MEM_BASE: usize = 0x2_0000_0000;
pub const DIOSIX_CHILD_MEM_MAX_SIZE: usize = 256 * 1024 * 1024;
pub const MAX_FOREIGN_MAP_SIZE_BYTES: usize = 512 * 1024 * 1024;

pub const RamWindow = struct {
    base_gpa: usize,
    range_size: usize,
    base_hpa: usize,
};

/// Returns true iff `[gpa_start, gpa_end)` overlaps the guest's own RAM window.
pub fn overlapsOwnRam(
    ram: RamWindow,
    gpa_start: usize,
    gpa_end: usize,
) bool {
    if (ram.range_size == 0) return false;
    const own_start = ram.base_gpa;
    const raw_end = own_start +| ram.range_size;
    const own_end: usize = if (ram.base_hpa != 0)
        raw_end
    else
        @min(raw_end, DIOSIX_CHILD_MEM_BASE);
    return gpa_start < own_end and gpa_end > own_start;
}

/// Validates that `[p_gpa, p_gpa + sz)` is page-aligned, non-empty, overflow-
/// free, inside `[DIOSIX_CHILD_MEM_BASE, +256 MiB]` and `MAX_GPA`, and
/// strictly disjoint from the parent's own RAM window (`INV-MEM-002`).
pub fn isValidParentAperture(ram: RamWindow, p_gpa: usize, sz: usize) bool {
    if (sz == 0 or sz > MAX_FOREIGN_MAP_SIZE_BYTES or
        (sz % PAGE_SIZE) != 0 or (p_gpa % PAGE_SIZE) != 0)
    {
        return false;
    }
    const p_end = std.math.add(usize, p_gpa, sz) catch return false;
    const ap_end = DIOSIX_CHILD_MEM_BASE + DIOSIX_CHILD_MEM_MAX_SIZE;
    return p_end <= MAX_GPA and
        p_gpa >= DIOSIX_CHILD_MEM_BASE and
        p_end <= ap_end and
        !overlapsOwnRam(ram, p_gpa, p_end);
}

/// Validates that `[c_gpa, c_gpa + sz)` is page-aligned, overflow-free, and
/// contained within the child's RAM window and `MAX_GPA` (`INV-MEM-002`).
pub fn isValidChildRange(child_ram: RamWindow, c_gpa: usize, sz: usize) bool {
    if (sz == 0 or (sz % PAGE_SIZE) != 0 or (c_gpa % PAGE_SIZE) != 0) {
        return false;
    }
    const c_end = std.math.add(usize, c_gpa, sz) catch return false;
    const child_ram_end = std.math.add(
        usize,
        child_ram.base_gpa,
        child_ram.range_size,
    ) catch child_ram.base_gpa;
    return c_end <= MAX_GPA and
        c_gpa >= child_ram.base_gpa and
        c_end <= child_ram_end;
}

/// Validates `MapChildMemFlags`: rejects unknown bits and conflicting
/// `READ_ONLY_NO_ALLOC | WRITE` (`INV-MEM-002`).
pub fn isValidMapFlags(flags: u64) bool {
    const F = sbi.MapChildMemFlags;
    if ((flags & ~F.VALID_MASK) != 0) return false;
    if ((flags & F.READ_ONLY_NO_ALLOC) != 0 and (flags & F.WRITE) != 0) {
        return false;
    }
    return true;
}

/// Pure executable aperture invariant (`INV-MEM-002`).
pub fn satisfiesApertureInvariant(
    parent_ram: RamWindow,
    child_ram: RamWindow,
    p_gpa: usize,
    c_gpa: usize,
    sz: usize,
    flags: u64,
) bool {
    return isValidParentAperture(parent_ram, p_gpa, sz) and
        isValidChildRange(child_ram, c_gpa, sz) and
        isValidMapFlags(flags);
}

test "child_mem/aperture: bounds, alignment, own-RAM overlap, and flags" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const F = sbi.MapChildMemFlags;

    const p_ram = RamWindow{
        .base_gpa = 0x8000_0000,
        .range_size = 0x4000_0000,
        .base_hpa = 0x8000_0000,
    };
    const c_ram = RamWindow{
        .base_gpa = 0xe000_0000,
        .range_size = 0x0100_0000,
        .base_hpa = 0,
    };

    try t.expect(satisfiesApertureInvariant(
        p_ram,
        c_ram,
        DIOSIX_CHILD_MEM_BASE,
        0xe000_0000,
        PAGE_SIZE,
        F.WRITE,
    ));
    try t.expect(!isValidParentAperture(p_ram, 0x8000_0000, PAGE_SIZE));
    try t.expect(!isValidParentAperture(
        p_ram,
        DIOSIX_CHILD_MEM_BASE + 1,
        PAGE_SIZE,
    ));
    try t.expect(!isValidParentAperture(p_ram, DIOSIX_CHILD_MEM_BASE, 0));
    try t.expect(!isValidMapFlags(F.READ_ONLY_NO_ALLOC | F.WRITE));
    try t.expect(!isValidMapFlags(~F.VALID_MASK));

    // Identity-mapped parent RAM extending into aperture rejects overlap.
    const big_ram = RamWindow{
        .base_gpa = 0x8000_0000,
        .range_size = 0x2_0000_0000,
        .base_hpa = 0x8000_0000,
    };
    try t.expect(!isValidParentAperture(
        big_ram,
        DIOSIX_CHILD_MEM_BASE,
        PAGE_SIZE,
    ));
}
