// Physical memory region geometry, M-mode carveout queries, and predicates.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const physmem = @import("../physmem.zig");

const PageSize = physmem.PageSize;

pub const Region = struct {
    base: usize,
    size: usize,

    pub fn end(self: Region) usize {
        return std.math.add(usize, self.base, self.size) catch
            std.math.maxInt(usize);
    }

    pub fn overlaps(self: Region, other: Region) bool {
        if (self.size == 0 or other.size == 0) return false;
        return if (self.base < other.base)
            (other.base - self.base) < self.size
        else
            (self.base - other.base) < other.size;
    }
};

pub fn getTotalRamBytes() usize {
    return physmem.phys_mem_state.total_pages * PageSize;
}

pub fn getFreeRamBytes() usize {
    const free_p =
        @atomicLoad(usize, &physmem.phys_mem_state.free_pages, .acquire);
    return free_p * PageSize;
}

pub fn getHvRegion() Region {
    return physmem.phys_mem_state.hv_region;
}

pub fn getMetaRegion() Region {
    return physmem.phys_mem_state.meta_region;
}

pub fn getDynSlabRegion() Region {
    return physmem.phys_mem_state.dyn_slab_region;
}

pub fn getMmodeCarveout() Region {
    return physmem.phys_mem_state.mmode_carveout;
}

pub fn getReservedRegions() []const Region {
    const st = &physmem.phys_mem_state;
    return st.reserved_regions[0..st.reserved_count];
}

/// Collects the minimal set of M-mode private DRAM regions (1 region when
/// `hv_region`, `meta_region`, and `dyn_slab_region` are contiguous).
pub fn collectMmodePrivateRegions(out: *[3]Region) usize {
    const st = &physmem.phys_mem_state;
    var count: usize = 0;
    const primary = if (st.mmode_carveout.size > 0)
        st.mmode_carveout
    else
        st.hv_region;
    if (primary.size > 0) {
        out[count] = primary;
        count += 1;
    }
    const extras = [_]Region{ st.meta_region, st.dyn_slab_region };
    for (extras) |reg| {
        if (reg.size == 0) continue;
        const covered = primary.size > 0 and
            reg.base >= primary.base and
            reg.end() <= primary.end();
        if (!covered) {
            out[count] = reg;
            count += 1;
        }
    }
    return count;
}

pub fn getRamBase() usize {
    const st = &physmem.phys_mem_state;
    if (st.region_count == 0) return st.ram_base;
    return st.regions[0].base;
}

pub fn isManaged(addr: usize) bool {
    const st = &physmem.phys_mem_state;
    if (addr < st.ram_base) return false;
    return (addr - st.ram_base) < st.ram_size;
}

pub fn isMmio(base: usize, size: usize) bool {
    if (size == 0) return false;
    return !isHypervisorMemory(base, size) and !overlapsRam(base, size);
}

/// Returns the page-aligned physical region covering the host UART MMIO window.
pub fn hostUartRegion() ?Region {
    const uart = riscv.uart_base orelse return null;
    const uart_page = std.mem.alignBackward(usize, uart, PageSize);
    const raw_sz: usize = @max(riscv.uart_size, PageSize);
    const span = std.math.add(usize, uart - uart_page, raw_sz) catch
        return .{ .base = uart_page, .size = PageSize };
    const aligned_sz = std.mem.alignForward(usize, span, PageSize);
    return .{ .base = uart_page, .size = aligned_sz };
}

/// Returns true if `[base, base + size)` overlaps the host physical UART range.
pub fn isHostUart(base: usize, size: usize) bool {
    if (size == 0) return false;
    const uart_reg = hostUartRegion() orelse return false;
    return (Region{ .base = base, .size = size }).overlaps(uart_reg);
}

pub fn isHypervisorMemory(base: usize, size: usize) bool {
    if (size == 0) return false;
    const st = &physmem.phys_mem_state;
    const probe = Region{ .base = base, .size = size };
    return probe.overlaps(st.hv_region) or
        probe.overlaps(st.mmode_carveout) or
        probe.overlaps(st.meta_region) or
        probe.overlaps(st.dyn_slab_region);
}

pub fn isRam(base: usize, size: usize) bool {
    if (size == 0) return false;
    const end = std.math.add(usize, base, size) catch return false;
    const st = &physmem.phys_mem_state;
    for (0..st.region_count) |i| {
        const reg = st.regions[i];
        if (base >= reg.base and end <= reg.end()) return true;
    }
    return false;
}

/// Returns true if `[addr, addr + size)` overlaps any buddy-managed or
/// FDT-discovered physical RAM region.
pub fn overlapsRam(addr: usize, size: usize) bool {
    if (size == 0) return false;
    _ = std.math.add(usize, addr, size) catch return true;
    const st = &physmem.phys_mem_state;
    const probe = Region{ .base = addr, .size = size };
    if (probe.overlaps(.{ .base = st.ram_base, .size = st.ram_size })) {
        return true;
    }
    for (0..st.region_count) |i| {
        if (probe.overlaps(st.regions[i])) return true;
    }
    return false;
}

test "DSX-077: isMmio partial RAM overlap, getRamBase guard, & M-mode" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const alloc = testing.allocator;

    physmem.phys_mem_state = .{};
    try testing.expectEqual(@as(usize, 0), getRamBase());

    var phys_test = try physmem.initForTest(alloc, 12);
    defer phys_test.deinit();

    const ram_base = getRamBase();
    const ram_end = ram_base + 12 * PageSize;
    try testing.expect(isMmio(0x1000_0000, PageSize));
    try testing.expect(!isMmio(ram_base, PageSize));
    try testing.expect(!isMmio(ram_base - PageSize, 2 * PageSize));
    try testing.expect(!isMmio(ram_end - PageSize, 2 * PageSize));
    try testing.expect(!isMmio(ram_base, 0));

    const max_u = std.math.maxInt(usize);
    try testing.expect(!isRam(max_u - 0x100, 0x200));
    try testing.expect(!isRam(ram_base, max_u));
    try testing.expect(!isManaged(0) and !isManaged(max_u));
    try testing.expect(isManaged(ram_base));

    const hv_base = getHvRegion().base;
    try testing.expect(isHypervisorMemory(hv_base, PageSize));
    try testing.expect(isHypervisorMemory(hv_base - PageSize, 2 * PageSize));
    try testing.expect(isHypervisorMemory(hv_base, max_u - 10));
    try testing.expect(!isHypervisorMemory(hv_base, 0));
}

test "Region.overlaps handles top-of-address-space boundary" {
    const testing = std.testing;
    const max_u = std.math.maxInt(usize);
    const top_byte = Region{ .base = max_u, .size = 1 };
    const top_page = Region{ .base = max_u - 0xfff, .size = 0x1000 };
    const below_top = Region{ .base = max_u - 0x1fff, .size = 0x1000 };

    try testing.expect(top_byte.overlaps(top_byte));
    try testing.expect(top_byte.overlaps(top_page));
    try testing.expect(top_page.overlaps(top_byte));
    try testing.expect(top_page.overlaps(top_page));
    try testing.expect(!below_top.overlaps(top_page));
    try testing.expect(!top_page.overlaps(below_top));
}
