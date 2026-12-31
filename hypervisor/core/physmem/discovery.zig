// Physical memory region discovery from Flattened Device Tree (FDT).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const hal = @import("../hal.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const dt = @import("../dt.zig");
const pcore = @import("../pcore.zig");
const physmem = @import("../physmem.zig");

const Region = physmem.Region;
const PageSize = physmem.PageSize;
const PhysMemError = physmem.PhysMemError;

fn alignForwardChecked(addr: usize) ?usize {
    const max_alignable = std.math.maxInt(usize) - (PageSize - 1);
    if (addr > max_alignable) return null;
    return std.mem.alignForward(usize, addr, PageSize);
}

// Compute the hypervisor HPA footprint including static per-CPU slabs.
pub fn computeHvRegion(device_tree: *dt.DeviceTree) Region {
    const max_c = riscv.STATIC_PHYS_CORES;
    const dt_cpus = device_tree.countCpus();
    const online = pcore.countOnline();
    const num_slabs: usize = if (builtin.is_test)
        @max(@as(usize, 1), @min(online, max_c))
    else
        @min(@max(dt_cpus, online), max_c);
    const hv_start = if (builtin.is_test or hal.backend == .proof)
        physmem.test_hv_start
    else
        @intFromPtr(&physmem.__hypervisor_start);
    const hv_static_end = if (builtin.is_test or hal.backend == .proof)
        physmem.test_hv_end
    else
        @intFromPtr(&physmem.__hypervisor_end);
    const slab_bytes = num_slabs * riscv.CPU_SLAB_SIZE;
    const raw_end = std.math.add(usize, hv_static_end, slab_bytes) catch
        std.math.maxInt(usize);
    const hv_end = alignForwardChecked(raw_end) orelse std.math.maxInt(usize);
    if (hv_end <= hv_start) return .{ .base = hv_start, .size = 0 };
    return .{ .base = hv_start, .size = hv_end - hv_start };
}

fn alignExclusionOutward(raw_base: u64, raw_size: u64) ?Region {
    if (raw_size == 0) return null;
    const max_u64 = @as(u64, std.math.maxInt(usize));
    if (raw_base >= max_u64) return null;
    const base_u: usize = @intCast(raw_base);
    const end_u64 = std.math.add(u64, raw_base, raw_size) catch max_u64;
    const end_u: usize = @intCast(@min(end_u64, max_u64));
    const aligned_base = std.mem.alignBackward(usize, base_u, PageSize);
    const max_alignable = std.math.maxInt(usize) - (PageSize - 1);
    const aligned_end = if (end_u > max_alignable)
        std.math.maxInt(usize)
    else
        std.mem.alignForward(usize, end_u, PageSize);
    if (aligned_end <= aligned_base) return null;
    return .{ .base = aligned_base, .size = aligned_end - aligned_base };
}

fn addReservedRegionLocked(reg: Region) !void {
    if (reg.size == 0) return;
    const st = &physmem.phys_mem_state;
    var merged = reg;
    var i: usize = 0;
    while (i < st.reserved_count) {
        const cur = st.reserved_regions[i];
        if (merged.base <= cur.end() and cur.base <= merged.end()) {
            const lo: usize = @min(merged.base, cur.base);
            const hi: usize = @max(merged.end(), cur.end());
            merged = .{ .base = lo, .size = hi - lo };
            st.reserved_count -= 1;
            st.reserved_regions[i] = st.reserved_regions[st.reserved_count];
            st.reserved_regions[st.reserved_count] = .{ .base = 0, .size = 0 };
            continue;
        }
        i += 1;
    }
    if (st.reserved_count >= physmem.max_reserved_regions) {
        return PhysMemError.OutOfMemory;
    }
    st.reserved_regions[st.reserved_count] = merged;
    st.reserved_count += 1;
}

fn isReservedNodeEnabled(tree: *const dt.DeviceTree, path: []const u8) bool {
    const st_prop = tree.getProperty(path, "status") catch return true;
    const raw = st_prop.asText() catch return true;
    const trimmed = std.mem.trim(u8, raw, " \t\r\n\x00");
    return std.mem.eql(u8, trimmed, "okay") or std.mem.eql(u8, trimmed, "ok");
}

fn getReservedCells(tree: *const dt.DeviceTree) dt.AddressSizeCells {
    var cells = tree.getAddressSizeCells("/");
    if (tree.getProperty("/reserved-memory", "#address-cells")) |p| {
        if (p.asU32()) |v| cells.address = @intCast(v) else |_| {}
    } else |_| {}
    if (tree.getProperty("/reserved-memory", "#size-cells")) |p| {
        if (p.asU32()) |v| cells.size = @intCast(v) else |_| {}
    } else |_| {}
    return cells;
}

/// Collects firmware exclusions from both FDT `mem_rsvmap` entries and
/// `/reserved-memory/*` child DT nodes, aligned outward to page boundaries.
pub fn populateReservedRegionsLocked(device_tree: *const dt.DeviceTree) !void {
    physmem.phys_mem_state.reserved_count = 0;
    const rsv_hdr = device_tree.reserved_memory[0..device_tree.reserved_count];
    for (rsv_hdr) |entry| {
        if (alignExclusionOutward(entry.address, entry.size)) |aligned| {
            try addReservedRegionLocked(aligned);
        }
    }

    const cells = getReservedCells(device_tree);
    if ((cells.address != 1 and cells.address != 2) or
        (cells.size != 1 and cells.size != 2)) return;
    const entry_size = (cells.address + cells.size) * @sizeOf(u32);
    var it = device_tree.iter("/reserved-memory/", 3);
    while (it.next()) |path| {
        if (!isReservedNodeEnabled(device_tree, path)) continue;
        const reg_prop = device_tree.getProperty(path, "reg") catch continue;
        const data = reg_prop.data orelse continue;
        var off: usize = 0;
        while (off + entry_size <= data.len) : (off += entry_size) {
            const base = try readCells(data[off..], cells.address);
            const sz_off = off + cells.address * @sizeOf(u32);
            const size = try readCells(data[sz_off..], cells.size);
            if (alignExclusionOutward(base, size)) |aligned| {
                try addReservedRegionLocked(aligned);
            }
        }
    }
}

pub fn nextPastExclusionLocked(
    cand: Region,
    hv: Region,
    meta: Region,
    rootvm: ?Region,
) ?usize {
    var skip_end: ?usize = null;
    if (cand.overlaps(hv)) skip_end = hv.end();
    if (cand.overlaps(meta)) {
        skip_end = if (skip_end) |e| @max(e, meta.end()) else meta.end();
    }
    if (rootvm) |rvm| {
        if (cand.overlaps(rvm)) {
            skip_end = if (skip_end) |e| @max(e, rvm.end()) else rvm.end();
        }
    }
    const st = &physmem.phys_mem_state;
    for (st.reserved_regions[0..st.reserved_count]) |rsv| {
        if (cand.overlaps(rsv)) {
            skip_end = if (skip_end) |e| @max(e, rsv.end()) else rsv.end();
        }
    }
    const raw = skip_end orelse return null;
    const max_alignable = std.math.maxInt(usize) - (PageSize - 1);
    if (raw > max_alignable) return std.math.maxInt(usize);
    return std.mem.alignForward(usize, raw, PageSize);
}

pub fn placeMmodeBlockLocked(
    active: []const Region,
    preferred_base: usize,
    size: usize,
    hv_reg: Region,
    meta_reg: Region,
    rootvm_region: ?Region,
) usize {
    if (size == 0) return 0;
    if (preferred_base != 0) {
        if (alignForwardChecked(preferred_base)) |pref| {
            if (std.math.add(usize, pref, size)) |pref_end| {
                const pref_reg = Region{ .base = pref, .size = size };
                for (active) |reg| {
                    if (pref >= reg.base and pref_end <= reg.end() and
                        nextPastExclusionLocked(
                            pref_reg,
                            hv_reg,
                            meta_reg,
                            rootvm_region,
                        ) == null)
                    {
                        return pref;
                    }
                }
            } else |_| {}
        }
    }

    for (active) |reg| {
        var cand = alignForwardChecked(reg.base) orelse continue;
        while (true) {
            const cand_end = std.math.add(usize, cand, size) catch break;
            if (cand_end > reg.end()) break;
            const cand_reg = Region{ .base = cand, .size = size };
            if (nextPastExclusionLocked(
                cand_reg,
                hv_reg,
                meta_reg,
                rootvm_region,
            )) |next_b| {
                if (next_b <= cand) break;
                cand = next_b;
                continue;
            }
            return cand;
        }
    }
    return 0;
}

pub fn populateRegionsLocked(device_tree: *dt.DeviceTree) !void {
    physmem.phys_mem_state.hv_region = computeHvRegion(device_tree);
    physmem.phys_mem_state.mmode_carveout = physmem.phys_mem_state.hv_region;
    physmem.phys_mem_state.meta_region = .{ .base = 0, .size = 0 };
    physmem.phys_mem_state.dyn_slab_region = .{ .base = 0, .size = 0 };
    physmem.phys_mem_state.region_count = 0;

    try populateReservedRegionsLocked(device_tree);

    var it = device_tree.iter("/", 1);
    while (it.next()) |path| {
        const base_name = std.fs.path.basename(path);
        if (!std.mem.eql(u8, base_name, "memory") and
            !std.mem.startsWith(u8, base_name, "memory@")) continue;
        const reg_prop = device_tree.getProperty(path, "reg") catch continue;
        const cells = device_tree.getAddressSizeCells("/");
        if ((cells.address != 1 and cells.address != 2) or
            (cells.size != 1 and cells.size != 2)) continue;
        const data = reg_prop.data orelse continue;
        const entry_size = (cells.address + cells.size) * @sizeOf(u32);
        var i: usize = 0;
        while (i + entry_size <= data.len) : (i += entry_size) {
            const base = try readCells(data[i..], cells.address);
            const sz_off = i + cells.address * @sizeOf(u32);
            const size = try readCells(data[sz_off..], cells.size);
            const st = &physmem.phys_mem_state;
            if (st.region_count < physmem.max_regions) {
                st.regions[st.region_count] = .{
                    .base = @intCast(base),
                    .size = @intCast(size),
                };
                st.region_count += 1;
            }
        }
    }
}

pub fn readCells(data: []const u8, count: usize) !u64 {
    if (count == 1) {
        if (data.len < @sizeOf(u32)) return error.OutOfBounds;
        return std.mem.readInt(u32, data[0..@sizeOf(u32)], .big);
    }
    if (count == 2) {
        if (data.len < @sizeOf(u64)) return error.OutOfBounds;
        return std.mem.readInt(u64, data[0..@sizeOf(u64)], .big);
    }
    return error.WidthUnsupported;
}

pub fn clipExclusion(
    cur: usize,
    excl_base: usize,
    excl_end: usize,
    next_step: *usize,
    skip: *bool,
) void {
    if (excl_base >= excl_end) return;
    if (cur >= excl_base and cur < excl_end) {
        if (excl_end > next_step.* or !skip.*) {
            next_step.* = excl_end;
            skip.* = true;
        }
    } else if (excl_base >= cur and excl_base < next_step.*) {
        next_step.* = excl_base;
    }
}

pub fn addRamBlock(
    ram: Region,
    hv: Region,
    meta: Region,
    dyn_slab: Region,
    rootvm: ?Region,
    reserved: []const Region,
) !void {
    var current_base = ram.base;
    const ram_end = ram.end();
    while (current_base < ram_end) {
        var next_step = ram_end;
        var skip = false;
        clipExclusion(current_base, hv.base, hv.end(), &next_step, &skip);
        clipExclusion(current_base, meta.base, meta.end(), &next_step, &skip);
        clipExclusion(
            current_base,
            dyn_slab.base,
            dyn_slab.end(),
            &next_step,
            &skip,
        );
        if (rootvm) |rvm| {
            clipExclusion(current_base, rvm.base, rvm.end(), &next_step, &skip);
        }
        for (reserved) |r| {
            clipExclusion(current_base, r.base, r.end(), &next_step, &skip);
        }
        if (!skip) {
            var addr = alignForwardChecked(current_base) orelse break;
            while (true) {
                const pg_end = std.math.add(usize, addr, PageSize) catch break;
                if (pg_end > next_step) break;
                var order: u8 = 0;
                while (order + 1 < physmem.max_order) {
                    const n_sz = (@as(usize, 1) << @intCast(order + 1)) *
                        PageSize;
                    const n_end = std.math.add(usize, addr, n_sz) catch break;
                    if ((addr & (n_sz - 1)) == 0 and n_end <= next_step) {
                        order += 1;
                    } else break;
                }
                physmem.pushFreeBlock(addr, order);
                const step = (@as(usize, 1) << @intCast(order)) * PageSize;
                addr = std.math.add(usize, addr, step) catch break;
            }
        }
        if (next_step <= current_base) break;
        current_base = next_step;
    }
}

pub fn discoverMemoryRegions(device_tree: *dt.DeviceTree) !void {
    const lock_ms = physmem.phys_mem_state.lock.lock();
    defer physmem.phys_mem_state.lock.unlock(lock_ms);
    try populateRegionsLocked(device_tree);
}

pub const discoverRegions = discoverMemoryRegions;

pub fn getDiscoveredRamBytes() usize {
    const lock_ms = physmem.phys_mem_state.lock.lock();
    defer physmem.phys_mem_state.lock.unlock(lock_ms);
    var total: usize = 0;
    for (0..physmem.phys_mem_state.region_count) |i| {
        const reg_sz = physmem.phys_mem_state.regions[i].size;
        total = std.math.add(usize, total, reg_sz) catch
            std.math.maxInt(usize);
    }
    return total;
}

fn prevBeforeExclusionLocked(cand: Region, hv: Region) ?usize {
    var lowest_base: ?usize = null;
    if (cand.overlaps(hv)) lowest_base = hv.base;
    const st = &physmem.phys_mem_state;
    for (st.reserved_regions[0..st.reserved_count]) |rsv| {
        if (cand.overlaps(rsv)) {
            lowest_base = if (lowest_base) |b|
                @min(b, rsv.base)
            else
                rsv.base;
        }
    }
    return lowest_base;
}

pub fn findContiguousRegion(size: usize) !Region {
    if (size == 0) return PhysMemError.OutOfMemory;
    const lock_ms = physmem.phys_mem_state.lock.lock();
    defer physmem.phys_mem_state.lock.unlock(lock_ms);
    if (physmem.phys_mem_state.region_count == 0) {
        return PhysMemError.NoRAMFound;
    }
    const hv = physmem.phys_mem_state.hv_region;
    const empty_reg = Region{ .base = 0, .size = 0 };
    for (0..physmem.phys_mem_state.region_count) |i| {
        const reg = physmem.phys_mem_state.regions[i];
        if (reg.size < size) continue;
        var top_limit = reg.end();
        while (top_limit >= size) {
            const top_base =
                std.mem.alignBackward(usize, top_limit - size, PageSize);
            if (top_base < reg.base) break;
            const top_cand = Region{ .base = top_base, .size = size };
            if (prevBeforeExclusionLocked(top_cand, hv)) |excl_base| {
                const aligned_lim =
                    std.mem.alignBackward(usize, excl_base, PageSize);
                if (aligned_lim >= top_limit) break;
                top_limit = aligned_lim;
                continue;
            }
            if (!physmem.isHypervisorMemory(top_base, size)) return top_cand;
            if (top_limit < PageSize) break;
            top_limit -= PageSize;
        }
        var base = alignForwardChecked(reg.base) orelse continue;
        while (true) {
            const end = std.math.add(usize, base, size) catch break;
            if (end > reg.end()) break;
            const cand = Region{ .base = base, .size = size };
            if (nextPastExclusionLocked(cand, hv, empty_reg, null)) |next_b| {
                if (next_b <= base) break;
                base = next_b;
                continue;
            }
            if (!physmem.isHypervisorMemory(base, size)) return cand;
            base = std.math.add(usize, base, PageSize) catch break;
        }
    }
    return PhysMemError.OutOfMemory;
}

test "FDT discovery, /reserved-memory exclusions, and contiguous M-mode" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const alloc = testing.allocator;

    const buf32 = [_]u8{ 0x80, 0x00, 0x00, 0x00 };
    try testing.expectEqual(@as(u64, 0x80000000), try readCells(&buf32, 1));
    var next_step: usize = 0x80004000;
    var skip = false;
    clipExclusion(0x80000000, 0x80000000, 0x80002000, &next_step, &skip);
    try testing.expect(skip and next_step == 0x80002000);

    const saved_hv_s = physmem.test_hv_start;
    const saved_hv_e = physmem.test_hv_end;
    const saved_uart = riscv.uart_base;
    defer {
        physmem.test_hv_start = saved_hv_s;
        physmem.test_hv_end = saved_hv_e;
        riscv.uart_base = saved_uart;
        physmem.phys_mem_state = .{};
    }
    riscv.uart_base = 0x10000000;
    try testing.expect(physmem.isHostUart(0x10000000, PageSize));
    try testing.expect(!physmem.isHostUart(0x10001000, PageSize));

    const backing_sz: usize = 6 * 1024 * 1024;
    const raw = try alloc.alloc(u8, backing_sz + PageSize);
    defer alloc.free(raw);
    const rb = std.mem.alignForward(usize, @intFromPtr(raw.ptr), PageSize);
    physmem.test_hv_start = rb + 0x1_0000;
    physmem.test_hv_end = rb + 0x2_0000;

    const tree = try dt.DeviceTree.init(alloc);
    defer tree.deinit();
    const P = dt.DeviceTreeProperty;
    try tree.editProperty("/", "#address-cells", try P.fromU32(alloc, 2));
    try tree.editProperty("/", "#size-cells", try P.fromU32(alloc, 2));
    const mem_reg = try P.fromMultiU64(alloc, &.{ rb, backing_sz });
    try tree.editProperty("/memory@0", "reg", mem_reg);
    try tree.addReservedMemory(rb + 0x200, 0x500);
    const rsv_dt_base = rb + backing_sz - 0x3800;
    const rm = "/reserved-memory";
    try tree.editProperty(rm, "#address-cells", try P.fromU32(alloc, 2));
    try tree.editProperty(rm, "#size-cells", try P.fromU32(alloc, 2));
    const rsv_p = try P.fromMultiU64(alloc, &.{ rsv_dt_base, 0x1200 });
    try tree.editProperty("/reserved-memory/opensbi@top", "reg", rsv_p);

    try discoverMemoryRegions(tree);
    try testing.expectEqual(backing_sz, getDiscoveredRamBytes());
    const rsv_hdr = Region{ .base = rb, .size = PageSize };
    const rsv_dt = Region{
        .base = std.mem.alignBackward(usize, rsv_dt_base, PageSize),
        .size = 2 * PageSize,
    };
    const rootvm_reg = try findContiguousRegion(16 * PageSize);
    try testing.expect(!rootvm_reg.overlaps(rsv_hdr));
    try testing.expect(!rootvm_reg.overlaps(rsv_dt));
    try testing.expect(!rootvm_reg.overlaps(physmem.getHvRegion()));

    try physmem.init(tree, rootvm_reg);
    const hv = physmem.getHvRegion();
    const meta = physmem.getMetaRegion();
    const carve = physmem.getMmodeCarveout();
    try testing.expect(meta.size > 0 and meta.size % PageSize == 0);
    try testing.expectEqual(hv.end(), meta.base);
    try testing.expectEqual(meta.end(), carve.end());
    try testing.expect(!meta.overlaps(rsv_hdr) and !meta.overlaps(rsv_dt));
    try testing.expect(physmem.isHypervisorMemory(meta.base, PageSize));

    var count: usize = 0;
    while (physmem.allocPage()) |page| {
        const pg = Region{ .base = page, .size = PageSize };
        try testing.expect(!pg.overlaps(hv) and !pg.overlaps(meta));
        try testing.expect(!pg.overlaps(rootvm_reg));
        try testing.expect(!pg.overlaps(rsv_hdr) and !pg.overlaps(rsv_dt));
        count += 1;
    } else |_| {}
    try testing.expect(count > 0);
}
