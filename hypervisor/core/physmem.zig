// Physical memory management routines.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("atomic.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const debug = @import("debug.zig");
const dt = @import("dt.zig");
const pcore = @import("pcore.zig");

pub const discovery = @import("physmem/discovery.zig");
pub const regions_mod = @import("physmem/regions.zig");

pub extern const __hypervisor_start: u8;
pub extern const __hypervisor_end: u8;

pub var test_hv_start = if (builtin.is_test) @as(usize, 0x80000000) else 0;
pub var test_hv_end = if (builtin.is_test) @as(usize, 0x80010000) else 0;

pub const PageSize: usize = 0x1000; // 4 KiB pages.
pub const PhysMemError = error{ NoRAMFound, OutOfMemory };
pub const Region = regions_mod.Region;

pub const PageFlags = struct {
    pub const free: u8 = 1 << 0;
    pub const cow: u8 = 1 << 1;
};

pub const PageDescriptor = struct { refcount: u32, flags: u8, order: u8 };
pub const max_regions = 16;
pub const max_reserved_regions = 64;
pub const max_order = 20; // Up to 2^19 pages = 2 GiB contiguous.
const PageStackNode = struct { next: ?*PageStackNode };
const DYN_SLAB_OVERHEAD: usize = 64 * 1024;

pub const PhysMemState = struct {
    has_h_extension: bool = false,
    free_lists: [max_order]?*PageStackNode = @splat(null),
    regions: [max_regions]Region = undefined,
    region_count: usize = 0,
    reserved_regions: [max_reserved_regions]Region =
        @splat(.{ .base = 0, .size = 0 }),
    reserved_count: usize = 0,
    ram_base: usize = 0,
    ram_size: usize = 0,
    total_pages: usize = 0,
    free_pages: usize = 0,
    initial_pool_pages: usize = 0,
    meta_bytes: usize = 0,
    rootvm_bytes: usize = 0,
    metadata: []PageDescriptor = &.{},
    hv_region: Region = .{ .base = 0, .size = 0 },
    meta_region: Region = .{ .base = 0, .size = 0 },
    dyn_slab_region: Region = .{ .base = 0, .size = 0 },
    mmode_carveout: Region = .{ .base = 0, .size = 0 },
    shared_zero_page: usize = 0,
    lock: atomic.NamedSpinLock =
        atomic.NamedSpinLock.init("Physical memory lock"),
};

pub var phys_mem_state = PhysMemState{};

pub const computeHvRegion = discovery.computeHvRegion;
pub const populateRegionsLocked = discovery.populateRegionsLocked;
pub const readCells = discovery.readCells;
pub const discoverMemoryRegions = discovery.discoverMemoryRegions;
pub const discoverRegions = discovery.discoverRegions;
pub const getDiscoveredRamBytes = discovery.getDiscoveredRamBytes;
pub const findContiguousRegion = discovery.findContiguousRegion;

pub const getTotalRamBytes = regions_mod.getTotalRamBytes;
pub const getFreeRamBytes = regions_mod.getFreeRamBytes;
pub const getHvRegion = regions_mod.getHvRegion;
pub const getMetaRegion = regions_mod.getMetaRegion;
pub const getDynSlabRegion = regions_mod.getDynSlabRegion;
pub const getMmodeCarveout = regions_mod.getMmodeCarveout;
pub const getReservedRegions = regions_mod.getReservedRegions;
pub const collectMmodePrivateRegions = regions_mod.collectMmodePrivateRegions;
pub const getRamBase = regions_mod.getRamBase;
pub const isManaged = regions_mod.isManaged;
pub const isMmio = regions_mod.isMmio;
pub const hostUartRegion = regions_mod.hostUartRegion;
pub const isHostUart = regions_mod.isHostUart;
pub const isHypervisorMemory = regions_mod.isHypervisorMemory;
pub const isRam = regions_mod.isRam;
pub const overlapsRam = regions_mod.overlapsRam;

pub const TestState = struct {
    allocator: std.mem.Allocator,
    metadata: []PageDescriptor,
    raw_ram: []u8,

    pub fn deinit(self: *TestState) void {
        const lock_ms = phys_mem_state.lock.lock();
        defer phys_mem_state.lock.unlock(lock_ms);
        self.allocator.free(self.metadata);
        self.allocator.free(self.raw_ram);
        phys_mem_state = PhysMemState{};
    }
};

pub fn initForTest(allocator: std.mem.Allocator, num_pages: usize) !TestState {
    const metadata = try allocator.alloc(PageDescriptor, num_pages);
    @memset(std.mem.sliceAsBytes(metadata), 0);
    const align_pad = if (num_pages >= 512) 512 * PageSize else 16 * PageSize;
    const raw_ram = try allocator.alloc(u8, num_pages * PageSize + align_pad);
    const aligned_base =
        std.mem.alignForward(usize, @intFromPtr(raw_ram.ptr), align_pad);
    const lock_ms = phys_mem_state.lock.lock();
    defer phys_mem_state.lock.unlock(lock_ms);
    const hv_reg = Region{ .base = 0x80000000, .size = 0x200000 };
    phys_mem_state = .{
        .has_h_extension = true,
        .ram_base = aligned_base,
        .ram_size = num_pages * PageSize,
        .total_pages = num_pages,
        .initial_pool_pages = num_pages,
        .metadata = metadata,
        .region_count = 1,
        .hv_region = hv_reg,
        .mmode_carveout = hv_reg,
    };
    phys_mem_state.regions[0] = .{
        .base = phys_mem_state.ram_base,
        .size = phys_mem_state.ram_size,
    };
    for (0..num_pages) |i| {
        pushFreeBlockLocked(phys_mem_state.ram_base + i * PageSize, 0);
    }
    return .{
        .allocator = allocator,
        .metadata = metadata,
        .raw_ram = raw_ram,
    };
}

// Initialize physical memory management using the device tree.
pub fn init(device_tree: *dt.DeviceTree, rootvm_region: ?Region) !void {
    phys_mem_state.has_h_extension = riscv.hasHExtension();
    if (phys_mem_state.region_count == 0) {
        try populateRegionsLocked(device_tree);
    } else {
        phys_mem_state.hv_region = computeHvRegion(device_tree);
        try discovery.populateReservedRegionsLocked(device_tree);
    }
    const hv_reg = phys_mem_state.hv_region;
    const active = phys_mem_state.regions[0..phys_mem_state.region_count];
    var min_ram: usize = std.math.maxInt(usize);
    var max_ram: usize = 0;
    for (active) |reg| {
        const min_r: usize = @min(min_ram, reg.base);
        const max_r: usize = @max(max_ram, reg.end());
        min_ram = min_r;
        max_ram = max_r;
    }
    if (max_ram == 0) return PhysMemError.NoRAMFound;
    phys_mem_state.ram_base = min_ram;
    phys_mem_state.ram_size = max_ram - min_ram;
    phys_mem_state.total_pages = phys_mem_state.ram_size / PageSize;
    phys_mem_state.free_lists = @splat(null);
    @atomicStore(usize, &phys_mem_state.free_pages, 0, .release);

    const meta_sz = phys_mem_state.total_pages * @sizeOf(PageDescriptor);
    const meta_aligned_sz = std.mem.alignForward(usize, meta_sz, PageSize);
    phys_mem_state.meta_bytes = meta_aligned_sz;
    phys_mem_state.rootvm_bytes = if (rootvm_region) |rvm| rvm.size else 0;

    const empty_reg = Region{ .base = 0, .size = 0 };
    const meta_phys = discovery.placeMmodeBlockLocked(
        active,
        hv_reg.end(),
        meta_aligned_sz,
        hv_reg,
        empty_reg,
        rootvm_region,
    );
    if (meta_phys == 0 and meta_aligned_sz > 0) {
        return PhysMemError.OutOfMemory;
    }
    const meta_reg = Region{ .base = meta_phys, .size = meta_aligned_sz };
    phys_mem_state.meta_region = meta_reg;

    const dt_cpus = device_tree.countCpus();
    const extra_cpus: usize = if (dt_cpus > riscv.STATIC_PHYS_CORES)
        dt_cpus - riscv.STATIC_PHYS_CORES
    else
        0;
    const per_dyn = pcore.DYNAMIC_CORE_STACK_SIZE +
        pcore.DYNAMIC_CORE_HEAP_SIZE + DYN_SLAB_OVERHEAD;
    const dyn_sz = std.mem.alignForward(usize, extra_cpus * per_dyn, PageSize);
    const dyn_phys = discovery.placeMmodeBlockLocked(
        active,
        meta_reg.end(),
        dyn_sz,
        hv_reg,
        meta_reg,
        rootvm_region,
    );
    if (dyn_sz > 0 and dyn_phys == 0) return PhysMemError.OutOfMemory;
    const dyn_reg = Region{ .base = dyn_phys, .size = dyn_sz };
    phys_mem_state.dyn_slab_region = dyn_reg;

    var carve_end = hv_reg.end();
    if (meta_reg.size > 0 and meta_reg.base == carve_end) {
        carve_end = meta_reg.end();
    }
    if (dyn_reg.size > 0 and dyn_reg.base == carve_end) {
        carve_end = dyn_reg.end();
    }
    phys_mem_state.mmode_carveout = .{
        .base = hv_reg.base,
        .size = carve_end - hv_reg.base,
    };

    if (meta_phys != 0) {
        const meta_ptr: [*]PageDescriptor = @ptrFromInt(meta_phys);
        phys_mem_state.metadata = meta_ptr[0..phys_mem_state.total_pages];
        @memset(std.mem.sliceAsBytes(phys_mem_state.metadata), 0);
    }

    const reserved =
        phys_mem_state.reserved_regions[0..phys_mem_state.reserved_count];
    for (active) |reg| {
        try discovery.addRamBlock(
            reg,
            hv_reg,
            meta_reg,
            dyn_reg,
            rootvm_region,
            reserved,
        );
    }
    phys_mem_state.initial_pool_pages =
        @atomicLoad(usize, &phys_mem_state.free_pages, .acquire);
}

pub const MemAccounting = struct {
    initial_pool_bytes: usize,
    free_pool_bytes: usize,
    hv_region_bytes: usize,
    meta_bytes: usize,
    rootvm_bytes: usize,
};

pub fn getMemAccounting() MemAccounting {
    const free_p = @atomicLoad(usize, &phys_mem_state.free_pages, .acquire);
    return .{
        .initial_pool_bytes = phys_mem_state.initial_pool_pages * PageSize,
        .free_pool_bytes = free_p * PageSize,
        .hv_region_bytes = phys_mem_state.hv_region.size,
        .meta_bytes = phys_mem_state.meta_bytes,
        .rootvm_bytes = phys_mem_state.rootvm_bytes,
    };
}

fn getPageDescriptor(addr: usize) *PageDescriptor {
    if (!isManaged(addr)) @panic("Physical address out of range");
    const idx = (addr - phys_mem_state.ram_base) / PageSize;
    return &phys_mem_state.metadata[idx];
}

pub fn pushFreeBlock(addr: usize, order: u8) void {
    const lock_ms = phys_mem_state.lock.lock();
    defer phys_mem_state.lock.unlock(lock_ms);
    pushFreeBlockLocked(addr, order);
}

pub fn allocPageSelection(order: u8) !usize {
    const lock_ms = phys_mem_state.lock.lock();
    defer phys_mem_state.lock.unlock(lock_ms);
    var o = order;
    while (o < max_order) : (o += 1) {
        if (phys_mem_state.free_lists[o]) |node| {
            phys_mem_state.free_lists[o] = node.next;
            const take_pages = @as(usize, 1) << @intCast(o);
            const cur_free =
                @atomicLoad(usize, &phys_mem_state.free_pages, .monotonic);
            @atomicStore(
                usize,
                &phys_mem_state.free_pages,
                cur_free - take_pages,
                .release,
            );
            const addr = @intFromPtr(node);
            while (o > order) {
                o -= 1;
                const buddy = addr + (@as(usize, 1) << @intCast(o)) * PageSize;
                pushFreeBlockLocked(buddy, o);
            }
            const desc = getPageDescriptor(addr);
            desc.flags &= ~PageFlags.free;
            desc.order = order;
            @atomicStore(u32, &desc.refcount, 1, .release);
            const block_bytes = (@as(usize, 1) << @intCast(order)) * PageSize;
            std.crypto.secureZero(
                u8,
                @as([*]u8, @ptrFromInt(addr))[0..block_bytes],
            );
            return addr;
        }
    }
    return PhysMemError.OutOfMemory;
}

pub fn allocPage() !usize {
    return try allocPageSelection(0);
}

pub fn getSharedZeroPage() PhysMemError!usize {
    const cur = @atomicLoad(usize, &phys_mem_state.shared_zero_page, .acquire);
    if (cur != 0) return cur;
    const pg = try allocPage();
    if (@cmpxchgStrong(
        usize,
        &phys_mem_state.shared_zero_page,
        0,
        pg,
        .acq_rel,
        .acquire,
    )) |existing| {
        decrementPageRef(pg);
        return existing;
    }
    return pg;
}

pub fn freePage(addr: usize) void {
    decrementPageRef(addr);
}

pub fn getPageRef(addr: usize) u32 {
    if (!isManaged(addr)) return 0;
    return @atomicLoad(u32, &getPageDescriptor(addr).refcount, .seq_cst);
}

pub fn incrementPageRef(addr: usize) void {
    if (!isManaged(addr)) return;
    _ = @atomicRmw(u32, &getPageDescriptor(addr).refcount, .Add, 1, .seq_cst);
}

pub fn decrementPageRef(addr: usize) void {
    if (!isManaged(addr)) return;
    const desc = getPageDescriptor(addr);
    var old = @atomicLoad(u32, &desc.refcount, .acquire);
    while (true) {
        if (old == 0) {
            debug.printf(
                "WARN: Refcount underflow avoided for HPA 0x{x}\n",
                .{addr},
            );
            return;
        }
        old = @cmpxchgWeak(
            u32,
            &desc.refcount,
            old,
            old - 1,
            .seq_cst,
            .acquire,
        ) orelse break;
    }
    if (old == 1) {
        const order = desc.order;
        const block_bytes = (@as(usize, 1) << @intCast(order)) * PageSize;
        std.crypto.secureZero(
            u8,
            @as([*]u8, @ptrFromInt(addr))[0..block_bytes],
        );
        const lock_ms = phys_mem_state.lock.lock();
        defer phys_mem_state.lock.unlock(lock_ms);
        pushFreeBlockLocked(addr, order);
    }
}

fn pushFreeBlockLocked(addr: usize, order: u8) void {
    var current_addr = addr;
    var o = order;
    const ram_end = std.math.add(
        usize,
        phys_mem_state.ram_base,
        phys_mem_state.ram_size,
    ) catch std.math.maxInt(usize);
    while (o + 1 < max_order) {
        const block_size = (@as(usize, 1) << @intCast(o)) * PageSize;
        const buddy_addr = current_addr ^ block_size;
        const buddy_end = std.math.add(usize, buddy_addr, block_size) catch
            break;
        if (buddy_addr < phys_mem_state.ram_base or
            buddy_end > ram_end or
            !isRam(buddy_addr, block_size) or
            isHypervisorMemory(buddy_addr, block_size)) break;
        const buddy_desc = getPageDescriptor(buddy_addr);
        if (buddy_desc.flags & PageFlags.free == 0 or buddy_desc.order != o) {
            break;
        }
        removeFromFreeList(buddy_addr, o);
        current_addr = @min(current_addr, buddy_addr);
        o += 1;
    }
    const desc = getPageDescriptor(current_addr);
    desc.flags |= PageFlags.free;
    desc.order = o;
    const node: *PageStackNode = @ptrFromInt(current_addr);
    node.next = phys_mem_state.free_lists[o];
    phys_mem_state.free_lists[o] = node;
    const add_pages = @as(usize, 1) << @intCast(o);
    const cur_free = @atomicLoad(usize, &phys_mem_state.free_pages, .monotonic);
    @atomicStore(
        usize,
        &phys_mem_state.free_pages,
        cur_free + add_pages,
        .release,
    );
}

fn removeFromFreeList(addr: usize, order: u8) void {
    var prev: ?*PageStackNode = null;
    var current = phys_mem_state.free_lists[order];
    while (current) |node| : ({
        prev = node;
        current = node.next;
    }) {
        if (@intFromPtr(node) == addr) {
            if (prev) |p|
                p.next = node.next
            else
                phys_mem_state.free_lists[order] = node.next;
            const sub_pages = @as(usize, 1) << @intCast(order);
            const cur_free =
                @atomicLoad(usize, &phys_mem_state.free_pages, .monotonic);
            @atomicStore(
                usize,
                &phys_mem_state.free_pages,
                cur_free - sub_pages,
                .release,
            );
            getPageDescriptor(addr).flags &= ~PageFlags.free;
            return;
        }
    }
}

pub fn allocContiguousPages(num_pages: usize) PhysMemError!usize {
    if (num_pages == 0) return PhysMemError.OutOfMemory;
    if (num_pages == 1) return allocPage();
    var order: u8 = 0;
    while ((@as(usize, 1) << @intCast(order)) < num_pages) : (order += 1) {
        if (order + 1 >= max_order) return PhysMemError.OutOfMemory;
    }
    const base = try allocPageSelection(order);
    const total_pages: usize = @as(usize, 1) << @intCast(order);
    {
        const lock_ms = phys_mem_state.lock.lock();
        defer phys_mem_state.lock.unlock(lock_ms);
        for (0..total_pages) |i| {
            const desc = getPageDescriptor(base + (i * PageSize));
            desc.order = 0;
            desc.flags = 0;
            @atomicStore(u32, &desc.refcount, 1, .release);
        }
    }
    for (num_pages..total_pages) |j| {
        decrementPageRef(base + (j * PageSize));
    }
    return base;
}

test "buddy allocator, refcounting, and non-power-of-two end bounds" {
    _ = discovery;
    _ = regions_mod;
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const alloc = testing.allocator;

    var phys_test = try initForTest(alloc, 12);
    defer phys_test.deinit();

    const ram_base = getRamBase();
    const ram_end = ram_base + 12 * PageSize;
    var pages: [12]usize = undefined;
    for (0..12) |i| {
        pages[i] = try allocPage();
        try testing.expect(pages[i] >= ram_base and
            pages[i] + PageSize <= ram_end);
        try testing.expectEqual(@as(u32, 1), getPageRef(pages[i]));
    }
    try testing.expectError(PhysMemError.OutOfMemory, allocPage());
    for (pages) |p| freePage(p);
    try testing.expectEqual(@as(usize, 12 * PageSize), getFreeRamBytes());

    const c_base = try allocContiguousPages(3);
    try testing.expect(overlapsRam(c_base, 3 * PageSize));
    try testing.expectEqual(@as(usize, 9), phys_mem_state.free_pages);
    for (0..3) |idx| decrementPageRef(c_base + (idx * PageSize));
    try testing.expectEqual(@as(usize, 12), phys_mem_state.free_pages);
}
