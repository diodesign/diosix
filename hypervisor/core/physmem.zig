// Physical memory management routines.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("atomic.zig");
const hal = @import("hal.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const debug = @import("debug.zig");
const dt = @import("dt.zig");
const pcore = @import("pcore.zig");
const window = @import("physmem/window.zig");

pub const buddy = @import("physmem/buddy.zig");
pub const discovery = @import("physmem/discovery.zig");
pub const regions_mod = @import("physmem/regions.zig");

pub extern const __hypervisor_start: u8;
pub extern const __hypervisor_end: u8;

pub var test_hv_start: usize =
    if (builtin.is_test or hal.backend == .proof) 0x80000000 else 0;
pub var test_hv_end: usize =
    if (builtin.is_test or hal.backend == .proof) 0x80010000 else 0;

pub const PageSize: usize = 0x1000; // 4 KiB pages.
pub const PhysMemError = error{ NoRAMFound, OutOfMemory };
pub const Region = regions_mod.Region;

pub const PageFlags = buddy.PageFlags;
pub const PageDescriptor = buddy.PageDescriptor;
pub const max_regions: usize = if (hal.backend == .proof) 4 else 16;
pub const max_reserved_regions: usize = if (hal.backend == .proof) 4 else 64;
pub const max_order: u8 = if (hal.backend == .proof) 2 else 20;
const PageStackNode = struct { next: ?*PageStackNode };
const DYN_SLAB_OVERHEAD: usize = 64 * 1024;

pub const PhysMemState = struct {
    has_h_extension: bool = false,
    free_lists: [max_order]?usize = @splat(null),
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

    const max_alignable = std.math.maxInt(usize) - (PageSize - 1);
    const meta_sz = std.math.mul(
        usize,
        phys_mem_state.total_pages,
        @sizeOf(PageDescriptor),
    ) catch return PhysMemError.OutOfMemory;
    if (meta_sz > max_alignable) return PhysMemError.OutOfMemory;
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
    const dyn_raw = std.math.mul(usize, extra_cpus, per_dyn) catch
        return PhysMemError.OutOfMemory;
    if (dyn_raw > max_alignable) return PhysMemError.OutOfMemory;
    const dyn_sz = std.mem.alignForward(usize, dyn_raw, PageSize);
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
        if (comptime hal.backend == .proof) {
            phys_mem_state.metadata =
                window.proof.buddyAllocMeta(phys_mem_state.total_pages);
        } else {
            const meta_ptr: [*]PageDescriptor = @ptrFromInt(meta_phys);
            phys_mem_state.metadata = meta_ptr[0..phys_mem_state.total_pages];
            @memset(std.mem.sliceAsBytes(phys_mem_state.metadata), 0);
        }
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

const BuddyHooks = struct {
    pub const page_size: usize = PageSize;
    pub const max_order: u8 = @import("physmem.zig").max_order;

    pub fn readNext(addr: usize) ?usize {
        if (comptime hal.backend == .proof) {
            return window.proof.buddyReadNext(
                addr,
                phys_mem_state.ram_base,
                phys_mem_state.total_pages,
            );
        }
        const node: *const PageStackNode = @ptrFromInt(addr);
        return if (node.next) |n| @intFromPtr(n) else null;
    }

    pub fn writeNext(addr: usize, next: ?usize) void {
        if (comptime hal.backend == .proof) {
            window.proof.buddyWriteNext(
                addr,
                next,
                phys_mem_state.ram_base,
                phys_mem_state.total_pages,
            );
            return;
        }
        const node: *PageStackNode = @ptrFromInt(addr);
        node.next = if (next) |n| @ptrFromInt(n) else null;
    }

    pub fn zeroBlock(addr: usize, order: u8) void {
        if (comptime hal.backend == .proof) {
            window.proof.buddyZeroBlock(
                addr,
                order,
                phys_mem_state.ram_base,
                phys_mem_state.total_pages,
            );
            return;
        }
        const block_bytes = buddy.bytesForOrder(order, PageSize) orelse return;
        std.crypto.secureZero(
            u8,
            @as([*]u8, @ptrFromInt(addr))[0..block_bytes],
        );
    }

    pub fn isValidRam(addr: usize, bytes: usize) bool {
        return isRam(addr, bytes) and !isHypervisorMemory(addr, bytes);
    }

    pub fn onRefUnderflow(addr: usize) void {
        if (comptime hal.backend == .proof) {
            window.proof.buddyOnRefUnderflow();
            return;
        }
        debug.printf(
            "WARN: Refcount underflow avoided for HPA 0x{x}\n",
            .{addr},
        );
    }
};

const Buddy = buddy.BuddyKernel(BuddyHooks);

fn buddyPool() buddy.PoolView(max_order) {
    return .{
        .free_lists = &phys_mem_state.free_lists,
        .ram_base = phys_mem_state.ram_base,
        .ram_size = phys_mem_state.ram_size,
        .total_pages = phys_mem_state.total_pages,
        .free_pages = &phys_mem_state.free_pages,
        .metadata = phys_mem_state.metadata,
    };
}

pub fn pushFreeBlock(addr: usize, order: u8) void {
    const lock_ms = phys_mem_state.lock.lock();
    defer phys_mem_state.lock.unlock(lock_ms);
    pushFreeBlockLocked(addr, order);
}

pub fn allocPageSelection(order: u8) !usize {
    const lock_ms = phys_mem_state.lock.lock();
    defer phys_mem_state.lock.unlock(lock_ms);
    const pool = buddyPool();
    return Buddy.allocOrderLocked(&pool, order) catch
        PhysMemError.OutOfMemory;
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
    const pool = buddyPool();
    return Buddy.getRef(&pool, addr);
}

pub fn incrementPageRef(addr: usize) void {
    if (!isManaged(addr)) return;
    const pool = buddyPool();
    Buddy.incRef(&pool, addr);
}

pub fn decrementPageRef(addr: usize) void {
    if (!isManaged(addr)) return;
    const pool = buddyPool();
    if (Buddy.decRefZero(&pool, addr)) |order| {
        const lock_ms = phys_mem_state.lock.lock();
        defer phys_mem_state.lock.unlock(lock_ms);
        pushFreeBlockLocked(addr, order);
    }
}

fn pushFreeBlockLocked(addr: usize, order: u8) void {
    const pool = buddyPool();
    Buddy.pushFreeBlockLocked(&pool, addr, order);
}

pub fn allocContiguousPages(num_pages: usize) PhysMemError!usize {
    if (num_pages == 0) return PhysMemError.OutOfMemory;
    if (num_pages == 1) return allocPage();
    const order = buddy.orderForPages(num_pages, max_order) orelse
        return PhysMemError.OutOfMemory;
    const base = try allocPageSelection(order);
    const total_pages = buddy.pagesForOrder(order);
    {
        const lock_ms = phys_mem_state.lock.lock();
        defer phys_mem_state.lock.unlock(lock_ms);
        const pool = buddyPool();
        Buddy.splitContiguousMetadataLocked(&pool, base, order);
    }
    for (num_pages..total_pages) |j| {
        decrementPageRef(base + (j * PageSize));
    }
    return base;
}

test "buddy allocator, refcounting, and non-power-of-two end bounds" {
    _ = buddy;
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
