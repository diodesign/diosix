// Pure physical buddy allocator index, coalescing, and refcount kernel.
//
// Parameterized by storage/zeroing hooks so production `physmem.zig` drives
// real intrusive page free-lists and `secureZero` while CBMC proofs verify the
// exact same state machine over bounded physical page frames.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const PageFlags = struct {
    pub const free: u8 = 1 << 0;
    pub const cow: u8 = 1 << 1;
};

pub const PageDescriptor = struct {
    refcount: u32 = 0,
    flags: u8 = 0,
    order: u8 = 0,
};

pub const BuddyError = error{OutOfMemory};

/// Number of base pages in a block of `order` (`1 << order`), or 0 on overflow.
pub inline fn pagesForOrder(order: u8) usize {
    if (order >= @bitSizeOf(usize)) return 0;
    return @as(usize, 1) << @intCast(order);
}

/// Byte size of a block of `order`, or null on shift/multiplication overflow.
pub inline fn bytesForOrder(order: u8, page_size: usize) ?usize {
    const pages = pagesForOrder(order);
    if (pages == 0 or page_size == 0) return null;
    return std.math.mul(usize, pages, page_size) catch null;
}

/// Smallest order `o < max_ord` with `(1 << o) >= num_pages`, or null.
pub fn orderForPages(num_pages: usize, max_ord: u8) ?u8 {
    if (num_pages == 0 or max_ord == 0) return null;
    var order: u8 = 0;
    while (order < max_ord) : (order += 1) {
        if (order >= @bitSizeOf(usize)) return null;
        if ((@as(usize, 1) << @intCast(order)) >= num_pages) return order;
    }
    return null;
}

/// Translates a page-aligned physical address in `[ram_base, end)` to a
/// descriptor index in `[0, total_pages)`, or returns null if out of bounds
/// or misaligned.
pub inline fn pageIndex(
    addr: usize,
    ram_base: usize,
    total_pages: usize,
    page_size: usize,
) ?usize {
    if (page_size == 0 or addr < ram_base) return null;
    const off = addr - ram_base;
    if ((page_size & (page_size - 1)) == 0) {
        if ((off & (page_size - 1)) != 0) return null;
        const shift: std.math.Log2Int(usize) = @intCast(@ctz(page_size));
        const idx = off >> shift;
        if (idx >= total_pages) return null;
        return idx;
    }
    if ((off % page_size) != 0) return null;
    const idx = off / page_size;
    if (idx >= total_pages) return null;
    return idx;
}

/// Returns the buddy address of `addr` at `order`, or null on overflow.
pub inline fn buddyAddr(addr: usize, order: u8, page_size: usize) ?usize {
    const block_size = bytesForOrder(order, page_size) orelse return null;
    return addr ^ block_size;
}

/// Non-owning view into a buddy pool's mutable free-lists, accounting, and
/// per-page metadata slice.
pub fn PoolView(comptime max_ord: u8) type {
    return struct {
        free_lists: *[max_ord]?usize,
        ram_base: usize,
        ram_size: usize,
        total_pages: usize,
        free_pages: *usize,
        metadata: []PageDescriptor,
    };
}

/// Pure buddy allocator, coalescing, and refcount state machine parameterized
/// over storage and zeroing `Hooks`:
///   - `page_size: usize`
///   - `max_order: u8`
///   - `readNext(addr: usize) ?usize`
///   - `writeNext(addr: usize, next: ?usize) void`
///   - `zeroBlock(addr: usize, order: u8) void`
///   - `isValidRam(addr: usize, bytes: usize) bool`
///   - `onRefUnderflow(addr: usize) void`
pub fn BuddyKernel(comptime Hooks: type) type {
    const page_size = Hooks.page_size;
    const max_order = Hooks.max_order;
    const Pool = PoolView(max_order);
    comptime {
        std.debug.assert(page_size > 0 and (page_size & (page_size - 1)) == 0);
    }
    const page_shift: std.math.Log2Int(usize) = @intCast(@ctz(page_size));

    return struct {
        inline fn blockBytes(order: u8) ?usize {
            const shift_sum = @as(usize, order) + @as(usize, page_shift);
            if (shift_sum >= @bitSizeOf(usize)) return null;
            return @as(usize, 1) << @intCast(shift_sum);
        }

        pub fn getDescriptor(pool: *const Pool, addr: usize) ?*PageDescriptor {
            const idx = pageIndex(
                addr,
                pool.ram_base,
                pool.total_pages,
                page_size,
            ) orelse return null;
            if (idx >= pool.metadata.len) return null;
            return &pool.metadata[idx];
        }

        pub fn removeFromFreeListLocked(
            pool: *const Pool,
            addr: usize,
            order: u8,
        ) bool {
            if (order >= max_order) return false;
            var prev: ?usize = null;
            var current = pool.free_lists[order];
            while (current) |node_addr| {
                const next_addr = Hooks.readNext(node_addr);
                if (node_addr == addr) {
                    if (prev) |p| {
                        Hooks.writeNext(p, next_addr);
                    } else {
                        pool.free_lists[order] = next_addr;
                    }
                    const sub_pages = pagesForOrder(order);
                    const cur_free = @atomicLoad(
                        usize,
                        pool.free_pages,
                        .monotonic,
                    );
                    @atomicStore(
                        usize,
                        pool.free_pages,
                        cur_free -| sub_pages,
                        .release,
                    );
                    if (getDescriptor(pool, addr)) |desc| {
                        desc.flags &= ~PageFlags.free;
                    }
                    return true;
                }
                prev = node_addr;
                current = next_addr;
            }
            return false;
        }

        fn pushDirectLocked(pool: *const Pool, addr: usize, order: u8) void {
            const desc = getDescriptor(pool, addr) orelse return;
            desc.flags |= PageFlags.free;
            desc.order = order;
            Hooks.writeNext(addr, pool.free_lists[order]);
            pool.free_lists[order] = addr;
            const add_pages = pagesForOrder(order);
            const cur_free = @atomicLoad(usize, pool.free_pages, .monotonic);
            @atomicStore(
                usize,
                pool.free_pages,
                cur_free +| add_pages,
                .release,
            );
        }

        pub fn pushFreeBlockLocked(
            pool: *const Pool,
            addr: usize,
            order: u8,
        ) void {
            if (order >= max_order) return;
            const init_desc = getDescriptor(pool, addr) orelse return;
            if ((init_desc.flags & PageFlags.free) != 0) return;

            var current_addr = addr;
            var o = order;
            const ram_end = std.math.add(
                usize,
                pool.ram_base,
                pool.ram_size,
            ) catch std.math.maxInt(usize);

            var merge_steps: u8 = 0;
            while (o + 1 < max_order and
                merge_steps < max_order - 1) : (merge_steps += 1)
            {
                const block_size = blockBytes(o) orelse break;
                const buddy_addr = buddyAddr(
                    current_addr,
                    o,
                    page_size,
                ) orelse break;
                const buddy_end = std.math.add(
                    usize,
                    buddy_addr,
                    block_size,
                ) catch break;
                if (buddy_addr < pool.ram_base or
                    buddy_end > ram_end or
                    !Hooks.isValidRam(buddy_addr, block_size))
                {
                    break;
                }
                const buddy_desc = getDescriptor(pool, buddy_addr) orelse break;
                if ((buddy_desc.flags & PageFlags.free) == 0 or
                    buddy_desc.order != o)
                {
                    break;
                }
                if (!removeFromFreeListLocked(pool, buddy_addr, o)) break;
                current_addr = @min(current_addr, buddy_addr);
                o += 1;
            }

            pushDirectLocked(pool, current_addr, o);
        }

        pub fn allocOrderLocked(
            pool: *const Pool,
            order: u8,
        ) BuddyError!usize {
            if (order >= max_order) return BuddyError.OutOfMemory;
            var o = order;
            while (o < max_order) : (o += 1) {
                if (pool.free_lists[o]) |addr| {
                    pool.free_lists[o] = Hooks.readNext(addr);
                    const take_pages = pagesForOrder(o);
                    const cur_free = @atomicLoad(
                        usize,
                        pool.free_pages,
                        .monotonic,
                    );
                    @atomicStore(
                        usize,
                        pool.free_pages,
                        cur_free -| take_pages,
                        .release,
                    );
                    if (getDescriptor(pool, addr)) |head_desc| {
                        head_desc.flags &= ~PageFlags.free;
                    }
                    // Each split upper half pairs with `addr` (currently being
                    // allocated), so it can never coalesce and links in O(1).
                    while (o > order) {
                        o -= 1;
                        const half_bytes = blockBytes(o) orelse break;
                        const buddy = std.math.add(
                            usize,
                            addr,
                            half_bytes,
                        ) catch break;
                        pushDirectLocked(pool, buddy, o);
                    }
                    if (getDescriptor(pool, addr)) |desc| {
                        desc.flags &= ~PageFlags.free;
                        desc.order = order;
                        @atomicStore(u32, &desc.refcount, 1, .release);
                    }
                    Hooks.zeroBlock(addr, order);
                    return addr;
                }
            }
            return BuddyError.OutOfMemory;
        }

        pub fn getRef(pool: *const Pool, addr: usize) u32 {
            const desc = getDescriptor(pool, addr) orelse return 0;
            return @atomicLoad(u32, &desc.refcount, .seq_cst);
        }

        pub fn incRef(pool: *const Pool, addr: usize) void {
            const desc = getDescriptor(pool, addr) orelse return;
            _ = @atomicRmw(u32, &desc.refcount, .Add, 1, .seq_cst);
        }

        /// Decrements the refcount of `addr` with underflow protection.
        /// When the last reference drops (`1 -> 0`), zeroes the block and
        /// returns its `order` so the caller can return it under lock.
        pub fn decRefZero(pool: *const Pool, addr: usize) ?u8 {
            const desc = getDescriptor(pool, addr) orelse return null;
            var old = @atomicLoad(u32, &desc.refcount, .acquire);
            while (true) {
                if (old == 0) {
                    Hooks.onRefUnderflow(addr);
                    return null;
                }
                old = @cmpxchgStrong(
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
                Hooks.zeroBlock(addr, order);
                return order;
            }
            return null;
        }

        /// Marks every individual 4 KiB page inside a freshly allocated
        /// `order` block as an independent order-0 page with `refcount = 1`.
        pub fn splitContiguousMetadataLocked(
            pool: *const Pool,
            base: usize,
            order: u8,
        ) void {
            const total_pages = pagesForOrder(order);
            for (0..total_pages) |i| {
                const page_addr = base + (i * page_size);
                if (getDescriptor(pool, page_addr)) |desc| {
                    desc.order = 0;
                    desc.flags = 0;
                    @atomicStore(u32, &desc.refcount, 1, .release);
                }
            }
        }
    };
}

test "buddy kernel: order math, coalescing, double-free, and zeroing" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expectEqual(@as(?u8, null), orderForPages(0, 4));
    try t.expectEqual(@as(?u8, 0), orderForPages(1, 4));
    try t.expectEqual(@as(?u8, 1), orderForPages(2, 4));
    try t.expectEqual(@as(?u8, 2), orderForPages(3, 4));
    try t.expectEqual(@as(?u8, 2), orderForPages(4, 4));
    try t.expectEqual(@as(?u8, null), orderForPages(9, 4));

    const Harness = struct {
        const BASE: usize = 0x8022_0000;
        const PS: usize = 0x1000;
        const NUM_PAGES: usize = 4;
        var nexts: [NUM_PAGES]?usize = @splat(null);
        var dirty: [NUM_PAGES]bool = @splat(false);
        var underflows: u32 = 0;

        pub const page_size: usize = PS;
        pub const max_order: u8 = 3;

        pub fn readNext(addr: usize) ?usize {
            return nexts[(addr - BASE) / PS];
        }
        pub fn writeNext(addr: usize, next: ?usize) void {
            nexts[(addr - BASE) / PS] = next;
        }
        pub fn zeroBlock(addr: usize, order: u8) void {
            const start = (addr - BASE) / PS;
            const count = pagesForOrder(order);
            for (0..count) |i| dirty[start + i] = false;
        }
        pub fn isValidRam(_: usize, _: usize) bool {
            return true;
        }
        pub fn onRefUnderflow(_: usize) void {
            underflows += 1;
        }
    };

    const K = BuddyKernel(Harness);
    var free_lists: [3]?usize = @splat(null);
    var free_pages: usize = 0;
    var meta: [4]PageDescriptor = @splat(.{});
    const pool = PoolView(3){
        .free_lists = &free_lists,
        .ram_base = Harness.BASE,
        .ram_size = 4 * Harness.PS,
        .total_pages = 4,
        .free_pages = &free_pages,
        .metadata = &meta,
    };

    for (0..4) |i| {
        K.pushFreeBlockLocked(&pool, Harness.BASE + i * Harness.PS, 0);
    }
    try t.expectEqual(@as(usize, 4), free_pages);
    try t.expectEqual(@as(?usize, Harness.BASE), free_lists[2]);

    const p0 = try K.allocOrderLocked(&pool, 0);
    const p1 = try K.allocOrderLocked(&pool, 0);
    try t.expectEqual(@as(usize, 2), free_pages);
    Harness.dirty[(p0 - Harness.BASE) / Harness.PS] = true;
    K.incRef(&pool, p0);
    try t.expectEqual(@as(u32, 2), K.getRef(&pool, p0));
    try t.expectEqual(@as(?u8, null), K.decRefZero(&pool, p0));
    try t.expectEqual(@as(u8, 0), K.decRefZero(&pool, p0).?);
    try t.expect(!Harness.dirty[(p0 - Harness.BASE) / Harness.PS]);
    K.pushFreeBlockLocked(&pool, p0, 0);
    // Double-free on refcount 0 must not corrupt free_pages or free_lists.
    try t.expectEqual(@as(?u8, null), K.decRefZero(&pool, p0));
    try t.expectEqual(@as(u32, 1), Harness.underflows);
    K.pushFreeBlockLocked(&pool, p1, 0);
    try t.expectEqual(@as(usize, 4), free_pages);
    try t.expectEqual(@as(?usize, Harness.BASE), free_lists[2]);
}
