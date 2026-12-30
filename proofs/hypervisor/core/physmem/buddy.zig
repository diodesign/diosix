// Formal proofs for physical buddy allocator kernel (INV-MEM-005).
//
// Verifies `physmem/buddy.zig` over bounded 2-block pools (orders 0..1) and
// multi-order index math (orders 0..2): order/index totality, free-list
// integrity, natural alignment, buddy splitting/coalescing and carveout
// barriers, refcount double-free prevention, and zeroing hygiene.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const buddy = hv.buddy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const BASE_HPA: usize = 0x8022_0000;
const PAGE_SIZE: usize = 0x1000;
const NUM_PAGES: usize = 2;
const MAX_ORDER: u8 = 2; // Orders 0 (1 page) and 1 (2 pages).

const ProofHooks = struct {
    pub const page_size: usize = PAGE_SIZE;
    pub const max_order: u8 = MAX_ORDER;

    pub var nexts: [NUM_PAGES]?usize = @splat(null);
    pub var dirty_byte: [NUM_PAGES]u8 = @splat(0);
    pub var carve_idx: ?usize = null;
    pub var underflows: u32 = 0;

    pub fn reset(carve: ?usize) void {
        nexts = @splat(null);
        dirty_byte = @splat(0);
        carve_idx = carve;
        underflows = 0;
    }

    fn idxOf(addr: usize) usize {
        const idx = buddy.pageIndex(addr, BASE_HPA, NUM_PAGES, PAGE_SIZE);
        ziguard.assert(
            idx != null,
            "INV-MEM-005: hook accessed out-of-bounds or misaligned HPA",
        );
        return idx.?;
    }

    pub fn readNext(addr: usize) ?usize {
        return nexts[idxOf(addr)];
    }

    pub fn writeNext(addr: usize, next: ?usize) void {
        nexts[idxOf(addr)] = next;
    }

    pub fn zeroBlock(addr: usize, order: u8) void {
        const start = idxOf(addr);
        const count = buddy.pagesForOrder(order);
        ziguard.assert(
            count > 0 and start + count <= NUM_PAGES,
            "INV-MEM-005: zeroBlock range stays inside pool bounds",
        );
        var i: usize = 0;
        while (i < count) : (i += 1) {
            dirty_byte[start + i] = 0;
        }
    }

    pub fn isValidRam(addr: usize, bytes: usize) bool {
        if (carve_idx) |ci| {
            const c_base = BASE_HPA + ci * PAGE_SIZE;
            const c_end = c_base + PAGE_SIZE;
            const end = std.math.add(usize, addr, bytes) catch return false;
            if (addr < c_end and end > c_base) return false;
        }
        return true;
    }

    pub fn onRefUnderflow(_: usize) void {
        underflows +|= 1;
    }
};

const Kernel = buddy.BuddyKernel(ProofHooks);

fn isBlockAligned(addr: usize, order: u8, page_size: usize) bool {
    const block_size = buddy.bytesForOrder(order, page_size) orelse
        return false;
    if ((block_size & (block_size - 1)) == 0) {
        return (addr & (block_size - 1)) == 0;
    }
    return (addr % block_size) == 0;
}

fn assertFreeListIntegrity(
    pool: *const buddy.PoolView(MAX_ORDER),
    expected_free: usize,
) void {
    var counted: usize = 0;
    var seen_mask: u8 = 0;

    inline for (0..MAX_ORDER) |o_usize| {
        const o: u8 = @intCast(o_usize);
        const pages = buddy.pagesForOrder(o);
        const block_mask: u8 = (@as(u8, 1) << @intCast(pages)) - 1;
        var cur = pool.free_lists[o];
        var steps: usize = 0;
        while (cur) |addr| : (steps += 1) {
            ziguard.assert(
                steps < NUM_PAGES,
                "INV-MEM-005: free list must be acyclic and bounded",
            );
            ziguard.assert(
                isBlockAligned(addr, o, PAGE_SIZE),
                "INV-MEM-005: free block must be naturally order-aligned",
            );
            const idx = buddy.pageIndex(
                addr,
                BASE_HPA,
                NUM_PAGES,
                PAGE_SIZE,
            ) orelse unreachable;
            ziguard.assert(
                idx + pages <= NUM_PAGES,
                "INV-MEM-005: free block stays within pool page bounds",
            );
            const desc = pool.metadata[idx];
            ziguard.assert(
                (desc.flags & buddy.PageFlags.free) != 0 and desc.order == o,
                "INV-MEM-005: free-list node matches descriptor free/order",
            );
            const shifted: u8 = block_mask << @intCast(idx);
            ziguard.assert(
                (seen_mask & shifted) == 0,
                "INV-MEM-005: free-list blocks stay mutually disjoint",
            );
            seen_mask |= shifted;
            counted += pages;
            cur = ProofHooks.readNext(addr);
        }
    }

    ziguard.assert(
        counted == pool.free_pages.* and counted == expected_free,
        "INV-MEM-005: free_pages equals exact sum of free-list block pages",
    );
}

pub export fn proof_buddy_order_and_index_math() void {
    const num_pages = ziguard.anyRange(usize, 0, 8);
    const max_ord = ziguard.anyRange(u8, 0, 3);
    const ord_opt = buddy.orderForPages(num_pages, max_ord);
    if (ord_opt) |o| {
        const cap = buddy.pagesForOrder(o);
        ziguard.assert(
            o < max_ord and num_pages > 0 and cap >= num_pages,
            "INV-MEM-005: orderForPages satisfies 1<<o >= num_pages",
        );
        if (o > 0) {
            ziguard.assert(
                buddy.pagesForOrder(o - 1) < num_pages,
                "INV-MEM-005: orderForPages returns minimal order",
            );
        }
    } else {
        ziguard.assert(
            num_pages == 0 or max_ord == 0 or
                num_pages > buddy.pagesForOrder(max_ord - 1),
            "INV-MEM-005: orderForPages returns null iff unrepresentable",
        );
    }

    const o = ziguard.anyRange(u8, 0, 2);
    const page_idx = ziguard.anyRange(usize, 0, 3);
    const step = buddy.pagesForOrder(o);
    const aligned_idx = page_idx & ~(step - 1);
    const addr = BASE_HPA + aligned_idx * PAGE_SIZE;
    const b_addr = buddy.buddyAddr(addr, o, PAGE_SIZE) orelse unreachable;
    const b_back = buddy.buddyAddr(b_addr, o, PAGE_SIZE) orelse unreachable;
    const merged = @min(addr, b_addr);

    ziguard.assert(
        b_addr != addr and b_back == addr,
        "INV-MEM-005: buddy address is a fixed-point-free involution",
    );
    ziguard.assert(
        isBlockAligned(merged, o + 1, PAGE_SIZE),
        "INV-MEM-005: min(addr, buddy) is naturally aligned to order + 1",
    );

    const probe_off = ziguard.anyRange(usize, 0, 5 * PAGE_SIZE);
    const probe_idx = buddy.pageIndex(
        BASE_HPA + probe_off,
        BASE_HPA,
        4,
        PAGE_SIZE,
    );
    const want_valid = (probe_off % PAGE_SIZE) == 0 and
        (probe_off / PAGE_SIZE) < 4;
    ziguard.assert(
        (probe_idx != null) == want_valid,
        "INV-MEM-005: pageIndex accepts iff aligned and inside [0, total)",
    );

    ziguard.cover(ord_opt != null and ord_opt.? == 2);
    ziguard.cover(ord_opt == null and num_pages > 0 and max_ord > 0);
    ziguard.cover(probe_idx == null and probe_off < 4 * PAGE_SIZE);
}

pub export fn proof_buddy_split_coalesce_and_carveout() void {
    const has_carve = ziguard.any(bool);
    ProofHooks.reset(if (has_carve) 1 else null);

    var free_lists: [MAX_ORDER]?usize = @splat(null);
    var free_pages: usize = 0;
    var meta: [NUM_PAGES]buddy.PageDescriptor = @splat(.{});
    const pool = buddy.PoolView(MAX_ORDER){
        .free_lists = &free_lists,
        .ram_base = BASE_HPA,
        .ram_size = NUM_PAGES * PAGE_SIZE,
        .total_pages = NUM_PAGES,
        .free_pages = &free_pages,
        .metadata = &meta,
    };

    const usable: usize = if (has_carve) 1 else 2;
    Kernel.pushFreeBlockLocked(&pool, BASE_HPA, 0);
    if (!has_carve) {
        Kernel.pushFreeBlockLocked(&pool, BASE_HPA + PAGE_SIZE, 0);
    }

    if (!has_carve) {
        ziguard.assert(
            free_lists[1] == BASE_HPA and free_lists[0] == null,
            "INV-MEM-005: 2 buddy pages coalesce into one order-1 block",
        );
    } else {
        ziguard.assert(
            free_lists[1] == null and free_lists[0] == BASE_HPA,
            "INV-MEM-005: carveout prevents coalescing across reserved page",
        );
    }
    assertFreeListIntegrity(&pool, usable);

    // Split order-1 into two order-0 blocks (or allocate single usable page).
    const p0 = Kernel.allocOrderLocked(&pool, 0) catch unreachable;
    ziguard.assert(
        isBlockAligned(p0, 0, PAGE_SIZE),
        "INV-MEM-005: first allocated block is naturally order-aligned",
    );
    assertFreeListIntegrity(&pool, usable - 1);

    if (!has_carve) {
        const p1 = Kernel.allocOrderLocked(&pool, 0) catch unreachable;
        ziguard.assert(
            p1 != p0 and isBlockAligned(p1, 0, PAGE_SIZE),
            "INV-MEM-005: second split block is disjoint and aligned",
        );
        assertFreeListIntegrity(&pool, 0);

        const oom = Kernel.allocOrderLocked(&pool, 0);
        ziguard.assert(
            if (oom) |_| false else |e| e == buddy.BuddyError.OutOfMemory,
            "INV-MEM-005: exhausted pool returns OutOfMemory cleanly",
        );

        const free_p0_first = ziguard.any(bool);
        if (free_p0_first) {
            Kernel.pushFreeBlockLocked(&pool, p0, 0);
            Kernel.pushFreeBlockLocked(&pool, p1, 0);
        } else {
            Kernel.pushFreeBlockLocked(&pool, p1, 0);
            Kernel.pushFreeBlockLocked(&pool, p0, 0);
        }
        assertFreeListIntegrity(&pool, 2);
        ziguard.assert(
            free_lists[1] == BASE_HPA and free_lists[0] == null,
            "INV-MEM-005: freeing both buddies re-coalesces to order-1",
        );
    } else {
        const oom = Kernel.allocOrderLocked(&pool, 0);
        ziguard.assert(
            if (oom) |_| false else |e| e == buddy.BuddyError.OutOfMemory,
            "INV-MEM-005: carved pool never allocates reserved page",
        );
        Kernel.pushFreeBlockLocked(&pool, p0, 0);
        assertFreeListIntegrity(&pool, 1);
    }

    ziguard.cover(!has_carve and p0 == BASE_HPA);
    ziguard.cover(has_carve);
}

pub export fn proof_buddy_refcount_double_free_and_zeroing() void {
    ProofHooks.reset(null);
    var free_lists: [MAX_ORDER]?usize = @splat(null);
    var free_pages: usize = 0;
    var meta: [NUM_PAGES]buddy.PageDescriptor = @splat(.{});
    const pool = buddy.PoolView(MAX_ORDER){
        .free_lists = &free_lists,
        .ram_base = BASE_HPA,
        .ram_size = NUM_PAGES * PAGE_SIZE,
        .total_pages = NUM_PAGES,
        .free_pages = &free_pages,
        .metadata = &meta,
    };

    Kernel.pushFreeBlockLocked(&pool, BASE_HPA, 1);

    const req_ord = ziguard.anyRange(u8, 0, 1);
    const blk = Kernel.allocOrderLocked(&pool, req_ord) catch unreachable;
    const start_idx = buddy.pageIndex(
        blk,
        BASE_HPA,
        NUM_PAGES,
        PAGE_SIZE,
    ).?;
    ziguard.assert(
        Kernel.getRef(&pool, blk) == 1,
        "INV-MEM-005: freshly allocated block starts with refcount == 1",
    );

    const secret = ziguard.any(u8);
    // ASSUME(model): Non-zero sentinel byte in ProofHooks.dirty_byte model so
    // block zeroing is observable.
    ziguard.assume(secret != 0);
    ProofHooks.dirty_byte[start_idx] = secret;
    if (req_ord == 1) ProofHooks.dirty_byte[start_idx + 1] = secret;

    const extra_ref = ziguard.any(bool);
    if (extra_ref) {
        Kernel.incRef(&pool, blk);
        ziguard.assert(
            Kernel.getRef(&pool, blk) == 2,
            "INV-MEM-005: incRef increments refcount to 2",
        );
        const early_free = Kernel.decRefZero(&pool, blk);
        ziguard.assert(
            early_free == null and Kernel.getRef(&pool, blk) == 1,
            "INV-MEM-005: decRefZero retains block while refcount > 1",
        );
    }

    const freed_ord = Kernel.decRefZero(&pool, blk);
    ziguard.assert(
        freed_ord != null and freed_ord.? == req_ord,
        "INV-MEM-005: final decRefZero returns allocated order",
    );
    ziguard.assert(
        ProofHooks.dirty_byte[start_idx] == 0 and
            (req_ord == 0 or ProofHooks.dirty_byte[start_idx + 1] == 0),
        "INV-MEM-005: final decRefZero zeroes every byte in block",
    );
    Kernel.pushFreeBlockLocked(&pool, blk, freed_ord.?);

    // Double-free via decRefZero (refcount == 0) and duplicate push must both
    // be blocked without corrupting free_pages or free_lists.
    const dbl_ref = Kernel.decRefZero(&pool, blk);
    ziguard.assert(
        dbl_ref == null and ProofHooks.underflows == 1,
        "INV-MEM-005: decRefZero prevents refcount underflow and double-free",
    );
    Kernel.pushFreeBlockLocked(&pool, blk, req_ord);
    ziguard.assert(
        free_pages == NUM_PAGES and free_lists[1] == BASE_HPA and
            free_lists[0] == null,
        "INV-MEM-005: double-free leaves free_pages and free_lists intact",
    );

    ProofHooks.dirty_byte[0] = secret;
    const realloc_blk = Kernel.allocOrderLocked(&pool, req_ord) catch
        unreachable;
    const r_idx = buddy.pageIndex(
        realloc_blk,
        BASE_HPA,
        NUM_PAGES,
        PAGE_SIZE,
    ).?;
    ziguard.assert(
        ProofHooks.dirty_byte[r_idx] == 0 and
            (req_ord == 0 or ProofHooks.dirty_byte[r_idx + 1] == 0),
        "INV-MEM-005: allocOrderLocked delivers zeroed pages",
    );

    ziguard.cover(extra_ref and req_ord == 1);
    ziguard.cover(!extra_ref and req_ord == 0);
}
