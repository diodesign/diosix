// Formal proofs for M-mode HeapAllocator safety and coalescing (INV-MEM-004).
//
// Proves `HeapAllocator.{init,initWords,alloc,resize,free}` and
// `mergeFreeBlocks` over a bounded 512-byte (`align(64)`) stack arena:
// initialization validation, alignment, non-overlap, coalescing across
// forward/reverse free orders, double-free and OOB/overflow rejection,
// zeroing hygiene, and balanced IRQ spinlock nesting.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const alloc_mod = hv.alloc;
const HeapAllocator = alloc_mod.HeapAllocator;
const Alignment = std.mem.Alignment;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const ARENA_SIZE: usize = 512;
const ARENA_WORDS: usize = ARENA_SIZE / @sizeOf(usize);

fn makeHeap(buf: *[ARENA_WORDS]usize) HeapAllocator {
    var heap = HeapAllocator{
        .first = undefined,
        .free_size = 0,
        .inuse_size = 0,
    };
    heap.initWords(buf[0..ARENA_WORDS]) catch unreachable;
    return heap;
}

pub export fn proof_heap_init_validation() void {
    hal.proof.initHavoc();
    var buf: [ARENA_WORDS]usize align(64) = @splat(0);
    const base = @intFromPtr(&buf);

    // 1. Misaligned base must fail with bad_alignment.
    const mis_off = ziguard.anyRange(usize, 1, 7);
    var bad_heap = HeapAllocator{
        .first = undefined,
        .free_size = 0,
        .inuse_size = 0,
    };
    const mis_res = bad_heap.init(base + mis_off, ARENA_SIZE - mis_off);
    ziguard.assert(
        if (mis_res) |_|
            false
        else |e|
            e == alloc_mod.HeapAllocError.bad_alignment,
        "INV-MEM-004: HeapAllocator.init rejects misaligned base",
    );

    // 2. Undersized buffer must fail with not_enough_free_space.
    const small_sz = ziguard.anyRange(usize, 0, 55);
    const small_res = bad_heap.init(base, small_sz);
    ziguard.assert(
        if (small_res) |_|
            false
        else |e|
            e == alloc_mod.HeapAllocError.not_enough_free_space,
        "INV-MEM-004: HeapAllocator.init rejects undersized arena",
    );

    // 3. Valid aligned buffer initializes exact accounting.
    const heap = makeHeap(&buf);
    ziguard.assert(
        heap.free_size == ARENA_SIZE and heap.inuse_size == 0,
        "INV-MEM-004: HeapAllocator.initWords sets free_size to full arena",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(mis_off == 1 and small_sz == 0);
    ziguard.cover(mis_off == 7 and small_sz == 55);
}

pub export fn proof_heap_alloc_split_and_alignment() void {
    hal.proof.initHavoc();
    var buf: [ARENA_WORDS]usize align(64) = @splat(0);
    const arena_base = @intFromPtr(&buf);
    const arena_end = arena_base + ARENA_SIZE;
    var heap = makeHeap(&buf);

    const small = ziguard.any(bool);
    const req1: usize = if (small) 1 else 64;
    const p1 = HeapAllocator.alloc(
        &heap,
        req1,
        Alignment.fromByteUnits(8),
        0,
    ) orelse unreachable;
    const p2 = HeapAllocator.alloc(
        &heap,
        128,
        Alignment.fromByteUnits(4),
        0,
    ) orelse unreachable;
    const a1 = @intFromPtr(p1);
    const a2 = @intFromPtr(p2);
    ziguard.assert(
        a1 >= arena_base and a1 + req1 <= arena_end and (a1 & 7) == 0,
        "INV-MEM-004: p1 stays in bounds and 8-byte aligned",
    );
    ziguard.assert(
        a2 >= arena_base and a2 + 128 <= arena_end and (a2 & 3) == 0 and
            (a1 + req1 <= a2 or a2 + 128 <= a1),
        "INV-MEM-004: multi-quantum p2 stays in bounds, aligned, disjoint",
    );
    ziguard.assert(
        heap.inuse_size + heap.free_size == ARENA_SIZE,
        "INV-MEM-004: arena byte accounting is conserved across split",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(small);
    ziguard.cover(!small);
}

pub export fn proof_heap_alloc_exhaustion_and_overflow() void {
    hal.proof.initHavoc();
    const test_overflow = ziguard.any(bool);
    if (!test_overflow) {
        var buf: [ARENA_WORDS]usize align(64) = @splat(0);
        const arena_base = @intFromPtr(&buf);
        const arena_end = arena_base + ARENA_SIZE;
        var heap = makeHeap(&buf);
        const p1 = HeapAllocator.alloc(
            &heap,
            384,
            Alignment.fromByteUnits(8),
            0,
        ) orelse unreachable;
        const a1 = @intFromPtr(p1);
        ziguard.assert(
            a1 >= arena_base and a1 + 384 <= arena_end and
                heap.free_size == 0 and heap.inuse_size == ARENA_SIZE,
            "INV-MEM-004: unsplit allocation claims entire arena cleanly",
        );
        const oom_full = HeapAllocator.alloc(
            &heap,
            8,
            Alignment.fromByteUnits(8),
            0,
        );
        ziguard.assert(
            oom_full == null,
            "INV-MEM-004: exhausted arena rejects further allocations",
        );
    } else {
        var buf: [ARENA_WORDS]usize align(64) = @splat(0);
        var heap = makeHeap(&buf);
        const bad_len = ziguard.anyRange(
            usize,
            ARENA_SIZE + 1,
            std.math.maxInt(usize),
        );
        const oom = HeapAllocator.alloc(
            &heap,
            bad_len,
            Alignment.fromByteUnits(8),
            0,
        );
        ziguard.assert(
            oom == null and heap.inuse_size == 0 and
                heap.free_size == ARENA_SIZE,
            "INV-MEM-004: oversized and maxInt allocations fail closed",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(!test_overflow);
    ziguard.cover(test_overflow);
}

pub export fn proof_heap_resize_and_oob() void {
    hal.proof.initHavoc();
    var buf: [ARENA_WORDS]usize align(64) = @splat(0);
    var heap = makeHeap(&buf);

    const al = Alignment.fromByteUnits(8);
    const ptr = HeapAllocator.alloc(&heap, 16, al, 0) orelse unreachable;
    const fill = ziguard.any(u8);
    // ASSUME(model): Non-zero sentinel byte in proof memory model so shrink
    // zeroing is observable.
    ziguard.assume(fill != 0);
    ptr[0] = fill;
    ptr[15] = fill;

    // 1. Wrong alignment, wrong length, OOB header, and overflow are rejected.
    const bad_align = HeapAllocator.resize(
        &heap,
        ptr[0..16],
        Alignment.fromByteUnits(16),
        16,
        0,
    );
    const bad_len = HeapAllocator.resize(&heap, ptr[0..8], al, 8, 0);
    const bad_ovf = HeapAllocator.resize(
        &heap,
        ptr[0..16],
        al,
        ziguard.anyRange(usize, 65, std.math.maxInt(usize)),
        0,
    );
    const raw_bytes: [*]u8 = @ptrCast(&buf);
    const oob_early = HeapAllocator.resize(&heap, raw_bytes[0..8], al, 8, 0);
    const oob_span = HeapAllocator.resize(
        &heap,
        ptr[0..ARENA_SIZE],
        al,
        16,
        0,
    );
    ziguard.assert(
        !bad_align and !bad_len and !bad_ovf and !oob_early and !oob_span,
        "INV-MEM-004: invalid align, len, OOB, and overflow resize rejected",
    );

    // 2. Shrink within block zeroes tail bytes while preserving active prefix.
    const ok14 = HeapAllocator.resize(&heap, ptr[0..16], al, 14, 0);
    ziguard.assert(
        ok14 and ptr[14] == 0 and ptr[15] == 0 and ptr[0] == fill,
        "INV-MEM-004: shrink zeroes tail bytes while preserving active prefix",
    );

    // 3. In-place grow within spare 64-byte capacity succeeds.
    const grew = HeapAllocator.resize(&heap, ptr[0..14], al, 64, 0);
    ziguard.assert(
        grew,
        "INV-MEM-004: grow within spare rounded capacity succeeds",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(fill == 1);
    ziguard.cover(fill == 0xff);
}

pub export fn proof_heap_free_zeroing_and_double_free() void {
    hal.proof.initHavoc();
    var buf: [ARENA_WORDS]usize align(64) = @splat(0);
    var heap = makeHeap(&buf);

    const al = Alignment.fromByteUnits(8);
    const ptr = HeapAllocator.alloc(&heap, 64, al, 0) orelse unreachable;
    const fill = ziguard.any(u8);
    // ASSUME(model): Non-zero sentinel byte in proof memory model so free
    // zeroing is observable.
    ziguard.assume(fill != 0);
    ptr[0] = fill;
    ptr[63] = fill;

    // 1. Mismatched-length and OOB frees are safe no-ops.
    const raw_bytes: [*]u8 = @ptrCast(&buf);
    HeapAllocator.free(&heap, ptr[0..16], al, 0);
    HeapAllocator.free(&heap, raw_bytes[0..8], al, 0);
    ziguard.assert(
        heap.inuse_size > 0 and ptr[0] == fill,
        "INV-MEM-004: mismatched or OOB free is rejected safely",
    );

    // 2. Valid free zeroes payload and restores full free_size.
    HeapAllocator.free(&heap, ptr[0..64], al, 0);
    ziguard.assert(
        heap.inuse_size == 0 and heap.free_size == ARENA_SIZE and
            ptr[0] == 0 and ptr[63] == 0,
        "INV-MEM-004: valid free zeroes payload and restores full free_size",
    );

    // 3. Double-free and resize-after-free are safe no-ops.
    HeapAllocator.free(&heap, ptr[0..64], al, 0);
    const raf = HeapAllocator.resize(&heap, ptr[0..64], al, 16, 0);
    ziguard.assert(
        !raf and heap.inuse_size == 0 and heap.free_size == ARENA_SIZE,
        "INV-MEM-004: double-free and resize-after-free are safe no-ops",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(fill == 1);
    ziguard.cover(fill == 0xff);
}

fn verifyCoalesceOrder(comptime p0_first: bool) void {
    hal.proof.initHavoc();
    var buf: [ARENA_WORDS]usize align(64) = @splat(0);
    var heap = makeHeap(&buf);

    const al8 = Alignment.fromByteUnits(8);
    const p0 = HeapAllocator.alloc(&heap, 40, al8, 0) orelse unreachable;
    const p1 = HeapAllocator.alloc(&heap, 40, al8, 0) orelse unreachable;
    const fill = ziguard.any(u8);
    // ASSUME(model): Non-zero sentinel byte in proof memory model so coalesce
    // zeroing is observable.
    ziguard.assume(fill != 0);
    p0[0] = fill;
    p1[0] = fill;
    ziguard.assert(
        heap.inuse_size + heap.free_size == ARENA_SIZE,
        "INV-MEM-004: two-block allocation conserves arena bytes",
    );

    if (p0_first) {
        HeapAllocator.free(&heap, p0[0..40], al8, 0);
        HeapAllocator.free(&heap, p1[0..40], al8, 0);
    } else {
        HeapAllocator.free(&heap, p1[0..40], al8, 0);
        HeapAllocator.free(&heap, p0[0..40], al8, 0);
    }

    ziguard.assert(
        heap.inuse_size == 0 and heap.free_size == ARENA_SIZE and
            p0[0] == 0 and p1[0] == 0,
        "INV-MEM-004: freeing both blocks zeroes payloads and restores free",
    );

    // A 320-byte request can ONLY succeed if mergeFreeBlocks coalesced p0, p1,
    // and the trailing free chunk back into a single contiguous block.
    const big = HeapAllocator.alloc(&heap, 320, al8, 0);
    ziguard.assert(
        big != null,
        "INV-MEM-004: mergeFreeBlocks coalesces adjacent free blocks",
    );
    const big_addr = @intFromPtr(big.?);
    const arena_base = @intFromPtr(&buf);
    ziguard.assert(
        big_addr >= arena_base and big_addr + 320 <= arena_base + ARENA_SIZE,
        "INV-MEM-004: coalesced allocation fits strictly inside arena",
    );
    ziguard.assert(
        heap.inuse_size + heap.free_size == ARENA_SIZE,
        "INV-MEM-004: post-coalesce accounting conserves arena bytes",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(fill == 1);
    ziguard.cover(fill == 0xff);
}

pub export fn proof_heap_coalesce_forward() void {
    verifyCoalesceOrder(true);
}

pub export fn proof_heap_coalesce_reverse() void {
    verifyCoalesceOrder(false);
}
