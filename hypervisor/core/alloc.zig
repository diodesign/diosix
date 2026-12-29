// Linked-list-based heap allocator protected by a per-instance SpinLock.
//
// This std-compatible allocator is for M-mode hypervisor components, not guest
// memory. HeapBlock sizes include alignment padding, header, and payload and
// are rounded up to `heap_block_size_multiple` bytes. Free blocks are merged
// automatically; payloads can be resized in place via resize().
//
// Layout in ascending address order: [padding][HeapBlock header][payload+spare]
// Headers are stored as 7-word (`usize`) records inside `arena_words` so list
// traversal is bounds-checked and avoids type-punned byte extraction.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const atomic = @import("atomic.zig");
const std = @import("std");
const Alignment = std.mem.Alignment;
pub const Allocator = std.mem.Allocator;

pub const HeapAllocError = error{
    not_enough_free_space,
    bad_alignment,
};

const HeapBlockState = enum(usize) {
    free = 0xdeaddead,
    in_use = 0xc0ffeeee,
    _,
};

const heap_block_size_multiple: usize = 64;
const WORD_BYTES: usize = @sizeOf(usize);
const HEADER_WORDS: usize = 7;
const HEADER_BYTES: usize = HEADER_WORDS * WORD_BYTES;
const NO_NEXT: usize = std.math.maxInt(usize);

const H_NEXT: usize = 0;
const H_STATE: usize = 1;
const H_MAX_SIZE: usize = 2;
const H_ACTIVE: usize = 3;
const H_PADDING: usize = 4;
const H_ALIGN: usize = 5;
const H_OWNER: usize = 6;

const STATE_FREE: usize = @backingInt(HeapBlockState.free);
const STATE_IN_USE: usize = @backingInt(HeapBlockState.in_use);

const HeapBlock = extern struct {
    next_word: usize,
    state: HeapBlockState,
    max_size: usize,
    payload_active_size: usize,
    padding_size: usize,
    align_bytes: usize,
    owner: ?*anyopaque,
};

comptime {
    std.debug.assert(@sizeOf(HeapBlock) == HEADER_BYTES);
    std.debug.assert(@alignOf(HeapBlock) == WORD_BYTES);
}

pub const HeapAllocator = struct {
    first: *HeapBlock, // Always at least one block in list (in-use or free).
    free_size: usize,
    inuse_size: usize,
    arena_words: [*]usize = undefined,
    arena_words_len: usize = 0,
    first_word: usize = NO_NEXT,
    lock: atomic.SpinLock = atomic.SpinLock.init(),

    // Initialize the allocator struct for a contiguous physical memory area.
    // base: start address (must be aligned to system pointer size).
    // size: size in bytes (must hold at least one HeapBlock).
    pub fn init(self: *HeapAllocator, base: usize, size: usize) !void {
        self.lock = atomic.SpinLock.init();
        const ptr_align = Alignment.fromByteUnits(WORD_BYTES);
        if (!Alignment.check(ptr_align, base)) {
            return HeapAllocError.bad_alignment;
        }
        if (size < HEADER_BYTES) {
            return HeapAllocError.not_enough_free_space;
        }
        const words_ptr: [*]usize = @ptrFromInt(base);
        return self.initWords(words_ptr[0 .. size / WORD_BYTES]);
    }

    /// Initialize the allocator over a word-aligned backing buffer, preserving
    /// strict pointer provenance without integer-to-pointer round-trips.
    pub fn initWords(self: *HeapAllocator, words: []usize) !void {
        self.lock = atomic.SpinLock.init();
        if (words.len < HEADER_WORDS) {
            return HeapAllocError.not_enough_free_space;
        }

        const total_bytes = words.len * WORD_BYTES;
        self.arena_words = words.ptr;
        self.arena_words_len = words.len;
        self.first_word = 0;
        self.first = @ptrCast(words.ptr);
        self.writeHeader(
            0,
            NO_NEXT,
            STATE_FREE,
            total_bytes,
            0,
            0,
            WORD_BYTES,
            0,
        );

        self.free_size = total_bytes;
        self.inuse_size = 0;
    }

    inline fn isValidHeaderWord(self: *const HeapAllocator, w: usize) bool {
        return self.arena_words_len >= HEADER_WORDS and
            w <= self.arena_words_len - HEADER_WORDS;
    }

    inline fn writeHeader(
        self: *HeapAllocator,
        w: usize,
        next_word: usize,
        state: usize,
        max_size: usize,
        active_size: usize,
        padding_size: usize,
        align_bytes: usize,
        owner_addr: usize,
    ) void {
        self.arena_words[w + H_NEXT] = next_word;
        self.arena_words[w + H_STATE] = state;
        self.arena_words[w + H_MAX_SIZE] = max_size;
        self.arena_words[w + H_ACTIVE] = active_size;
        self.arena_words[w + H_PADDING] = padding_size;
        self.arena_words[w + H_ALIGN] = align_bytes;
        self.arena_words[w + H_OWNER] = owner_addr;
    }

    fn headerPtrFromPayload(
        self: *const HeapAllocator,
        memory: []u8,
    ) ?[*]usize {
        const base_addr = @intFromPtr(self.arena_words);
        const mem_addr = @intFromPtr(memory.ptr);
        const total_bytes = self.arena_words_len * WORD_BYTES;
        if (mem_addr < base_addr) return null;
        const payload_off = mem_addr - base_addr;
        if (payload_off < HEADER_BYTES or payload_off > total_bytes) {
            return null;
        }
        if ((payload_off & (WORD_BYTES - 1)) != 0) return null;
        if (memory.len > total_bytes - payload_off) return null;
        return @ptrCast(@alignCast(memory.ptr - HEADER_BYTES));
    }

    // Return a std.mem.Allocator interface for this HeapAllocator.
    pub fn allocator(self: *HeapAllocator) Allocator {
        return .{
            .ptr = self,
            .vtable = &.{
                .alloc = alloc,
                .resize = resize,
                .remap = remap,
                .free = free,
            },
        };
    }

    // Implement the std.mem.Allocator.VTable API.
    pub fn alloc(
        ctx: *anyopaque,
        len: usize,
        alignment: Alignment,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *HeapAllocator = @ptrCast(@alignCast(ctx));
        const prev_flags = self.lock.lock();
        defer self.lock.unlock(prev_flags);

        var prev_w: usize = NO_NEXT;
        var cur_w: usize = self.first_word;
        while (self.isValidHeaderWord(cur_w)) {
            if (self.arena_words[cur_w + H_STATE] == STATE_FREE) {
                self.mergeFreeBlocks(cur_w);

                if (self.tryAllocateFromBlock(
                    prev_w,
                    cur_w,
                    len,
                    alignment,
                    ret_addr,
                )) |payload_ptr| {
                    return payload_ptr;
                }
            }
            prev_w = cur_w;
            cur_w = self.arena_words[cur_w + H_NEXT];
        }

        return null;
    }

    pub fn resize(
        ctx: *anyopaque,
        memory: []u8,
        alignment: Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *HeapAllocator = @ptrCast(@alignCast(ctx));
        const prev_flags = self.lock.lock();
        defer self.lock.unlock(prev_flags);
        _ = ret_addr;
        const hdr = self.headerPtrFromPayload(memory) orelse return false;

        if (hdr[H_STATE] != STATE_IN_USE) return false;
        const old_active = hdr[H_ACTIVE];
        if (memory.len != old_active) return false;
        if (hdr[H_ALIGN] != alignment.toByteUnits()) return false;

        const overhead = hdr[H_PADDING] + HEADER_BYTES;
        const max_size = hdr[H_MAX_SIZE];
        if (max_size >= overhead and new_len <= max_size - overhead) {
            if (new_len < old_active) {
                std.crypto.secureZero(u8, memory[new_len..old_active]);
            }
            hdr[H_ACTIVE] = new_len;
            return true;
        }

        return false;
    }

    pub fn remap(
        _: *anyopaque,
        _: []u8,
        _: Alignment,
        _: usize,
        _: usize,
    ) ?[*]u8 {
        return null;
    }

    pub fn free(
        ctx: *anyopaque,
        memory: []u8,
        alignment: Alignment,
        ret_addr: usize,
    ) void {
        _ = alignment;
        _ = ret_addr;
        const self: *HeapAllocator = @ptrCast(@alignCast(ctx));
        const prev_flags = self.lock.lock();
        defer self.lock.unlock(prev_flags);
        const hdr = self.headerPtrFromPayload(memory) orelse return;

        if (hdr[H_STATE] != STATE_IN_USE) return;
        if (memory.len != hdr[H_ACTIVE]) return;

        // DSX-073: Securely zero freed payload bytes before releasing block.
        const max_size = hdr[H_MAX_SIZE];
        const overhead = hdr[H_PADDING] + HEADER_BYTES;
        const payload_cap = max_size -| overhead;
        zeroWordPayload(hdr + HEADER_WORDS, payload_cap);

        hdr[H_STATE] = STATE_FREE;
        self.inuse_size -= max_size;
        self.free_size += max_size;
        hdr[H_ACTIVE] = 0;
        hdr[H_OWNER] = 0;
    }

    fn tryAllocateFromBlock(
        self: *HeapAllocator,
        prev_w: usize,
        cur_w: usize,
        len: usize,
        alignment: Alignment,
        ret_addr: usize,
    ) ?[*]u8 {
        const old_max_size = self.arena_words[cur_w + H_MAX_SIZE];
        if (len > old_max_size) return null;

        const old_next = self.arena_words[cur_w + H_NEXT];
        const old_pad_words = self.arena_words[cur_w + H_PADDING] / WORD_BYTES;
        const chunk_w = cur_w - old_pad_words;

        // `init` enforces word alignment on `arena_words` and all headers and
        // splits are word-aligned, so `align_bytes <= WORD_BYTES` needs 0 pad.
        const align_bytes = alignment.toByteUnits();
        const padding: usize = if (align_bytes <= WORD_BYTES)
            0
        else blk: {
            const min_payload_addr =
                @intFromPtr(self.arena_words + chunk_w + HEADER_WORDS);
            const align_mask = align_bytes - 1;
            if (min_payload_addr > std.math.maxInt(usize) - align_mask) {
                return null;
            }
            const rem = min_payload_addr & align_mask;
            break :blk if (rem == 0) 0 else align_bytes - rem;
        };

        const round_mask = heap_block_size_multiple - 1;
        const rounded_payload: usize = if (len == 0)
            0
        else if (len <= heap_block_size_multiple)
            heap_block_size_multiple
        else blk: {
            if (len > std.math.maxInt(usize) - round_mask) return null;
            break :blk (len + round_mask) & ~round_mask;
        };
        if (padding > std.math.maxInt(usize) - HEADER_BYTES) return null;
        const header_and_pad = padding + HEADER_BYTES;
        if (rounded_payload > std.math.maxInt(usize) - header_and_pad) {
            return null;
        }
        const required_size = header_and_pad + rounded_payload;

        if (old_max_size < required_size) return null;

        const remainder_size = old_max_size - required_size;
        const can_split =
            remainder_size >= HEADER_BYTES + heap_block_size_multiple;
        const next_w: usize = if (can_split) blk: {
            const new_free_w = chunk_w + (required_size / WORD_BYTES);
            if (!self.isValidHeaderWord(new_free_w)) return null;
            self.writeHeader(
                new_free_w,
                old_next,
                STATE_FREE,
                remainder_size,
                0,
                0,
                WORD_BYTES,
                0,
            );
            break :blk new_free_w;
        } else old_next;

        const final_size = if (can_split) required_size else old_max_size;
        const inuse_w = chunk_w + (padding / WORD_BYTES);
        if (!self.isValidHeaderWord(inuse_w)) return null;
        self.writeHeader(
            inuse_w,
            next_w,
            STATE_IN_USE,
            final_size,
            len,
            padding,
            align_bytes,
            ret_addr,
        );

        if (self.isValidHeaderWord(prev_w)) {
            self.arena_words[prev_w + H_NEXT] = inuse_w;
        } else {
            self.first_word = inuse_w;
            self.first = @ptrCast(self.arena_words + inuse_w);
        }

        self.inuse_size += final_size;
        self.free_size -= final_size;
        return @ptrCast(self.arena_words + inuse_w + HEADER_WORDS);
    }

    fn zeroWordPayload(word_ptr: [*]usize, len: usize) void {
        std.debug.assert((len & (WORD_BYTES - 1)) == 0);
        const words = len / WORD_BYTES;
        var w: usize = 0;
        while (w + 8 <= words) : (w += 8) {
            inline for (0..8) |k| {
                @as(*volatile usize, &word_ptr[w + k]).* = 0;
            }
        }
        while (w < words) : (w += 1) {
            @as(*volatile usize, &word_ptr[w]).* = 0;
        }
    }

    fn mergeFreeBlocks(self: *HeapAllocator, cur_w: usize) void {
        const cur_pad_w = self.arena_words[cur_w + H_PADDING] / WORD_BYTES;
        const cur_start_w = cur_w - cur_pad_w;
        while (true) {
            const next_w = self.arena_words[cur_w + H_NEXT];
            if (!self.isValidHeaderWord(next_w)) break;
            if (self.arena_words[next_w + H_STATE] != STATE_FREE) break;

            const next_pad_w =
                self.arena_words[next_w + H_PADDING] / WORD_BYTES;
            const next_start_w = next_w - next_pad_w;
            const cur_size_w =
                self.arena_words[cur_w + H_MAX_SIZE] / WORD_BYTES;
            if (cur_start_w + cur_size_w == next_start_w) {
                self.arena_words[cur_w + H_MAX_SIZE] +=
                    self.arena_words[next_w + H_MAX_SIZE];
                self.arena_words[cur_w + H_NEXT] =
                    self.arena_words[next_w + H_NEXT];
                continue;
            }
            break;
        }
    }
};

test "heap allocator basic alloc, free, and alignment" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    var heap_memory: [2048]u8 align(64) = undefined;
    var heap = HeapAllocator{
        .first = undefined,
        .free_size = 0,
        .inuse_size = 0,
    };
    try heap.init(@intFromPtr(&heap_memory), heap_memory.len);
    const allocator = heap.allocator();

    const mem1 = try allocator.alloc(u8, 100);
    const mem2 = try allocator.alloc(u8, 200);
    try testing.expect(
        mem1.len == 100 and mem2.len == 200 and heap.inuse_size > 0,
    );
    allocator.free(@as([]u8, mem1));
    allocator.free(@as([]u8, mem2));
    try testing.expectEqual(@as(usize, 0), heap.inuse_size);
    try testing.expectEqual(heap_memory.len, heap.free_size);

    const mem_align_16 = try allocator.create(u128);
    defer allocator.destroy(mem_align_16);
    try testing.expectEqual(@as(usize, 0), @intFromPtr(mem_align_16) % 16);

    const align_64 = comptime Alignment.fromByteUnits(64);
    const mem_align_64 = try allocator.alignedAlloc(u8, align_64, 100);
    defer allocator.free(@as([]u8, mem_align_64));
    try testing.expectEqual(@as(usize, 0), @intFromPtr(mem_align_64.ptr) % 64);
}

test "heap allocator resize, fragmentation, merging, and out of memory" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    var heap_memory: [2048]u8 align(64) = undefined;
    var heap = HeapAllocator{
        .first = undefined,
        .free_size = 0,
        .inuse_size = 0,
    };
    try heap.init(@intFromPtr(&heap_memory), heap_memory.len);
    const allocator = heap.allocator();

    const mem = try allocator.alloc(u8, 50);
    try testing.expect(allocator.resize(@as([]u8, mem), 25));
    try testing.expect(allocator.resize(@as([]u8, mem[0..25]), 60));
    const mem_grown = mem.ptr[0..60];
    try testing.expect(!allocator.resize(@as([]u8, mem_grown), 4096));
    try testing.expect(
        !allocator.resize(@as([]u8, mem_grown), std.math.maxInt(usize)),
    );
    allocator.free(@as([]u8, mem_grown));

    const mem1 = try allocator.alloc(u8, 100);
    const mem2 = try allocator.alloc(u8, 100);
    const mem3 = try allocator.alloc(u8, 100);
    const b1: *HeapBlock = @ptrCast(@alignCast(mem1.ptr - @sizeOf(HeapBlock)));
    const b2: *HeapBlock = @ptrCast(@alignCast(mem2.ptr - @sizeOf(HeapBlock)));
    try testing.expect(
        (@intFromPtr(b1) - b1.padding_size) + b1.max_size ==
            @intFromPtr(b2) - b2.padding_size,
    );

    allocator.free(@as([]u8, mem2));
    allocator.free(@as([]u8, mem1));
    try testing.expect(
        b1.state == .free and b2.state == .free and b1.max_size > 100,
    );
    allocator.free(@as([]u8, mem3));
    try testing.expectEqual(heap_memory.len, heap.free_size);
    try testing.expectError(
        error.OutOfMemory,
        allocator.alloc(u8, heap_memory.len),
    );

    const raw = HeapAllocator.alloc(
        &heap,
        64,
        Alignment.fromByteUnits(8),
        0,
    ) orelse return error.TestUnexpectedResult;
    const hdr: *HeapBlock = @ptrCast(@alignCast(raw - @sizeOf(HeapBlock)));
    try testing.expectEqual(@as(?*anyopaque, null), hdr.owner);
    @memset(raw[0..64], 0x5a);
    HeapAllocator.free(&heap, raw[0..64], Alignment.fromByteUnits(8), 0);
    try testing.expect(std.mem.allEqual(u8, raw[0..64], 0));
    try testing.expectEqual(@as(usize, 0), heap.inuse_size);
}
