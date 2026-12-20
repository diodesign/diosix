// Executable Host JIT Code Buffer Allocator & Block Cache Index.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const block_mod = @import("block.zig");
const TranslationBlock = block_mod.TranslationBlock;
const rv64 = @import("../emitters/rv64.zig");

const builtin = @import("builtin");

pub const MAX_BLOCKS: usize = 16384;
pub const HASH_SIZE: usize = 32768;
pub const JIT_CACHE_SIZE: usize = 8 * 1024 * 1024; // 8MB JIT code buffer pool.
pub const MAX_HASH_PROBES: usize = 8;
pub const CODE_BLOCK_ALIGNMENT: usize = @alignOf(u64);

pub fn getExitAddr() usize {
    if (comptime builtin.target.cpu.arch.isRISCV()) {
        const ext = struct {
            extern fn hw_dynarec_exit() callconv(.c) void;
        };
        return @intFromPtr(&ext.hw_dynarec_exit);
    } else {
        return 0;
    }
}

pub const Cache = struct {
    code_buffer: []u8,
    code_offset: usize = 0,
    max_written_offset: usize = 0,
    blocks: [MAX_BLOCKS]TranslationBlock = undefined,
    block_count: usize = 0,
    hash_table: [HASH_SIZE]?*TranslationBlock =
        std.mem.zeroes([HASH_SIZE]?*TranslationBlock),
    layout_epoch: u32 = 1,

    pub fn initOnPtr(self: *Cache, buffer: []u8) void {
        self.code_buffer = buffer;
        self.code_offset = 0;
        self.max_written_offset = 0;
        self.block_count = 0;
        self.layout_epoch = 1;
        @memset(std.mem.sliceAsBytes(self.hash_table[0..]), 0);
        self.initTrampolines();
    }

    pub fn flush(self: *Cache) void {
        if (self.code_offset > self.max_written_offset) {
            self.max_written_offset = self.code_offset;
        }
        self.code_offset = 0;
        self.block_count = 0;
        self.layout_epoch +%= 1;
        @memset(std.mem.sliceAsBytes(self.hash_table[0..]), 0);
        self.initTrampolines();
    }

    pub fn initTrampolines(self: *Cache) void {
        self.code_offset = 0;
        rv64.fenceI();
    }

    fn hash(guest_pc: u32) usize {
        return (guest_pc ^ (guest_pc >> 12) ^ (guest_pc >> 2)) &
            (HASH_SIZE - 1);
    }

    pub fn lookup(
        self: *Cache,
        guest_pc: u32,
        satp: u32,
        priv: u8,
        state_key: u8,
    ) ?*TranslationBlock {
        var slot = hash(guest_pc);
        var tries: usize = 0;
        while (tries < MAX_HASH_PROBES) : (tries += 1) {
            if (self.hash_table[slot]) |tb| {
                const satp_ok = (tb.is_global and !tb.is_fast_path) or
                    tb.satp == satp;
                if (tb.layout_epoch == self.layout_epoch and
                    tb.guest_pc == guest_pc and
                    tb.priv == priv and
                    tb.state_key == state_key and
                    satp_ok)
                {
                    return tb;
                }
                slot = (slot + 1) & (HASH_SIZE - 1);
            } else {
                return null;
            }
        }
        return null;
    }

    pub fn allocateBlock(
        self: *Cache,
        guest_pc: u32,
        satp: u32,
        is_global: bool,
        max_host_len: usize,
    ) !*TranslationBlock {
        if (self.block_count >= MAX_BLOCKS) return error.CacheFull;
        const aligned_offset = std.mem.alignForward(
            usize,
            self.code_offset,
            CODE_BLOCK_ALIGNMENT,
        );
        const end_offset = std.math.add(
            usize,
            aligned_offset,
            max_host_len,
        ) catch return error.CodeBufferFull;
        if (end_offset > self.code_buffer.len) {
            return error.CodeBufferFull;
        }
        if (end_offset > self.max_written_offset) {
            self.max_written_offset = end_offset;
        }

        const tb = &self.blocks[self.block_count];
        self.block_count += 1;

        tb.* = .{
            .guest_pc = guest_pc,
            .satp = satp,
            .is_global = is_global,
            .guest_size = 0,
            .host_code = self.code_buffer[aligned_offset..end_offset],
            .host_len = 0,
            .layout_epoch = self.layout_epoch,
            .is_fast_path = false,
        };

        return tb;
    }

    pub fn commitBlock(
        self: *Cache,
        tb: *TranslationBlock,
        code_bytes: usize,
    ) void {
        const aligned = std.mem.alignForward(
            usize,
            code_bytes,
            CODE_BLOCK_ALIGNMENT,
        );
        tb.host_code = tb.host_code[0..aligned];
        const tb_off =
            @intFromPtr(tb.host_code.ptr) - @intFromPtr(self.code_buffer.ptr);
        const block_end = tb_off + aligned;
        self.code_offset = block_end;
        if (block_end > self.max_written_offset) {
            self.max_written_offset = block_end;
        }

        var slot = hash(tb.guest_pc);
        var tries: usize = 0;
        while (tries < MAX_HASH_PROBES) : (tries += 1) {
            if (self.hash_table[slot]) |existing| {
                if (existing.guest_pc == tb.guest_pc and
                    existing.priv == tb.priv and
                    existing.state_key == tb.state_key and
                    ((existing.is_global and !existing.is_fast_path) or
                        existing.satp == tb.satp))
                {
                    self.hash_table[slot] = tb;
                    break;
                }
            } else {
                self.hash_table[slot] = tb;
                break;
            }
            slot = (slot + 1) & (HASH_SIZE - 1);
        } else {
            // Replace the last probed slot so recently executed blocks are
            // indexed.
            const last_slot =
                (hash(tb.guest_pc) + (MAX_HASH_PROBES - 1)) & (HASH_SIZE - 1);
            self.hash_table[last_slot] = tb;
        }

        rv64.fenceI();
    }

    pub fn cancelBlock(self: *Cache) void {
        if (self.block_count > 0) {
            self.block_count -= 1;
        }
    }

    pub fn chainBlock(self: *Cache, new_tb: *TranslationBlock) void {
        // Forward chaining: patch outgoing forward branches to already
        // compiled targets.
        if (new_tb.exit_branch1) |b1| {
            if (b1.target_guest_pc > new_tb.guest_pc) {
                if (self.lookup(
                    b1.target_guest_pc,
                    new_tb.satp,
                    new_tb.priv,
                    new_tb.state_key,
                )) |target| {
                    new_tb.patchBranch(0, target);
                }
            }
        }
        if (new_tb.exit_branch2) |b2| {
            if (b2.target_guest_pc > new_tb.guest_pc) {
                if (self.lookup(
                    b2.target_guest_pc,
                    new_tb.satp,
                    new_tb.priv,
                    new_tb.state_key,
                )) |target| {
                    new_tb.patchBranch(1, target);
                }
            }
        }

        // Backward chaining: check if any existing blocks can now jump
        // forward to new_tb.
        for (self.blocks[0..self.block_count]) |*tb| {
            if (tb == new_tb) continue;
            const satp_ok = (new_tb.is_global and !new_tb.is_fast_path) or
                tb.satp == new_tb.satp;
            if (tb.exit_branch1) |b1| {
                if (b1.target_guest_pc == new_tb.guest_pc and
                    new_tb.guest_pc > tb.guest_pc and
                    tb.priv == new_tb.priv and
                    tb.state_key == new_tb.state_key and
                    satp_ok)
                {
                    tb.patchBranch(0, new_tb);
                }
            }
            if (tb.exit_branch2) |b2| {
                if (b2.target_guest_pc == new_tb.guest_pc and
                    new_tb.guest_pc > tb.guest_pc and
                    tb.priv == new_tb.priv and
                    tb.state_key == new_tb.state_key and
                    satp_ok)
                {
                    tb.patchBranch(1, new_tb);
                }
            }
        }
    }
};

test "Cache allocate, commit, lookup, and flush" {
    const cache = try std.testing.allocator.create(Cache);
    defer std.testing.allocator.destroy(cache);

    var buf: [256]u8 align(8) = @splat(0);
    cache.initOnPtr(&buf);

    const tb = try cache.allocateBlock(0x8000_0000, 0x8008_0001, false, 32);
    tb.priv = 1;
    cache.commitBlock(tb, 16);

    try std.testing.expectEqual(
        @as(?*TranslationBlock, tb),
        cache.lookup(0x8000_0000, 0x8008_0001, 1, 0),
    );
    try std.testing.expectEqual(
        @as(?*TranslationBlock, null),
        cache.lookup(0x8000_0000, 0x8008_0001, 0, 0),
    );
    try std.testing.expectEqual(
        @as(?*TranslationBlock, null),
        cache.lookup(0x8000_0000, 0x8008_0001, 1, 1),
    );
    try std.testing.expectEqual(
        @as(?*TranslationBlock, null),
        cache.lookup(0x8000_0000, 0x8009_0001, 1, 0),
    );

    cache.flush();
    try std.testing.expectEqual(
        @as(?*TranslationBlock, null),
        cache.lookup(0x8000_0000, 0x8008_0001, 1, 0),
    );
    std.testing.refAllDecls(@This());
}
