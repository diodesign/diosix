// Pure C ABI handle encoding, control-word packing, slicing, & error mapping.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const OK: c_int = 0;
pub const ERR_NO_DEVICE: c_int = -1;
pub const ERR_DENIED: c_int = -2;
pub const ERR_NOT_SUPPORTED: c_int = -3;
pub const ERR_WOULD_BLOCK: c_int = -4;
pub const ERR_INVALID_ARG: c_int = -5;
pub const ERR_NO_MEMORY: c_int = -6;
pub const ERR_HYPERCALL: c_int = -7;
pub const ERR_BUSY: c_int = -8;
pub const ERR_INTERRUPTED: c_int = -9;
pub const ERR_BAD_ADDRESS: c_int = -10;
pub const ERR_ALREADY_EXISTS: c_int = -11;

pub const MAX_CONTEXTS: usize = 64;

pub const CTX_FREE: u2 = 0;
pub const CTX_INIT: u2 = 1;
pub const CTX_READY: u2 = 2;
pub const CTX_CLOSING: u2 = 3;

const CTRL_STATE_MASK: u32 = 0x3;
const CTRL_INFLIGHT_SHIFT: u5 = 2;
pub const CTRL_INFLIGHT_MAX: u14 = std.math.maxInt(u14);
const CTRL_INFLIGHT_MASK: u32 =
    @as(u32, CTRL_INFLIGHT_MAX) << CTRL_INFLIGHT_SHIFT;
const CTRL_GEN_SHIFT: u5 = 16;
pub const GEN_MAX: u16 = std.math.maxInt(u16);

const HANDLE_ALIGN_BITS: u5 = 3;
const HANDLE_IDX_MASK: usize = MAX_CONTEXTS - 1;
const HANDLE_GEN_SHIFT: u5 = 9;
const HANDLE_TAG32_SHIFT: u5 = 25;
const HANDLE_TAG32: usize = 0x5a;
const HANDLE_TAG64: usize = 0x4453_5843;

pub const DecodedBits = struct {
    idx: usize,
    gen: u16,
};

pub fn packCtrl(state: u2, in_flight: u14, gen: u16) u32 {
    return (@as(u32, gen) << CTRL_GEN_SHIFT) |
        (@as(u32, in_flight) << CTRL_INFLIGHT_SHIFT) |
        @as(u32, state);
}

pub fn ctrlState(v: u32) u2 {
    return @truncate(v & CTRL_STATE_MASK);
}

pub fn ctrlInFlight(v: u32) u14 {
    return @truncate((v & CTRL_INFLIGHT_MASK) >> CTRL_INFLIGHT_SHIFT);
}

pub fn ctrlGen(v: u32) u16 {
    return @truncate((v >> CTRL_GEN_SHIFT) & GEN_MAX);
}

pub fn nextGen(gen: u16) u16 {
    return if (gen >= GEN_MAX) 1 else gen + 1;
}

pub fn encodeHandle(idx: usize, gen: u16) *anyopaque {
    var bits: usize = (HANDLE_TAG32 << HANDLE_TAG32_SHIFT) |
        (@as(usize, gen) << HANDLE_GEN_SHIFT) |
        (idx << HANDLE_ALIGN_BITS);
    if (comptime @bitSizeOf(usize) == 64) {
        bits |= HANDLE_TAG64 << 32;
    }
    return @ptrFromInt(bits);
}

pub fn decodeHandleBits(ctx_raw: ?*anyopaque) ?DecodedBits {
    const raw = ctx_raw orelse return null;
    const bits = @intFromPtr(raw);
    if ((bits & 0x7) != 0) return null;
    if (comptime @bitSizeOf(usize) == 64) {
        if ((bits >> 32) != HANDLE_TAG64) return null;
    }
    if (((bits >> HANDLE_TAG32_SHIFT) & 0x7f) != HANDLE_TAG32) return null;
    const idx = (bits >> HANDLE_ALIGN_BITS) & HANDLE_IDX_MASK;
    const gen: u16 = @truncate((bits >> HANDLE_GEN_SHIFT) & GEN_MAX);
    if (gen == 0 or idx >= MAX_CONTEXTS) return null;
    return .{ .idx = idx, .gen = gen };
}

pub fn sliceMut(raw: ?*anyopaque, len: usize) ?[]u8 {
    if (len == 0) return &.{};
    const p: [*]u8 = @ptrCast(raw orelse return null);
    _ = std.math.add(usize, @intFromPtr(p), len) catch return null;
    return p[0..len];
}

pub fn sliceConst(raw: ?*const anyopaque, len: usize) ?[]const u8 {
    if (len == 0) return &.{};
    const p: [*]const u8 = @ptrCast(raw orelse return null);
    _ = std.math.add(usize, @intFromPtr(p), len) catch return null;
    return p[0..len];
}

pub fn sliceFromU64(ptr: u64, len: u64) ?[]const u8 {
    if (len == 0) return &.{};
    const addr = std.math.cast(usize, ptr) orelse return null;
    const sz = std.math.cast(usize, len) orelse return null;
    return sliceConst(@ptrFromInt(addr), sz);
}

pub fn sliceTyped(comptime T: type, raw: ?[*]T, count: usize) ?[]T {
    if (count == 0) return &.{};
    const ptr = raw orelse return null;
    const bytes = std.math.mul(usize, count, @sizeOf(T)) catch return null;
    _ = std.math.add(usize, @intFromPtr(ptr), bytes) catch return null;
    return ptr[0..count];
}

pub fn validateRunPtrs(
    elf_ptr: u64,
    elf_size: u64,
    dtb_ptr: u64,
    dtb_size: u64,
) bool {
    if ((elf_size > 0 and elf_ptr == 0) or
        (elf_size == 0 and elf_ptr != 0)) return false;
    if (dtb_size > 0 and dtb_ptr == 0) return false;
    return true;
}

pub fn mapErr(err: anyerror) c_int {
    return switch (err) {
        error.DeviceNotFound => ERR_NO_DEVICE,
        error.PermissionDenied => ERR_DENIED,
        error.NotSupported => ERR_NOT_SUPPORTED,
        error.WouldBlock => ERR_WOULD_BLOCK,
        error.InvalidArg => ERR_INVALID_ARG,
        error.OutOfMemory => ERR_NO_MEMORY,
        error.Busy => ERR_BUSY,
        error.Interrupted => ERR_INTERRUPTED,
        error.BadAddress => ERR_BAD_ADDRESS,
        error.AlreadyExists => ERR_ALREADY_EXISTS,
        else => ERR_HYPERCALL,
    };
}

pub fn strerror(err: c_int) [*:0]const u8 {
    return switch (err) {
        OK => "ok",
        ERR_NO_DEVICE => "diosix device not found",
        ERR_DENIED => "permission denied",
        ERR_NOT_SUPPORTED => "operation not supported",
        ERR_WOULD_BLOCK => "would block",
        ERR_INVALID_ARG => "invalid argument",
        ERR_NO_MEMORY => "out of memory",
        ERR_HYPERCALL => "hypercall failed",
        ERR_BUSY => "device or resource busy",
        ERR_INTERRUPTED => "interrupted system call",
        ERR_BAD_ADDRESS => "bad address",
        ERR_ALREADY_EXISTS => "already exists",
        else => "unknown error",
    };
}

test "libdiosix/c_abi/handle: ctrl packing, handles, and slicing" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const w = packCtrl(CTX_READY, 42, 7);
    try t.expectEqual(CTX_READY, ctrlState(w));
    try t.expectEqual(@as(u14, 42), ctrlInFlight(w));
    try t.expectEqual(@as(u16, 7), ctrlGen(w));
    try t.expectEqual(@as(u16, 1), nextGen(GEN_MAX));
    const h = encodeHandle(5, 9);
    const d = decodeHandleBits(h).?;
    try t.expectEqual(@as(usize, 5), d.idx);
    try t.expectEqual(@as(u16, 9), d.gen);
    try t.expect(decodeHandleBits(null) == null);
    try t.expect(sliceMut(null, 0) != null);
    try t.expect(sliceMut(null, 1) == null);
    try t.expect(sliceTyped(u64, null, 0) != null);
    try t.expect(sliceTyped(u64, null, 1) == null);
    try t.expect(!validateRunPtrs(0, 16, 0, 0));
    try t.expect(!validateRunPtrs(0x1000, 0, 0, 0));
    try t.expect(validateRunPtrs(0x1000, 16, 0, 0));
}
