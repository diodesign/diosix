// Bounded byte-window proof arena for `PhysMem.byteSlice{,Const}` (`.proof`).
//
// Lets CBMC harnesses bind compact backing buffers (up to `BYTE_WINDOW_CAP`
// bytes each) to arbitrary valid guest RAM HPAs while asserting overflow
// freedom, Stage-2 page-table frame disjointness, hypervisor carveout
// isolation, and exact registered-window bounds.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../../hal.zig");
const physmem = @import("../../../physmem.zig");
const proof = @import("../proof.zig");

comptime {
    if (hal.backend != .proof) {
        @compileError(
            "window/proof/bytes.zig may only be analyzed in .proof builds",
        );
    }
}

const ziguard = @import("ziguard");

/// Default guest-RAM HPA convenience base for single-window harnesses.
pub const PROOF_BYTE_BASE: usize = 0x8030_0000;
pub const MAX_BYTE_WINDOWS: usize = 4;
pub const BYTE_WINDOW_CAP: usize = 64;

pub const ByteWindow = struct {
    live: bool = false,
    base_hpa: usize = 0,
    len: usize = 0,
    buf: [BYTE_WINDOW_CAP]u8 = @splat(0),
};

pub const ByteArena = struct {
    windows: [MAX_BYTE_WINDOWS]ByteWindow = @splat(.{}),
    count: u8 = 0,
    read_slices: u32 = 0,
    write_slices: u32 = 0,
};

pub var byte_arena: ByteArena = .{};
var empty_backing: [0]u8 = .{};

pub fn clearByteWindows() void {
    byte_arena = .{};
}

fn rangesOverlap(
    a_base: usize,
    a_len: usize,
    b_base: usize,
    b_len: usize,
) bool {
    if (a_len == 0 or b_len == 0) return false;
    return if (a_base < b_base)
        (b_base - a_base) < a_len
    else
        (a_base - b_base) < b_len;
}

fn assertSafePhysicalRange(hpa: usize, len: usize) void {
    const end = std.math.add(usize, hpa, len) catch null;
    ziguard.assert(
        end != null,
        "INV-MMU-004: byte window HPA + len overflows address space",
    );
    const probe_len: usize = if (len == 0) 1 else len;
    ziguard.assert(
        !proof.overlapsTableRange(hpa, probe_len) and
            !proof.isAllocatedTableFrame(hpa),
        "INV-MMU-004: byte window overlaps Stage-2 page-table frame",
    );
    ziguard.assert(
        !physmem.isHypervisorMemory(hpa, probe_len),
        "INV-MMU-004: byte window overlaps hypervisor carveout",
    );
}

/// Registers a bounded guest-RAM byte window at `[hpa, hpa + len)` and returns
/// its backing slice so harnesses can seed concrete or symbolic guest bytes.
pub fn registerByteWindow(hpa: usize, len: usize) []u8 {
    ziguard.assert(
        len > 0 and len <= BYTE_WINDOW_CAP,
        "INV-MMU-004: byte window length out of (0, BYTE_WINDOW_CAP]",
    );
    assertSafePhysicalRange(hpa, len);

    inline for (0..MAX_BYTE_WINDOWS) |i| {
        if (byte_arena.windows[i].live) {
            const w = byte_arena.windows[i];
            ziguard.assert(
                !rangesOverlap(hpa, len, w.base_hpa, w.len),
                "INV-MMU-004: registered byte windows must be disjoint",
            );
        }
    }

    inline for (0..MAX_BYTE_WINDOWS) |i| {
        if (!byte_arena.windows[i].live) {
            byte_arena.windows[i] = .{
                .live = true,
                .base_hpa = hpa,
                .len = len,
            };
            byte_arena.count +|= 1;
            return byte_arena.windows[i].buf[0..len];
        }
    }

    ziguard.assert(
        false,
        "INV-MMU-004: byte-window proof arena capacity exceeded",
    );
    unreachable;
}

pub fn byteSlice(hpa: usize, len: usize) []u8 {
    assertSafePhysicalRange(hpa, len);
    if (len == 0) return &empty_backing;

    inline for (0..MAX_BYTE_WINDOWS) |i| {
        if (byte_arena.windows[i].live) {
            const base = byte_arena.windows[i].base_hpa;
            const win_len = byte_arena.windows[i].len;
            if (hpa >= base) {
                const off = hpa - base;
                if (off <= win_len and len <= win_len - off) {
                    ziguard.assert(
                        off + len <= BYTE_WINDOW_CAP,
                        "INV-MMU-004: byteSlice exceeds window backing buffer",
                    );
                    byte_arena.write_slices +|= 1;
                    return byte_arena.windows[i].buf[off .. off + len];
                }
            }
        }
    }

    ziguard.assert(
        false,
        "INV-MMU-004: byteSlice HPA outside registered byte windows",
    );
    unreachable;
}

pub fn byteSliceConst(hpa: usize, len: usize) []const u8 {
    assertSafePhysicalRange(hpa, len);
    if (len == 0) return &.{};

    inline for (0..MAX_BYTE_WINDOWS) |i| {
        if (byte_arena.windows[i].live) {
            const base = byte_arena.windows[i].base_hpa;
            const win_len = byte_arena.windows[i].len;
            if (hpa >= base) {
                const off = hpa - base;
                if (off <= win_len and len <= win_len - off) {
                    ziguard.assert(
                        off + len <= BYTE_WINDOW_CAP,
                        "INV-MMU-004: byteSliceConst exceeds backing buffer",
                    );
                    byte_arena.read_slices +|= 1;
                    return byte_arena.windows[i].buf[off .. off + len];
                }
            }
        }
    }

    ziguard.assert(
        false,
        "INV-MMU-004: byteSliceConst HPA outside registered byte windows",
    );
    unreachable;
}
