// Zero-sized typed physical memory capability for Stage-2 page tables & copies.
//
// In `.native` and `.mock` builds, forwards directly to `@ptrFromInt` casts
// and buddy allocator calls (`window/direct.zig`). In `.proof` builds, routes
// to the sound sparse associative proof arena (`window/proof.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../hal.zig");

pub const PAGE_SIZE: usize = 0x1000;
pub const ROOT_PAGE_ORDER: u8 = 2;
pub const ROOT_TABLE_SIZE: usize = PAGE_SIZE << ROOT_PAGE_ORDER; // 16 KiB
pub const ROOT_ENTRIES: usize = ROOT_TABLE_SIZE / @sizeOf(u64); // 2048
pub const LEVEL_ENTRIES: usize = PAGE_SIZE / @sizeOf(u64); // 512

const impl = switch (hal.backend) {
    .native, .mock => @import("window/direct.zig"),
    .proof => @import("window/proof.zig"),
};

pub const proof = if (hal.backend == .proof) impl else struct {};

pub const PhysMem = struct {
    pub const default: PhysMem = .{};

    pub inline fn allocRootTable(_: PhysMem) !usize {
        return impl.allocRootTable();
    }

    pub inline fn allocTablePage(_: PhysMem) !usize {
        return impl.allocTablePage();
    }

    pub inline fn freeRootTable(_: PhysMem, hpa: usize) void {
        impl.freeRootTable(hpa);
    }

    pub inline fn freeTablePage(_: PhysMem, hpa: usize) void {
        impl.freeTablePage(hpa);
    }

    /// Read-only root PTE lookup. Never allocates a sparse slot in `.proof`.
    pub inline fn readRootPte(_: PhysMem, root_hpa: usize, idx: usize) u64 {
        return impl.readRootPte(root_hpa, idx);
    }

    /// Read-only level-1/0 PTE lookup. Never allocates a slot in `.proof`.
    pub inline fn readTablePte(_: PhysMem, tbl_hpa: usize, idx: usize) u64 {
        return impl.readTablePte(tbl_hpa, idx);
    }

    pub inline fn writeRootPte(
        _: PhysMem,
        root_hpa: usize,
        idx: usize,
        val: u64,
    ) void {
        impl.writeRootPte(root_hpa, idx, val);
    }

    pub inline fn writeTablePte(
        _: PhysMem,
        tbl_hpa: usize,
        idx: usize,
        val: u64,
    ) void {
        impl.writeTablePte(tbl_hpa, idx, val);
    }

    /// Mutable pointer acquisition ONLY for mutable `walk` / megapage split.
    pub inline fn tablePtePtrMut(
        _: PhysMem,
        tbl_hpa: usize,
        idx: usize,
    ) *u64 {
        return impl.tablePtePtrMut(tbl_hpa, idx);
    }

    pub inline fn incLeafRef(_: PhysMem, hpa: usize) void {
        impl.incLeafRef(hpa);
    }

    pub inline fn decLeafRef(_: PhysMem, hpa: usize) void {
        impl.decLeafRef(hpa);
    }

    pub inline fn byteSlice(_: PhysMem, hpa: usize, len: usize) []u8 {
        return impl.byteSlice(hpa, len);
    }

    pub inline fn byteSliceConst(
        _: PhysMem,
        hpa: usize,
        len: usize,
    ) []const u8 {
        return impl.byteSliceConst(hpa, len);
    }
};

comptime {
    std.debug.assert(@sizeOf(PhysMem) == 0);
}

test "PhysMem capability is zero-sized and routes PTE/byte access" {
    std.testing.refAllDecls(@This());
    _ = impl;
    const t = std.testing;
    const physmem = @import("../physmem.zig");
    var phys_test = try physmem.initForTest(t.allocator, 32);
    defer phys_test.deinit();

    const mem = PhysMem.default;
    const root_hpa = try mem.allocRootTable();
    defer mem.freeRootTable(root_hpa);
    try t.expectEqual(@as(u64, 0), mem.readRootPte(root_hpa, 5));
    mem.writeRootPte(root_hpa, 5, 0x1234_5678);
    try t.expectEqual(@as(u64, 0x1234_5678), mem.readRootPte(root_hpa, 5));

    const tbl_hpa = try mem.allocTablePage();
    defer mem.freeTablePage(tbl_hpa);
    try t.expectEqual(@as(u64, 0), mem.readTablePte(tbl_hpa, 9));
    mem.tablePtePtrMut(tbl_hpa, 9).* = 0xabcd_ef01;
    try t.expectEqual(@as(u64, 0xabcd_ef01), mem.readTablePte(tbl_hpa, 9));

    const slice = mem.byteSlice(tbl_hpa, 8);
    slice[0] = 0x5a;
    try t.expectEqual(@as(u8, 0x5a), mem.byteSliceConst(tbl_hpa, 8)[0]);
}
