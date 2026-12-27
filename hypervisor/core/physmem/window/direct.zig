// Direct physical memory window backend for `.native` and `.mock` builds.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../hal.zig");
const physmem = @import("../../physmem.zig");
const window = @import("../window.zig");

comptime {
    if (hal.backend == .proof) {
        @compileError("window/direct.zig must not be compiled in .proof");
    }
}

pub inline fn allocRootTable() !usize {
    return physmem.allocPageSelection(window.ROOT_PAGE_ORDER);
}

pub inline fn allocTablePage() !usize {
    return physmem.allocPage();
}

pub inline fn freeRootTable(hpa: usize) void {
    physmem.freePage(hpa);
}

pub inline fn freeTablePage(hpa: usize) void {
    physmem.freePage(hpa);
}

pub inline fn readRootPte(root_hpa: usize, idx: usize) u64 {
    std.debug.assert(idx < window.ROOT_ENTRIES);
    const tbl: *const [window.ROOT_ENTRIES]u64 = @ptrFromInt(root_hpa);
    return tbl[idx];
}

pub inline fn readTablePte(tbl_hpa: usize, idx: usize) u64 {
    std.debug.assert(idx < window.LEVEL_ENTRIES);
    const tbl: *const [window.LEVEL_ENTRIES]u64 = @ptrFromInt(tbl_hpa);
    return tbl[idx];
}

pub inline fn writeRootPte(root_hpa: usize, idx: usize, val: u64) void {
    std.debug.assert(idx < window.ROOT_ENTRIES);
    const tbl: *[window.ROOT_ENTRIES]u64 = @ptrFromInt(root_hpa);
    tbl[idx] = val;
}

pub inline fn writeTablePte(tbl_hpa: usize, idx: usize, val: u64) void {
    std.debug.assert(idx < window.LEVEL_ENTRIES);
    const tbl: *[window.LEVEL_ENTRIES]u64 = @ptrFromInt(tbl_hpa);
    tbl[idx] = val;
}

pub inline fn tablePtePtrMut(tbl_hpa: usize, idx: usize) *u64 {
    std.debug.assert(idx < window.LEVEL_ENTRIES);
    const tbl: *[window.LEVEL_ENTRIES]u64 = @ptrFromInt(tbl_hpa);
    return &tbl[idx];
}

pub inline fn incLeafRef(hpa: usize) void {
    physmem.incrementPageRef(hpa);
}

pub inline fn decLeafRef(hpa: usize) void {
    physmem.decrementPageRef(hpa);
}

pub inline fn byteSlice(hpa: usize, len: usize) []u8 {
    return @as([*]u8, @ptrFromInt(hpa))[0..len];
}

pub inline fn byteSliceConst(hpa: usize, len: usize) []const u8 {
    return @as([*]const u8, @ptrFromInt(hpa))[0..len];
}

test "window/direct module declarations" {
    std.testing.refAllDecls(@This());
}
