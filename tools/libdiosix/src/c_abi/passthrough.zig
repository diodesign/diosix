// C ABI bindings for libdiosix device passthrough (MMIO, DMA RAM, IRQ).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const c_abi = @import("../c_abi.zig");

pub export fn diosix_map_child_mmio(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    host_pa: u64,
    child_gpa: u64,
    size: usize,
    flags: u64,
) callconv(.c) c_int {
    const b = c_abi.acquireClient(ctx_raw) orelse return c_abi.ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse
        return c_abi.ERR_INVALID_ARG;
    if (size == 0) return c_abi.ERR_INVALID_ARG;
    b.client.mapChildMmio(
        cid,
        host_pa,
        child_gpa,
        size,
        flags,
    ) catch |err| return c_abi.mapErr(err);
    return c_abi.OK;
}

pub export fn diosix_query_child_ram(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    out_gpa_base: ?*u64,
    out_hpa_base: ?*u64,
    out_size: ?*usize,
) callconv(.c) c_int {
    const b = c_abi.acquireClient(ctx_raw) orelse return c_abi.ERR_INVALID_ARG;
    defer b.release();
    if (out_gpa_base == null and out_hpa_base == null and out_size == null) {
        return c_abi.ERR_INVALID_ARG;
    }
    const cid = std.math.cast(usize, target_cid) orelse
        return c_abi.ERR_INVALID_ARG;
    const info = b.client.queryChildRam(cid) catch |err|
        return c_abi.mapErr(err);
    if (out_gpa_base) |p| p.* = info.gpa_base;
    if (out_hpa_base) |p| p.* = info.hpa_base;
    if (out_size) |p| p.* = info.size;
    return c_abi.OK;
}

pub export fn diosix_delegate_child_irq(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    phys_irq: u32,
    virt_irq: u32,
    flags: u64,
    out_virt_irq: ?*u32,
) callconv(.c) c_int {
    const b = c_abi.acquireClient(ctx_raw) orelse return c_abi.ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse
        return c_abi.ERR_INVALID_ARG;
    const assigned = b.client.delegateChildIrq(
        cid,
        phys_irq,
        virt_irq,
        flags,
    ) catch |err| return c_abi.mapErr(err);
    if (out_virt_irq) |out| out.* = assigned;
    return c_abi.OK;
}

pub export fn diosix_map_child_mem(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    child_gpa: u64,
    parent_gpa: u64,
    size: usize,
    flags: u64,
    out_ptr: ?*?*anyopaque,
) callconv(.c) c_int {
    const b = c_abi.acquireClient(ctx_raw) orelse return c_abi.ERR_INVALID_ARG;
    defer b.release();
    const out = out_ptr orelse return c_abi.ERR_INVALID_ARG;
    const cid = std.math.cast(usize, target_cid) orelse
        return c_abi.ERR_INVALID_ARG;
    if (size == 0) return c_abi.ERR_INVALID_ARG;
    const mapped = b.client.mapChildMemory(
        cid,
        child_gpa,
        parent_gpa,
        size,
        flags,
    ) catch |err| return c_abi.mapErr(err);
    out.* = @ptrCast(mapped.ptr);
    return c_abi.OK;
}

pub export fn diosix_unmap_child_mem(
    ctx_raw: ?*anyopaque,
    ptr_raw: ?*anyopaque,
    size: usize,
    parent_gpa: u64,
) callconv(.c) c_int {
    const b = c_abi.acquireClient(ctx_raw) orelse return c_abi.ERR_INVALID_ARG;
    defer b.release();
    if (size == 0) return c_abi.ERR_INVALID_ARG;
    const slice = c_abi.sliceMut(ptr_raw, size) orelse
        return c_abi.ERR_INVALID_ARG;
    b.client.unmapChildMemory(slice, parent_gpa) catch |err|
        return c_abi.mapErr(err);
    return c_abi.OK;
}

test "libdiosix/c_abi/passthrough: null guardrails" {
    std.testing.refAllDecls(@This());
    var out_irq: u32 = 0;
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        diosix_delegate_child_irq(null, 2, 32, 32, 0, &out_irq),
    );
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        diosix_map_child_mem(null, 2, 0, 0, 4096, 0, null),
    );
}
