// C ABI bindings for libdiosix entropy and direct child enumeration ioctls.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const lib = @import("../lib.zig");
const c_abi = @import("../c_abi.zig");

const OK = c_abi.OK;
const ERR_INVALID_ARG = c_abi.ERR_INVALID_ARG;
const acquireClient = c_abi.acquireClient;
const mapErr = c_abi.mapErr;

pub export fn diosix_get_entropy(
    ctx_raw: ?*anyopaque,
    buf_raw: ?*anyopaque,
    len: usize,
    out_len: ?*usize,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    if (len == 0 or len > lib.MAX_ENTROPY_BYTES) return ERR_INVALID_ARG;
    const buf = c_abi.sliceMut(buf_raw, len) orelse return ERR_INVALID_ARG;
    const n = b.client.getEntropy(buf) catch |err| return mapErr(err);
    if (out_len) |out| out.* = n;
    return OK;
}

pub export fn diosix_list_children(
    ctx_raw: ?*anyopaque,
    start_index: u32,
    entries_raw: ?[*]lib.ChildSummary,
    max_entries: usize,
    out_returned: ?*usize,
    out_total: ?*usize,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const entries: []lib.ChildSummary = if (max_entries == 0)
        &.{}
    else blk: {
        const ptr = entries_raw orelse return ERR_INVALID_ARG;
        const bytes = std.math.mul(
            usize,
            max_entries,
            @sizeOf(lib.ChildSummary),
        ) catch return ERR_INVALID_ARG;
        _ = std.math.add(usize, @intFromPtr(ptr), bytes) catch
            return ERR_INVALID_ARG;
        break :blk ptr[0..max_entries];
    };
    const res = b.client.listChildren(start_index, entries) catch |err|
        return mapErr(err);
    if (out_returned) |p| p.* = res.returned;
    if (out_total) |p| p.* = res.total;
    return OK;
}

test "libdiosix/c_abi/children: guardrails and /dev/null ioctl error mapping" {
    std.testing.refAllDecls(@This());
    var buf: [32]u8 = @splat(0);
    var out_len: usize = 0;
    var entries: [4]lib.ChildSummary = @splat(.{});
    var returned: usize = 0;
    var total: usize = 0;

    try std.testing.expectEqual(
        ERR_INVALID_ARG,
        diosix_get_entropy(null, &buf, buf.len, &out_len),
    );
    try std.testing.expectEqual(
        ERR_INVALID_ARG,
        diosix_list_children(null, 0, &entries, entries.len, &returned, &total),
    );

    var ctx: ?*anyopaque = null;
    try std.testing.expectEqual(
        OK,
        c_abi.diosix_open_status("/dev/null", &ctx),
    );
    defer c_abi.diosix_close(ctx);

    try std.testing.expectEqual(
        ERR_INVALID_ARG,
        diosix_get_entropy(ctx, &buf, 0, &out_len),
    );
    try std.testing.expectEqual(
        ERR_INVALID_ARG,
        diosix_get_entropy(ctx, &buf, lib.MAX_ENTROPY_BYTES + 1, &out_len),
    );
    try std.testing.expectEqual(
        ERR_INVALID_ARG,
        diosix_get_entropy(ctx, null, 16, &out_len),
    );
    try std.testing.expectEqual(
        ERR_INVALID_ARG,
        diosix_list_children(ctx, 0, null, 4, &returned, &total),
    );
    try std.testing.expectEqual(
        c_abi.ERR_NOT_SUPPORTED,
        diosix_get_entropy(ctx, &buf, 16, &out_len),
    );
    try std.testing.expectEqual(
        c_abi.ERR_NOT_SUPPORTED,
        diosix_list_children(ctx, 0, null, 0, &returned, &total),
    );
    try std.testing.expectEqual(
        c_abi.ERR_NOT_SUPPORTED,
        diosix_list_children(ctx, 0, &entries, entries.len, &returned, &total),
    );
}
