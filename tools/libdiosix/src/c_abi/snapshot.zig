// C ABI bindings for libdiosix guest snapshot ioctl.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const lib = @import("../lib.zig");
const c_abi = @import("../c_abi.zig");

pub export fn diosix_snapshot_op(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    op: u64,
    arch_buf: ?*anyopaque,
    arch_len: usize,
) callconv(.c) c_int {
    const b = c_abi.acquireClient(ctx_raw) orelse return c_abi.ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse
        return c_abi.ERR_INVALID_ARG;
    const op_enum = std.enums.fromInt(lib.SnapshotOp, op) orelse
        return c_abi.ERR_INVALID_ARG;
    const buf_opt: ?[]u8 = if (arch_len > 0)
        c_abi.sliceMut(arch_buf, arch_len) orelse return c_abi.ERR_INVALID_ARG
    else
        null;
    b.client.snapshotOp(cid, op_enum, buf_opt) catch |err|
        return c_abi.mapErr(err);
    return c_abi.OK;
}

test "libdiosix/c_abi/snapshot: null guardrails" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        diosix_snapshot_op(null, 2, 0, null, 0),
    );
}
