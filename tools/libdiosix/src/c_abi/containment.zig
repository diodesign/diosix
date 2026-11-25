// C ABI bindings for libdiosix subtree containment ioctls.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const lib = @import("../lib.zig");
const c_abi = @import("../c_abi.zig");

pub export fn diosix_containment(
    ctx_raw: ?*anyopaque,
    op: u64,
    in_out_args: ?*lib.ContainmentArgs,
) callconv(.c) c_int {
    const c = c_abi.getClient(ctx_raw) orelse return c_abi.ERR_INVALID_ARG;
    const args = in_out_args orelse return c_abi.ERR_INVALID_ARG;
    const op_enum = std.enums.fromInt(lib.ContainmentOp, op) orelse
        return c_abi.ERR_INVALID_ARG;
    const cid = std.math.cast(usize, args.target_cid) orelse
        return c_abi.ERR_INVALID_ARG;
    const res = switch (op_enum) {
        .query => c.queryContainment(cid),
        .set_mode => blk: {
            const m = std.enums.fromInt(lib.ContainmentMode, args.mode) orelse
                return c_abi.ERR_INVALID_ARG;
            break :blk c.setContainmentMode(cid, m);
        },
    } catch |err| return c_abi.mapErr(err);
    args.* = res;
    return c_abi.OK;
}

test "libdiosix/c_abi/containment: null guardrails" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        diosix_containment(null, 0, null),
    );
}
