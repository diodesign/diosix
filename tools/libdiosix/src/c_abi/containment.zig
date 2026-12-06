// C ABI bindings for libdiosix subtree containment ioctls.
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

pub export fn diosix_containment(
    ctx_raw: ?*anyopaque,
    op: u64,
    in_out_args: ?*lib.ContainmentArgs,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const args = in_out_args orelse return ERR_INVALID_ARG;
    const op_enum = std.enums.fromInt(lib.ContainmentOp, op) orelse
        return ERR_INVALID_ARG;
    const cid = std.math.cast(usize, args.target_cid) orelse
        return ERR_INVALID_ARG;
    const res = switch (op_enum) {
        .query => b.client.queryContainment(cid),
        .set_mode => blk: {
            const m = std.enums.fromInt(lib.ContainmentMode, args.mode) orelse
                return ERR_INVALID_ARG;
            break :blk b.client.setContainmentMode(cid, m);
        },
        .query_flow => return ERR_INVALID_ARG,
    } catch |err| return mapErr(err);
    args.* = res;
    return OK;
}

pub export fn diosix_get_flow_stats(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    out_stats: ?*lib.FlowStatsArgs,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const out = out_stats orelse return ERR_INVALID_ARG;
    const cid = std.math.cast(usize, target_cid) orelse
        return ERR_INVALID_ARG;
    const res = b.client.queryFlowStats(cid) catch |err|
        return mapErr(err);
    out.* = res;
    return OK;
}

test "libdiosix/c_abi/containment: null guardrails" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        diosix_containment(null, 0, null),
    );
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        diosix_get_flow_stats(null, 1, null),
    );
}
