// C ABI bindings for libdiosix governance, charter, mission & whisper calls.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const c_abi = @import("../c_abi.zig");
const lib = @import("../lib.zig");

const OK = c_abi.OK;
const ERR_INVALID_ARG = c_abi.ERR_INVALID_ARG;
const acquireClient = c_abi.acquireClient;
const mapErr = c_abi.mapErr;

pub export fn diosix_seal_charter(
    ctx_raw: ?*anyopaque,
    args_opt: ?*const lib.CharterArgs,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const a = args_opt orelse return ERR_INVALID_ARG;
    b.client.sealCharter(a) catch |err| return mapErr(err);
    return OK;
}

pub export fn diosix_get_charter(
    ctx_raw: ?*anyopaque,
    out_args: ?*lib.CharterArgs,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const out = out_args orelse return ERR_INVALID_ARG;
    out.* = b.client.getCharter() catch |err| return mapErr(err);
    return OK;
}

pub export fn diosix_ratify_charter(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    out_votes: ?*u64,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    const votes = b.client.ratifyCharter(cid) catch |err| return mapErr(err);
    if (out_votes) |out| out.* = @intCast(votes);
    return OK;
}

pub export fn diosix_ratify_charter_op(
    ctx_raw: ?*anyopaque,
    target_cid: u32,
    op_raw: u8,
    aux_cid: u16,
    out_votes: ?*u64,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const op = std.enums.fromInt(lib.CharterRatifyOp, op_raw) orelse
        return ERR_INVALID_ARG;
    const votes = b.client.ratifyCharterOp(
        target_cid,
        op,
        aux_cid,
    ) catch |err| return mapErr(err);
    if (out_votes) |out| out.* = @intCast(votes);
    return OK;
}

pub export fn diosix_reset_steward(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    out_val: ?*u64,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    const val = b.client.resetSteward(cid) catch |err| return mapErr(err);
    if (out_val) |out| out.* = @intCast(val);
    return OK;
}

pub export fn diosix_request_root_failover(
    ctx_raw: ?*anyopaque,
    standby_cid: u64,
    out_val: ?*u64,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, standby_cid) orelse return ERR_INVALID_ARG;
    const val = b.client.requestRootFailover(cid) catch |err|
        return mapErr(err);
    if (out_val) |out| out.* = @intCast(val);
    return OK;
}

pub export fn diosix_seal_mission(
    ctx_raw: ?*anyopaque,
    in_args: ?*const lib.MissionArgs,
    out_args: ?*lib.MissionArgs,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const inp = in_args orelse return ERR_INVALID_ARG;
    if (out_args) |out| {
        b.client.sealMissionInto(inp, out) catch |err| return mapErr(err);
        return OK;
    }
    var scratch: lib.MissionArgs = undefined;
    b.client.sealMissionInto(inp, &scratch) catch |err| return mapErr(err);
    return OK;
}

pub export fn diosix_get_mission(
    ctx_raw: ?*anyopaque,
    proposal_hash_or_null: ?[*]const u8,
    out_args: ?*lib.MissionArgs,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const out = out_args orelse return ERR_INVALID_ARG;
    var hash_opt: ?[lib.CHARTER_HASH_LEN]u8 = null;
    if (proposal_hash_or_null) |h| {
        hash_opt = h[0..lib.CHARTER_HASH_LEN].*;
    }
    b.client.getMissionInto(hash_opt, out) catch |err| return mapErr(err);
    return OK;
}

pub export fn diosix_vote_mission(
    ctx_raw: ?*anyopaque,
    proposal_hash_raw: ?[*]const u8,
    decision_raw: u8,
    out_args: ?*lib.MissionVoteArgs,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const h = proposal_hash_raw orelse return ERR_INVALID_ARG;
    const dec: lib.MissionVoteDecision = switch (decision_raw) {
        0 => .none,
        1 => .approve,
        2 => .reject,
        else => return ERR_INVALID_ARG,
    };
    const res = b.client.voteMission(
        h[0..lib.CHARTER_HASH_LEN].*,
        dec,
    ) catch |err|
        return mapErr(err);
    if (out_args) |out| out.* = res;
    return OK;
}

pub export fn diosix_whisper_send(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    buf_raw: ?*const anyopaque,
    len: usize,
    out_len: ?*usize,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    const data = c_abi.sliceConst(buf_raw, len) orelse return ERR_INVALID_ARG;
    const n = b.client.whisperSend(cid, data) catch |err| return mapErr(err);
    if (out_len) |out| out.* = n;
    return OK;
}

pub export fn diosix_whisper_recv(
    ctx_raw: ?*anyopaque,
    buf_raw: ?*anyopaque,
    max_len: usize,
    out_len: ?*usize,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const buf = c_abi.sliceMut(buf_raw, max_len) orelse return ERR_INVALID_ARG;
    const n = b.client.whisperRecv(buf) catch |err| return mapErr(err);
    if (out_len) |out| out.* = n;
    return OK;
}

pub export fn diosix_ctrl_send(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    buf_raw: ?*const anyopaque,
    len: usize,
    out_len: ?*usize,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    const data = c_abi.sliceConst(buf_raw, len) orelse return ERR_INVALID_ARG;
    const n = b.client.ctrlSend(cid, data) catch |err| return mapErr(err);
    if (out_len) |out| out.* = n;
    return OK;
}

pub export fn diosix_ctrl_recv(
    ctx_raw: ?*anyopaque,
    filter_cid: u64,
    buf_raw: ?*anyopaque,
    max_len: usize,
    out_len: ?*usize,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, filter_cid) orelse return ERR_INVALID_ARG;
    const buf = c_abi.sliceMut(buf_raw, max_len) orelse return ERR_INVALID_ARG;
    const n = b.client.ctrlRecv(cid, buf) catch |err| return mapErr(err);
    if (out_len) |out| out.* = n;
    return OK;
}

pub export fn diosix_console_read(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    buf_raw: ?*anyopaque,
    max_len: usize,
    out_len: ?*usize,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    const buf = c_abi.sliceMut(buf_raw, max_len) orelse return ERR_INVALID_ARG;
    const n = b.client.consoleRead(cid, buf) catch |err| return mapErr(err);
    if (out_len) |out| out.* = n;
    return OK;
}

pub export fn diosix_console_write(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    buf_raw: ?*const anyopaque,
    len: usize,
    out_len: ?*usize,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    const data = c_abi.sliceConst(buf_raw, len) orelse return ERR_INVALID_ARG;
    const n = b.client.consoleWrite(cid, data) catch |err| return mapErr(err);
    if (out_len) |out| out.* = n;
    return OK;
}

pub export fn diosix_set_net_policy(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    flags: u64,
    upstream_cid: u64,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    const u_cid = std.math.cast(usize, upstream_cid) orelse
        return ERR_INVALID_ARG;
    b.client.setNetPolicy(cid, flags, u_cid) catch |err| return mapErr(err);
    return OK;
}

test "libdiosix/c_abi/governance: ctrl and ratify_op guardrails" {
    std.testing.refAllDecls(@This());
    var out_votes: u64 = 0;
    var out_len: usize = 0;
    var buf: [16]u8 = @splat(0);
    try std.testing.expectEqual(
        ERR_INVALID_ARG,
        diosix_ratify_charter_op(null, 2, 1, 0, &out_votes),
    );
    try std.testing.expectEqual(
        ERR_INVALID_ARG,
        diosix_ctrl_send(null, 2, &buf, buf.len, &out_len),
    );
    try std.testing.expectEqual(
        ERR_INVALID_ARG,
        diosix_ctrl_recv(null, 0, &buf, buf.len, &out_len),
    );
    try std.testing.expectEqual(
        ERR_INVALID_ARG,
        diosix_set_net_policy(null, 2, 0, 0),
    );
}
