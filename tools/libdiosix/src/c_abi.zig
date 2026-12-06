// C ABI bindings for libdiosix over /dev/diosix ioctls.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const lib = @import("lib.zig");

pub const OK: c_int = 0;
pub const ERR_NO_DEVICE: c_int = -1;
pub const ERR_DENIED: c_int = -2;
pub const ERR_NOT_SUPPORTED: c_int = -3;
pub const ERR_WOULD_BLOCK: c_int = -4;
pub const ERR_INVALID_ARG: c_int = -5;
pub const ERR_NO_MEMORY: c_int = -6;
pub const ERR_HYPERCALL: c_int = -7;

const MAX_CONTEXTS: usize = 64;

const CTX_FREE: u8 = 0;
const CTX_INIT: u8 = 1;
const CTX_READY: u8 = 2;
const CTX_CLOSING: u8 = 3;

const CtxSlot = struct {
    state: std.atomic.Value(u8) = .init(CTX_FREE),
    in_flight: std.atomic.Value(u32) = .init(0),
    client: lib.DiosixClient = undefined,
};

pub const Borrow = struct {
    slot: *CtxSlot,
    client: *lib.DiosixClient,

    pub fn release(self: Borrow) void {
        _ = self.slot.in_flight.fetchSub(1, .acq_rel);
    }
};

var ctx_pool: [MAX_CONTEXTS]CtxSlot = @splat(.{});

fn allocSlot() ?*CtxSlot {
    for (&ctx_pool) |*slot| {
        if (slot.state.cmpxchgStrong(
            CTX_FREE,
            CTX_INIT,
            .acq_rel,
            .acquire,
        ) == null) return slot;
    }
    return null;
}

pub fn acquireClient(ctx_raw: ?*anyopaque) ?Borrow {
    const raw = ctx_raw orelse return null;
    const addr = @intFromPtr(raw);
    const base = @intFromPtr(&ctx_pool[0]);
    const end = base + @sizeOf(@TypeOf(ctx_pool));
    if (addr < base or addr >= end) return null;
    if ((addr - base) % @sizeOf(CtxSlot) != 0) return null;
    const slot: *CtxSlot = @ptrCast(@alignCast(raw));
    _ = slot.in_flight.fetchAdd(1, .acq_rel);
    if (slot.state.load(.acquire) != CTX_READY) {
        _ = slot.in_flight.fetchSub(1, .acq_rel);
        return null;
    }
    return .{ .slot = slot, .client = &slot.client };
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

pub fn mapErr(err: anyerror) c_int {
    return switch (err) {
        error.DeviceNotFound => ERR_NO_DEVICE,
        error.PermissionDenied => ERR_DENIED,
        error.NotSupported => ERR_NOT_SUPPORTED,
        error.WouldBlock => ERR_WOULD_BLOCK,
        error.InvalidArg => ERR_INVALID_ARG,
        error.OutOfMemory => ERR_NO_MEMORY,
        else => ERR_HYPERCALL,
    };
}

pub export fn diosix_strerror(err: c_int) callconv(.c) [*:0]const u8 {
    return switch (err) {
        OK => "ok",
        ERR_NO_DEVICE => "diosix device not found",
        ERR_DENIED => "permission denied",
        ERR_NOT_SUPPORTED => "operation not supported",
        ERR_WOULD_BLOCK => "would block",
        ERR_INVALID_ARG => "invalid argument",
        ERR_NO_MEMORY => "out of memory",
        ERR_HYPERCALL => "hypercall failed",
        else => "unknown error",
    };
}

pub export fn diosix_open_status(
    path: ?[*:0]const u8,
    out_ctx: ?*?*anyopaque,
) callconv(.c) c_int {
    const p = path orelse return ERR_INVALID_ARG;
    const out = out_ctx orelse return ERR_INVALID_ARG;
    out.* = null;
    var client = lib.DiosixClient.initWithPath(p);
    _ = client.getFd() catch |err| {
        client.deinit();
        return mapErr(err);
    };
    const slot = allocSlot() orelse {
        client.deinit();
        return ERR_NO_MEMORY;
    };
    slot.client = client;
    slot.in_flight.store(0, .release);
    slot.state.store(CTX_READY, .release);
    out.* = @ptrCast(slot);
    return OK;
}

pub export fn diosix_open_path(path: ?[*:0]const u8) callconv(.c) ?*anyopaque {
    var ctx: ?*anyopaque = null;
    if (diosix_open_status(path, &ctx) == OK) return ctx;
    return null;
}

pub export fn diosix_open() callconv(.c) ?*anyopaque {
    return diosix_open_path(lib.DEFAULT_DEVICE_PATH);
}

pub export fn diosix_close(ctx_raw: ?*anyopaque) callconv(.c) void {
    const raw = ctx_raw orelse return;
    const addr = @intFromPtr(raw);
    const base = @intFromPtr(&ctx_pool[0]);
    const end = base + @sizeOf(@TypeOf(ctx_pool));
    if (addr < base or addr >= end) return;
    if ((addr - base) % @sizeOf(CtxSlot) != 0) return;
    const slot: *CtxSlot = @ptrCast(@alignCast(raw));
    if (slot.state.cmpxchgStrong(
        CTX_READY,
        CTX_CLOSING,
        .acq_rel,
        .acquire,
    ) != null) return;
    while (slot.in_flight.load(.acquire) != 0) std.atomic.spinLoopHint();
    slot.client.deinit();
    slot.state.store(CTX_FREE, .release);
}

pub export fn diosix_fd(ctx_raw: ?*const anyopaque) callconv(.c) c_int {
    const b = acquireClient(@constCast(ctx_raw)) orelse
        return ERR_INVALID_ARG;
    defer b.release();
    const fd = b.client.getFd() catch |err| return mapErr(err);
    return @intCast(fd);
}

pub export fn diosix_get_hv_info(
    ctx_raw: ?*anyopaque,
    out_info: ?*lib.HypervisorInfo,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const out = out_info orelse return ERR_INVALID_ARG;
    out.* = b.client.getHypervisorInfo() catch |err| return mapErr(err);
    return OK;
}

pub export fn diosix_get_guest_info(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    out_info: ?*lib.GuestInfo,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const out = out_info orelse return ERR_INVALID_ARG;
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    out.* = b.client.getInfo(cid) catch |err| return mapErr(err);
    return OK;
}

pub export fn diosix_drop_trust(ctx_raw: ?*anyopaque) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    b.client.dropTrust() catch |err| return mapErr(err);
    return OK;
}

pub export fn diosix_yield(ctx_raw: ?*anyopaque) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    b.client.yield() catch |err| return mapErr(err);
    return OK;
}

pub export fn diosix_wait_event(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    flags: u64,
    out_event: ?*lib.Event,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const out = out_event orelse return ERR_INVALID_ARG;
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    out.* = b.client.waitEvent(cid, flags) catch |err|
        return mapErr(err);
    return OK;
}

pub export fn diosix_run_guest(
    ctx_raw: ?*anyopaque,
    args_opt: ?*const lib.RunArgs,
    out_cid: ?*u64,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const a = args_opt orelse return ERR_INVALID_ARG;
    if ((a.elf_size > 0 and a.elf_ptr == 0) or
        (a.elf_size == 0 and a.elf_ptr != 0))
    {
        return ERR_INVALID_ARG;
    }
    if (a.dtb_size > 0 and a.dtb_ptr == 0) return ERR_INVALID_ARG;
    const cid_in = std.math.cast(usize, a.child_id) orelse
        return ERR_INVALID_ARG;
    const arch_in = std.math.cast(usize, a.target_arch) orelse
        return ERR_INVALID_ARG;
    const elf_slice: []const u8 = if (a.elf_size > 0) blk: {
        const elf_addr = std.math.cast(usize, a.elf_ptr) orelse
            return ERR_INVALID_ARG;
        const elf_len = std.math.cast(usize, a.elf_size) orelse
            return ERR_INVALID_ARG;
        break :blk sliceConst(@ptrFromInt(elf_addr), elf_len) orelse
            return ERR_INVALID_ARG;
    } else &.{};
    const dtb_slice: []const u8 = if (a.dtb_size > 0) blk: {
        const d_addr = std.math.cast(usize, a.dtb_ptr) orelse
            return ERR_INVALID_ARG;
        const d_len = std.math.cast(usize, a.dtb_size) orelse
            return ERR_INVALID_ARG;
        break :blk sliceConst(@ptrFromInt(d_addr), d_len) orelse
            return ERR_INVALID_ARG;
    } else &.{};
    const cid = b.client.run(
        cid_in,
        elf_slice,
        dtb_slice,
        arch_in,
        a.flags,
    ) catch |err| return mapErr(err);
    if (out_cid) |out| out.* = @intCast(cid);
    return OK;
}

pub export fn diosix_start_guest(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    entry_point: u64,
    dtb_ptr: u64,
    out_val: ?*u64,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    const v = b.client.startGuest(cid, entry_point, dtb_ptr) catch |err|
        return mapErr(err);
    if (out_val) |out| out.* = @intCast(v);
    return OK;
}

pub export fn diosix_terminate(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    exit_code: u64,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    const code = std.math.cast(usize, exit_code) orelse return ERR_INVALID_ARG;
    b.client.terminate(cid, code) catch |err| return mapErr(err);
    return OK;
}

pub export fn diosix_set_quota(
    ctx_raw: ?*anyopaque,
    args_opt: ?*const lib.QuotaArgs,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const a = args_opt orelse return ERR_INVALID_ARG;
    const cid = std.math.cast(usize, a.target_cid) orelse
        return ERR_INVALID_ARG;
    b.client.setQuotaWithPcpu(
        cid,
        a.max_ram_pages,
        a.max_vcpus,
        a.max_child_depth,
        a.max_descendants,
        a.pcpu_quota_pct,
        a.logical_ram_pages,
    ) catch |err| return mapErr(err);
    return OK;
}

pub export fn diosix_get_manifest(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    buf_raw: ?*anyopaque,
    max_len: usize,
    out_len: ?*usize,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    const buf = sliceMut(buf_raw, max_len) orelse return ERR_INVALID_ARG;
    const n = b.client.getManifest(cid, buf) catch |err| return mapErr(err);
    if (out_len) |out| out.* = n;
    return OK;
}

pub export fn diosix_set_manifest(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    buf_raw: ?*const anyopaque,
    len: usize,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    const data = sliceConst(buf_raw, len) orelse return ERR_INVALID_ARG;
    b.client.setManifest(cid, data) catch |err| return mapErr(err);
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
    const buf = sliceMut(buf_raw, max_len) orelse return ERR_INVALID_ARG;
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
    const data = sliceConst(buf_raw, len) orelse return ERR_INVALID_ARG;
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

pub export fn diosix_map_child_mem(
    ctx_raw: ?*anyopaque,
    target_cid: u64,
    child_gpa: u64,
    parent_gpa: u64,
    size: usize,
    flags: u64,
    out_ptr: ?*?*anyopaque,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const out = out_ptr orelse return ERR_INVALID_ARG;
    const cid = std.math.cast(usize, target_cid) orelse return ERR_INVALID_ARG;
    if (size == 0) return ERR_INVALID_ARG;
    const mapped = b.client.mapChildMemory(
        cid,
        child_gpa,
        parent_gpa,
        size,
        flags,
    ) catch |err| return mapErr(err);
    out.* = @ptrCast(mapped.ptr);
    return OK;
}

pub export fn diosix_unmap_child_mem(
    ctx_raw: ?*anyopaque,
    ptr_raw: ?*anyopaque,
    size: usize,
    parent_gpa: u64,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    if (size == 0) return ERR_INVALID_ARG;
    const slice = sliceMut(ptr_raw, size) orelse return ERR_INVALID_ARG;
    b.client.unmapChildMemory(slice, parent_gpa) catch |err| return mapErr(err);
    return OK;
}

pub const pt = @import("c_abi_passthrough.zig");
pub const ct = @import("c_abi/containment.zig");
pub const gov = @import("c_abi/governance.zig");
pub const snap = @import("c_abi/snapshot.zig");
comptime {
    _ = &pt.diosix_map_child_mmio;
    _ = &pt.diosix_query_child_ram;
    _ = &pt.diosix_delegate_child_irq;
    _ = &ct.diosix_containment;
    _ = &ct.diosix_get_flow_stats;
    _ = &snap.diosix_snapshot_op;
    _ = &gov.diosix_seal_charter;
    _ = &gov.diosix_get_charter;
    _ = &gov.diosix_ratify_charter;
    _ = &gov.diosix_reset_steward;
    _ = &gov.diosix_request_root_failover;
    _ = &gov.diosix_seal_mission;
    _ = &gov.diosix_get_mission;
    _ = &gov.diosix_vote_mission;
    _ = &gov.diosix_whisper_send;
    _ = &gov.diosix_whisper_recv;
}
