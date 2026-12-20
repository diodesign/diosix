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

const CTX_FREE: u2 = 0;
const CTX_INIT: u2 = 1;
const CTX_READY: u2 = 2;
const CTX_CLOSING: u2 = 3;

const CTRL_STATE_MASK: usize = 0x3;
const CTRL_INFLIGHT_SHIFT: u5 = 2;
const CTRL_INFLIGHT_MAX: u14 = std.math.maxInt(u14);
const CTRL_INFLIGHT_MASK: usize =
    @as(usize, CTRL_INFLIGHT_MAX) << CTRL_INFLIGHT_SHIFT;
const CTRL_GEN_SHIFT: u5 = 16;
const GEN_MAX: u16 = std.math.maxInt(u16);

const HANDLE_ALIGN_BITS: u5 = 3;
const HANDLE_IDX_MASK: usize = MAX_CONTEXTS - 1;
const HANDLE_GEN_SHIFT: u5 = 9;
const HANDLE_TAG32_SHIFT: u5 = 25;
const HANDLE_TAG32: usize = 0x5a;
const HANDLE_TAG64: usize = 0x4453_5843;

fn packCtrl(state: u2, in_flight: u14, gen: u16) usize {
    return (@as(usize, gen) << CTRL_GEN_SHIFT) |
        (@as(usize, in_flight) << CTRL_INFLIGHT_SHIFT) |
        @as(usize, state);
}

fn ctrlState(v: usize) u2 {
    return @truncate(v & CTRL_STATE_MASK);
}

fn ctrlInFlight(v: usize) u14 {
    return @truncate((v & CTRL_INFLIGHT_MASK) >> CTRL_INFLIGHT_SHIFT);
}

fn ctrlGen(v: usize) u16 {
    return @truncate((v >> CTRL_GEN_SHIFT) & GEN_MAX);
}

fn nextGen(gen: u16) u16 {
    return if (gen >= GEN_MAX) 1 else gen + 1;
}

const CtxSlot = struct {
    ctrl: std.atomic.Value(usize) = .init(packCtrl(CTX_FREE, 0, 1)),
    client: lib.DiosixClient = undefined,
};

const DecodedHandle = struct { slot: *CtxSlot, gen: u16 };
const AllocResult = struct { idx: usize, slot: *CtxSlot, gen: u16 };

pub const Borrow = struct {
    slot: *CtxSlot,
    client: *lib.DiosixClient,

    pub fn release(self: Borrow) void {
        var cur = self.slot.ctrl.load(.acquire);
        while (true) {
            const inflight = ctrlInFlight(cur);
            std.debug.assert(inflight > 0);
            const want = packCtrl(ctrlState(cur), inflight - 1, ctrlGen(cur));
            if (self.slot.ctrl.cmpxchgWeak(
                cur,
                want,
                .acq_rel,
                .acquire,
            )) |obs| {
                cur = obs;
            } else return;
        }
    }
};

var ctx_pool: [MAX_CONTEXTS]CtxSlot = @splat(.{});

fn encodeHandle(idx: usize, gen: u16) *anyopaque {
    var bits: usize = (HANDLE_TAG32 << HANDLE_TAG32_SHIFT) |
        (@as(usize, gen) << HANDLE_GEN_SHIFT) |
        (idx << HANDLE_ALIGN_BITS);
    if (comptime @bitSizeOf(usize) == 64) {
        bits |= HANDLE_TAG64 << 32;
    }
    return @ptrFromInt(bits);
}

fn decodeHandle(ctx_raw: ?*anyopaque) ?DecodedHandle {
    const raw = ctx_raw orelse return null;
    const bits = @intFromPtr(raw);
    if ((bits & 0x7) != 0) return null;
    if (comptime @bitSizeOf(usize) == 64) {
        if ((bits >> 32) != HANDLE_TAG64) return null;
    }
    if (((bits >> HANDLE_TAG32_SHIFT) & 0x7f) != HANDLE_TAG32) return null;
    const idx = (bits >> HANDLE_ALIGN_BITS) & HANDLE_IDX_MASK;
    const gen: u16 = @truncate((bits >> HANDLE_GEN_SHIFT) & GEN_MAX);
    if (gen == 0 or idx >= MAX_CONTEXTS) return null;
    return .{ .slot = &ctx_pool[idx], .gen = gen };
}

fn allocSlot() ?AllocResult {
    for (&ctx_pool, 0..) |*slot, idx| {
        var cur = slot.ctrl.load(.acquire);
        while (ctrlState(cur) == CTX_FREE and ctrlInFlight(cur) == 0) {
            const gen = nextGen(ctrlGen(cur));
            const want = packCtrl(CTX_INIT, 0, gen);
            if (slot.ctrl.cmpxchgWeak(cur, want, .acq_rel, .acquire)) |obs| {
                cur = obs;
            } else return .{ .idx = idx, .slot = slot, .gen = gen };
        }
    }
    return null;
}

pub fn acquireClient(ctx_raw: ?*anyopaque) ?Borrow {
    const dec = decodeHandle(ctx_raw) orelse return null;
    var cur = dec.slot.ctrl.load(.acquire);
    while (true) {
        if (ctrlState(cur) != CTX_READY or ctrlGen(cur) != dec.gen) return null;
        const inflight = ctrlInFlight(cur);
        if (inflight >= CTRL_INFLIGHT_MAX) return null;
        const want = packCtrl(CTX_READY, inflight + 1, dec.gen);
        if (dec.slot.ctrl.cmpxchgWeak(cur, want, .acq_rel, .acquire)) |obs| {
            cur = obs;
        } else return .{ .slot = dec.slot, .client = &dec.slot.client };
    }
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
    const alloc = allocSlot() orelse {
        client.deinit();
        return ERR_NO_MEMORY;
    };
    alloc.slot.client = client;
    const expected = packCtrl(CTX_INIT, 0, alloc.gen);
    const ready = packCtrl(CTX_READY, 0, alloc.gen);
    const prev = alloc.slot.ctrl.cmpxchgStrong(
        expected,
        ready,
        .acq_rel,
        .acquire,
    );
    std.debug.assert(prev == null);
    out.* = encodeHandle(alloc.idx, alloc.gen);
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
    const dec = decodeHandle(ctx_raw) orelse return;
    var cur = dec.slot.ctrl.load(.acquire);
    while (true) {
        if (ctrlState(cur) != CTX_READY or ctrlGen(cur) != dec.gen) return;
        const want = packCtrl(CTX_CLOSING, ctrlInFlight(cur), dec.gen);
        if (dec.slot.ctrl.cmpxchgWeak(cur, want, .acq_rel, .acquire)) |obs| {
            cur = obs;
        } else break;
    }
    while (ctrlInFlight(dec.slot.ctrl.load(.acquire)) != 0) {
        std.atomic.spinLoopHint();
    }
    dec.slot.client.deinit();
    dec.slot.ctrl.store(packCtrl(CTX_FREE, 0, nextGen(dec.gen)), .release);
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

fn sliceFromU64(ptr: u64, len: u64) ?[]const u8 {
    if (len == 0) return &.{};
    const addr = std.math.cast(usize, ptr) orelse return null;
    const sz = std.math.cast(usize, len) orelse return null;
    return sliceConst(@ptrFromInt(addr), sz);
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
        (a.elf_size == 0 and a.elf_ptr != 0)) return ERR_INVALID_ARG;
    if (a.dtb_size > 0 and a.dtb_ptr == 0) return ERR_INVALID_ARG;
    const cid_in = std.math.cast(usize, a.child_id) orelse
        return ERR_INVALID_ARG;
    const arch_in = std.math.cast(usize, a.target_arch) orelse
        return ERR_INVALID_ARG;
    const elf_slice = sliceFromU64(a.elf_ptr, a.elf_size) orelse
        return ERR_INVALID_ARG;
    const dtb_slice = sliceFromU64(a.dtb_ptr, a.dtb_size) orelse
        return ERR_INVALID_ARG;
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

pub const pt = @import("c_abi_passthrough.zig");
pub const ct = @import("c_abi/containment.zig");
pub const gov = @import("c_abi/governance.zig");
pub const snap = @import("c_abi/snapshot.zig");
pub const diosix_map_child_mem = pt.diosix_map_child_mem;
pub const diosix_unmap_child_mem = pt.diosix_unmap_child_mem;
comptime {
    _ = &pt.diosix_map_child_mem;
    _ = &pt.diosix_unmap_child_mem;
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
