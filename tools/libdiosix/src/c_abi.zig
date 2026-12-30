// C ABI bindings for libdiosix over /dev/diosix ioctls.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const lib = @import("lib.zig");
pub const handle = @import("c_abi/handle.zig");

pub const OK = handle.OK;
pub const ERR_NO_DEVICE = handle.ERR_NO_DEVICE;
pub const ERR_DENIED = handle.ERR_DENIED;
pub const ERR_NOT_SUPPORTED = handle.ERR_NOT_SUPPORTED;
pub const ERR_WOULD_BLOCK = handle.ERR_WOULD_BLOCK;
pub const ERR_INVALID_ARG = handle.ERR_INVALID_ARG;
pub const ERR_NO_MEMORY = handle.ERR_NO_MEMORY;
pub const ERR_HYPERCALL = handle.ERR_HYPERCALL;
pub const ERR_BUSY = handle.ERR_BUSY;
pub const ERR_INTERRUPTED = handle.ERR_INTERRUPTED;
pub const ERR_BAD_ADDRESS = handle.ERR_BAD_ADDRESS;
pub const ERR_ALREADY_EXISTS = handle.ERR_ALREADY_EXISTS;

const MAX_CONTEXTS = handle.MAX_CONTEXTS;
const CTX_FREE = handle.CTX_FREE;
const CTX_INIT = handle.CTX_INIT;
const CTX_READY = handle.CTX_READY;
const CTX_CLOSING = handle.CTX_CLOSING;
const CTRL_INFLIGHT_MAX = handle.CTRL_INFLIGHT_MAX;
const packCtrl = handle.packCtrl;
const ctrlState = handle.ctrlState;
const ctrlInFlight = handle.ctrlInFlight;
const ctrlGen = handle.ctrlGen;
const nextGen = handle.nextGen;
const encodeHandle = handle.encodeHandle;
pub const sliceMut = handle.sliceMut;
pub const sliceConst = handle.sliceConst;
pub const sliceFromU64 = handle.sliceFromU64;
pub const sliceTyped = handle.sliceTyped;
pub const mapErr = handle.mapErr;

const CtxSlot = struct {
    ctrl: std.atomic.Value(u32) = .init(packCtrl(CTX_FREE, 0, 1)),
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
            const state = ctrlState(cur);
            const next_in = inflight - 1;
            const want = packCtrl(state, next_in, ctrlGen(cur));
            if (self.slot.ctrl.cmpxchgWeak(
                cur,
                want,
                .acq_rel,
                .acquire,
            )) |obs| {
                cur = obs;
            } else {
                if (state == CTX_CLOSING and next_in == 0) {
                    _ = linux.futex_3arg(
                        &self.slot.ctrl.raw,
                        .{ .cmd = .WAKE, .private = true },
                        1,
                    );
                }
                return;
            }
        }
    }
};

var ctx_pool: [MAX_CONTEXTS]CtxSlot = @splat(.{});

fn decodeHandle(ctx_raw: ?*anyopaque) ?DecodedHandle {
    const dec = handle.decodeHandleBits(ctx_raw) orelse return null;
    return .{ .slot = &ctx_pool[dec.idx], .gen = dec.gen };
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

pub export fn diosix_strerror(err: c_int) callconv(.c) [*:0]const u8 {
    return handle.strerror(err);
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
        } else {
            cur = want;
            break;
        }
    }
    while (ctrlInFlight(cur) != 0) {
        _ = linux.futex_4arg(
            &dec.slot.ctrl.raw,
            .{ .cmd = .WAIT, .private = true },
            cur,
            null,
        );
        cur = dec.slot.ctrl.load(.acquire);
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

pub export fn diosix_run_guest(
    ctx_raw: ?*anyopaque,
    args_opt: ?*const lib.RunArgs,
    out_cid: ?*u64,
) callconv(.c) c_int {
    const b = acquireClient(ctx_raw) orelse return ERR_INVALID_ARG;
    defer b.release();
    const a = args_opt orelse return ERR_INVALID_ARG;
    if (!handle.validateRunPtrs(a.elf_ptr, a.elf_size, a.dtb_ptr, a.dtb_size)) {
        return ERR_INVALID_ARG;
    }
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

pub const pt = @import("c_abi/passthrough.zig");
pub const ct = @import("c_abi/containment.zig");
pub const gov = @import("c_abi/governance.zig");
pub const snap = @import("c_abi/snapshot.zig");
pub const ch = @import("c_abi/children.zig");
pub const diosix_map_child_mem = pt.diosix_map_child_mem;
pub const diosix_unmap_child_mem = pt.diosix_unmap_child_mem;
pub const diosix_console_read = gov.diosix_console_read;
pub const diosix_console_write = gov.diosix_console_write;
pub const diosix_set_net_policy = gov.diosix_set_net_policy;
comptime {
    _ = &pt.diosix_map_child_mem;
    _ = &pt.diosix_unmap_child_mem;
    _ = &pt.diosix_map_child_mmio;
    _ = &pt.diosix_query_child_ram;
    _ = &pt.diosix_delegate_child_irq;
    _ = &ct.diosix_containment;
    _ = &ct.diosix_get_flow_stats;
    _ = &snap.diosix_snapshot_op;
    _ = &ch.diosix_get_entropy;
    _ = &ch.diosix_list_children;
    _ = &gov.diosix_seal_charter;
    _ = &gov.diosix_get_charter;
    _ = &gov.diosix_ratify_charter;
    _ = &gov.diosix_ratify_charter_op;
    _ = &gov.diosix_reset_steward;
    _ = &gov.diosix_request_root_failover;
    _ = &gov.diosix_seal_mission;
    _ = &gov.diosix_get_mission;
    _ = &gov.diosix_vote_mission;
    _ = &gov.diosix_whisper_send;
    _ = &gov.diosix_whisper_recv;
    _ = &gov.diosix_ctrl_send;
    _ = &gov.diosix_ctrl_recv;
    _ = &gov.diosix_console_read;
    _ = &gov.diosix_console_write;
    _ = &gov.diosix_set_net_policy;
}
