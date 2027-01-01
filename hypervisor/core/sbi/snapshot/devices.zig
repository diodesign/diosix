// Virtual MMIO device state serialization helpers for SBI snapshots.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const atomic = @import("../../atomic.zig");
const guest = @import("../../guest.zig");
const policy = @import("policy.zig");
const interface = @import("interface").sbi;
const snap_abi = interface.snapshot;

const Guest = guest.Guest;

fn lockBoolIrq(lock_ptr: anytype) usize {
    const Child = @typeInfo(@TypeOf(lock_ptr)).pointer.child;
    if (@hasDecl(Child, "lock")) return lock_ptr.lock();
    const prev = atomic.disableInterrupts();
    while (lock_ptr.swap(true, .acquire)) std.atomic.spinLoopHint();
    return prev;
}

fn unlockBoolIrq(lock_ptr: anytype, prev: usize) void {
    const Child = @typeInfo(@TypeOf(lock_ptr)).pointer.child;
    if (@hasDecl(Child, "unlock")) {
        lock_ptr.unlock(prev);
        return;
    }
    lock_ptr.store(false, .release);
    atomic.restoreInterrupts(prev);
}

pub fn saveVirtQueue(src: anytype) snap_abi.SnapshotVirtQueue {
    return .{
        .desc_gpa = src.desc_gpa,
        .driver_gpa = src.driver_gpa,
        .device_gpa = src.device_gpa,
        .num = src.num,
        .last_avail_idx = src.last_avail_idx,
        .last_used_idx = src.last_used_idx,
        .ready = if (src.ready) 1 else 0,
    };
}

/// Restores a single VirtQueue defensively, clamping invalid queue sizes to
/// the device's default max and clearing `ready` unless geometry is valid.
pub fn restoreVirtQueue(dst: anytype, src: snap_abi.SnapshotVirtQueue) void {
    const max_q: u16 = @as(@TypeOf(dst.*), .{}).num;
    const num_ok = src.num > 0 and src.num <= max_q and
        std.math.isPowerOfTwo(src.num);
    const valid = (src.ready != 0) and num_ok and
        src.desc_gpa != 0 and src.driver_gpa != 0 and src.device_gpa != 0;
    dst.desc_gpa = src.desc_gpa;
    dst.driver_gpa = src.driver_gpa;
    dst.device_gpa = src.device_gpa;
    dst.num = if (num_ok) src.num else max_q;
    dst.last_avail_idx = src.last_avail_idx;
    dst.last_used_idx = src.last_used_idx;
    dst.ready = valid;
}

pub fn saveVirtioCommon(dev: anytype) snap_abi.SnapshotVirtioCommon {
    return .{
        .driver_features = dev.driver_features,
        .status = dev.status,
        .device_features_sel = dev.device_features_sel,
        .driver_features_sel = dev.driver_features_sel,
        .queue_sel = dev.queue_sel,
        .interrupt_status = @atomicLoad(u32, &dev.interrupt_status, .seq_cst),
    };
}

pub fn restoreVirtioCommon(
    dev: anytype,
    src: snap_abi.SnapshotVirtioCommon,
) void {
    dev.driver_features = src.driver_features;
    dev.status = src.status;
    dev.device_features_sel = src.device_features_sel;
    dev.driver_features_sel = src.driver_features_sel;
    dev.queue_sel = src.queue_sel;
    @atomicStore(u32, &dev.interrupt_status, src.interrupt_status, .seq_cst);
}

/// Validates snapshot VirtQueue ring geometry and VirtIO-blk backing bounds
/// BEFORE mutating any guest device state.
pub fn validateDevicesWith(
    comptime Ops: type,
    child: Ops.ChildConstPtr,
    in: Ops.SnapConstPtr,
) bool {
    return policy.validateDeviceState(
        Ops.netMaxQ(child),
        Ops.blkMaxQ(child),
        Ops.vsockMaxQ(child),
        Ops.childBaseGpa(child),
        Ops.childRangeSize(child),
        &in.net,
        &in.blk,
        &in.vsock,
    );
}

/// Serializes all virtual MMIO devices under strict lock ordering.
pub fn saveDevicesWith(
    comptime Ops: type,
    child: Ops.ChildPtr,
    out: Ops.SnapPtr,
) void {
    {
        const tp = Ops.lockNetTx(child);
        defer Ops.unlockNetTx(child, tp);
        const rp = Ops.lockNetRx(child);
        defer Ops.unlockNetRx(child, rp);
        const net = Ops.netDev(child);
        out.net = .{
            .common = saveVirtioCommon(net),
            .queues = .{
                saveVirtQueue(&net.queues[0]),
                saveVirtQueue(&net.queues[1]),
            },
        };
    }
    {
        const bp = Ops.lockBlk(child);
        defer Ops.unlockBlk(child, bp);
        const blk = Ops.blkDev(child);
        out.blk = .{
            .common = saveVirtioCommon(blk),
            .queue = saveVirtQueue(&blk.queues[0]),
            .base_gpa = blk.base_gpa,
            .backing_gpa = blk.backing_gpa,
            .capacity_bytes = blk.capacity_bytes,
            .read_only = if (blk.read_only) 1 else 0,
        };
    }
    {
        const tp = Ops.lockVsockTx(child);
        defer Ops.unlockVsockTx(child, tp);
        const rp = Ops.lockVsockRx(child);
        defer Ops.unlockVsockRx(child, rp);
        const vs = Ops.vsockDev(child);
        out.vsock = .{
            .common = saveVirtioCommon(vs),
            .queues = .{
                saveVirtQueue(&vs.queues[0]),
                saveVirtQueue(&vs.queues[1]),
                saveVirtQueue(&vs.queues[2]),
            },
        };
    }
    const u = Ops.uartDev(child);
    out.uart = .{
        .ier = @atomicLoad(u8, &u.ier, .acquire),
        .fcr = @atomicLoad(u8, &u.fcr, .acquire),
        .lcr = @atomicLoad(u8, &u.lcr, .acquire),
        .mcr = @atomicLoad(u8, &u.mcr, .acquire),
        .scr = @atomicLoad(u8, &u.scr, .acquire),
        .dll = @atomicLoad(u8, &u.dll, .acquire),
        .dlm = @atomicLoad(u8, &u.dlm, .acquire),
        .thre_ip = if (@atomicLoad(bool, &u.thre_ip, .acquire)) 1 else 0,
    };
    {
        const tp = Ops.lockTimer(child);
        defer Ops.unlockTimer(child, tp);
        const tm = Ops.timerDev(child);
        out.timer.mtime = tm.mtime;
        out.timer.static_mtimecmp = tm.static_mtimecmp;
    }
    {
        const pp = Ops.lockPlic(child);
        defer Ops.unlockPlic(child, pp);
        const pic = Ops.plicDev(child);
        for (&pic.priority, &out.plic.priority) |*src_p, *dst_p| {
            dst_p.* = @atomicLoad(u32, src_p, .acquire);
        }
        for (&pic.pending, &out.plic.pending) |*src_p, *dst_p| {
            dst_p.* = @atomicLoad(u32, src_p, .acquire);
        }
        for (0..Ops.MAX_SNAP_PLIC_CTXS) |cidx| {
            const sc = &pic.static_contexts[cidx];
            const dst = &out.plic.contexts[cidx];
            for (&sc.enable, &dst.enable) |*src_e, *dst_e| {
                dst_e.* = @atomicLoad(u32, src_e, .acquire);
            }
            dst.threshold = @atomicLoad(u32, &sc.threshold, .acquire);
            dst.claimed_irq = @atomicLoad(u32, &sc.claimed_irq, .acquire);
        }
    }
}

/// Restores all virtual MMIO devices under strict lock ordering, pinning
/// VirtIO-blk `base_gpa` to guest RAM base, locking backing, bumping reset
/// generations, and scrubbing dynamic timer/PLIC pools and trailing contexts.
pub fn restoreDevicesWith(
    comptime Ops: type,
    child: Ops.ChildPtr,
    in: Ops.SnapConstPtr,
) void {
    {
        const tp = Ops.lockNetTx(child);
        defer Ops.unlockNetTx(child, tp);
        const rp = Ops.lockNetRx(child);
        defer Ops.unlockNetRx(child, rp);
        const net = Ops.netDev(child);
        restoreVirtioCommon(net, in.net.common);
        restoreVirtQueue(&net.queues[0], in.net.queues[0]);
        restoreVirtQueue(&net.queues[1], in.net.queues[1]);
        Ops.syncNetRxReadyLocked(child);
        Ops.bumpNetResetGen(child);
    }
    {
        const bp = Ops.lockBlk(child);
        defer Ops.unlockBlk(child, bp);
        const blk = Ops.blkDev(child);
        restoreVirtioCommon(blk, in.blk.common);
        restoreVirtQueue(&blk.queues[0], in.blk.queue);
        blk.base_gpa = Ops.childBaseGpa(child);
        blk.backing_gpa = in.blk.backing_gpa;
        blk.capacity_bytes = in.blk.capacity_bytes;
        blk.read_only = (in.blk.read_only != 0);
        blk.backing_locked = true;
    }
    {
        const tp = Ops.lockVsockTx(child);
        defer Ops.unlockVsockTx(child, tp);
        const rp = Ops.lockVsockRx(child);
        defer Ops.unlockVsockRx(child, rp);
        const vs = Ops.vsockDev(child);
        restoreVirtioCommon(vs, in.vsock.common);
        restoreVirtQueue(&vs.queues[0], in.vsock.queues[0]);
        restoreVirtQueue(&vs.queues[1], in.vsock.queues[1]);
        restoreVirtQueue(&vs.queues[2], in.vsock.queues[2]);
        Ops.bumpVsockResetGen(child);
    }

    const u = Ops.uartDev(child);
    @atomicStore(u8, &u.ier, in.uart.ier, .release);
    @atomicStore(u8, &u.fcr, in.uart.fcr, .release);
    @atomicStore(u8, &u.lcr, in.uart.lcr, .release);
    @atomicStore(u8, &u.mcr, in.uart.mcr, .release);
    @atomicStore(u8, &u.scr, in.uart.scr, .release);
    @atomicStore(u8, &u.dll, in.uart.dll, .release);
    @atomicStore(u8, &u.dlm, in.uart.dlm, .release);
    @atomicStore(bool, &u.thre_ip, (in.uart.thre_ip != 0), .release);

    {
        const tp = Ops.lockTimer(child);
        defer Ops.unlockTimer(child, tp);
        const tm = Ops.timerDev(child);
        tm.mtime = in.timer.mtime;
        tm.static_mtimecmp = in.timer.static_mtimecmp;
        tm.dynamic_buckets = @splat(null);
        tm.pool_count = 0;
    }
    {
        const pp = Ops.lockPlic(child);
        defer Ops.unlockPlic(child, pp);
        const pic = Ops.plicDev(child);
        for (&pic.priority, in.plic.priority) |*dst_p, val| {
            @atomicStore(u32, dst_p, val, .release);
        }
        for (&pic.pending, in.plic.pending) |*dst_p, val| {
            @atomicStore(u32, dst_p, val, .release);
        }
        for (&pic.static_contexts, 0..) |*sc, cidx| {
            sc.context_id = 0;
            sc.next = null;
            if (cidx < Ops.MAX_SNAP_PLIC_CTXS) {
                const src_ctx = in.plic.contexts[cidx];
                for (&sc.enable, src_ctx.enable) |*dst_e, val| {
                    @atomicStore(u32, dst_e, val, .release);
                }
                @atomicStore(u32, &sc.threshold, src_ctx.threshold, .release);
                @atomicStore(
                    u32,
                    &sc.claimed_irq,
                    src_ctx.claimed_irq,
                    .release,
                );
            } else {
                for (&sc.enable) |*dst_e| {
                    @atomicStore(u32, dst_e, 0, .release);
                }
                @atomicStore(u32, &sc.threshold, 0, .release);
                @atomicStore(u32, &sc.claimed_irq, 0, .release);
            }
        }
        pic.dynamic_buckets = @splat(null);
        pic.pool_count = 0;
    }
}

const NativeDeviceOps = struct {
    pub const ChildPtr = *Guest;
    pub const ChildConstPtr = *const Guest;
    pub const SnapPtr = *snap_abi.SnapshotArchState;
    pub const SnapConstPtr = *const snap_abi.SnapshotArchState;
    pub const MAX_SNAP_PLIC_CTXS = snap_abi.MAX_SNAPSHOT_PLIC_CTXS;

    pub fn netMaxQ(c: ChildConstPtr) u16 {
        return @as(@TypeOf(c.net_dev.queues[0]), .{}).num;
    }
    pub fn blkMaxQ(c: ChildConstPtr) u16 {
        return @as(@TypeOf(c.blk.queues[0]), .{}).num;
    }
    pub fn vsockMaxQ(c: ChildConstPtr) u16 {
        return @as(@TypeOf(c.vsock.queues[0]), .{}).num;
    }
    pub fn childBaseGpa(c: ChildConstPtr) u64 {
        return c.space.base_gpa;
    }
    pub fn childRangeSize(c: ChildConstPtr) u64 {
        return c.space.range_size;
    }
    pub fn lockNetTx(c: ChildPtr) usize {
        return lockBoolIrq(&c.net_dev.tx_lock);
    }
    pub fn unlockNetTx(c: ChildPtr, s: usize) void {
        unlockBoolIrq(&c.net_dev.tx_lock, s);
    }
    pub fn lockNetRx(c: ChildPtr) usize {
        return lockBoolIrq(&c.net_dev.rx_lock);
    }
    pub fn unlockNetRx(c: ChildPtr, s: usize) void {
        unlockBoolIrq(&c.net_dev.rx_lock, s);
    }
    pub fn netDev(c: ChildPtr) *@TypeOf(c.net_dev) {
        return &c.net_dev;
    }
    pub fn syncNetRxReadyLocked(c: ChildPtr) void {
        c.net_dev.syncRxReadyFlagLocked();
    }
    pub fn bumpNetResetGen(c: ChildPtr) void {
        _ = c.net_dev.reset_gen.fetchAdd(1, .acq_rel);
    }
    pub fn lockBlk(c: ChildPtr) usize {
        return lockBoolIrq(&c.blk.req_lock);
    }
    pub fn unlockBlk(c: ChildPtr, s: usize) void {
        unlockBoolIrq(&c.blk.req_lock, s);
    }
    pub fn blkDev(c: ChildPtr) *@TypeOf(c.blk) {
        return &c.blk;
    }
    pub fn lockVsockTx(c: ChildPtr) usize {
        return lockBoolIrq(&c.vsock.tx_lock);
    }
    pub fn unlockVsockTx(c: ChildPtr, s: usize) void {
        unlockBoolIrq(&c.vsock.tx_lock, s);
    }
    pub fn lockVsockRx(c: ChildPtr) usize {
        return lockBoolIrq(&c.vsock.rx_lock);
    }
    pub fn unlockVsockRx(c: ChildPtr, s: usize) void {
        unlockBoolIrq(&c.vsock.rx_lock, s);
    }
    pub fn vsockDev(c: ChildPtr) *@TypeOf(c.vsock) {
        return &c.vsock;
    }
    pub fn bumpVsockResetGen(c: ChildPtr) void {
        _ = c.vsock.reset_gen.fetchAdd(1, .acq_rel);
    }
    pub fn uartDev(c: ChildPtr) *@TypeOf(c.uart) {
        return &c.uart;
    }
    pub fn lockTimer(c: ChildPtr) usize {
        return lockBoolIrq(&c.timer.lock);
    }
    pub fn unlockTimer(c: ChildPtr, s: usize) void {
        unlockBoolIrq(&c.timer.lock, s);
    }
    pub fn timerDev(c: ChildPtr) *@TypeOf(c.timer) {
        return &c.timer;
    }
    pub fn lockPlic(c: ChildPtr) usize {
        return lockBoolIrq(&c.pic.lock);
    }
    pub fn unlockPlic(c: ChildPtr, s: usize) void {
        unlockBoolIrq(&c.pic.lock, s);
    }
    pub fn plicDev(c: ChildPtr) *@TypeOf(c.pic) {
        return &c.pic;
    }
};

pub fn validateDevices(
    child: *const Guest,
    in: *const snap_abi.SnapshotArchState,
) bool {
    return validateDevicesWith(NativeDeviceOps, child, in);
}

pub fn saveDevices(child: *Guest, out: *snap_abi.SnapshotArchState) void {
    saveDevicesWith(NativeDeviceOps, child, out);
}

pub fn restoreDevices(
    child: *Guest,
    in: *const snap_abi.SnapshotArchState,
) void {
    restoreDevicesWith(NativeDeviceOps, child, in);
}

test "sbi/snapshot/devices module declarations" {
    std.testing.refAllDecls(@This());
}
