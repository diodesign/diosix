// Virtual MMIO device state serialization helpers for SBI snapshots.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const atomic = @import("../../atomic.zig");
const guest = @import("../../guest.zig");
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

fn saveVirtQueue(src: anytype) snap_abi.SnapshotVirtQueue {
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

fn validateVirtQueue(max_q: u16, src: snap_abi.SnapshotVirtQueue) bool {
    if (src.num != 0 and
        (src.num > max_q or !std.math.isPowerOfTwo(src.num)))
    {
        return false;
    }
    if (src.ready != 0) {
        if (src.num == 0 or src.num > max_q or
            !std.math.isPowerOfTwo(src.num)) return false;
        if (src.desc_gpa == 0 or src.driver_gpa == 0 or src.device_gpa == 0) {
            return false;
        }
    }
    return true;
}

/// Validates snapshot VirtQueue ring geometry and VirtIO-blk backing bounds
/// BEFORE mutating any guest device state.
pub fn validateDevices(
    child: *const Guest,
    in: *const snap_abi.SnapshotArchState,
) bool {
    const net_max = @TypeOf(child.net_dev.queues[0]){};
    for (0..2) |i| {
        if (!validateVirtQueue(net_max.num, in.net.queues[i])) return false;
    }
    const blk_max = @TypeOf(child.blk.queues[0]){};
    if (!validateVirtQueue(blk_max.num, in.blk.queue)) return false;

    if (in.blk.capacity_bytes > 0) {
        if (child.space.range_size == 0) return false;
        const blk_end = std.math.add(
            u64,
            in.blk.backing_gpa,
            in.blk.capacity_bytes,
        ) catch return false;
        const ram_end = std.math.add(
            u64,
            child.space.base_gpa,
            child.space.range_size,
        ) catch return false;
        if (in.blk.backing_gpa < child.space.base_gpa or blk_end > ram_end) {
            return false;
        }
    } else if (in.blk.backing_gpa != 0) {
        if (child.space.range_size == 0) return false;
        const ram_end = std.math.add(
            u64,
            child.space.base_gpa,
            child.space.range_size,
        ) catch return false;
        if (in.blk.backing_gpa < child.space.base_gpa or
            in.blk.backing_gpa >= ram_end) return false;
    }

    const vs_max = @TypeOf(child.vsock.queues[0]){};
    for (0..3) |i| {
        if (!validateVirtQueue(vs_max.num, in.vsock.queues[i])) return false;
    }
    return true;
}

fn restoreVirtQueue(dst: anytype, src: snap_abi.SnapshotVirtQueue) void {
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

fn saveVirtioCommon(dev: anytype) snap_abi.SnapshotVirtioCommon {
    return .{
        .driver_features = dev.driver_features,
        .status = dev.status,
        .device_features_sel = dev.device_features_sel,
        .driver_features_sel = dev.driver_features_sel,
        .queue_sel = dev.queue_sel,
        .interrupt_status = @atomicLoad(u32, &dev.interrupt_status, .seq_cst),
    };
}

fn restoreVirtioCommon(dev: anytype, src: snap_abi.SnapshotVirtioCommon) void {
    dev.driver_features = src.driver_features;
    dev.status = src.status;
    dev.device_features_sel = src.device_features_sel;
    dev.driver_features_sel = src.driver_features_sel;
    dev.queue_sel = src.queue_sel;
    @atomicStore(u32, &dev.interrupt_status, src.interrupt_status, .seq_cst);
}

pub fn saveDevices(child: *Guest, out: *snap_abi.SnapshotArchState) void {
    {
        const tp = lockBoolIrq(&child.net_dev.tx_lock);
        defer unlockBoolIrq(&child.net_dev.tx_lock, tp);
        const rp = lockBoolIrq(&child.net_dev.rx_lock);
        defer unlockBoolIrq(&child.net_dev.rx_lock, rp);
        out.net = .{
            .common = saveVirtioCommon(&child.net_dev),
            .queues = .{
                saveVirtQueue(&child.net_dev.queues[0]),
                saveVirtQueue(&child.net_dev.queues[1]),
            },
        };
    }
    {
        const bp = lockBoolIrq(&child.blk.req_lock);
        defer unlockBoolIrq(&child.blk.req_lock, bp);
        out.blk = .{
            .common = saveVirtioCommon(&child.blk),
            .queue = saveVirtQueue(&child.blk.queues[0]),
            .base_gpa = child.blk.base_gpa,
            .backing_gpa = child.blk.backing_gpa,
            .capacity_bytes = child.blk.capacity_bytes,
            .read_only = if (child.blk.read_only) 1 else 0,
        };
    }
    {
        const tp = lockBoolIrq(&child.vsock.tx_lock);
        defer unlockBoolIrq(&child.vsock.tx_lock, tp);
        const rp = lockBoolIrq(&child.vsock.rx_lock);
        defer unlockBoolIrq(&child.vsock.rx_lock, rp);
        out.vsock = .{
            .common = saveVirtioCommon(&child.vsock),
            .queues = .{
                saveVirtQueue(&child.vsock.queues[0]),
                saveVirtQueue(&child.vsock.queues[1]),
                saveVirtQueue(&child.vsock.queues[2]),
            },
        };
    }
    out.uart = .{
        .ier = @atomicLoad(u8, &child.uart.ier, .acquire),
        .fcr = @atomicLoad(u8, &child.uart.fcr, .acquire),
        .lcr = @atomicLoad(u8, &child.uart.lcr, .acquire),
        .mcr = @atomicLoad(u8, &child.uart.mcr, .acquire),
        .scr = @atomicLoad(u8, &child.uart.scr, .acquire),
        .dll = @atomicLoad(u8, &child.uart.dll, .acquire),
        .dlm = @atomicLoad(u8, &child.uart.dlm, .acquire),
        .thre_ip = if (@atomicLoad(bool, &child.uart.thre_ip, .acquire))
            1
        else
            0,
    };
    {
        const tp = lockBoolIrq(&child.timer.lock);
        defer unlockBoolIrq(&child.timer.lock, tp);
        out.timer.mtime = child.timer.mtime;
        out.timer.static_mtimecmp = child.timer.static_mtimecmp;
    }
    {
        const pp = lockBoolIrq(&child.pic.lock);
        defer unlockBoolIrq(&child.pic.lock, pp);
        for (&child.pic.priority, &out.plic.priority) |*src_p, *dst_p| {
            dst_p.* = @atomicLoad(u32, src_p, .acquire);
        }
        for (&child.pic.pending, &out.plic.pending) |*src_p, *dst_p| {
            dst_p.* = @atomicLoad(u32, src_p, .acquire);
        }
        for (0..snap_abi.MAX_SNAPSHOT_PLIC_CTXS) |cidx| {
            const sc = &child.pic.static_contexts[cidx];
            const dst = &out.plic.contexts[cidx];
            for (&sc.enable, &dst.enable) |*src_e, *dst_e| {
                dst_e.* = @atomicLoad(u32, src_e, .acquire);
            }
            dst.threshold = @atomicLoad(u32, &sc.threshold, .acquire);
            dst.claimed_irq = @atomicLoad(u32, &sc.claimed_irq, .acquire);
        }
    }
}

pub fn restoreDevices(
    child: *Guest,
    in: *const snap_abi.SnapshotArchState,
) void {
    {
        const tp = lockBoolIrq(&child.net_dev.tx_lock);
        defer unlockBoolIrq(&child.net_dev.tx_lock, tp);
        const rp = lockBoolIrq(&child.net_dev.rx_lock);
        defer unlockBoolIrq(&child.net_dev.rx_lock, rp);
        restoreVirtioCommon(&child.net_dev, in.net.common);
        restoreVirtQueue(&child.net_dev.queues[0], in.net.queues[0]);
        restoreVirtQueue(&child.net_dev.queues[1], in.net.queues[1]);
        child.net_dev.syncRxReadyFlagLocked();
        _ = child.net_dev.reset_gen.fetchAdd(1, .acq_rel);
    }
    {
        const bp = lockBoolIrq(&child.blk.req_lock);
        defer unlockBoolIrq(&child.blk.req_lock, bp);
        restoreVirtioCommon(&child.blk, in.blk.common);
        restoreVirtQueue(&child.blk.queues[0], in.blk.queue);
        child.blk.base_gpa = child.space.base_gpa;
        child.blk.backing_gpa = in.blk.backing_gpa;
        child.blk.capacity_bytes = in.blk.capacity_bytes;
        child.blk.read_only = (in.blk.read_only != 0);
        child.blk.backing_locked = true;
    }
    {
        const tp = lockBoolIrq(&child.vsock.tx_lock);
        defer unlockBoolIrq(&child.vsock.tx_lock, tp);
        const rp = lockBoolIrq(&child.vsock.rx_lock);
        defer unlockBoolIrq(&child.vsock.rx_lock, rp);
        restoreVirtioCommon(&child.vsock, in.vsock.common);
        restoreVirtQueue(&child.vsock.queues[0], in.vsock.queues[0]);
        restoreVirtQueue(&child.vsock.queues[1], in.vsock.queues[1]);
        restoreVirtQueue(&child.vsock.queues[2], in.vsock.queues[2]);
        _ = child.vsock.reset_gen.fetchAdd(1, .acq_rel);
    }

    @atomicStore(u8, &child.uart.ier, in.uart.ier, .release);
    @atomicStore(u8, &child.uart.fcr, in.uart.fcr, .release);
    @atomicStore(u8, &child.uart.lcr, in.uart.lcr, .release);
    @atomicStore(u8, &child.uart.mcr, in.uart.mcr, .release);
    @atomicStore(u8, &child.uart.scr, in.uart.scr, .release);
    @atomicStore(u8, &child.uart.dll, in.uart.dll, .release);
    @atomicStore(u8, &child.uart.dlm, in.uart.dlm, .release);
    @atomicStore(bool, &child.uart.thre_ip, (in.uart.thre_ip != 0), .release);

    {
        const tp = lockBoolIrq(&child.timer.lock);
        defer unlockBoolIrq(&child.timer.lock, tp);
        child.timer.mtime = in.timer.mtime;
        child.timer.static_mtimecmp = in.timer.static_mtimecmp;
        child.timer.dynamic_buckets = @splat(null);
        child.timer.pool_count = 0;
    }
    {
        const pp = lockBoolIrq(&child.pic.lock);
        defer unlockBoolIrq(&child.pic.lock, pp);
        for (&child.pic.priority, in.plic.priority) |*dst_p, val| {
            @atomicStore(u32, dst_p, val, .release);
        }
        for (&child.pic.pending, in.plic.pending) |*dst_p, val| {
            @atomicStore(u32, dst_p, val, .release);
        }
        for (&child.pic.static_contexts, 0..) |*sc, cidx| {
            sc.context_id = 0;
            sc.next = null;
            if (cidx < snap_abi.MAX_SNAPSHOT_PLIC_CTXS) {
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
        child.pic.dynamic_buckets = @splat(null);
        child.pic.pool_count = 0;
    }
}

test "DSX-113 & DSX-003: snapshot device validation & .dying refusal" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const physmem = @import("../../physmem.zig");
    const scheduler = @import("../../scheduler.zig");
    const sbi_core = @import("../../sbi.zig");
    const snapshot = @import("../snapshot.zig");
    const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");

    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(alloc, 128);
    defer phys.deinit();

    const parent = try guest.createGuest(
        alloc,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer parent.deinit();
    const child = try parent.createChild(false, .riscv64, 1);
    defer child.deinit();
    child.space.setRangeSize(16 * physmem.PageSize);

    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const snap_pages = (@sizeOf(snap_abi.SnapshotArchState) +
        physmem.PageSize - 1) / physmem.PageSize;
    for (0..snap_pages) |i| {
        const pg = try physmem.allocPage();
        try parent.space.map(
            0x8000_1000 + (i * physmem.PageSize),
            pg,
            physmem.PageSize,
            rw,
        );
        physmem.decrementPageRef(pg);
    }

    const st = try alloc.create(snap_abi.SnapshotArchState);
    defer alloc.destroy(st);
    st.* = std.mem.zeroes(snap_abi.SnapshotArchState);
    st.magic = snap_abi.SNAPSHOT_ARCH_MAGIC;
    st.version = snap_abi.SNAPSHOT_ARCH_VERSION;
    st.vcpu_count = 1;

    // Non-power-of-two VirtQueue num rejected.
    st.net.queues[0].ready = 1;
    st.net.queues[0].num = 48;
    st.net.queues[0].desc_gpa = child.space.base_gpa;
    st.net.queues[0].driver_gpa = child.space.base_gpa + 0x1000;
    st.net.queues[0].device_gpa = child.space.base_gpa + 0x2000;
    try t.expect(!validateDevices(child, st));

    // Zero desc_gpa rejected when queue is ready.
    st.net.queues[0].num = 64;
    st.net.queues[0].desc_gpa = 0;
    try t.expect(!validateDevices(child, st));

    // Out-of-bounds blk backing_gpa + capacity_bytes rejected.
    st.net.queues[0].desc_gpa = child.space.base_gpa;
    st.blk.backing_gpa = child.space.base_gpa;
    st.blk.capacity_bytes = std.math.maxInt(u64);
    try t.expect(!validateDevices(child, st));

    // Valid snapshot rejected on .dying child (DSX-003).
    st.blk.backing_gpa = 0;
    st.blk.capacity_bytes = 0;
    try t.expect(validateDevices(child, st));
    try parent.space.copyToGuest(0x8000_1000, std.mem.asBytes(st));
    const held = parent.acquireGuestByCid(child.local_cid).?;
    defer held.releaseRef();
    held.terminateWithCode(0);
    try t.expectEqual(
        sbi_core.SBI_ERR_DENIED,
        snapshot.restoreChildArchState(
            parent,
            held,
            0x8000_1000,
            @sizeOf(snap_abi.SnapshotArchState),
        ),
    );
    try t.expectEqual(
        sbi_core.SBI_ERR_DENIED,
        snapshot.resumeChildVcpus(held),
    );
    try t.expectEqual(guest.GuestState.dying, held.loadState());
}
