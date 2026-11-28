// Virtual MMIO device state serialization helpers for SBI snapshots.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest = @import("../../guest.zig");
const interface = @import("interface").sbi;
const snap_abi = interface.snapshot;

const Guest = guest.Guest;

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

fn restoreVirtQueue(dst: anytype, src: snap_abi.SnapshotVirtQueue) void {
    const max_q: u16 = @as(@TypeOf(dst.*), .{}).num;
    const num_clamped: u16 = @min(src.num, max_q);
    const valid = (src.ready != 0) and num_clamped > 0 and
        src.driver_gpa != 0 and src.device_gpa != 0;
    dst.desc_gpa = src.desc_gpa;
    dst.driver_gpa = src.driver_gpa;
    dst.device_gpa = src.device_gpa;
    dst.num = if (num_clamped > 0) num_clamped else dst.num;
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
    out.net = .{
        .common = saveVirtioCommon(&child.net_dev),
        .queues = .{
            saveVirtQueue(&child.net_dev.queues[0]),
            saveVirtQueue(&child.net_dev.queues[1]),
        },
    };
    out.blk = .{
        .common = saveVirtioCommon(&child.blk),
        .queue = saveVirtQueue(&child.blk.queues[0]),
        .base_gpa = child.blk.base_gpa,
        .backing_gpa = child.blk.backing_gpa,
        .capacity_bytes = child.blk.capacity_bytes,
        .read_only = if (child.blk.read_only) 1 else 0,
    };
    out.vsock = .{
        .common = saveVirtioCommon(&child.vsock),
        .queues = .{
            saveVirtQueue(&child.vsock.queues[0]),
            saveVirtQueue(&child.vsock.queues[1]),
            saveVirtQueue(&child.vsock.queues[2]),
        },
    };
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
    while (child.timer.lock.swap(true, .acquire)) std.atomic.spinLoopHint();
    out.timer.mtime = child.timer.mtime;
    out.timer.static_mtimecmp = child.timer.static_mtimecmp;
    child.timer.lock.store(false, .release);

    while (child.pic.lock.swap(true, .acquire)) std.atomic.spinLoopHint();
    out.plic.priority = child.pic.priority;
    out.plic.pending = child.pic.pending;
    for (0..snap_abi.MAX_SNAPSHOT_PLIC_CTXS) |cidx| {
        const sc = &child.pic.static_contexts[cidx];
        out.plic.contexts[cidx] = .{
            .enable = sc.enable,
            .threshold = sc.threshold,
            .claimed_irq = sc.claimed_irq,
        };
    }
    child.pic.lock.store(false, .release);
}

pub fn restoreDevices(
    child: *Guest,
    in: *const snap_abi.SnapshotArchState,
) void {
    child.net_dev.rx_lock.store(false, .release);
    child.net_dev.tx_lock.store(false, .release);
    restoreVirtioCommon(&child.net_dev, in.net.common);
    restoreVirtQueue(&child.net_dev.queues[0], in.net.queues[0]);
    restoreVirtQueue(&child.net_dev.queues[1], in.net.queues[1]);

    child.blk.req_lock.store(false, .release);
    restoreVirtioCommon(&child.blk, in.blk.common);
    restoreVirtQueue(&child.blk.queues[0], in.blk.queue);
    child.blk.base_gpa = child.space.base_gpa;
    child.blk.backing_gpa = in.blk.backing_gpa;
    child.blk.capacity_bytes = in.blk.capacity_bytes;
    child.blk.read_only = (in.blk.read_only != 0);

    child.vsock.rx_lock.store(false, .release);
    child.vsock.tx_lock.store(false, .release);
    restoreVirtioCommon(&child.vsock, in.vsock.common);
    restoreVirtQueue(&child.vsock.queues[0], in.vsock.queues[0]);
    restoreVirtQueue(&child.vsock.queues[1], in.vsock.queues[1]);
    restoreVirtQueue(&child.vsock.queues[2], in.vsock.queues[2]);

    @atomicStore(u8, &child.uart.ier, in.uart.ier, .release);
    @atomicStore(u8, &child.uart.fcr, in.uart.fcr, .release);
    @atomicStore(u8, &child.uart.lcr, in.uart.lcr, .release);
    @atomicStore(u8, &child.uart.mcr, in.uart.mcr, .release);
    @atomicStore(u8, &child.uart.scr, in.uart.scr, .release);
    @atomicStore(u8, &child.uart.dll, in.uart.dll, .release);
    @atomicStore(u8, &child.uart.dlm, in.uart.dlm, .release);
    @atomicStore(bool, &child.uart.thre_ip, (in.uart.thre_ip != 0), .release);

    while (child.timer.lock.swap(true, .acquire)) std.atomic.spinLoopHint();
    child.timer.mtime = in.timer.mtime;
    child.timer.static_mtimecmp = in.timer.static_mtimecmp;
    child.timer.dynamic_buckets = @splat(null);
    child.timer.pool_count = 0;
    child.timer.lock.store(false, .release);

    while (child.pic.lock.swap(true, .acquire)) std.atomic.spinLoopHint();
    child.pic.priority = in.plic.priority;
    child.pic.pending = in.plic.pending;
    child.pic.static_contexts = @splat(.{});
    for (0..snap_abi.MAX_SNAPSHOT_PLIC_CTXS) |cidx| {
        const src_ctx = in.plic.contexts[cidx];
        child.pic.static_contexts[cidx].enable = src_ctx.enable;
        child.pic.static_contexts[cidx].threshold = src_ctx.threshold;
        child.pic.static_contexts[cidx].claimed_irq = src_ctx.claimed_irq;
    }
    child.pic.dynamic_buckets = @splat(null);
    child.pic.pool_count = 0;
    child.pic.lock.store(false, .release);
}
