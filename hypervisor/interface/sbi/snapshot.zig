// Shared SBI ABI definitions for guest architectural & device snapshots.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const DIOSIX_FUNC_SNAPSHOT: usize = 36;
pub const SNAPSHOT_ARCH_MAGIC: u64 = 0x5041_4e53_5853_4f44; // "DOSXSNAP".
pub const SNAPSHOT_ARCH_VERSION: u32 = 1;
pub const MAX_SNAPSHOT_VCPUS: usize = 8;
pub const MAX_SNAPSHOT_PLIC_CTXS: usize = 16;

pub const SnapshotOp = enum(u64) {
    pause = 0,
    save_arch = 1,
    resume_guest = 2,
    restore_arch = 3,
};

pub const SnapshotArgs = extern struct {
    target_cid: u64,
    op: u64,
    data_ptr: u64 = 0,
    data_len: u64 = 0,
};

pub const SnapshotVirtQueue = extern struct {
    desc_gpa: u64 = 0,
    driver_gpa: u64 = 0,
    device_gpa: u64 = 0,
    num: u16 = 0,
    last_avail_idx: u16 = 0,
    last_used_idx: u16 = 0,
    ready: u8 = 0,
    _pad: u8 = 0,
};

pub const SnapshotVirtioCommon = extern struct {
    driver_features: u64 = 0,
    status: u32 = 0,
    device_features_sel: u32 = 0,
    driver_features_sel: u32 = 0,
    queue_sel: u32 = 0,
    interrupt_status: u32 = 0,
    _pad: u32 = 0,
};

pub const SnapshotVirtioBlk = extern struct {
    common: SnapshotVirtioCommon = .{},
    queue: SnapshotVirtQueue = .{},
    base_gpa: u64 = 0,
    backing_gpa: u64 = 0,
    capacity_bytes: u64 = 0,
    read_only: u8 = 0,
    _pad: [7]u8 = @splat(0),
};

pub const SnapshotVirtioNet = extern struct {
    common: SnapshotVirtioCommon = .{},
    queues: [2]SnapshotVirtQueue = @splat(.{}),
};

pub const SnapshotVirtioVsock = extern struct {
    common: SnapshotVirtioCommon = .{},
    queues: [3]SnapshotVirtQueue = @splat(.{}),
};

pub const SnapshotUart = extern struct {
    ier: u8 = 0,
    fcr: u8 = 0,
    lcr: u8 = 3,
    mcr: u8 = 0,
    scr: u8 = 0,
    dll: u8 = 1,
    dlm: u8 = 0,
    thre_ip: u8 = 0,
};

pub const SnapshotTimer = extern struct {
    mtime: u64 = 0,
    static_mtimecmp: [32]u64 = @splat(std.math.maxInt(u64)),
};

pub const SnapshotPlicCtx = extern struct {
    enable: [4]u32 = @splat(0),
    threshold: u32 = 0,
    claimed_irq: u32 = 0,
};

pub const SnapshotPlic = extern struct {
    priority: [128]u32 = @splat(0),
    pending: [4]u32 = @splat(0),
    contexts: [MAX_SNAPSHOT_PLIC_CTXS]SnapshotPlicCtx = @splat(.{}),
};

pub const SnapshotVcpuState = extern struct {
    context: [32]u64 = @splat(0),
    mepc: u64 = 0,
    mstatus: u64 = 0,
    hstatus: u64 = 0,
    hvip: u64 = 0,
    siselect: u64 = 0,
    vsstatus: u64 = 0,
    vsie: u64 = 0,
    vstvec: u64 = 0,
    vsscratch: u64 = 0,
    vsepc: u64 = 0,
    vscause: u64 = 0,
    vstval: u64 = 0,
    vsatp: u64 = 0,
    vstimecmp: u64 = std.math.maxInt(u64),
    vsenvcfg: u64 = 0,
    fregs: [32]u64 = @splat(0),
    fcsr: u64 = 0,
    vregs: [1024]u8 align(16) = @splat(0),
    vl: u64 = 0,
    vtype: u64 = @as(u64, 1) << 63,
    vcsr: u64 = 0,
    vstart: u64 = 0,
    timer_delta: u64 = 0,
    virtual_time: u64 = 0,
    timer_scheduled: u8 = 0,
    is_runnable: u8 = 0,
    _pad: [14]u8 = @splat(0),
};

pub const SnapshotArchState = extern struct {
    magic: u64 = SNAPSHOT_ARCH_MAGIC,
    version: u32 = SNAPSHOT_ARCH_VERSION,
    vcpu_count: u32 = 0,
    initial_entry_point: u64 = 0,
    initial_dtb_ptr: u64 = 0,
    vcpus: [MAX_SNAPSHOT_VCPUS]SnapshotVcpuState = @splat(.{}),
    net: SnapshotVirtioNet = .{},
    blk: SnapshotVirtioBlk = .{},
    vsock: SnapshotVirtioVsock = .{},
    uart: SnapshotUart = .{},
    timer: SnapshotTimer = .{},
    plic: SnapshotPlic = .{},
};

comptime {
    std.debug.assert(@sizeOf(SnapshotArgs) == 32);
    std.debug.assert(@sizeOf(SnapshotVirtQueue) == 32);
    std.debug.assert(@sizeOf(SnapshotVirtioCommon) == 32);
    std.debug.assert(@sizeOf(SnapshotVirtioBlk) == 96);
    std.debug.assert(@sizeOf(SnapshotVirtioNet) == 96);
    std.debug.assert(@sizeOf(SnapshotVirtioVsock) == 128);
    std.debug.assert(@sizeOf(SnapshotUart) == 8);
    std.debug.assert(@sizeOf(SnapshotTimer) == 264);
    std.debug.assert(@sizeOf(SnapshotPlicCtx) == 24);
    std.debug.assert(@sizeOf(SnapshotPlic) == 912);
    std.debug.assert(@sizeOf(SnapshotVcpuState) == 1728);
    std.debug.assert(@sizeOf(SnapshotArchState) == 15360);
}

test "sbi/snapshot: ABI struct sizes and alignment invariants" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(@as(usize, 36), DIOSIX_FUNC_SNAPSHOT);
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(SnapshotArgs));
    try std.testing.expectEqual(@as(usize, 15360), @sizeOf(SnapshotArchState));
}
