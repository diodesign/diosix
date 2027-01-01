// Formal verification proofs for virtual MMIO device snapshot serialization
// and restoration (`hypervisor/core/sbi/snapshot/devices.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const snap_abi = @import("interface").sbi.snapshot;
const devices = hv.sbi_snapshot_devices;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockQueue = struct {
    desc_gpa: u64 = 0,
    driver_gpa: u64 = 0,
    device_gpa: u64 = 0,
    num: u16 = 64,
    last_avail_idx: u16 = 0,
    last_used_idx: u16 = 0,
    ready: bool = false,
};

const MockNetDev = struct {
    driver_features: u64 = 0,
    status: u32 = 0,
    device_features_sel: u32 = 0,
    driver_features_sel: u32 = 0,
    queue_sel: u32 = 0,
    interrupt_status: u32 = 0,
    queues: [2]MockQueue = @splat(.{}),
    rx_synced: u8 = 0,
    reset_gen: u32 = 0,
};

const MockBlkDev = struct {
    driver_features: u64 = 0,
    status: u32 = 0,
    device_features_sel: u32 = 0,
    driver_features_sel: u32 = 0,
    queue_sel: u32 = 0,
    interrupt_status: u32 = 0,
    queues: [1]MockQueue = @splat(.{}),
    base_gpa: u64 = 0,
    backing_gpa: u64 = 0,
    capacity_bytes: u64 = 0,
    read_only: bool = false,
    backing_locked: bool = false,
};

const MockVsockDev = struct {
    driver_features: u64 = 0,
    status: u32 = 0,
    device_features_sel: u32 = 0,
    driver_features_sel: u32 = 0,
    queue_sel: u32 = 0,
    interrupt_status: u32 = 0,
    queues: [3]MockQueue = @splat(.{}),
    reset_gen: u32 = 0,
};

const MockUart = struct {
    ier: u8 = 0,
    fcr: u8 = 0,
    lcr: u8 = 3,
    mcr: u8 = 0,
    scr: u8 = 0,
    dll: u8 = 1,
    dlm: u8 = 0,
    thre_ip: bool = false,
};

const MockTimer = struct {
    mtime: u64 = 0,
    static_mtimecmp: [2]u64 = @splat(0),
    dynamic_buckets: [2]?*u8 = @splat(null),
    pool_count: usize = 0,
};

const MockPlicCtx = struct {
    context_id: usize = 0,
    enable: [2]u32 = @splat(0),
    threshold: u32 = 0,
    claimed_irq: u32 = 0,
    next: ?*u8 = null,
};

const MockPlic = struct {
    priority: [2]u32 = @splat(0),
    pending: [2]u32 = @splat(0),
    static_contexts: [4]MockPlicCtx = @splat(.{}),
    dynamic_buckets: [2]?*u8 = @splat(null),
    pool_count: usize = 0,
};

const MockSnapTimer = struct {
    mtime: u64 = 0,
    static_mtimecmp: [2]u64 = @splat(0),
};

const MockSnapPlicCtx = struct {
    enable: [2]u32 = @splat(0),
    threshold: u32 = 0,
    claimed_irq: u32 = 0,
};

const MockSnapPlic = struct {
    priority: [2]u32 = @splat(0),
    pending: [2]u32 = @splat(0),
    contexts: [2]MockSnapPlicCtx = @splat(.{}),
};

const MockSnap = struct {
    net: snap_abi.SnapshotVirtioNet = .{},
    blk: snap_abi.SnapshotVirtioBlk = .{},
    vsock: snap_abi.SnapshotVirtioVsock = .{},
    uart: snap_abi.SnapshotUart = .{},
    timer: MockSnapTimer = .{},
    plic: MockSnapPlic = .{},
};

const MockChild = struct {
    base_gpa: u64 = 0xe000_0000,
    range_size: u64 = 0x0100_0000,
    net_dev: MockNetDev = .{},
    blk: MockBlkDev = .{},
    vsock: MockVsockDev = .{},
    uart: MockUart = .{},
    timer: MockTimer = .{},
    pic: MockPlic = .{},

    // Lock audit state
    net_tx_locked: bool = false,
    net_rx_locked: bool = false,
    blk_locked: bool = false,
    vs_tx_locked: bool = false,
    vs_rx_locked: bool = false,
    timer_locked: bool = false,
    plic_locked: bool = false,
};

const MockDeviceOps = struct {
    pub const ChildPtr = *MockChild;
    pub const ChildConstPtr = *const MockChild;
    pub const SnapPtr = *MockSnap;
    pub const SnapConstPtr = *const MockSnap;
    pub const MAX_SNAP_PLIC_CTXS: usize = 2;

    pub fn netMaxQ(_: ChildConstPtr) u16 {
        return 64;
    }
    pub fn blkMaxQ(_: ChildConstPtr) u16 {
        return 64;
    }
    pub fn vsockMaxQ(_: ChildConstPtr) u16 {
        return 64;
    }
    pub fn childBaseGpa(c: ChildConstPtr) u64 {
        return c.base_gpa;
    }
    pub fn childRangeSize(c: ChildConstPtr) u64 {
        return c.range_size;
    }
    pub fn lockNetTx(c: ChildPtr) u8 {
        ziguard.assert(
            !c.net_tx_locked and !c.net_rx_locked,
            "INV-DEV-001: net tx_lock acquired before rx_lock",
        );
        c.net_tx_locked = true;
        return 1;
    }
    pub fn unlockNetTx(c: ChildPtr, s: u8) void {
        ziguard.assert(
            s == 1 and c.net_tx_locked and !c.net_rx_locked,
            "INV-DEV-001: net tx_lock released after rx_lock",
        );
        c.net_tx_locked = false;
    }
    pub fn lockNetRx(c: ChildPtr) u8 {
        ziguard.assert(
            c.net_tx_locked and !c.net_rx_locked,
            "INV-DEV-001: net rx_lock acquired under tx_lock",
        );
        c.net_rx_locked = true;
        return 2;
    }
    pub fn unlockNetRx(c: ChildPtr, s: u8) void {
        ziguard.assert(
            s == 2 and c.net_rx_locked,
            "INV-DEV-001: net rx unlock",
        );
        c.net_rx_locked = false;
    }
    pub fn netDev(c: ChildPtr) *MockNetDev {
        ziguard.assert(
            c.net_tx_locked and c.net_rx_locked,
            "INV-DEV-001: netDev accessed under tx+rx locks",
        );
        return &c.net_dev;
    }
    pub fn syncNetRxReadyLocked(c: ChildPtr) void {
        ziguard.assert(
            c.net_tx_locked and c.net_rx_locked,
            "INV-DEV-001: syncNetRxReadyLocked under tx+rx locks",
        );
        c.net_dev.rx_synced += 1;
    }
    pub fn bumpNetResetGen(c: ChildPtr) void {
        ziguard.assert(
            c.net_tx_locked and c.net_rx_locked,
            "INV-DEV-001: bumpNetResetGen under tx+rx locks",
        );
        c.net_dev.reset_gen += 1;
    }
    pub fn lockBlk(c: ChildPtr) u8 {
        ziguard.assert(!c.blk_locked, "INV-DEV-001: blk lock");
        c.blk_locked = true;
        return 3;
    }
    pub fn unlockBlk(c: ChildPtr, s: u8) void {
        ziguard.assert(s == 3 and c.blk_locked, "INV-DEV-001: blk unlock");
        c.blk_locked = false;
    }
    pub fn blkDev(c: ChildPtr) *MockBlkDev {
        ziguard.assert(c.blk_locked, "INV-DEV-001: blkDev under blk lock");
        return &c.blk;
    }
    pub fn lockVsockTx(c: ChildPtr) u8 {
        ziguard.assert(
            !c.vs_tx_locked and !c.vs_rx_locked,
            "INV-DEV-001: vsock tx_lock before rx_lock",
        );
        c.vs_tx_locked = true;
        return 4;
    }
    pub fn unlockVsockTx(c: ChildPtr, s: u8) void {
        ziguard.assert(
            s == 4 and c.vs_tx_locked and !c.vs_rx_locked,
            "INV-DEV-001: vsock tx_lock after rx_lock",
        );
        c.vs_tx_locked = false;
    }
    pub fn lockVsockRx(c: ChildPtr) u8 {
        ziguard.assert(
            c.vs_tx_locked and !c.vs_rx_locked,
            "INV-DEV-001: vsock rx_lock under tx_lock",
        );
        c.vs_rx_locked = true;
        return 5;
    }
    pub fn unlockVsockRx(c: ChildPtr, s: u8) void {
        ziguard.assert(
            s == 5 and c.vs_rx_locked,
            "INV-DEV-001: vsock rx unlock",
        );
        c.vs_rx_locked = false;
    }
    pub fn vsockDev(c: ChildPtr) *MockVsockDev {
        ziguard.assert(
            c.vs_tx_locked and c.vs_rx_locked,
            "INV-DEV-001: vsockDev under tx+rx locks",
        );
        return &c.vsock;
    }
    pub fn bumpVsockResetGen(c: ChildPtr) void {
        ziguard.assert(
            c.vs_tx_locked and c.vs_rx_locked,
            "INV-DEV-001: bumpVsockResetGen under tx+rx locks",
        );
        c.vsock.reset_gen += 1;
    }
    pub fn uartDev(c: ChildPtr) *MockUart {
        return &c.uart;
    }
    pub fn lockTimer(c: ChildPtr) u8 {
        ziguard.assert(!c.timer_locked, "INV-DEV-001: timer lock");
        c.timer_locked = true;
        return 6;
    }
    pub fn unlockTimer(c: ChildPtr, s: u8) void {
        ziguard.assert(s == 6 and c.timer_locked, "INV-DEV-001: timer unlock");
        c.timer_locked = false;
    }
    pub fn timerDev(c: ChildPtr) *MockTimer {
        ziguard.assert(c.timer_locked, "INV-DEV-001: timerDev under lock");
        return &c.timer;
    }
    pub fn lockPlic(c: ChildPtr) u8 {
        ziguard.assert(!c.plic_locked, "INV-DEV-001: plic lock");
        c.plic_locked = true;
        return 7;
    }
    pub fn unlockPlic(c: ChildPtr, s: u8) void {
        ziguard.assert(s == 7 and c.plic_locked, "INV-DEV-001: plic unlock");
        c.plic_locked = false;
    }
    pub fn plicDev(c: ChildPtr) *MockPlic {
        ziguard.assert(c.plic_locked, "INV-DEV-001: plicDev under lock");
        return &c.pic;
    }
};

fn allLocksFree(c: *const MockChild) bool {
    return !c.net_tx_locked and !c.net_rx_locked and !c.blk_locked and
        !c.vs_tx_locked and !c.vs_rx_locked and !c.timer_locked and
        !c.plic_locked;
}

pub export fn proof_snapshot_devices_save_restore_and_locks() void {
    // Part A: Defensive `restoreVirtQueue` sanitization over symbolic input.
    const raw_q = snap_abi.SnapshotVirtQueue{
        .desc_gpa = ziguard.any(u64),
        .driver_gpa = ziguard.any(u64),
        .device_gpa = ziguard.any(u64),
        .num = ziguard.any(u16),
        .last_avail_idx = ziguard.any(u16),
        .last_used_idx = ziguard.any(u16),
        .ready = ziguard.any(u8),
    };
    var dst_q: MockQueue = .{};
    devices.restoreVirtQueue(&dst_q, raw_q);
    const num_ok = raw_q.num > 0 and raw_q.num <= 64 and
        std.math.isPowerOfTwo(raw_q.num);
    ziguard.assert(
        dst_q.num > 0 and dst_q.num <= 64 and std.math.isPowerOfTwo(dst_q.num),
        "INV-DEV-002: restored VirtQueue num is always valid power-of-two",
    );
    ziguard.assert(
        dst_q.ready == (raw_q.ready != 0 and num_ok and
            raw_q.desc_gpa != 0 and raw_q.driver_gpa != 0 and
            raw_q.device_gpa != 0),
        "INV-DEV-002: restored VirtQueue ready strictly gated by geometry",
    );

    // Part B: `validateDevicesWith`, `saveDevicesWith`, & `restoreDevicesWith`.
    var dummy_node: u8 = 0;
    var child: MockChild = .{
        .base_gpa = ziguard.any(u64),
        .range_size = ziguard.any(u64),
    };
    child.timer.dynamic_buckets[0] = &dummy_node;
    child.timer.pool_count = 7;
    child.pic.dynamic_buckets[1] = &dummy_node;
    child.pic.pool_count = 5;
    child.pic.static_contexts[2].context_id = 99;
    child.pic.static_contexts[2].enable[0] = 0xffff_ffff;
    child.pic.static_contexts[2].threshold = 7;
    child.pic.static_contexts[2].claimed_irq = 3;
    child.pic.static_contexts[2].next = &dummy_node;

    var in_snap: MockSnap = .{};
    in_snap.net.common.driver_features = ziguard.any(u64);
    in_snap.net.queues[0] = raw_q;
    in_snap.blk.base_gpa = ziguard.any(u64); // Untrusted hostile base_gpa!
    in_snap.blk.backing_gpa = ziguard.any(u64);
    in_snap.blk.capacity_bytes = ziguard.any(u64);
    in_snap.blk.read_only = ziguard.any(u8);
    in_snap.uart.ier = ziguard.any(u8);
    in_snap.uart.thre_ip = ziguard.any(u8);
    in_snap.timer.mtime = ziguard.any(u64);
    in_snap.timer.static_mtimecmp[0] = ziguard.any(u64);
    in_snap.plic.priority[0] = ziguard.any(u32);
    in_snap.plic.contexts[0].enable[0] = ziguard.any(u32);
    in_snap.plic.contexts[0].threshold = ziguard.any(u32);

    const val_ok = devices.validateDevicesWith(MockDeviceOps, &child, &in_snap);
    if (in_snap.blk.capacity_bytes > 0 and child.range_size == 0) {
        ziguard.assert(
            !val_ok,
            "INV-DEV-003: validateDevicesWith rejects blk capacity w/ 0 RAM",
        );
    }

    devices.restoreDevicesWith(MockDeviceOps, &child, &in_snap);
    ziguard.assert(
        allLocksFree(&child),
        "INV-DEV-001: restoreDevicesWith releases all device locks",
    );
    ziguard.assert(
        child.blk.base_gpa == child.base_gpa and child.blk.backing_locked and
            child.blk.read_only == (in_snap.blk.read_only != 0),
        "INV-DEV-003: restoreDevicesWith pins blk.base_gpa & locks backing",
    );
    ziguard.assert(
        child.net_dev.rx_synced == 1 and child.net_dev.reset_gen == 1 and
            child.vsock.reset_gen == 1,
        "INV-DEV-003: restoreDevicesWith syncs net RX and bumps reset_gen",
    );
    ziguard.assert(
        child.timer.pool_count == 0 and
            child.timer.dynamic_buckets[0] == null and
            child.pic.pool_count == 0 and child.pic.dynamic_buckets[1] == null,
        "INV-DEV-004: restoreDevicesWith scrubs dynamic timer & PLIC pools",
    );
    ziguard.assert(
        child.pic.static_contexts[2].context_id == 0 and
            child.pic.static_contexts[2].next == null and
            child.pic.static_contexts[2].enable[0] == 0 and
            child.pic.static_contexts[2].threshold == 0 and
            child.pic.static_contexts[2].claimed_irq == 0,
        "INV-DEV-004: restoreDevicesWith zeroes trailing PLIC contexts",
    );

    // Round-trip save after restore must faithfully capture restored fields.
    var out_snap: MockSnap = .{};
    devices.saveDevicesWith(MockDeviceOps, &child, &out_snap);
    ziguard.assert(
        allLocksFree(&child),
        "INV-DEV-001: saveDevicesWith releases all device locks",
    );
    const exp_thre: u8 = if (in_snap.uart.thre_ip != 0) 1 else 0;
    ziguard.assert(
        out_snap.net.common.driver_features ==
            in_snap.net.common.driver_features and
            out_snap.blk.base_gpa == child.base_gpa and
            out_snap.blk.backing_gpa == in_snap.blk.backing_gpa and
            out_snap.blk.capacity_bytes == in_snap.blk.capacity_bytes and
            out_snap.uart.ier == in_snap.uart.ier and
            out_snap.uart.thre_ip == exp_thre and
            out_snap.timer.mtime == in_snap.timer.mtime and
            out_snap.timer.static_mtimecmp[0] ==
                in_snap.timer.static_mtimecmp[0] and
            out_snap.plic.priority[0] == in_snap.plic.priority[0] and
            out_snap.plic.contexts[0].enable[0] ==
                in_snap.plic.contexts[0].enable[0] and
            out_snap.plic.contexts[0].threshold ==
                in_snap.plic.contexts[0].threshold,
        "INV-DEV-005: restore->save roundtrip preserves all device fields",
    );

    ziguard.cover(dst_q.ready);
    ziguard.cover(!dst_q.ready and raw_q.ready != 0);
    ziguard.cover(val_ok);
    ziguard.cover(!val_ok);
    ziguard.cover(in_snap.blk.base_gpa != child.base_gpa);
}
