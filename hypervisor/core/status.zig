// Periodic Debug-mode hypervisor serial status telemetry.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const config = @import("config");
const debug = @import("debug.zig");
const guest = @import("guest.zig");
const main = @import("../main.zig");
const pcore = @import("pcore.zig");
const physmem = @import("physmem.zig");
const scheduler = @import("scheduler.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");

/// Tunable periodic Debug serial status interval in seconds (default: 5 min).
pub const STATUS_INTERVAL_SEC: u64 = config.status_interval_sec;

pub const STATUS_FMT =
    "Status: vms={} | vcpus={} ({} run, {} wait, {} sleep) | " ++
    "vm_ram={}{s} used, {}{s} free | hv_ram={}{s} used, {}{s} free\n";

pub const MemFmt = struct {
    val: usize,
    unit: []const u8,
};

pub const Snapshot = struct {
    vms_running: usize,
    vcpus_running: usize,
    vcpus_waiting: usize,
    vcpus_sleeping: usize,
    vm_mem_used_bytes: usize,
    vm_mem_avail_bytes: usize,
    hv_mem_used_bytes: usize,
    hv_mem_avail_bytes: usize,
};

var initialized = std.atomic.Value(bool).init(false);
var interval_ticks = std.atomic.Value(u64).init(0);
var next_emit_tick = std.atomic.Value(u64).init(riscv.TIMER_INFINITY);

/// Initializes the periodic Debug serial status timer from the host timebase
/// frequency in Hz. No-op in non-Debug builds or when interval is zero.
pub fn init(timer_freq_hz: u64) void {
    if (comptime builtin.mode != .debug) return;
    if (STATUS_INTERVAL_SEC == 0 or timer_freq_hz == 0) {
        interval_ticks.store(0, .release);
        next_emit_tick.store(riscv.TIMER_INFINITY, .release);
        initialized.store(false, .release);
        return;
    }

    const ticks = std.math.mul(u64, STATUS_INTERVAL_SEC, timer_freq_hz) catch
        std.math.maxInt(u64);
    const now = if (builtin.is_test) 0 else riscv.readTime();
    interval_ticks.store(ticks, .release);
    next_emit_tick.store(now +% ticks, .release);
    initialized.store(true, .release);
}

/// Returns the next status emission tick deadline, or `TIMER_INFINITY`.
pub fn nextDeadlineTicks() u64 {
    if (comptime builtin.mode != .debug) return riscv.TIMER_INFINITY;
    if (!initialized.load(.acquire)) return riscv.TIMER_INFINITY;
    return next_emit_tick.load(.acquire);
}

/// Clamps `target` against the next Debug status deadline when earlier.
pub fn clampTimer(target: u64) u64 {
    if (comptime builtin.mode != .debug) return target;
    const dl = nextDeadlineTicks();
    return if (dl < target) dl else target;
}

/// Formats `bytes` into whole `MB` or `KB` for single-line telemetry output.
pub fn formatMem(bytes: usize) MemFmt {
    const mib: usize = 1024 * 1024;
    if (bytes >= mib) {
        return .{ .val = bytes / mib, .unit = "MB" };
    }
    return .{ .val = bytes / 1024, .unit = "KB" };
}

/// Formats `snap` into a single telemetry line matching `STATUS_FMT`.
pub fn formatStatusLine(buf: []u8, snap: Snapshot) ![]const u8 {
    const vcpus_total = snap.vcpus_running +
        snap.vcpus_waiting +
        snap.vcpus_sleeping;
    const vm_u = formatMem(snap.vm_mem_used_bytes);
    const vm_a = formatMem(snap.vm_mem_avail_bytes);
    const hv_u = formatMem(snap.hv_mem_used_bytes);
    const hv_a = formatMem(snap.hv_mem_avail_bytes);
    return std.fmt.bufPrint(
        buf,
        STATUS_FMT,
        .{
            snap.vms_running,
            vcpus_total,
            snap.vcpus_running,
            snap.vcpus_waiting,
            snap.vcpus_sleeping,
            vm_u.val,
            vm_u.unit,
            vm_a.val,
            vm_a.unit,
            hv_u.val,
            hv_u.unit,
            hv_a.val,
            hv_a.unit,
        },
    );
}

/// Collects a point-in-time snapshot of live VMs, vCPUs, and memory usage.
pub fn collectSnapshot() Snapshot {
    const vc_counts = scheduler.getVcpuCounts();
    const acc = physmem.getMemAccounting();
    const heap = pcore.getHeapStats();

    const root_used_bytes: usize = if (main.global_root_vm) |root|
        @atomicLoad(usize, &root.quotas.used_ram_pages, .acquire) *
            physmem.PageSize
    else
        acc.rootvm_bytes;

    const child_vm_bytes = root_used_bytes -| acc.rootvm_bytes;
    const pool_consumed = acc.initial_pool_bytes -| acc.free_pool_bytes;
    const pool_hv_pt_bytes = pool_consumed -| child_vm_bytes;

    return .{
        .vms_running = guest.getActiveGuestCount(),
        .vcpus_running = vc_counts.running,
        .vcpus_waiting = vc_counts.waiting,
        .vcpus_sleeping = vc_counts.sleeping,
        .vm_mem_used_bytes = acc.rootvm_bytes + child_vm_bytes,
        .vm_mem_avail_bytes = acc.free_pool_bytes,
        .hv_mem_used_bytes = (acc.hv_region_bytes -| heap.free_bytes) +
            acc.meta_bytes +
            pool_hv_pt_bytes,
        .hv_mem_avail_bytes = heap.free_bytes,
    };
}

/// Emits the one-line periodic status summary directly to the host serial port
/// in Debug builds once `now` reaches the next scheduled interval.
pub fn maybeEmit(now: u64) void {
    if (comptime builtin.mode != .debug) return;
    if (!initialized.load(.acquire)) return;
    const iv = interval_ticks.load(.acquire);
    if (iv == 0) return;

    var cur_dl = next_emit_tick.load(.acquire);
    while (cur_dl != riscv.TIMER_INFINITY and now >= cur_dl) {
        var new_dl = cur_dl +% iv;
        while (new_dl <= now) {
            new_dl +%= iv;
        }
        if (next_emit_tick.cmpxchgWeak(
            cur_dl,
            new_dl,
            .acq_rel,
            .acquire,
        )) |observed| {
            cur_dl = observed;
        } else {
            const snap = collectSnapshot();
            const vcpus_total = snap.vcpus_running +
                snap.vcpus_waiting +
                snap.vcpus_sleeping;
            const vm_u = formatMem(snap.vm_mem_used_bytes);
            const vm_a = formatMem(snap.vm_mem_avail_bytes);
            const hv_u = formatMem(snap.hv_mem_used_bytes);
            const hv_a = formatMem(snap.hv_mem_avail_bytes);
            debug.printf(
                STATUS_FMT,
                .{
                    snap.vms_running,
                    vcpus_total,
                    snap.vcpus_running,
                    snap.vcpus_waiting,
                    snap.vcpus_sleeping,
                    vm_u.val,
                    vm_u.unit,
                    vm_a.val,
                    vm_a.unit,
                    hv_u.val,
                    hv_u.unit,
                    hv_a.val,
                    hv_a.unit,
                },
            );
            return;
        }
    }
}

test "status timer clamping, memory formatting, and snapshot accounting" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const alloc = testing.allocator;

    const mib_fmt = formatMem(128 * 1024 * 1024);
    try testing.expectEqual(@as(usize, 128), mib_fmt.val);
    try testing.expectEqualStrings("MB", mib_fmt.unit);
    const kib_fmt = formatMem(512 * 1024);
    try testing.expectEqual(@as(usize, 512), kib_fmt.val);
    try testing.expectEqualStrings("KB", kib_fmt.unit);

    const mib: usize = 1024 * 1024;
    var line_buf: [192]u8 = undefined;
    const line = try formatStatusLine(&line_buf, .{
        .vms_running = 1,
        .vcpus_running = 1,
        .vcpus_waiting = 0,
        .vcpus_sleeping = 3,
        .vm_mem_used_bytes = 512 * mib,
        .vm_mem_avail_bytes = 1318 * mib,
        .hv_mem_used_bytes = 203 * mib,
        .hv_mem_avail_bytes = 14 * mib,
    });
    try testing.expectEqualStrings(
        "Status: vms=1 | vcpus=4 (1 run, 0 wait, 3 sleep) | " ++
            "vm_ram=512MB used, 1318MB free | hv_ram=203MB used, 14MB free\n",
        line,
    );

    init(0);
    try testing.expectEqual(riscv.TIMER_INFINITY, nextDeadlineTicks());
    try testing.expectEqual(@as(u64, 5000), clampTimer(5000));

    if (comptime builtin.mode == .debug and STATUS_INTERVAL_SEC > 0) {
        init(10);
        const dl = nextDeadlineTicks();
        try testing.expect(dl != riscv.TIMER_INFINITY);
        try testing.expectEqual(dl, clampTimer(riscv.TIMER_INFINITY));
        try testing.expectEqual(@as(u64, 1), clampTimer(1));
        maybeEmit(dl);
        try testing.expect(nextDeadlineTicks() > dl);
    }

    var phys_test = try physmem.initForTest(alloc, 32);
    defer phys_test.deinit();
    const snap = collectSnapshot();
    try testing.expectEqual(
        @as(usize, 32 * physmem.PageSize),
        snap.vm_mem_avail_bytes,
    );
    try testing.expectEqual(
        pcore.getHeapStats().free_bytes,
        snap.hv_mem_avail_bytes,
    );
    init(0);
}
