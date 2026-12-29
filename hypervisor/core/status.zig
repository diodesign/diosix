// Periodic Debug-mode hypervisor serial status telemetry.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const config = @import("config");
const debug = @import("debug.zig");
const guest = @import("guest.zig");
const pcore = @import("pcore.zig");
const physmem = @import("physmem.zig");
const scheduler = @import("scheduler.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");

/// Tunable periodic Debug serial status interval in seconds (default: 5 min).
pub const STATUS_INTERVAL_SEC: u64 = config.status_interval_sec;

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

/// Computes the timer tick interval from `interval_sec * timer_freq_hz`,
/// returning 0 when disabled or saturating at `maxInt(u64)` on overflow.
pub fn computeIntervalTicks(interval_sec: u64, timer_freq_hz: u64) u64 {
    if (interval_sec == 0 or timer_freq_hz == 0) return 0;
    return std.math.mul(u64, interval_sec, timer_freq_hz) catch
        std.math.maxInt(u64);
}

/// Returns the earlier of `target` and `deadline`.
pub fn clampDeadline(target: u64, deadline: u64) u64 {
    return if (deadline < target) deadline else target;
}

/// Returns the saturating total vCPU count across running, waiting, and
/// sleeping states.
pub fn totalVcpus(snap: Snapshot) usize {
    return snap.vcpus_running +| snap.vcpus_waiting +| snap.vcpus_sleeping;
}

/// Initializes the periodic Debug serial status timer from the host timebase
/// frequency in Hz. No-op in non-Debug builds or when interval is zero.
pub fn init(timer_freq_hz: u64) void {
    if (comptime builtin.mode != .debug) return;
    const ticks = computeIntervalTicks(STATUS_INTERVAL_SEC, timer_freq_hz);
    if (ticks == 0) {
        interval_ticks.store(0, .release);
        next_emit_tick.store(riscv.TIMER_INFINITY, .release);
        initialized.store(false, .release);
        return;
    }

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
    return clampDeadline(target, nextDeadlineTicks());
}

/// Formats `bytes` into whole `MB` or `KB` for single-line telemetry output.
pub fn formatMem(bytes: usize) MemFmt {
    const mib: usize = 1024 * 1024;
    if (bytes >= mib) {
        return .{ .val = bytes / mib, .unit = "MB" };
    }
    return .{ .val = bytes / 1024, .unit = "KB" };
}

fn appendLit(
    buf: []u8,
    pos: *usize,
    comptime src: []const u8,
) error{NoSpaceLeft}!void {
    if (src.len > buf.len - pos.*) return error.NoSpaceLeft;
    inline for (src) |b| {
        buf[pos.*] = b;
        pos.* += 1;
    }
}

fn appendBytes(
    buf: []u8,
    pos: *usize,
    src: []const u8,
) error{NoSpaceLeft}!void {
    if (src.len > buf.len - pos.*) return error.NoSpaceLeft;
    for (src) |b| {
        buf[pos.*] = b;
        pos.* += 1;
    }
}

fn appendDecimal(
    buf: []u8,
    pos: *usize,
    value: usize,
) error{NoSpaceLeft}!void {
    var tmp: [24]u8 = undefined;
    var n: usize = 0;
    var v = value;
    while (true) {
        tmp[n] = @intCast('0' + (v % 10));
        n += 1;
        v /= 10;
        if (v == 0) break;
    }
    if (n > buf.len - pos.*) return error.NoSpaceLeft;
    while (n > 0) {
        n -= 1;
        buf[pos.*] = tmp[n];
        pos.* += 1;
    }
}

/// Formats `snap` into a single-line Debug serial telemetry summary.
pub fn formatStatusLine(
    buf: []u8,
    snap: Snapshot,
) error{NoSpaceLeft}![]const u8 {
    const vcpus_total = totalVcpus(snap);
    const vm_u = formatMem(snap.vm_mem_used_bytes);
    const vm_a = formatMem(snap.vm_mem_avail_bytes);
    const hv_u = formatMem(snap.hv_mem_used_bytes);
    const hv_a = formatMem(snap.hv_mem_avail_bytes);
    var pos: usize = 0;
    try appendLit(buf, &pos, "Status: vms=");
    try appendDecimal(buf, &pos, snap.vms_running);
    try appendLit(buf, &pos, " | vcpus=");
    try appendDecimal(buf, &pos, vcpus_total);
    try appendLit(buf, &pos, " (");
    try appendDecimal(buf, &pos, snap.vcpus_running);
    try appendLit(buf, &pos, " run, ");
    try appendDecimal(buf, &pos, snap.vcpus_waiting);
    try appendLit(buf, &pos, " wait, ");
    try appendDecimal(buf, &pos, snap.vcpus_sleeping);
    try appendLit(buf, &pos, " sleep) | vm_ram=");
    try appendDecimal(buf, &pos, vm_u.val);
    try appendBytes(buf, &pos, vm_u.unit);
    try appendLit(buf, &pos, " used, ");
    try appendDecimal(buf, &pos, vm_a.val);
    try appendBytes(buf, &pos, vm_a.unit);
    try appendLit(buf, &pos, " free | hv_ram=");
    try appendDecimal(buf, &pos, hv_u.val);
    try appendBytes(buf, &pos, hv_u.unit);
    try appendLit(buf, &pos, " used, ");
    try appendDecimal(buf, &pos, hv_a.val);
    try appendBytes(buf, &pos, hv_a.unit);
    try appendLit(buf, &pos, " free\n");
    return buf[0..pos];
}

/// Collects a point-in-time snapshot of live VMs, vCPUs, and memory usage.
pub fn collectSnapshot() Snapshot {
    const vc_counts = scheduler.getVcpuCounts();
    const acc = physmem.getMemAccounting();
    const heap = pcore.getHeapStats();

    const root_used_bytes: usize = if (guest.loadGlobalRootVm()) |root|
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
            var line_buf: [256]u8 = undefined;
            const line = formatStatusLine(&line_buf, snap) catch return;
            debug.printf("{s}", .{line});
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
