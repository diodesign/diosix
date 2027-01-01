// Unit tests for scheduler quota shares, rolling windows, and runtree scan.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const pcore = @import("../../pcore.zig");
const vcore = @import("../../vcore.zig");
const guest = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const scheduler = @import("../../scheduler.zig");
const quota = @import("../quota.zig");

test "scheduler quota: multiplicative subtree shares and SMP rolling budget" {
    const testing = std.testing;
    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();

    var phys_test = try physmem.initForTest(testing.allocator, 128);
    defer phys_test.deinit();
    const root = try guest.createGuest(
        testing.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const child = try root.createChild(false, .riscv64, 1);
    defer child.deinit();
    try root.setQuota(.{
        .target_cid = child.local_cid,
        .max_ram_pages = 64,
        .pcpu_quota_pct = 50,
    });
    const gchild = try child.createChild(false, .riscv64, 1);
    defer gchild.deinit();
    try child.setQuota(.{
        .target_cid = gchild.local_cid,
        .max_ram_pages = 32,
        .pcpu_quota_pct = 25,
    });

    try testing.expectEqual(
        @as(u64, 1250),
        quota.effectiveSubtreeShareBp(gchild),
    );
    try testing.expectEqual(
        @as(u64, 1250),
        quota.effectiveSelfShareBp(gchild),
    );
    try testing.expectEqual(
        @as(u64, 3750),
        quota.effectiveSelfShareBp(child),
    );
    try testing.expectEqual(
        @as(u64, 5000),
        quota.effectiveSelfShareBp(root),
    );

    // Verify online_core_count scales rolling-window pCPU budgets across SMP.
    pcore.online_core_count.store(1, .release);
    @atomicStore(u64, &child.quotas.window_id, 2, .release);
    @atomicStore(
        u64,
        &child.quotas.window_ticks_used,
        quota.PCPU_WINDOW_TICKS,
        .release,
    );
    @atomicStore(
        u64,
        &child.quotas.subtree_window_ticks_used,
        quota.PCPU_WINDOW_TICKS,
        .release,
    );
    // Stale lagging timestamp from window 0 must NOT wipe window 2 usage!
    try testing.expect(!quota.isWithinPcpuQuota(child, 0));
    try testing.expectEqual(@as(u64, 2), child.quotas.window_id);
    try testing.expectEqual(
        quota.PCPU_WINDOW_TICKS,
        child.quotas.window_ticks_used,
    );
    // 37.5% of 4 cores = 300k ticks > 200k ticks used.
    pcore.online_core_count.store(4, .release);
    try testing.expect(
        quota.isWithinPcpuQuota(child, 2 * quota.PCPU_WINDOW_TICKS),
    );
    try testing.expectEqual(@as(u32, 1), child.quotas.throttled_windows);

    // Runqueue wait accounting consumes timestamp once and accumulates ticks.
    var wait_vc = vcore.VirtualCore.init(9, child, 0, 0, .normal);
    @atomicStore(u64, &wait_vc.runqueue_entered_at, 1_000, .release);
    quota.consumeRunqueueWait(&wait_vc, 3_500);
    quota.consumeRunqueueWait(&wait_vc, 5_000);
    try testing.expectEqual(@as(u64, 2_500), wait_vc.wait_ticks);
}

test "scheduler red-black tree vruntime ordering, dequeue, and fallback" {
    const testing = std.testing;
    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();

    var phys_test = try physmem.initForTest(testing.allocator, 128);
    defer phys_test.deinit();
    const root = try guest.createGuest(
        testing.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const child = try root.createChild(false, .riscv64, 1);
    defer child.deinit();
    try root.setQuota(.{
        .target_cid = child.local_cid,
        .max_ram_pages = 64,
        .pcpu_quota_pct = 50,
    });

    pcore.online_core_count.store(1, .release);
    @atomicStore(u64, &child.quotas.window_id, 0, .release);
    @atomicStore(
        u64,
        &child.quotas.window_ticks_used,
        quota.PCPU_WINDOW_TICKS,
        .release,
    );
    @atomicStore(
        u64,
        &child.quotas.subtree_window_ticks_used,
        quota.PCPU_WINDOW_TICKS,
        .release,
    );

    // Child is over-quota; root (vc1) is dispatched first, then work-conserving
    // fallback dispatches child (vc2).
    var vc1 = vcore.VirtualCore.init(1, root, 0, 0, .normal);
    var vc2 = vcore.VirtualCore.init(2, child, 0, 0, .normal);
    var vc3 = vcore.VirtualCore.init(3, root, 0, 0, .normal);
    vc1.vruntime = 100;
    vc2.vruntime = 50;
    vc3.vruntime = 25;
    vc1.setState(.ready);
    vc2.setState(.ready);
    vc3.setState(.ready);
    scheduler.queue(&vc1);
    scheduler.queue(&vc2);
    scheduler.queue(&vc3);
    scheduler.dequeue(&vc3);
    try testing.expect(!vc3.is_queued and !vc3.isInRunTree());
    try testing.expectEqual(
        @as(usize, 1),
        (scheduler.pickNext() orelse unreachable).id,
    );
    try testing.expectEqual(
        @as(usize, 2),
        (scheduler.pickNext() orelse unreachable).id,
    );
    try testing.expect(scheduler.pickNext() == null);

    // Concurrent WFI wake while running_cpu_id is still set must not drop wake:
    // queue() returns early while running, then descheduleActive() requeues vc.
    pcore.this().storeActiveVcore(&vc2);
    vc2.setRunningCpu(pcore.this().cpu_core_id);
    vc2.setState(.blocked);
    @atomicStore(bool, &vc2.wfi_blocked, true, .seq_cst);
    try testing.expect(vc2.tryWake());
    scheduler.queue(&vc2);
    try testing.expect(!vc2.is_queued);
    scheduler.descheduleActive(pcore.this(), &vc2);
    try testing.expect(vc2.is_queued and vc2.isInRunTree());
    try testing.expectEqual(@as(?usize, null), vc2.getRunningCpu());
    scheduler.dequeue(&vc2);
}
