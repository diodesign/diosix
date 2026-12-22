// Hierarchical pCPU quota share computation and SMP rolling-window accounting.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const pcore = @import("../pcore.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const physmem = @import("../physmem.zig");
const scheduler = @import("../scheduler.zig");

pub const VcpuCounts = struct {
    running: usize,
    waiting: usize,
    sleeping: usize,
};

pub const TreeScanResult = struct {
    uq_node: ?*vcore.SchedulerTree.Node = null,
    any_node: ?*vcore.SchedulerTree.Node = null,
};

pub fn decrementRunCount(cnt: *usize) void {
    const cur = @atomicLoad(usize, cnt, .monotonic);
    if (cur > 0) @atomicStore(usize, cnt, cur - 1, .release);
}

fn canRunOnCpu(
    vc: *const vcore.VirtualCore,
    pc: *const riscv.CpuContext,
    misa: usize,
) bool {
    if (vc.getRunningCpu() != null) return false;
    const req = vc.requiredExtensions();
    if ((req & misa) != req) return false;
    if (!builtin.is_test and vc.guest.loadHostPassthrough()) {
        if (pc.hardware_hart_id == vc.id) return true;
        if (pcore.hasKnownHartIdLockFree(vc.id)) return false;
        const online = @max(@as(usize, 1), pcore.countOnline());
        return pc.cpu_core_id == (vc.id % online);
    }
    return true;
}

pub fn scanRunTree(
    tree: *vcore.SchedulerTree,
    count_opt: ?*usize,
    pc: *const riscv.CpuContext,
    misa: usize,
    now: u64,
) TreeScanResult {
    var res = TreeScanResult{};
    var it = tree.findMin();
    while (it) |node| {
        const next_it = tree.findNext(node);
        const vc = node.contents;
        const cur_st =
            @atomicLoad(vcore.VirtualCoreState, &vc.state, .acquire);
        const g_st =
            @atomicLoad(guest.GuestState, &vc.guest.state, .acquire);
        if (cur_st == .stopped or g_st != .valid) {
            @atomicStore(vcore.VirtualCoreState, &vc.state, .stopped, .seq_cst);
            tree.remove(node);
            vc.setInRunTree(false);
            if (count_opt) |cnt| decrementRunCount(cnt);
            @atomicStore(u64, &vc.runqueue_entered_at, 0, .release);
            @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
            @atomicStore(bool, &vc.is_queued, false, .release);
            it = next_it;
            continue;
        }
        if (canRunOnCpu(vc, pc, misa)) {
            if (res.any_node == null) res.any_node = node;
            if (isWithinPcpuQuota(vc.guest, now)) {
                res.uq_node = node;
                break;
            }
        }
        it = next_it;
    }
    return res;
}

fn accumulatePcoreCounts(ctx: *riscv.CpuContext, counts: *VcpuCounts) void {
    if (ctx.loadActiveVcore() != null) {
        counts.running += 1;
    }
    const run_lock = pcore.getRunLock(ctx);
    const rf = run_lock.lock();
    counts.waiting += @atomicLoad(usize, &ctx.run_queue_count, .acquire);
    run_lock.unlock(rf);

    const bf = ctx.blocked_lock.lock();
    counts.sleeping += ctx.blocked_queue.count();
    ctx.blocked_lock.unlock(bf);
}

/// Collects running, local waiting, and sleeping vCPU counts across harts.
/// Snapshots dynamic pCore pointers in bounded batches under `table_lock` so
/// `run_lock` and `blocked_lock` are never acquired beneath `table_lock`.
pub fn collectVcpuCounts(global_waiting: usize) VcpuCounts {
    var counts = VcpuCounts{
        .running = 0,
        .waiting = global_waiting,
        .sleeping = 0,
    };
    for (&pcore.core_table) |*row| {
        if (row.static_ptr) |ctx| accumulatePcoreCounts(ctx, &counts);
    }
    var batch: [64]*riscv.CpuContext = undefined;
    for (&pcore.core_table) |*row| {
        var skip: usize = 0;
        while (true) {
            var batch_len: usize = 0;
            var has_more = false;
            {
                const tf = pcore.table_lock.lock();
                defer pcore.table_lock.unlock(tf);
                var cur = row.dynamic_head;
                var idx: usize = 0;
                while (cur) |node| : ({
                    cur = node.next;
                    idx += 1;
                }) {
                    if (idx < skip) continue;
                    if (batch_len < batch.len) {
                        batch[batch_len] = &node.context;
                        batch_len += 1;
                    } else {
                        has_more = true;
                        break;
                    }
                }
            }
            for (batch[0..batch_len]) |ctx| {
                accumulatePcoreCounts(ctx, &counts);
            }
            if (!has_more or batch_len == 0) break;
            skip += batch_len;
        }
    }
    return counts;
}

pub const NICE_0_WEIGHT: u64 = vcore.WEIGHT_NORMAL;
pub const MIN_RUNTIME_DELTA: u64 = 1;
pub const PCPU_WINDOW_TICKS: u64 = 200_000; // 20 ms at 10 MHz.
pub const FULL_SHARE_BP: u64 = 10_000; // 100.00% in basis points.
pub const MIN_SHARE_BP: u64 = 100; // 1.00% floor in basis points.

/// Computes the multiplicative pCPU share granted to `g` and its subtree
/// in basis points (`10,000` = 100%). For example:
/// Root (100%) -> Child (50%) -> Grandchild (25%) = `1,250` bp (12.5%).
pub fn effectiveSubtreeShareBp(g: *const guest.Guest) u64 {
    var share_bp: u64 = FULL_SHARE_BP;
    var cur_owned: ?*guest.Guest = null;
    defer if (cur_owned) |p| p.releaseRef();
    var cur: ?*const guest.Guest = g;
    var hops: usize = 0;
    while (cur) |node| : (hops += 1) {
        if (hops >= guest.quota_mod.accounting_mod.MAX_TREE_DEPTH) break;
        const raw_pct = @atomicLoad(u32, &node.quotas.pcpu_quota_pct, .acquire);
        const pct: u64 = @min(@as(u64, raw_pct), 100);
        share_bp = (share_bp * pct) / 100;
        const next = node.acquireParent();
        if (cur_owned) |prev| prev.releaseRef();
        cur_owned = next;
        cur = next;
    }
    return @max(MIN_SHARE_BP, share_bp);
}

/// Computes the effective pCPU share retained by `g`'s own vCores after
/// subtracting the percentage delegated to `g`'s direct children.
pub fn effectiveSelfShareBp(g: *const guest.Guest) u64 {
    const subtree_bp = effectiveSubtreeShareBp(g);
    const max_del: u64 = guest.quota_mod.maxChildPcpuPct(g);
    const raw_del = @atomicLoad(u32, &g.quotas.delegated_pcpu_pct, .acquire);
    const del_pct: u64 = @min(@as(u64, raw_del), max_del);
    const retained_pct: u64 = 100 -| del_pct;
    return @max(MIN_SHARE_BP, (subtree_bp * retained_pct) / 100);
}

fn syncGuestWindow(g: *guest.Guest, cur_win: u64) void {
    const old_win = @atomicLoad(u64, &g.quotas.window_id, .acquire);
    if (old_win != cur_win) {
        if (@cmpxchgStrong(
            u64,
            &g.quotas.window_id,
            old_win,
            cur_win,
            .acq_rel,
            .acquire,
        ) == null) {
            @atomicStore(u64, &g.quotas.window_ticks_used, 0, .release);
            @atomicStore(u64, &g.quotas.subtree_window_ticks_used, 0, .release);
        }
    }
}

fn noteThrottledWindow(g: *guest.Guest, cur_win: u64) void {
    const prev = @atomicLoad(u64, &g.quotas.throttled_window_id, .acquire);
    if (prev == cur_win) return;
    if (@cmpxchgStrong(
        u64,
        &g.quotas.throttled_window_id,
        prev,
        cur_win,
        .acq_rel,
        .acquire,
    ) == null) {
        _ = @atomicRmw(u32, &g.quotas.throttled_windows, .Add, 1, .monotonic);
    }
}

/// Accumulates runqueue wait ticks when a vCore is popped for dispatch.
pub fn consumeRunqueueWait(vc: *vcore.VirtualCore, now: u64) void {
    const rq_at = @atomicRmw(u64, &vc.runqueue_entered_at, .Xchg, 0, .acq_rel);
    if (rq_at > 0 and now > rq_at) {
        _ = @atomicRmw(u64, &vc.wait_ticks, .Add, now -| rq_at, .monotonic);
    }
}

/// Returns true if `g` and every ancestor in its lineage are currently within
/// their rolling window pCPU tick budgets.
pub fn isWithinPcpuQuota(g: *guest.Guest, now: u64) bool {
    const cur_win = now / PCPU_WINDOW_TICKS;
    syncGuestWindow(g, cur_win);

    // Unthrottled top-level guest with no delegated pCPU quota needs no
    // ancestor or tick budget arithmetic.
    if (!g.hasParent() and
        @atomicLoad(u32, &g.quotas.pcpu_quota_pct, .acquire) >= 100 and
        @atomicLoad(u32, &g.quotas.delegated_pcpu_pct, .acquire) == 0)
    {
        return true;
    }

    const raw_cores: u64 = @intCast(pcore.countOnline());
    const total_win_ticks = PCPU_WINDOW_TICKS * @max(@as(u64, 1), raw_cores);

    const self_share = effectiveSelfShareBp(g);
    const self_budget = @max(
        @as(u64, 1),
        (total_win_ticks * self_share) / FULL_SHARE_BP,
    );
    const used = @atomicLoad(u64, &g.quotas.window_ticks_used, .acquire);
    if (used >= self_budget) {
        noteThrottledWindow(g, cur_win);
        return false;
    }

    var cur_owned: ?*guest.Guest = null;
    defer if (cur_owned) |p| p.releaseRef();
    var cur: ?*guest.Guest = g;
    var hops: usize = 0;
    while (cur) |node| : (hops += 1) {
        if (hops >= guest.quota_mod.accounting_mod.MAX_TREE_DEPTH) break;
        syncGuestWindow(node, cur_win);
        const sub_share = effectiveSubtreeShareBp(node);
        const sub_budget = @max(
            @as(u64, 1),
            (total_win_ticks * sub_share) / FULL_SHARE_BP,
        );
        const sub_used =
            @atomicLoad(u64, &node.quotas.subtree_window_ticks_used, .acquire);
        if (sub_used >= sub_budget) {
            noteThrottledWindow(g, cur_win);
            return false;
        }
        const next = node.acquireParent();
        if (cur_owned) |prev| prev.releaseRef();
        cur_owned = next;
        cur = next;
    }
    return true;
}

pub fn recordActiveRuntime(vc: *vcore.VirtualCore) u64 {
    const now = riscv.readTime();
    const last_disp = @atomicLoad(u64, &vc.last_dispatched_time, .monotonic);
    if (last_disp > 0 and now > last_disp) {
        const elapsed = now -| last_disp;
        _ = @atomicRmw(u64, &vc.active_ticks, .Add, elapsed, .monotonic);
        @atomicStore(u64, &vc.last_dispatched_time, now, .monotonic);
        const cur_win = now / PCPU_WINDOW_TICKS;
        syncGuestWindow(vc.guest, cur_win);
        _ = @atomicRmw(
            u64,
            &vc.guest.quotas.window_ticks_used,
            .Add,
            elapsed,
            .monotonic,
        );
        var cur_owned: ?*guest.Guest = null;
        defer if (cur_owned) |p| p.releaseRef();
        var cur: ?*guest.Guest = vc.guest;
        var hops: usize = 0;
        while (cur) |node| : (hops += 1) {
            if (hops >= guest.quota_mod.accounting_mod.MAX_TREE_DEPTH) break;
            syncGuestWindow(node, cur_win);
            _ = @atomicRmw(
                u64,
                &node.quotas.subtree_window_ticks_used,
                .Add,
                elapsed,
                .monotonic,
            );
            const next = node.acquireParent();
            if (cur_owned) |prev| prev.releaseRef();
            cur_owned = next;
            cur = next;
        }
        return elapsed;
    }
    return MIN_RUNTIME_DELTA;
}

pub fn accountRuntime(
    vc: *vcore.VirtualCore,
    min_vruntime: *const std.atomic.Value(u64),
) void {
    const actual_time = recordActiveRuntime(vc);
    const base_weight: u64 = if (vc.weight > 0) vc.weight else NICE_0_WEIGHT;
    const share_bp = effectiveSelfShareBp(vc.guest);
    const vcore_cnt: u64 = @max(@as(u64, 1), vc.guest.getVcoreCount());
    const eff_weight: u64 = @max(
        @as(u64, 1),
        (base_weight * share_bp) / (FULL_SHARE_BP * vcore_cnt),
    );
    const prev_vr = @atomicLoad(u64, &vc.vruntime, .monotonic);
    var next_vr = prev_vr +| ((actual_time *| NICE_0_WEIGHT) / eff_weight);
    const max_lead = min_vruntime.load(.monotonic) +|
        (riscv.TIMESLICE_TICKS * 4);
    if (next_vr > max_lead) next_vr = max_lead;
    @atomicStore(u64, &vc.vruntime, next_vr, .release);
}

test "scheduler quota: multiplicative subtree shares and SMP rolling budget" {
    std.testing.refAllDecls(@This());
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

    try testing.expectEqual(@as(u64, 1250), effectiveSubtreeShareBp(gchild));
    try testing.expectEqual(@as(u64, 1250), effectiveSelfShareBp(gchild));
    try testing.expectEqual(@as(u64, 3750), effectiveSelfShareBp(child));
    try testing.expectEqual(@as(u64, 5000), effectiveSelfShareBp(root));

    // Verify online_core_count scales rolling-window pCPU budgets across SMP.
    pcore.online_core_count.store(1, .release);
    @atomicStore(u64, &child.quotas.window_id, 0, .release);
    @atomicStore(
        u64,
        &child.quotas.window_ticks_used,
        PCPU_WINDOW_TICKS,
        .release,
    );
    @atomicStore(
        u64,
        &child.quotas.subtree_window_ticks_used,
        PCPU_WINDOW_TICKS,
        .release,
    );
    try testing.expect(!isWithinPcpuQuota(child, 0));
    // 37.5% of 4 cores = 300k ticks > 200k ticks used.
    pcore.online_core_count.store(4, .release);
    try testing.expect(isWithinPcpuQuota(child, 0));
    try testing.expectEqual(@as(u32, 1), child.quotas.throttled_windows);

    // Runqueue wait accounting consumes timestamp once and accumulates ticks.
    var wait_vc = vcore.VirtualCore.init(9, child, 0, 0, .normal);
    @atomicStore(u64, &wait_vc.runqueue_entered_at, 1_000, .release);
    consumeRunqueueWait(&wait_vc, 3_500);
    consumeRunqueueWait(&wait_vc, 5_000);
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
        PCPU_WINDOW_TICKS,
        .release,
    );
    @atomicStore(
        u64,
        &child.quotas.subtree_window_ticks_used,
        PCPU_WINDOW_TICKS,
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
