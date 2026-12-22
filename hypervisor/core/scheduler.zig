// Red-black tree virtual CPU core scheduler with hierarchical pCPU quota
// shares and work-conserving CFS-style vruntime ordering.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const pcore = @import("pcore.zig");
const vcore = @import("vcore.zig");
const guest = @import("guest.zig");
const atomic = @import("atomic.zig");
const physmem = @import("physmem.zig");
pub const quota = @import("scheduler/quota.zig");

pub const NICE_0_WEIGHT = quota.NICE_0_WEIGHT;
pub const MIN_RUNTIME_DELTA = quota.MIN_RUNTIME_DELTA;
pub const PCPU_WINDOW_TICKS = quota.PCPU_WINDOW_TICKS;
pub const FULL_SHARE_BP = quota.FULL_SHARE_BP;
pub const MIN_SHARE_BP = quota.MIN_SHARE_BP;
pub const effectiveSubtreeShareBp = quota.effectiveSubtreeShareBp;
pub const effectiveSelfShareBp = quota.effectiveSelfShareBp;
pub const isWithinPcpuQuota = quota.isWithinPcpuQuota;
pub const recordActiveRuntime = quota.recordActiveRuntime;

// Global scheduler state backed by an intrusive vruntime red-black tree.
const SchedulerState = struct {
    run_tree: vcore.SchedulerTree = .{},
    global_count: usize = 0,
};

pub const VcpuCounts = quota.VcpuCounts;
const decrementRunCount = quota.decrementRunCount;
const scanRunTree = quota.scanRunTree;

var global_scheduler = atomic.LockPayload(SchedulerState).init(
    "Global scheduler state",
    .{},
);

var global_min_vruntime = std.atomic.Value(u64).init(0);
var global_queued_hint = std.atomic.Value(usize).init(0);

const MAX_LOCAL_VCORES = 8;

pub fn init() void {
    const guard = global_scheduler.acquire();
    defer guard.release();
    guard.get().run_tree.init();
    guard.get().global_count = 0;
    global_queued_hint.store(0, .release);
}

// Initialize the per-CPU scheduler state.
pub fn initCpu() void {
    const pc = pcore.this();
    pcore.getRunTree(pc).init();
    @atomicStore(usize, &pc.run_queue_count, 0, .release);
    pc.blocked_queue.init();
    pc.storeActiveVcore(null);
    pc.trap_count = 0;
    pc.last_trap_pc = 0;
    pc.last_trap_val = 0;
    pc.trap_loop_count = 0;
    @atomicStore(bool, &pc.in_emulation_runner, false, .release);
}

// Add a virtual core to a run tree (local preferred, global for overflow).
// Only vcores in 'ready' or 'running' state may be queued.
pub fn queue(vc: *vcore.VirtualCore) void {
    enqueue(vc, true);
}

fn isVcoreRunnableForEnqueue(vc: *vcore.VirtualCore) bool {
    const cur_state = @atomicLoad(vcore.VirtualCoreState, &vc.state, .acquire);
    const g_state = @atomicLoad(guest.GuestState, &vc.guest.state, .acquire);
    return !@atomicLoad(bool, &vc.wfi_blocked, .acquire) and
        vc.getRunningCpu() == null and
        cur_state == .ready and g_state == .valid;
}

fn enqueue(vc: *vcore.VirtualCore, notify_idle: bool) void {
    if (@atomicLoad(bool, &vc.wfi_blocked, .seq_cst)) return;
    const init_state = @atomicLoad(vcore.VirtualCoreState, &vc.state, .seq_cst);
    if (init_state != .ready and init_state != .running) return;
    if (@atomicLoad(guest.GuestState, &vc.guest.state, .acquire) != .valid) {
        @atomicStore(vcore.VirtualCoreState, &vc.state, .stopped, .seq_cst);
        return;
    }

    if (vc.getRunningCpu() != null) return;
    if (@atomicRmw(bool, &vc.is_queued, .Xchg, true, .acq_rel)) return;

    _ = @cmpxchgStrong(
        vcore.VirtualCoreState,
        &vc.state,
        .running,
        .ready,
        .seq_cst,
        .seq_cst,
    );
    const min_vr = global_min_vruntime.load(.monotonic);
    const cur_vr = @atomicLoad(u64, &vc.vruntime, .acquire);
    if (cur_vr < min_vr) @atomicStore(u64, &vc.vruntime, min_vr, .release);

    const queued_at = riscv.readTime();
    @atomicStore(u64, &vc.last_queued_time, queued_at, .release);
    @atomicStore(u64, &vc.runqueue_entered_at, queued_at, .release);

    const pc = pcore.this();
    const target_local_pc: ?*riscv.CpuContext = if (builtin.is_test)
        pc
    else if (vc.guest.loadHostPassthrough())
        pcore.fromHartId(vc.id)
    else
        null;

    vc.scheduler_node.contents = vc;
    if (target_local_pc) |lpc| {
        @atomicStore(usize, &vc.queued_cpu_id, lpc.cpu_core_id, .seq_cst);
        const run_lock = pcore.getRunLock(lpc);
        const run_flags = run_lock.lock();
        if (!isVcoreRunnableForEnqueue(vc)) {
            @atomicStore(u64, &vc.runqueue_entered_at, 0, .release);
            @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
            @atomicStore(bool, &vc.is_queued, false, .release);
            run_lock.unlock(run_flags);
            return;
        }
        const cur_local = @atomicLoad(usize, &lpc.run_queue_count, .monotonic);
        if (cur_local < MAX_LOCAL_VCORES) {
            pcore.getRunTree(lpc).insert(&vc.scheduler_node);
            vc.setInRunTree(true);
            @atomicStore(usize, &lpc.run_queue_count, cur_local + 1, .release);
            run_lock.unlock(run_flags);
            if (!builtin.is_test and lpc != pc) {
                pcore.sendIpiToCpu(lpc.cpu_core_id);
            }
            return;
        }
        @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
        run_lock.unlock(run_flags);
    } else {
        @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
    }

    const guard = global_scheduler.acquire();
    if (!isVcoreRunnableForEnqueue(vc)) {
        @atomicStore(u64, &vc.runqueue_entered_at, 0, .release);
        @atomicStore(bool, &vc.is_queued, false, .release);
        guard.release();
        return;
    }
    guard.get().run_tree.insert(&vc.scheduler_node);
    guard.get().global_count += 1;
    global_queued_hint.store(guard.get().global_count, .release);
    vc.setInRunTree(true);
    guard.release();

    if (notify_idle or (!builtin.is_test and vc.guest.loadHostPassthrough() and
        pc.hardware_hart_id != vc.id))
    {
        pcore.wakeIdleCores();
    }
}

fn dequeueFromCore(target_pc: *riscv.CpuContext, vc: *vcore.VirtualCore) bool {
    const run_lock = pcore.getRunLock(target_pc);
    const run_flags = run_lock.lock();
    defer run_lock.unlock(run_flags);

    if (vc.isInRunTree() and
        @atomicLoad(usize, &vc.queued_cpu_id, .acquire) ==
            target_pc.cpu_core_id)
    {
        pcore.getRunTree(target_pc).remove(&vc.scheduler_node);
        vc.setInRunTree(false);
        decrementRunCount(&target_pc.run_queue_count);
        @atomicStore(u64, &vc.runqueue_entered_at, 0, .release);
        @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
        @atomicStore(bool, &vc.is_queued, false, .release);
        return true;
    }
    return false;
}

// Remove a virtual core from its local or global run tree in O(log N).
pub fn dequeue(vc: *vcore.VirtualCore) void {
    if (!@atomicLoad(bool, &vc.is_queued, .acquire)) return;
    const pc = pcore.this();
    const target_cpu = @atomicLoad(usize, &vc.queued_cpu_id, .seq_cst);
    if (target_cpu != vcore.NO_CPU) {
        const target_pc = if (target_cpu == pc.cpu_core_id)
            pc
        else
            pcore.fromId(target_cpu);
        if (target_pc) |tpc| {
            if (dequeueFromCore(tpc, vc)) return;
        }
    }

    const guard = global_scheduler.acquire();
    defer guard.release();
    if (vc.isInRunTree() and
        @atomicLoad(usize, &vc.queued_cpu_id, .acquire) == vcore.NO_CPU)
    {
        guard.get().run_tree.remove(&vc.scheduler_node);
        if (guard.get().global_count > 0) guard.get().global_count -= 1;
        global_queued_hint.store(guard.get().global_count, .release);
        vc.setInRunTree(false);
        @atomicStore(u64, &vc.runqueue_entered_at, 0, .release);
        @atomicStore(bool, &vc.is_queued, false, .release);
    }
}

fn dispatchPickedNode(
    tree: *vcore.SchedulerTree,
    node: *vcore.SchedulerTree.Node,
    pc: *riscv.CpuContext,
    now: u64,
    count_opt: ?*usize,
) *vcore.VirtualCore {
    const vc = node.contents;
    tree.remove(node);
    if (count_opt) |cnt| decrementRunCount(cnt);
    vc.setInRunTree(false);
    vc.setRunningCpu(pc.cpu_core_id);
    @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
    @atomicStore(bool, &vc.is_queued, false, .release);
    quota.consumeRunqueueWait(vc, now);
    const vr = @atomicLoad(u64, &vc.vruntime, .monotonic);
    _ = global_min_vruntime.fetchMax(vr, .monotonic);
    return vc;
}

// Pick the next virtual core to run using a two-pass work-conserving policy
// over ascending vruntime red-black trees with local-only and global-only
// fast paths to avoid unnecessary lock contention on quiescent queues.
pub fn pickNext() ?*vcore.VirtualCore {
    const pc = pcore.this();
    const misa = riscv.readMisa();
    const now = riscv.readTime();
    const run_lock = pcore.getRunLock(pc);
    const local_tree = pcore.getRunTree(pc);

    if (@atomicLoad(usize, &pc.run_queue_count, .acquire) > 0 and
        global_queued_hint.load(.acquire) == 0)
    {
        const rf = run_lock.lock();
        const lcnt = &pc.run_queue_count;
        const lscan = scanRunTree(local_tree, lcnt, pc, misa, now);
        if (lscan.uq_node) |node| {
            const vc = dispatchPickedNode(
                local_tree,
                node,
                pc,
                now,
                &pc.run_queue_count,
            );
            run_lock.unlock(rf);
            return vc;
        }
        run_lock.unlock(rf);
    }

    // Sample advisory idle-core hint BEFORE acquiring global_scheduler or
    // run_lock so `pcore.table_lock` is never acquired beneath `run_lock`
    // (preventing A-B/B-A deadlock with `collectVcpuCounts`).
    const idle_other = pcore.hasIdleOtherCore();

    const PickResult = struct {
        vc: ?*vcore.VirtualCore = null,
        should_wake: bool = false,
    };
    const picked: PickResult = blk: {
        const guard = global_scheduler.acquire();
        defer guard.release();
        const state = guard.get();

        if (@atomicLoad(usize, &pc.run_queue_count, .acquire) == 0) {
            const gscan = scanRunTree(
                &state.run_tree,
                &state.global_count,
                pc,
                misa,
                now,
            );
            global_queued_hint.store(state.global_count, .release);
            if (gscan.uq_node orelse gscan.any_node) |node| {
                const vc = dispatchPickedNode(
                    &state.run_tree,
                    node,
                    pc,
                    now,
                    &state.global_count,
                );
                global_queued_hint.store(state.global_count, .release);
                break :blk .{ .vc = vc };
            }
            if (@atomicLoad(usize, &pc.run_queue_count, .acquire) == 0) {
                break :blk .{};
            }
        }

        const run_flags = run_lock.lock();
        defer run_lock.unlock(run_flags);

        const local_scan = scanRunTree(
            local_tree,
            &pc.run_queue_count,
            pc,
            misa,
            now,
        );
        const global_scan = scanRunTree(
            &state.run_tree,
            &state.global_count,
            pc,
            misa,
            now,
        );
        global_queued_hint.store(state.global_count, .release);

        const has_uq =
            (local_scan.uq_node != null or global_scan.uq_node != null);
        const best_local_node = if (has_uq and !idle_other)
            local_scan.uq_node
        else
            (local_scan.uq_node orelse local_scan.any_node);
        const best_local_vr = if (best_local_node) |n|
            @atomicLoad(u64, &n.contents.vruntime, .monotonic)
        else
            std.math.maxInt(u64);
        const best_global_node =
            if (has_uq) global_scan.uq_node else global_scan.any_node;
        const best_global_vr = if (best_global_node) |n|
            @atomicLoad(u64, &n.contents.vruntime, .monotonic)
        else
            std.math.maxInt(u64);
        const prefer_local = best_local_node != null and
            (local_scan.uq_node != null or idle_other or
                best_local_vr <= best_global_vr);

        if (best_global_node != null and !prefer_local) {
            const vc = dispatchPickedNode(
                &state.run_tree,
                best_global_node.?,
                pc,
                now,
                &state.global_count,
            );
            global_queued_hint.store(state.global_count, .release);
            break :blk .{ .vc = vc };
        }

        if (best_local_node) |node| {
            const vc = dispatchPickedNode(
                local_tree,
                node,
                pc,
                now,
                &pc.run_queue_count,
            );
            break :blk .{
                .vc = vc,
                .should_wake = (best_global_node != null),
            };
        }

        break :blk .{};
    };

    if (picked.should_wake) pcore.wakeIdleCores();
    return picked.vc;
}

pub fn accountRuntime(vc: *vcore.VirtualCore) void {
    quota.accountRuntime(vc, &global_min_vruntime);
}

pub fn descheduleActive(pc: *riscv.CpuContext, vc: *vcore.VirtualCore) void {
    // Update vruntime while running_cpu_id still identifies this hart so a
    // concurrent tryWake() + queue() on another hart cannot insert vc into a
    // red-black tree while its key is changing.
    accountRuntime(vc);
    @atomicStore(u64, &vc.last_dispatched_time, 0, .monotonic);
    pc.storeActiveVcore(null);
    vc.setRunningCpu(null);

    if (!@atomicLoad(bool, &vc.wfi_blocked, .seq_cst)) {
        _ = @cmpxchgStrong(
            vcore.VirtualCoreState,
            &vc.state,
            .running,
            .ready,
            .seq_cst,
            .seq_cst,
        );
        if (@atomicLoad(vcore.VirtualCoreState, &vc.state, .seq_cst) ==
            .ready)
        {
            enqueue(vc, false);
        }
    }
}

// Called when a physical core is ready for more work.
pub fn schedule() void {
    const pc = pcore.this();
    const prev_ptr = pc.loadActiveVcore();

    if (prev_ptr) |ptr| {
        const vc: *vcore.VirtualCore = @ptrCast(@alignCast(ptr));
        descheduleActive(pc, vc);
    }

    if (pickNext()) |next_vc| {
        if (prev_ptr == @as(?*anyopaque, next_vc)) {
            pc.storeActiveVcore(next_vc);
        } else if (prev_ptr) |ptr| {
            const pvc: *vcore.VirtualCore = @ptrCast(@alignCast(ptr));
            if (@atomicLoad(bool, &pvc.is_queued, .acquire) and
                !pvc.guest.loadHostPassthrough()) pcore.wakeIdleCores();
        }
        pcore.contextSwitch(next_vc);
        if (next_vc.exec_path == .emulated and
            !@atomicLoad(bool, &pc.in_emulation_runner, .acquire))
        {
            @atomicStore(bool, &pc.in_emulation_runner, true, .release);
            @import("emulation.zig").emulatedRunnerSMode(next_vc);
        }
    } else if (pc.cpu_core_id == 0 and pc.trap_count < 1) {
        pc.trap_count += 1;
    }
}

// Relinquish the CPU to the scheduler.
pub fn yield(vc: *vcore.VirtualCore) void {
    const pc = pcore.this();
    const prev_ptr = pc.loadActiveVcore();
    if (prev_ptr == @as(?*anyopaque, vc)) {
        descheduleActive(pc, vc);
    }
    if (pickNext()) |next_vc| {
        if (prev_ptr == @as(?*anyopaque, next_vc)) {
            pc.storeActiveVcore(next_vc);
        }
        pcore.contextSwitch(next_vc);
    }
}

/// Returns a point-in-time count of running, waiting, and sleeping vCPUs.
pub fn getVcpuCounts() VcpuCounts {
    const global_waiting = blk: {
        const guard = global_scheduler.acquire();
        defer guard.release();
        break :blk guard.get().global_count;
    };
    return quota.collectVcpuCounts(global_waiting);
}

comptime {
    _ = quota;
}

test "GAP-004: dynamic core collectVcpuCounts and lock-free hart lookup" {
    const t = std.testing;
    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    init();
    initCpu();
    pcore.setDynamicHeapReady(t.allocator);
    pcore.registerStaticCore(0, 10, pcore.this());
    const dyn_ctx = try pcore.registerDynamicCore(38, 380);
    @atomicStore(usize, &dyn_ctx.run_queue_count, 2, .release);

    try t.expect(pcore.hasKnownHartIdLockFree(10));
    try t.expect(pcore.hasKnownHartIdLockFree(380));
    try t.expect(!pcore.hasKnownHartIdLockFree(999));

    const counts = getVcpuCounts();
    try t.expectEqual(@as(usize, 2), counts.waiting);
}
