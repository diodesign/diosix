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
pub const quota = @import("scheduler/quota.zig");
pub const engine = @import("scheduler/engine.zig");

pub const NICE_0_WEIGHT = quota.NICE_0_WEIGHT;
pub const MIN_RUNTIME_DELTA = quota.MIN_RUNTIME_DELTA;
pub const PCPU_WINDOW_TICKS = quota.PCPU_WINDOW_TICKS;
pub const FULL_SHARE_BP = quota.FULL_SHARE_BP;
pub const MIN_SHARE_BP = quota.MIN_SHARE_BP;
pub const effectiveSubtreeShareBp = quota.effectiveSubtreeShareBp;
pub const effectiveSelfShareBp = quota.effectiveSelfShareBp;
pub const isWithinPcpuQuota = quota.isWithinPcpuQuota;
pub const recordActiveRuntime = quota.recordActiveRuntime;
pub const VcpuCounts = quota.VcpuCounts;

const SchedulerState = engine.SchedulerState;

var global_scheduler = atomic.LockPayload(SchedulerState).init(
    "Global scheduler state",
    .{},
);

var global_min_vruntime = std.atomic.Value(u64).init(0);
var global_queued_hint = std.atomic.Value(usize).init(0);

const ProdScanOps = struct {
    pub const Tree = vcore.SchedulerTree;
    pub const VCore = vcore.VirtualCore;
    pub const Cpu = riscv.CpuContext;

    pub fn isGuestValid(g: *const guest.Guest) bool {
        return @atomicLoad(guest.GuestState, &g.state, .acquire) == .valid;
    }
    pub fn enforcePassthroughAffinity(g: *const guest.Guest) bool {
        return !builtin.is_test and g.loadHostPassthrough();
    }
    pub fn hasKnownHartId(hart_id: usize) bool {
        return pcore.hasKnownHartIdLockFree(hart_id);
    }
    pub fn onlineCoreCount() usize {
        return pcore.countOnline();
    }
    pub fn isWithinQuotaForScan(g: *guest.Guest, now: u64) bool {
        return quota.isWithinPcpuQuota(g, now);
    }
};

const ProdSchedOps = struct {
    pub const ScanOps = ProdScanOps;
    pub const VCore = vcore.VirtualCore;
    pub const Cpu = riscv.CpuContext;

    pub fn isGuestValid(g: *const guest.Guest) bool {
        return @atomicLoad(guest.GuestState, &g.state, .acquire) == .valid;
    }
    pub fn guestHasHostPassthrough(g: *const guest.Guest) bool {
        return g.loadHostPassthrough();
    }
    pub fn minVruntime() *std.atomic.Value(u64) {
        return &global_min_vruntime;
    }
    pub fn queuedHint() *std.atomic.Value(usize) {
        return &global_queued_hint;
    }
    pub fn readTime() u64 {
        return riscv.readTime();
    }
    pub fn readMisa() usize {
        return riscv.readMisa();
    }
    pub fn currentCore() *riscv.CpuContext {
        return pcore.this();
    }
    pub fn pcoreFromId(id: usize) ?*riscv.CpuContext {
        return pcore.fromId(id);
    }
    pub fn selectLocalTarget(
        vc: *vcore.VirtualCore,
        pc: *riscv.CpuContext,
    ) ?*riscv.CpuContext {
        if (builtin.is_test) return pc;
        if (vc.guest.loadHostPassthrough()) return pcore.fromHartId(vc.id);
        return null;
    }
    pub fn lockRun(pc: *riscv.CpuContext) usize {
        return pcore.getRunLock(pc).lock();
    }
    pub fn unlockRun(pc: *riscv.CpuContext, flags: usize) void {
        pcore.getRunLock(pc).unlock(flags);
    }
    pub fn getRunTree(pc: *riscv.CpuContext) *vcore.SchedulerTree {
        return pcore.getRunTree(pc);
    }
    pub fn vcoreNode(vc: *vcore.VirtualCore) *vcore.SchedulerTree.Node {
        return &vc.scheduler_node;
    }
    pub fn shouldSendRemoteLocalIpi(
        lpc: *riscv.CpuContext,
        pc: *riscv.CpuContext,
    ) bool {
        return !builtin.is_test and lpc != pc;
    }
    pub fn sendIpiToCpu(cpu_id: usize) void {
        pcore.sendIpiToCpu(cpu_id);
    }
    pub fn lockGlobal() usize {
        return global_scheduler.lock.lock();
    }
    pub fn unlockGlobal(flags: usize) void {
        global_scheduler.lock.unlock(flags);
    }
    pub fn globalState() *SchedulerState {
        return &global_scheduler.data;
    }
    pub fn shouldWakeRemotePassthrough(
        vc: *vcore.VirtualCore,
        pc: *riscv.CpuContext,
    ) bool {
        return !builtin.is_test and vc.guest.loadHostPassthrough() and
            pc.hardware_hart_id != vc.id;
    }
    pub fn wakeIdleCores() void {
        pcore.wakeIdleCores();
    }
    pub fn hasIdleOtherCore() bool {
        return pcore.hasIdleOtherCore();
    }
    pub fn accountRuntime(vc: *vcore.VirtualCore) void {
        quota.accountRuntime(vc, &global_min_vruntime);
    }
    pub fn contextSwitch(vc: *vcore.VirtualCore) void {
        pcore.contextSwitch(vc);
    }
    pub fn runEmulatedSMode(vc: *vcore.VirtualCore) void {
        @import("emulation.zig").emulatedRunnerSMode(vc);
    }
    pub fn sameVcore(
        a: *const vcore.VirtualCore,
        b: *const vcore.VirtualCore,
    ) bool {
        return a == b;
    }
};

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
    engine.enqueueWith(ProdSchedOps, vc, true);
}

// Remove a virtual core from its local or global run tree in O(log N).
pub fn dequeue(vc: *vcore.VirtualCore) void {
    engine.dequeueWith(ProdSchedOps, vc);
}

// Pick the next virtual core to run using a two-pass work-conserving policy
// over ascending vruntime red-black trees with local-only and global-only
// fast paths to avoid unnecessary lock contention on quiescent queues.
pub fn pickNext() ?*vcore.VirtualCore {
    return engine.pickNextWith(ProdSchedOps);
}

pub fn accountRuntime(vc: *vcore.VirtualCore) void {
    quota.accountRuntime(vc, &global_min_vruntime);
}

pub fn descheduleActive(pc: *riscv.CpuContext, vc: *vcore.VirtualCore) void {
    engine.descheduleActiveWith(ProdSchedOps, pc, vc);
}

// Called when a physical core is ready for more work.
pub fn schedule() void {
    engine.scheduleWith(ProdSchedOps);
}

// Relinquish the CPU to the scheduler.
pub fn yield(vc: *vcore.VirtualCore) void {
    engine.yieldWith(ProdSchedOps, vc);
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
    _ = engine;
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
