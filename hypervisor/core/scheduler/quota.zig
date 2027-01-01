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
pub const budget = @import("quota/budget.zig");
pub const scan = @import("quota/scan.zig");

pub const VcpuCounts = scan.VcpuCounts;
pub const TreeScanResultOf = scan.TreeScanResultOf;
pub const TreeScanResult = scan.TreeScanResult;
pub const decrementRunCount = scan.decrementRunCount;
pub const canRunOnCpuWith = scan.canRunOnCpuWith;
pub const scanRunTreeWith = scan.scanRunTreeWith;
pub const collectVcpuCountsWith = scan.collectVcpuCountsWith;

pub const NICE_0_WEIGHT: u64 = vcore.WEIGHT_NORMAL;
pub const MIN_RUNTIME_DELTA: u64 = budget.MIN_RUNTIME_DELTA;
pub const PCPU_WINDOW_TICKS: u64 = budget.PCPU_WINDOW_TICKS;
pub const FULL_SHARE_BP: u64 = budget.FULL_SHARE_BP;
pub const MIN_SHARE_BP: u64 = budget.MIN_SHARE_BP;
pub const MAX_TREE_DEPTH: usize = guest.quota_mod.accounting_mod.MAX_TREE_DEPTH;

const ProdQuotaOps = struct {
    pub const Tree = vcore.SchedulerTree;
    pub const VCore = vcore.VirtualCore;
    pub const Cpu = riscv.CpuContext;
    pub const GuestPtr = *guest.Guest;
    pub const GuestConstPtr = *const guest.Guest;
    pub const VCorePtr = *vcore.VirtualCore;

    pub fn isGuestValid(g: GuestConstPtr) bool {
        return @atomicLoad(guest.GuestState, &g.state, .acquire) == .valid;
    }
    pub fn enforcePassthroughAffinity(g: GuestConstPtr) bool {
        return !builtin.is_test and g.loadHostPassthrough();
    }
    pub fn hasKnownHartId(hart_id: usize) bool {
        return pcore.hasKnownHartIdLockFree(hart_id);
    }
    pub fn onlineCoreCount() usize {
        return pcore.countOnline();
    }
    pub fn isWithinQuotaForScan(g: GuestPtr, now: u64) bool {
        return isWithinPcpuQuota(g, now);
    }
    pub fn onAccumulatePcore(_: *riscv.CpuContext) void {}
    pub fn loadPcpuQuotaPct(g: GuestConstPtr) u32 {
        return @atomicLoad(u32, &g.quotas.pcpu_quota_pct, .acquire);
    }
    pub fn loadDelegatedPcpuPct(g: GuestConstPtr) u32 {
        return @atomicLoad(u32, &g.quotas.delegated_pcpu_pct, .acquire);
    }
    pub fn hasParent(g: GuestConstPtr) bool {
        return g.hasParent();
    }
    pub fn acquireParentConst(g: GuestConstPtr) ?GuestPtr {
        return g.acquireParent();
    }
    pub fn acquireParentMut(g: GuestPtr) ?GuestPtr {
        return g.acquireParent();
    }
    pub fn releaseGuestRef(g: GuestPtr) void {
        g.releaseRef();
    }
    pub fn windowIdPtr(g: GuestPtr) *u64 {
        return &g.quotas.window_id;
    }
    pub fn windowTicksUsedPtr(g: GuestPtr) *u64 {
        return &g.quotas.window_ticks_used;
    }
    pub fn subtreeTicksUsedPtr(g: GuestPtr) *u64 {
        return &g.quotas.subtree_window_ticks_used;
    }
    pub fn throttledWindowIdPtr(g: GuestPtr) *u64 {
        return &g.quotas.throttled_window_id;
    }
    pub fn throttledWindowsPtr(g: GuestPtr) *u32 {
        return &g.quotas.throttled_windows;
    }
    pub fn readTime() u64 {
        return riscv.readTime();
    }
    pub fn vcGuest(vc: VCorePtr) GuestPtr {
        return vc.guest;
    }
    pub fn vcGuestConst(vc: VCorePtr) GuestConstPtr {
        return vc.guest;
    }
    pub fn vcLastDispatchedPtr(vc: VCorePtr) *u64 {
        return &vc.last_dispatched_time;
    }
    pub fn vcActiveTicksPtr(vc: VCorePtr) *u64 {
        return &vc.active_ticks;
    }
    pub fn vcVruntimePtr(vc: VCorePtr) *u64 {
        return &vc.vruntime;
    }
    pub fn vcWeight(vc: VCorePtr) u64 {
        return vc.weight;
    }
    pub fn guestVcoreCount(g: GuestConstPtr) u64 {
        return g.getVcoreCount();
    }
};

pub fn scanRunTree(
    tree: *vcore.SchedulerTree,
    count_opt: ?*usize,
    pc: *const riscv.CpuContext,
    misa: usize,
    now: u64,
) TreeScanResult {
    return scanRunTreeWith(ProdQuotaOps, tree, count_opt, pc, misa, now);
}

pub fn collectVcpuCounts(global_waiting: usize) VcpuCounts {
    return collectVcpuCountsWith(ProdQuotaOps, global_waiting);
}

/// Computes the multiplicative pCPU share granted to `g` and its subtree
/// in basis points (`10,000` = 100%).
pub fn effectiveSubtreeShareBpWith(
    comptime Ops: type,
    g: Ops.GuestConstPtr,
) u64 {
    var share_bp: u64 = FULL_SHARE_BP;
    var cur_owned: ?Ops.GuestPtr = null;
    defer if (cur_owned) |p| Ops.releaseGuestRef(p);
    var cur: ?Ops.GuestConstPtr = g;
    var hops: usize = 0;
    while (cur) |node| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) break;
        const raw_pct = Ops.loadPcpuQuotaPct(node);
        share_bp = budget.subtreeShareHop(share_bp, raw_pct);
        const next = Ops.acquireParentConst(node);
        if (cur_owned) |prev| Ops.releaseGuestRef(prev);
        cur_owned = next;
        cur = next;
    }
    return budget.finalizeSubtreeShareBp(share_bp);
}

pub fn effectiveSubtreeShareBp(g: *const guest.Guest) u64 {
    return effectiveSubtreeShareBpWith(ProdQuotaOps, g);
}

/// Computes the effective pCPU share retained by `g`'s own vCores after
/// subtracting the percentage delegated to `g`'s direct children.
pub fn effectiveSelfShareBpWith(
    comptime Ops: type,
    g: Ops.GuestConstPtr,
) u64 {
    const pcpu = guest.quota_mod.pcpu_mod;
    return pcpu.effectiveSelfShareBp(
        effectiveSubtreeShareBpWith(Ops, g),
        Ops.loadPcpuQuotaPct(g),
        Ops.loadDelegatedPcpuPct(g),
    );
}

pub fn effectiveSelfShareBp(g: *const guest.Guest) u64 {
    return effectiveSelfShareBpWith(ProdQuotaOps, g);
}

fn syncGuestWindowWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    cur_win: u64,
) void {
    const win_ptr = Ops.windowIdPtr(g);
    const old_win = @atomicLoad(u64, win_ptr, .acquire);
    if (cur_win > old_win) {
        if (@cmpxchgStrong(
            u64,
            win_ptr,
            old_win,
            cur_win,
            .acq_rel,
            .acquire,
        ) == null) {
            @atomicStore(u64, Ops.windowTicksUsedPtr(g), 0, .release);
            @atomicStore(u64, Ops.subtreeTicksUsedPtr(g), 0, .release);
        }
    }
}

fn noteThrottledWindowWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    cur_win: u64,
) void {
    const tid_ptr = Ops.throttledWindowIdPtr(g);
    const prev = @atomicLoad(u64, tid_ptr, .acquire);
    if (prev != std.math.maxInt(u64) and cur_win <= prev) return;
    if (@cmpxchgStrong(
        u64,
        tid_ptr,
        prev,
        cur_win,
        .acq_rel,
        .acquire,
    ) == null) {
        _ = @atomicRmw(u32, Ops.throttledWindowsPtr(g), .Add, 1, .monotonic);
    }
}

/// Accumulates runqueue wait ticks when a vCore is popped for dispatch.
pub fn consumeRunqueueWait(vc: anytype, now: u64) void {
    const rq_at = @atomicRmw(u64, &vc.runqueue_entered_at, .Xchg, 0, .acq_rel);
    const delta = budget.waitDelta(rq_at, now);
    if (delta > 0) {
        _ = @atomicRmw(u64, &vc.wait_ticks, .Add, delta, .monotonic);
    }
}

/// Returns true if `g` and every ancestor in its lineage are currently within
/// their rolling window pCPU tick budgets.
pub fn isWithinPcpuQuotaWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    now: u64,
) bool {
    const cur_win = budget.windowId(now);
    syncGuestWindowWith(Ops, g, cur_win);

    if (budget.isUnthrottledTopLevel(
        Ops.hasParent(g),
        Ops.loadPcpuQuotaPct(g),
        Ops.loadDelegatedPcpuPct(g),
    )) {
        return true;
    }

    const raw_cores: u64 = @intCast(Ops.onlineCoreCount());
    const total_win_ticks = budget.totalWindowTicks(raw_cores);

    const self_share = effectiveSelfShareBpWith(Ops, g);
    const self_budget = budget.shareBudgetTicks(total_win_ticks, self_share);
    const used = @atomicLoad(u64, Ops.windowTicksUsedPtr(g), .acquire);
    if (!budget.isWithinBudget(used, self_budget)) {
        noteThrottledWindowWith(Ops, g, cur_win);
        return false;
    }

    var cur_owned: ?Ops.GuestPtr = null;
    defer if (cur_owned) |p| Ops.releaseGuestRef(p);
    var cur: ?Ops.GuestPtr = g;
    var hops: usize = 0;
    while (cur) |node| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) break;
        syncGuestWindowWith(Ops, node, cur_win);
        const sub_share = effectiveSubtreeShareBpWith(Ops, node);
        const sub_budget = budget.shareBudgetTicks(total_win_ticks, sub_share);
        const sub_used =
            @atomicLoad(u64, Ops.subtreeTicksUsedPtr(node), .acquire);
        if (!budget.isWithinBudget(sub_used, sub_budget)) {
            noteThrottledWindowWith(Ops, g, cur_win);
            return false;
        }
        const next = Ops.acquireParentMut(node);
        if (cur_owned) |prev| Ops.releaseGuestRef(prev);
        cur_owned = next;
        cur = next;
    }
    return true;
}

pub fn isWithinPcpuQuota(g: *guest.Guest, now: u64) bool {
    return isWithinPcpuQuotaWith(ProdQuotaOps, g, now);
}

pub fn recordActiveRuntimeWith(comptime Ops: type, vc: Ops.VCorePtr) u64 {
    const now = Ops.readTime();
    const disp_ptr = Ops.vcLastDispatchedPtr(vc);
    const last_disp = @atomicLoad(u64, disp_ptr, .monotonic);
    if (last_disp > 0 and now > last_disp) {
        const elapsed = budget.activeDelta(last_disp, now);
        _ = @atomicRmw(
            u64,
            Ops.vcActiveTicksPtr(vc),
            .Add,
            elapsed,
            .monotonic,
        );
        @atomicStore(u64, disp_ptr, now, .monotonic);
        const cur_win = budget.windowId(now);
        const g = Ops.vcGuest(vc);
        syncGuestWindowWith(Ops, g, cur_win);
        _ = @atomicRmw(
            u64,
            Ops.windowTicksUsedPtr(g),
            .Add,
            elapsed,
            .monotonic,
        );
        var cur_owned: ?Ops.GuestPtr = null;
        defer if (cur_owned) |p| Ops.releaseGuestRef(p);
        var cur: ?Ops.GuestPtr = g;
        var hops: usize = 0;
        while (cur) |node| : (hops += 1) {
            if (hops >= MAX_TREE_DEPTH) break;
            syncGuestWindowWith(Ops, node, cur_win);
            _ = @atomicRmw(
                u64,
                Ops.subtreeTicksUsedPtr(node),
                .Add,
                elapsed,
                .monotonic,
            );
            const next = Ops.acquireParentMut(node);
            if (cur_owned) |prev| Ops.releaseGuestRef(prev);
            cur_owned = next;
            cur = next;
        }
        return elapsed;
    }
    return MIN_RUNTIME_DELTA;
}

pub fn recordActiveRuntime(vc: *vcore.VirtualCore) u64 {
    return recordActiveRuntimeWith(ProdQuotaOps, vc);
}

pub fn accountRuntimeWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    min_vruntime: *const std.atomic.Value(u64),
) void {
    const actual_time = recordActiveRuntimeWith(Ops, vc);
    const g = Ops.vcGuestConst(vc);
    const share_bp = effectiveSelfShareBpWith(Ops, g);
    const eff_weight = budget.effectiveWeight(
        Ops.vcWeight(vc),
        NICE_0_WEIGHT,
        share_bp,
        Ops.guestVcoreCount(g),
    );
    const vr_ptr = Ops.vcVruntimePtr(vc);
    const prev_vr = @atomicLoad(u64, vr_ptr, .monotonic);
    const next_vr = budget.advanceVruntime(
        prev_vr,
        actual_time,
        NICE_0_WEIGHT,
        eff_weight,
        min_vruntime.load(.monotonic),
        riscv.TIMESLICE_TICKS,
    );
    @atomicStore(u64, vr_ptr, next_vr, .release);
}

pub fn accountRuntime(
    vc: *vcore.VirtualCore,
    min_vruntime: *const std.atomic.Value(u64),
) void {
    accountRuntimeWith(ProdQuotaOps, vc, min_vruntime);
}

test "scheduler/quota module declarations" {
    _ = budget;
    _ = scan;
    _ = @import("quota/tests.zig");
    std.testing.refAllDecls(@This());
}
