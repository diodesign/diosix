// Runqueue red-black tree scanning, CPU affinity filtering, and SMP vCPU
// count aggregation (`hypervisor/core/scheduler/quota/scan.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const pcore = @import("../../pcore.zig");
const vcore = @import("../../vcore.zig");

pub const VcpuCounts = struct {
    running: usize,
    waiting: usize,
    sleeping: usize,
};

pub fn TreeScanResultOf(comptime Tree: type) type {
    return struct {
        uq_node: ?*Tree.Node = null,
        any_node: ?*Tree.Node = null,
    };
}

pub const TreeScanResult = TreeScanResultOf(vcore.SchedulerTree);

pub fn decrementRunCount(cnt: *usize) void {
    const cur = @atomicLoad(usize, cnt, .monotonic);
    if (cur > 0) @atomicStore(usize, cnt, cur - 1, .release);
}

pub fn canRunOnCpuWith(
    comptime Ops: type,
    vc: *const Ops.VCore,
    pc: *const Ops.Cpu,
    misa: usize,
) bool {
    if (vc.getRunningCpu() != null) return false;
    const req = vc.requiredExtensions();
    if ((req & misa) != req) return false;
    if (Ops.enforcePassthroughAffinity(vc.guest)) {
        if (pc.hardware_hart_id == vc.id) return true;
        if (Ops.hasKnownHartId(vc.id)) return false;
        const online = @max(@as(usize, 1), Ops.onlineCoreCount());
        return pc.cpu_core_id == (vc.id % online);
    }
    return true;
}

fn pruneRunNode(
    comptime Tree: type,
    tree: *Tree,
    node: *Tree.Node,
    count_opt: ?*usize,
    mark_stopped: bool,
) void {
    const vc = node.contents;
    if (mark_stopped) {
        @atomicStore(vcore.VirtualCoreState, &vc.state, .stopped, .seq_cst);
    }
    tree.remove(node);
    vc.setInRunTree(false);
    if (count_opt) |cnt| decrementRunCount(cnt);
    @atomicStore(u64, &vc.runqueue_entered_at, 0, .release);
    @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
    @atomicStore(bool, &vc.is_queued, false, .release);
}

pub fn scanRunTreeWith(
    comptime Ops: type,
    tree: *Ops.Tree,
    count_opt: ?*usize,
    pc: *const Ops.Cpu,
    misa: usize,
    now: u64,
) TreeScanResultOf(Ops.Tree) {
    var res = TreeScanResultOf(Ops.Tree){};
    var it = tree.findMin();
    while (it) |node| {
        const next_it = tree.findNext(node);
        const vc = node.contents;
        const cur_st =
            @atomicLoad(vcore.VirtualCoreState, &vc.state, .acquire);
        const g_valid = Ops.isGuestValid(vc.guest);
        if (cur_st == .stopped or !g_valid) {
            pruneRunNode(Ops.Tree, tree, node, count_opt, true);
            it = next_it;
            continue;
        }
        if (cur_st == .blocked or
            @atomicLoad(bool, &vc.wfi_blocked, .acquire))
        {
            pruneRunNode(Ops.Tree, tree, node, count_opt, false);
            it = next_it;
            continue;
        }
        if (canRunOnCpuWith(Ops, vc, pc, misa)) {
            if (res.any_node == null) res.any_node = node;
            if (Ops.isWithinQuotaForScan(vc.guest, now)) {
                res.uq_node = node;
                break;
            }
        }
        it = next_it;
    }
    return res;
}

fn accumulatePcoreCountsWith(
    comptime Ops: type,
    ctx: *riscv.CpuContext,
    counts: *VcpuCounts,
) void {
    Ops.onAccumulatePcore(ctx);
    if (ctx.loadActiveVcore() != null) {
        counts.running +|= 1;
    }
    const run_lock = pcore.getRunLock(ctx);
    const rf = run_lock.lock();
    counts.waiting +|= @atomicLoad(usize, &ctx.run_queue_count, .acquire);
    run_lock.unlock(rf);

    const bf = ctx.blocked_lock.lock();
    counts.sleeping +|= ctx.blocked_queue.count();
    ctx.blocked_lock.unlock(bf);
}

/// Collects running, local waiting, and sleeping vCPU counts across harts.
/// Snapshots dynamic pCore pointers in bounded batches under `table_lock` so
/// `run_lock` and `blocked_lock` are never acquired beneath `table_lock`.
pub fn collectVcpuCountsWith(
    comptime Ops: type,
    global_waiting: usize,
) VcpuCounts {
    var counts = VcpuCounts{
        .running = 0,
        .waiting = global_waiting,
        .sleeping = 0,
    };
    for (&pcore.core_table) |*row| {
        if (row.static_ptr) |ctx| accumulatePcoreCountsWith(Ops, ctx, &counts);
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
                accumulatePcoreCountsWith(Ops, ctx, &counts);
            }
            if (!has_more or batch_len == 0) break;
            skip += batch_len;
        }
    }
    return counts;
}
