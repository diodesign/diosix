// Parameterized red-black tree virtual core scheduler engine.
//
// Called directly by `scheduler.zig` with `ProdSchedOps` in M-mode and with
// adversarial symbolic `MockSchedOps` under CBMC to verify runqueue
// conservation, lock ordering, rollback, quota priority, and dispatch hooks.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../hal.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const quota = @import("quota.zig");

pub const MAX_LOCAL_VCORES: usize = 8;

pub fn SchedulerStateOf(comptime Tree: type) type {
    return struct {
        run_tree: Tree = .{},
        global_count: usize = 0,
    };
}

pub const SchedulerState = SchedulerStateOf(vcore.SchedulerTree);

fn isVcoreRunnableForEnqueue(
    comptime Ops: type,
    vc: *Ops.VCore,
) bool {
    const cur_state = @atomicLoad(vcore.VirtualCoreState, &vc.state, .acquire);
    return !@atomicLoad(bool, &vc.wfi_blocked, .acquire) and
        vc.getRunningCpu() == null and
        cur_state == .ready and Ops.isGuestValid(vc.guest);
}

pub fn enqueueWith(
    comptime Ops: type,
    vc: *Ops.VCore,
    notify_idle: bool,
) void {
    if (@atomicLoad(bool, &vc.wfi_blocked, .seq_cst)) return;
    const init_state = @atomicLoad(vcore.VirtualCoreState, &vc.state, .seq_cst);
    if (init_state != .ready and init_state != .running) return;
    if (!Ops.isGuestValid(vc.guest)) {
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
    const min_vr = Ops.minVruntime().load(.monotonic);
    const cur_vr = @atomicLoad(u64, &vc.vruntime, .acquire);
    if (cur_vr < min_vr) @atomicStore(u64, &vc.vruntime, min_vr, .release);

    const queued_at = Ops.readTime();
    @atomicStore(u64, &vc.last_queued_time, queued_at, .release);
    @atomicStore(u64, &vc.runqueue_entered_at, queued_at, .release);

    const pc = Ops.currentCore();
    const target_local_pc = Ops.selectLocalTarget(vc, pc);

    const sched_node = Ops.vcoreNode(vc);
    sched_node.contents = vc;
    if (target_local_pc) |lpc| {
        @atomicStore(usize, &vc.queued_cpu_id, lpc.cpu_core_id, .seq_cst);
        const run_tok = Ops.lockRun(lpc);
        if (!isVcoreRunnableForEnqueue(Ops, vc)) {
            @atomicStore(u64, &vc.runqueue_entered_at, 0, .release);
            @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
            @atomicStore(bool, &vc.is_queued, false, .release);
            Ops.unlockRun(lpc, run_tok);
            return;
        }
        const cur_local = @atomicLoad(usize, &lpc.run_queue_count, .monotonic);
        if (cur_local < MAX_LOCAL_VCORES) {
            Ops.getRunTree(lpc).insert(sched_node);
            vc.setInRunTree(true);
            @atomicStore(usize, &lpc.run_queue_count, cur_local + 1, .release);
            Ops.unlockRun(lpc, run_tok);
            if (Ops.shouldSendRemoteLocalIpi(lpc, pc)) {
                Ops.sendIpiToCpu(lpc.cpu_core_id);
            }
            return;
        }
        @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
        Ops.unlockRun(lpc, run_tok);
    } else {
        @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
    }

    const gtok = Ops.lockGlobal();
    const state = Ops.globalState();
    if (!isVcoreRunnableForEnqueue(Ops, vc)) {
        @atomicStore(u64, &vc.runqueue_entered_at, 0, .release);
        @atomicStore(bool, &vc.is_queued, false, .release);
        Ops.unlockGlobal(gtok);
        return;
    }
    state.run_tree.insert(sched_node);
    state.global_count +|= 1;
    Ops.queuedHint().store(state.global_count, .release);
    vc.setInRunTree(true);
    Ops.unlockGlobal(gtok);

    if (notify_idle or Ops.shouldWakeRemotePassthrough(vc, pc)) {
        Ops.wakeIdleCores();
    }
}

fn dequeueFromCoreWith(
    comptime Ops: type,
    target_pc: *Ops.Cpu,
    vc: *Ops.VCore,
) bool {
    const run_tok = Ops.lockRun(target_pc);
    defer Ops.unlockRun(target_pc, run_tok);

    if (vc.isInRunTree() and
        @atomicLoad(usize, &vc.queued_cpu_id, .acquire) ==
            target_pc.cpu_core_id)
    {
        Ops.getRunTree(target_pc).remove(Ops.vcoreNode(vc));
        vc.setInRunTree(false);
        quota.decrementRunCount(&target_pc.run_queue_count);
        @atomicStore(u64, &vc.runqueue_entered_at, 0, .release);
        @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
        @atomicStore(bool, &vc.is_queued, false, .release);
        return true;
    }
    return false;
}

pub fn dequeueWith(comptime Ops: type, vc: *Ops.VCore) void {
    if (!@atomicLoad(bool, &vc.is_queued, .acquire)) return;
    const pc = Ops.currentCore();
    const target_cpu = @atomicLoad(usize, &vc.queued_cpu_id, .seq_cst);
    if (target_cpu != vcore.NO_CPU) {
        const target_pc = if (target_cpu == pc.cpu_core_id)
            pc
        else
            Ops.pcoreFromId(target_cpu);
        if (target_pc) |tpc| {
            if (dequeueFromCoreWith(Ops, tpc, vc)) return;
        }
    }

    const gtok = Ops.lockGlobal();
    defer Ops.unlockGlobal(gtok);
    const state = Ops.globalState();
    if (vc.isInRunTree() and
        @atomicLoad(usize, &vc.queued_cpu_id, .acquire) == vcore.NO_CPU)
    {
        state.run_tree.remove(Ops.vcoreNode(vc));
        if (state.global_count > 0) state.global_count -= 1;
        Ops.queuedHint().store(state.global_count, .release);
        vc.setInRunTree(false);
        @atomicStore(u64, &vc.runqueue_entered_at, 0, .release);
        @atomicStore(bool, &vc.is_queued, false, .release);
    }
}

fn updateMinVruntimeMax(min_vr: *std.atomic.Value(u64), vr: u64) void {
    if (comptime hal.backend == .proof) {
        const cur = min_vr.load(.monotonic);
        if (vr > cur) min_vr.store(vr, .release);
        return;
    }
    var cur = min_vr.load(.monotonic);
    while (vr > cur) {
        if (min_vr.cmpxchgStrong(cur, vr, .acq_rel, .monotonic)) |obs| {
            cur = obs;
            continue;
        }
        return;
    }
}

fn dispatchPickedNodeWith(
    comptime Ops: type,
    tree: *Ops.ScanOps.Tree,
    node: *Ops.ScanOps.Tree.Node,
    pc: *Ops.Cpu,
    now: u64,
    count_opt: ?*usize,
) *Ops.VCore {
    const vc = node.contents;
    tree.remove(node);
    if (count_opt) |cnt| quota.decrementRunCount(cnt);
    vc.setInRunTree(false);
    vc.setRunningCpu(pc.cpu_core_id);
    @atomicStore(usize, &vc.queued_cpu_id, vcore.NO_CPU, .release);
    @atomicStore(bool, &vc.is_queued, false, .release);
    quota.consumeRunqueueWait(vc, now);
    const vr = @atomicLoad(u64, &vc.vruntime, .monotonic);
    updateMinVruntimeMax(Ops.minVruntime(), vr);
    return vc;
}

pub fn pickNextWith(comptime Ops: type) ?*Ops.VCore {
    const pc = Ops.currentCore();
    const misa = Ops.readMisa();
    const now = Ops.readTime();
    const local_tree = Ops.getRunTree(pc);

    if (@atomicLoad(usize, &pc.run_queue_count, .acquire) > 0 and
        Ops.queuedHint().load(.acquire) == 0)
    {
        const rf = Ops.lockRun(pc);
        const lcnt = &pc.run_queue_count;
        const lscan = quota.scanRunTreeWith(
            Ops.ScanOps,
            local_tree,
            lcnt,
            pc,
            misa,
            now,
        );
        if (lscan.uq_node) |node| {
            const vc = dispatchPickedNodeWith(
                Ops,
                local_tree,
                node,
                pc,
                now,
                &pc.run_queue_count,
            );
            Ops.unlockRun(pc, rf);
            return vc;
        }
        Ops.unlockRun(pc, rf);
    }

    // Sample advisory idle-core hint BEFORE acquiring global_scheduler or
    // run_lock so `pcore.table_lock` is never acquired beneath `run_lock`.
    const idle_other = Ops.hasIdleOtherCore();

    const PickResult = struct {
        vc: ?*Ops.VCore = null,
        should_wake: bool = false,
    };
    const picked: PickResult = blk: {
        const gtok = Ops.lockGlobal();
        defer Ops.unlockGlobal(gtok);
        const state = Ops.globalState();

        if (@atomicLoad(usize, &pc.run_queue_count, .acquire) == 0) {
            const gscan = quota.scanRunTreeWith(
                Ops.ScanOps,
                &state.run_tree,
                &state.global_count,
                pc,
                misa,
                now,
            );
            Ops.queuedHint().store(state.global_count, .release);
            if (gscan.uq_node orelse gscan.any_node) |node| {
                const vc = dispatchPickedNodeWith(
                    Ops,
                    &state.run_tree,
                    node,
                    pc,
                    now,
                    &state.global_count,
                );
                Ops.queuedHint().store(state.global_count, .release);
                break :blk .{ .vc = vc };
            }
            if (@atomicLoad(usize, &pc.run_queue_count, .acquire) == 0) {
                break :blk .{};
            }
        }

        const run_flags = Ops.lockRun(pc);
        defer Ops.unlockRun(pc, run_flags);

        const local_scan = quota.scanRunTreeWith(
            Ops.ScanOps,
            local_tree,
            &pc.run_queue_count,
            pc,
            misa,
            now,
        );
        const global_scan = quota.scanRunTreeWith(
            Ops.ScanOps,
            &state.run_tree,
            &state.global_count,
            pc,
            misa,
            now,
        );
        Ops.queuedHint().store(state.global_count, .release);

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
            const vc = dispatchPickedNodeWith(
                Ops,
                &state.run_tree,
                best_global_node.?,
                pc,
                now,
                &state.global_count,
            );
            Ops.queuedHint().store(state.global_count, .release);
            break :blk .{ .vc = vc };
        }

        if (best_local_node) |node| {
            const vc = dispatchPickedNodeWith(
                Ops,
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

    if (picked.should_wake) Ops.wakeIdleCores();
    return picked.vc;
}

pub fn descheduleActiveWith(
    comptime Ops: type,
    pc: *Ops.Cpu,
    vc: *Ops.VCore,
) void {
    // Update vruntime while running_cpu_id still identifies this hart so a
    // concurrent tryWake() + queue() on another hart cannot insert vc into a
    // red-black tree while its key is changing.
    Ops.accountRuntime(vc);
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
            enqueueWith(Ops, vc, false);
        }
    }
}

pub fn scheduleWith(comptime Ops: type) void {
    const pc = Ops.currentCore();
    const prev_ptr = pc.loadActiveVcore();

    if (prev_ptr) |ptr| {
        const vc: *Ops.VCore = @ptrCast(@alignCast(ptr));
        descheduleActiveWith(Ops, pc, vc);
    }

    if (pickNextWith(Ops)) |next_vc| {
        if (prev_ptr) |ptr| {
            if (ptr == @as(*anyopaque, next_vc)) {
                pc.storeActiveVcore(next_vc);
            } else {
                const pvc: *Ops.VCore = @ptrCast(@alignCast(ptr));
                if (@atomicLoad(bool, &pvc.is_queued, .acquire) and
                    !Ops.guestHasHostPassthrough(pvc.guest))
                {
                    Ops.wakeIdleCores();
                }
            }
        }
        Ops.contextSwitch(next_vc);
        if (next_vc.exec_path == .emulated and
            !@atomicLoad(bool, &pc.in_emulation_runner, .acquire))
        {
            @atomicStore(bool, &pc.in_emulation_runner, true, .release);
            Ops.runEmulatedSMode(next_vc);
        }
    } else if (pc.cpu_core_id == 0 and pc.trap_count < 1) {
        pc.trap_count += 1;
    }
}

pub fn yieldWith(comptime Ops: type, vc: *Ops.VCore) void {
    const pc = Ops.currentCore();
    const prev_ptr = pc.loadActiveVcore();
    if (prev_ptr) |ptr| {
        const active_vc: *Ops.VCore = @ptrCast(@alignCast(ptr));
        if (Ops.sameVcore(active_vc, vc)) {
            descheduleActiveWith(Ops, pc, active_vc);
        }
    }
    if (pickNextWith(Ops)) |next_vc| {
        if (prev_ptr) |ptr| {
            const active_vc: *Ops.VCore = @ptrCast(@alignCast(ptr));
            if (Ops.sameVcore(active_vc, next_vc)) {
                pc.storeActiveVcore(next_vc);
            }
        }
        Ops.contextSwitch(next_vc);
    }
}
