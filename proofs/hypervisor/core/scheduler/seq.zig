// Multi-step adversarial runqueue conservation, dual-tree and local-fast
// quota-priority pickNext, deschedule accounting, and race-rollback proofs for
// `hypervisor/core/scheduler/engine.zig` (INV-SCH-006..008).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const vcore = hv.vcore;
const engine = hv.scheduler_engine;
const senv = @import("env.zig");

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const TargetOp = enum { enq_local, enq_global, deq };

fn applyTargetOp(
    comptime op_kind: TargetOp,
    vc: *senv.MockSchedVcore,
    saw_local: *bool,
    saw_global: *bool,
    saw_deq: *bool,
    saw_dup: *bool,
) void {
    switch (op_kind) {
        .enq_local => {
            const was_q = vc.is_queued;
            engine.enqueueWith(senv.LocalOps, vc, true);
            if (was_q) saw_dup.* = true;
            if (vc.is_queued and vc.queued_cpu_id == 0) saw_local.* = true;
        },
        .enq_global => {
            const was_q = vc.is_queued;
            engine.enqueueWith(senv.GlobalOps, vc, false);
            if (was_q) saw_dup.* = true;
            if (vc.is_queued and vc.queued_cpu_id == vcore.NO_CPU) {
                saw_global.* = true;
            }
        },
        .deq => {
            const was_q = vc.is_queued;
            engine.dequeueWith(senv.GlobalOps, vc);
            ziguard.assert(
                !vc.is_queued and !vc.isInRunTree(),
                "INV-SCH-007: dequeue removes vCore from run tree",
            );
            if (was_q) saw_deq.* = true;
        },
    }
}

const SeqOp1 = enum(u2) { enqueue_local, enqueue_global, dequeue, pick_next };

fn runSeqFrom(
    comptime op0: TargetOp,
    op1: SeqOp1,
    pick1_vc0: bool,
) struct {
    saw_local_enq: bool,
    saw_global_enq: bool,
    saw_deq: bool,
    saw_dup: bool,
    saw_pick: bool,
} {
    hal.proof.initHavoc();
    senv.initEnv();

    inline for (0..2) |i| {
        const vc = senv.schedVcAt(i);
        senv.initSchedVc(vc, i, i, false);
        vc.vruntime = 0;
    }

    var saw_local_enq = false;
    var saw_global_enq = false;
    var saw_deq = false;
    var saw_dup = false;
    var saw_pick = false;

    senv.state.now +|= 25;
    applyTargetOp(
        op0,
        &senv.sched_vc0,
        &saw_local_enq,
        &saw_global_enq,
        &saw_deq,
        &saw_dup,
    );
    senv.assertConservation();

    senv.state.now +|= 25;
    switch (op1) {
        .enqueue_local => {
            if (pick1_vc0) {
                applyTargetOp(
                    .enq_local,
                    &senv.sched_vc0,
                    &saw_local_enq,
                    &saw_global_enq,
                    &saw_deq,
                    &saw_dup,
                );
            } else {
                applyTargetOp(
                    .enq_local,
                    &senv.sched_vc1,
                    &saw_local_enq,
                    &saw_global_enq,
                    &saw_deq,
                    &saw_dup,
                );
            }
        },
        .enqueue_global => {
            if (pick1_vc0) {
                applyTargetOp(
                    .enq_global,
                    &senv.sched_vc0,
                    &saw_local_enq,
                    &saw_global_enq,
                    &saw_deq,
                    &saw_dup,
                );
            } else {
                applyTargetOp(
                    .enq_global,
                    &senv.sched_vc1,
                    &saw_local_enq,
                    &saw_global_enq,
                    &saw_deq,
                    &saw_dup,
                );
            }
        },
        .dequeue => {
            if (pick1_vc0) {
                applyTargetOp(
                    .deq,
                    &senv.sched_vc0,
                    &saw_local_enq,
                    &saw_global_enq,
                    &saw_deq,
                    &saw_dup,
                );
            } else {
                applyTargetOp(
                    .deq,
                    &senv.sched_vc1,
                    &saw_local_enq,
                    &saw_global_enq,
                    &saw_deq,
                    &saw_dup,
                );
            }
        },
        .pick_next => {
            if (engine.pickNextWith(senv.GlobalOps)) |picked| {
                ziguard.assert(
                    !picked.is_queued and !picked.isInRunTree() and
                        picked.getRunningCpu() == 0,
                    "INV-SCH-007: pickNext dispatches & unqueues vCore",
                );
                saw_pick = true;
                picked.setRunningCpu(null);
            }
        },
    }
    senv.assertConservation();
    hal.proof.assertQuiescent();

    return .{
        .saw_local_enq = saw_local_enq,
        .saw_global_enq = saw_global_enq,
        .saw_deq = saw_deq,
        .saw_dup = saw_dup,
        .saw_pick = saw_pick,
    };
}

pub export fn proof_scheduler_runqueue_conservation_sequence() void {
    const op0_sel = ziguard.anyRange(u2, 0, 2);
    const op1 = ziguard.any(SeqOp1);
    const pick1_vc0 = ziguard.any(bool);

    const res = switch (op0_sel) {
        0 => runSeqFrom(.enq_local, op1, pick1_vc0),
        1 => runSeqFrom(.enq_global, op1, pick1_vc0),
        else => runSeqFrom(.deq, op1, pick1_vc0),
    };

    ziguard.cover(res.saw_local_enq and res.saw_global_enq);
    ziguard.cover(res.saw_deq);
    ziguard.cover(res.saw_dup);
    ziguard.cover(res.saw_pick);
}

pub export fn proof_scheduler_pick_dual_tree() void {
    hal.proof.initHavoc();
    senv.initEnv();

    const uq0 = ziguard.any(bool);
    const uq1 = ziguard.any(bool);
    const idle_other = ziguard.any(bool);
    senv.sg[0].within_quota = uq0;
    senv.sg[1].within_quota = uq1;
    senv.state.idle_other = idle_other;

    senv.initSchedVc(&senv.sched_vc0, 0, 0, false);
    senv.initSchedVc(&senv.sched_vc1, 1, 1, false);
    senv.sched_vc0.vruntime = ziguard.any(u4);
    senv.sched_vc1.vruntime = ziguard.any(u4);

    // Populate BOTH local (vc0) and global (vc1) trees to exercise the full
    // dual-tree quota-priority merge, lock-ordering, and idle-core wakeup.
    engine.enqueueWith(senv.LocalOps, &senv.sched_vc0, false);
    engine.enqueueWith(senv.GlobalOps, &senv.sched_vc1, false);
    senv.assertConservation();
    senv.state.wake_calls = 0;
    senv.state.now +|= 25;

    const picked = engine.pickNextWith(senv.GlobalOps);
    ziguard.assert(
        picked != null,
        "INV-SCH-008: dual-tree pickNext is strictly work-conserving",
    );
    const p = picked.?;
    ziguard.assert(
        p.getRunningCpu() == 0 and !p.is_queued and !p.isInRunTree(),
        "INV-SCH-008: picked vCore is bound to CPU & unqueued",
    );
    if (!idle_other and (uq0 or uq1)) {
        ziguard.assert(
            senv.mockOf(p.guest).within_quota,
            "INV-SCH-008: under-quota vCore strictly beats over-quota",
        );
    }
    if (p.id == 0) {
        // Local won: wake idle cores iff global has an eligible candidate
        // (under-quota vc1, or over-quota fallback when neither is UQ).
        const exp_wake = uq1 or !uq0;
        ziguard.assert(
            (senv.state.wake_calls == 1) == exp_wake,
            "INV-SCH-008: local win wakes idle cores iff global is eligible",
        );
    } else {
        ziguard.assert(
            senv.state.wake_calls == 0,
            "INV-SCH-008: global win does not issue redundant idle wakeup",
        );
    }
    senv.assertConservation();

    ziguard.cover(p.id == 0 and uq0 and !uq1 and !idle_other);
    ziguard.cover(p.id == 1 and !uq0 and uq1 and !idle_other);
    ziguard.cover(p.id == 0 and !uq0 and !uq1);
    ziguard.cover(p.id == 0 and uq0 and uq1 and idle_other);
    hal.proof.assertQuiescent();
}

pub export fn proof_scheduler_deschedule_and_rollback() void {
    hal.proof.initHavoc();
    senv.initEnv();

    const mode = ziguard.any(u2);
    const use_local = ziguard.any(bool);
    const wfi_blk = ziguard.any(bool);
    senv.initSchedVc(&senv.sched_vc0, 0, 0, false);
    senv.sched_vc0.vruntime = ziguard.any(u8);

    if (mode == 0) {
        senv.sched_vc0.setState(.ready);
        if (use_local) {
            engine.enqueueWith(senv.RaceLocalOps, &senv.sched_vc0, false);
        } else {
            engine.enqueueWith(senv.RaceGlobalOps, &senv.sched_vc0, false);
        }
        ziguard.assert(
            !senv.sched_vc0.is_queued and !senv.sched_vc0.isInRunTree() and
                senv.sched_vc0.queued_cpu_id == vcore.NO_CPU and
                senv.sched_vc0.runqueue_entered_at == 0,
            "INV-SCH-007: race rollback clears all enqueue state",
        );
    } else if (mode == 1) {
        senv.sched_vc0.setState(.running);
        senv.sched_vc0.setRunningCpu(0);
        senv.sched_vc0.wfi_blocked = wfi_blk;
        senv.sched_vc0.last_dispatched_time = 50;
        senv.state.local_cpu.storeActiveVcore(&senv.sched_vc0);
        const ptr = senv.state.local_cpu.loadActiveVcore().?;
        const active: *senv.MockSchedVcore = @ptrCast(@alignCast(ptr));
        if (use_local) {
            engine.descheduleActiveWith(
                senv.LocalOps,
                &senv.state.local_cpu,
                active,
            );
        } else {
            engine.descheduleActiveWith(
                senv.GlobalOps,
                &senv.state.local_cpu,
                active,
            );
        }
        ziguard.assert(
            senv.state.account_while_running_ok and
                senv.sched_vc0.getRunningCpu() == null and
                senv.sched_vc0.last_dispatched_time == 0 and
                senv.state.local_cpu.loadActiveVcore() == null and
                senv.sched_vc0.is_queued == !wfi_blk,
            "INV-SCH-008: deschedule accounts before clearing CPU & requeues",
        );
    } else if (mode == 2) {
        // MAX_LOCAL_VCORES spillover falls through to global run_tree.
        senv.state.local_cpu.run_queue_count = engine.MAX_LOCAL_VCORES;
        engine.enqueueWith(senv.LocalOps, &senv.sched_vc0, true);
        ziguard.assert(
            senv.sched_vc0.is_queued and senv.sched_vc0.isInRunTree() and
                senv.sched_vc0.queued_cpu_id == vcore.NO_CPU and
                senv.state.local_tree.len == 0 and
                senv.state.gstate.global_count == 1 and
                senv.state.wake_calls == 1,
            "INV-SCH-007: MAX_LOCAL_VCORES spillover routes to global tree",
        );
        senv.state.local_cpu.run_queue_count = 0;
    } else {
        // Remote-CPU enqueue sends IPI and remote dequeueFromCoreWith removes.
        engine.enqueueWith(senv.RemoteLocalOps, &senv.sched_vc0, false);
        ziguard.assert(
            senv.sched_vc0.is_queued and senv.sched_vc0.isInRunTree() and
                senv.sched_vc0.queued_cpu_id == 1 and
                senv.state.remote_cpu.run_queue_count == 1 and
                senv.state.remote_tree.len == 1 and
                senv.state.ipi_calls == 1 and senv.state.last_ipi_cpu == 1,
            "INV-SCH-007: remote enqueue inserts in remote tree & rings IPI",
        );
        senv.assertConservation();
        engine.dequeueWith(senv.RemoteLocalOps, &senv.sched_vc0);
        ziguard.assert(
            !senv.sched_vc0.is_queued and !senv.sched_vc0.isInRunTree() and
                senv.sched_vc0.queued_cpu_id == vcore.NO_CPU and
                senv.state.remote_cpu.run_queue_count == 0 and
                senv.state.remote_tree.len == 0,
            "INV-SCH-007: remote dequeueFromCoreWith removes cleanly",
        );
    }
    senv.assertConservation();

    ziguard.cover(mode == 0 and use_local);
    ziguard.cover(mode == 0 and !use_local);
    ziguard.cover(mode == 1 and use_local and !wfi_blk);
    ziguard.cover(mode == 1 and !use_local and wfi_blk);
    ziguard.cover(mode == 2);
    ziguard.cover(mode == 3);
    hal.proof.assertQuiescent();
}
