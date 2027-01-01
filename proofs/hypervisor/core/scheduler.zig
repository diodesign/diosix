// Formal verification proofs for top-level scheduler init, vCPU counts,
// `scheduleWith`, and `yieldWith` (`hypervisor/core/scheduler.zig`,
// `hypervisor/core/scheduler/engine.zig`, INV-SCH-009).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const pcore = hv.pcore;
const scheduler = hv.scheduler;
const engine = hv.scheduler_engine;
const senv = @import("scheduler/env.zig");

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_scheduler_init_and_counts() void {
    hal.proof.initHavoc();

    const pc = pcore.this();
    pc.cpu_core_id = 0;
    pc.blocked_lock.lock_value.store(0, .release);
    pcore.registerStaticCore(0, 0, pc);
    scheduler.init();
    scheduler.initCpu();
    const c0 = scheduler.getVcpuCounts();
    ziguard.assert(
        c0.running == 0 and c0.waiting == 0 and c0.sleeping == 0 and
            pc.loadActiveVcore() == null and pc.trap_count == 0 and
            !pc.in_emulation_runner,
        "INV-SCH-009: init + initCpu establish clean quiescent state",
    );
    const local_q = ziguard.anyRange(usize, 0, 10);
    pc.run_queue_count = local_q;
    const c1 = scheduler.getVcpuCounts();
    ziguard.assert(
        c1.waiting == local_q and c1.running == 0 and c1.sleeping == 0,
        "INV-SCH-009: getVcpuCounts reflects local run_queue_count exact",
    );

    ziguard.cover(local_q == 0);
    ziguard.cover(local_q > 0);
    hal.proof.assertQuiescent();
}

pub export fn proof_scheduler_schedule_and_yield() void {
    hal.proof.initHavoc();
    senv.initEnv();

    const is_emu = ziguard.any(bool);
    const has_prev = ziguard.any(bool);
    const has_next = ziguard.any(bool);
    const in_emu_already = ziguard.any(bool);
    senv.sg[0].host_passthrough = ziguard.any(bool);
    senv.state.local_cpu.in_emulation_runner = in_emu_already;

    const vr_peer: u64 = ziguard.any(u8);
    const vr_prev: u64 = vr_peer + 1 + @as(u64, ziguard.any(u8));
    senv.initSchedVc(&senv.sched_vc0, 0, 0, false);
    senv.initSchedVc(&senv.sched_vc1, 1, 1, is_emu);
    senv.sched_vc0.vruntime = vr_prev;
    senv.sched_vc1.vruntime = vr_peer;

    if (has_prev) {
        senv.sched_vc0.setState(.running);
        senv.sched_vc0.setRunningCpu(0);
        senv.state.local_cpu.storeActiveVcore(&senv.sched_vc0);
    }
    if (has_next) {
        senv.sched_vc1.setState(.ready);
        engine.enqueueWith(senv.GlobalOps, &senv.sched_vc1, false);
    }

    engine.scheduleWith(senv.GlobalOps);
    const exp_wake = has_prev and has_next and !senv.sg[0].host_passthrough;
    ziguard.assert(
        !senv.state.global_locked and !senv.state.run_locked and
            senv.state.account_while_running_ok and
            senv.state.wake_calls == @intFromBool(exp_wake),
        "INV-SCH-009: scheduleWith releases locks, accounts, & wakes exact",
    );
    if (has_next) {
        ziguard.assert(
            senv.state.ctx_switch_calls == 1 and
                senv.state.last_switched == &senv.sched_vc1,
            "INV-SCH-009: scheduleWith context-switches to lower-vr next",
        );
        if (is_emu and !in_emu_already) {
            ziguard.assert(
                senv.state.local_cpu.in_emulation_runner and
                    senv.state.emu_runner_calls == 1,
                "INV-SCH-009: emulated schedule enters runner & sets guard",
            );
        } else {
            ziguard.assert(
                senv.state.emu_runner_calls == 0,
                "INV-SCH-009: native or re-entrant emulated skips runner",
            );
        }
    } else if (has_prev) {
        ziguard.assert(
            senv.state.ctx_switch_calls == 1 and
                senv.state.last_switched == &senv.sched_vc0,
            "INV-SCH-009: lone active vCore re-selected on schedule",
        );
    } else {
        ziguard.assert(
            senv.state.ctx_switch_calls == 0 and
                senv.state.local_cpu.trap_count == 1,
            "INV-SCH-009: idle core 0 bumps trap_count once when empty",
        );
    }

    ziguard.cover(has_prev and has_next and is_emu and !in_emu_already);
    ziguard.cover(has_prev and has_next and senv.sg[0].host_passthrough);
    ziguard.cover(exp_wake);
    ziguard.cover(!has_prev and !has_next);
    ziguard.cover(has_prev and !has_next);
    hal.proof.assertQuiescent();
}

pub export fn proof_scheduler_yield() void {
    hal.proof.initHavoc();
    senv.initEnv();

    const caller_active = ziguard.any(bool);
    const has_peer = ziguard.any(bool);
    const vr_peer: u64 = ziguard.any(u8);
    const vr_caller: u64 = vr_peer + 1 + @as(u64, ziguard.any(u8));
    senv.initSchedVc(&senv.sched_vc0, 0, 0, false);
    senv.initSchedVc(&senv.sched_vc1, 1, 1, false);
    senv.sched_vc0.vruntime = vr_caller;
    senv.sched_vc1.vruntime = vr_peer;

    if (caller_active) {
        senv.sched_vc0.setState(.running);
        senv.sched_vc0.setRunningCpu(0);
        senv.state.local_cpu.storeActiveVcore(&senv.sched_vc0);
    }
    if (has_peer) {
        senv.sched_vc1.setState(.ready);
        engine.enqueueWith(senv.GlobalOps, &senv.sched_vc1, false);
    }

    engine.yieldWith(senv.GlobalOps, &senv.sched_vc0);
    ziguard.assert(
        !senv.state.global_locked and !senv.state.run_locked and
            senv.state.account_while_running_ok,
        "INV-SCH-009: yieldWith releases locks & accounts safely",
    );
    if (has_peer) {
        ziguard.assert(
            senv.state.ctx_switch_calls == 1 and
                senv.state.last_switched == &senv.sched_vc1,
            "INV-SCH-009: yieldWith dispatches lower-vr peer",
        );
        if (caller_active) {
            ziguard.assert(
                senv.sched_vc0.is_queued,
                "INV-SCH-009: active caller is requeued on yield",
            );
        }
    } else if (caller_active) {
        ziguard.assert(
            senv.state.ctx_switch_calls == 1 and
                senv.state.last_switched == &senv.sched_vc0,
            "INV-SCH-009: lone active caller re-selected on yield",
        );
    } else {
        ziguard.assert(
            senv.state.ctx_switch_calls == 0,
            "INV-SCH-009: inactive yield with empty queues does no switch",
        );
    }

    ziguard.cover(caller_active and has_peer);
    ziguard.cover(caller_active and !has_peer);
    ziguard.cover(!caller_active and !has_peer);
    hal.proof.assertQuiescent();
}
