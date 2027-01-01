// Formal verification proofs for main dispatch loop state machine and
// crash-safe panic lock ordering (`hypervisor/main.zig`, INV-MAIN-003).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hv_main = hv.hv_main;
const riscv = hv.riscv;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const DispatchMockState = struct {
    host_stopping: bool = false,
    active_vc: ?u8 = null,
    sched_result: ?u8 = null,
    now: u64 = 100,
    clamp_ceiling: u64 = riscv.TIMER_INFINITY,
    timer_info: hv_main.VcoreTimerInfo = .{
        .timer_scheduled = false,
        .timer_target = 0,
        .is_emulated = false,
        .emu_time_offset = 0,
        .sstc_enabled = false,
        .vstimecmp = 0,
    },
    msip_pending: bool = false,

    step_seq: u16 = 0,
    clear_msip_seq: u16 = 0,
    shootdown_seq: u16 = 0,
    pause_seq: u16 = 0,
    run_native_seq: u16 = 0,

    scheduled: bool = false,
    mie_zeroed: bool = false,
    parked: bool = false,
    status_emitted: bool = false,
    timer_set: bool = false,
    last_raw_timer: u64 = 0,
    last_clamped: u64 = 0,
    last_timer: u64 = 0,
    hgatp_synced: bool = false,
    shootdown_serviced: bool = false,
    vseip_drained: bool = false,
    fences_serviced: bool = false,
    fp_restored: bool = false,
    in_m_mode: bool = true,
    in_emu_runner: bool = false,
    ran_native: bool = false,
    ran_emulated: bool = false,
    paused: bool = false,

    expected_panic_msg: []const u8 = "panic",
    locks_released_for_crash: bool = false,
    panic_reported: bool = false,
    panic_ret_addr: usize = 0,

    fn resetStepFlags(self: *DispatchMockState) void {
        self.scheduled = false;
        self.status_emitted = false;
        self.timer_set = false;
        self.hgatp_synced = false;
        self.shootdown_serviced = false;
        self.vseip_drained = false;
        self.fences_serviced = false;
        self.fp_restored = false;
        self.ran_native = false;
        self.ran_emulated = false;
        self.paused = false;
        self.clear_msip_seq = 0;
        self.shootdown_seq = 0;
        self.pause_seq = 0;
        self.run_native_seq = 0;
    }
};

var disp_state: DispatchMockState = .{};

fn nextSeq() u16 {
    disp_state.step_seq +|= 1;
    return disp_state.step_seq;
}

fn assertActiveVc(vc: u8) void {
    ziguard.assert(
        disp_state.active_vc != null and vc == disp_state.active_vc.?,
        "INV-MAIN-003: dispatch callback forwarded exact active vCore handle",
    );
}

const MockDispatchOps = struct {
    pub const VcoreHandle = u8;

    pub fn isHostStopping() bool {
        return disp_state.host_stopping;
    }
    pub fn clearLocalMsip() void {
        disp_state.msip_pending = false;
        disp_state.clear_msip_seq = nextSeq();
    }
    pub fn clearLocalMsipIfNonZero() void {
        if (disp_state.msip_pending) disp_state.msip_pending = false;
        disp_state.clear_msip_seq = nextSeq();
    }
    pub fn writeMie(val: usize) void {
        if (val == 0) disp_state.mie_zeroed = true;
    }
    pub fn markParked() void {
        ziguard.assert(
            disp_state.mie_zeroed and !disp_state.msip_pending,
            "INV-MAIN-003: parking clears MSIP and masks MIE before marking",
        );
        disp_state.parked = true;
    }
    pub fn loadActiveVcore() ?u8 {
        return disp_state.active_vc;
    }
    pub fn schedule() void {
        disp_state.scheduled = true;
        disp_state.active_vc = disp_state.sched_result;
    }
    pub fn readTime() u64 {
        return disp_state.now;
    }
    pub fn maybeEmitStatus(now: u64) void {
        ziguard.assert(
            now == disp_state.now,
            "INV-MAIN-003: maybeEmitStatus receives exact readTime() value",
        );
        disp_state.status_emitted = true;
    }
    pub fn readVcoreTimerInfo(vc: u8) hv_main.VcoreTimerInfo {
        assertActiveVc(vc);
        return disp_state.timer_info;
    }
    pub fn clampTimer(target: u64) u64 {
        disp_state.last_raw_timer = target;
        const clamped = @min(target, disp_state.clamp_ceiling);
        disp_state.last_clamped = clamped;
        return clamped;
    }
    pub fn setTimer(target: u64) void {
        ziguard.assert(
            target == disp_state.last_clamped,
            "INV-MAIN-003: setTimer programs exact clamped timer value",
        );
        disp_state.timer_set = true;
        disp_state.last_timer = target;
    }
    pub fn syncNativeHgatp(vc: u8) void {
        assertActiveVc(vc);
        disp_state.hgatp_synced = true;
    }
    pub fn serviceLocalStage2Shootdown() void {
        disp_state.shootdown_serviced = true;
        disp_state.shootdown_seq = nextSeq();
    }
    pub fn drainPendingVseip(vc: u8) void {
        assertActiveVc(vc);
        disp_state.vseip_drained = true;
    }
    pub fn servicePendingGuestFences(vc: u8) void {
        assertActiveVc(vc);
        disp_state.fences_serviced = true;
    }
    pub fn restoreFpAndVectorState(vc: u8) void {
        assertActiveVc(vc);
        disp_state.fp_restored = true;
    }
    pub fn setInMMode(val: bool) void {
        disp_state.in_m_mode = val;
    }
    pub fn setInEmulationRunner(val: bool) void {
        disp_state.in_emu_runner = val;
    }
    pub fn runNativeVcore(vc: u8) void {
        assertActiveVc(vc);
        disp_state.run_native_seq = nextSeq();
        ziguard.assert(
            disp_state.timer_set and disp_state.hgatp_synced and
                !disp_state.msip_pending and disp_state.shootdown_serviced and
                disp_state.clear_msip_seq > 0 and
                disp_state.clear_msip_seq < disp_state.shootdown_seq and
                disp_state.shootdown_seq < disp_state.run_native_seq and
                disp_state.vseip_drained and disp_state.fences_serviced and
                disp_state.fp_restored and !disp_state.in_m_mode,
            "INV-MAIN-003: native entry orders clearMsip<shootdown<run",
        );
        disp_state.ran_native = true;
    }
    pub fn runEmulatedVcore(vc: u8) void {
        assertActiveVc(vc);
        ziguard.assert(
            disp_state.timer_set and disp_state.in_m_mode and
                disp_state.in_emu_runner,
            "INV-MAIN-003: emulated entry sets in_m_mode and runner flag",
        );
        disp_state.ran_emulated = true;
    }
    pub fn pause() void {
        ziguard.assert(
            disp_state.timer_set and
                disp_state.last_raw_timer == riscv.TIMER_INFINITY and
                disp_state.last_timer ==
                    @min(riscv.TIMER_INFINITY, disp_state.clamp_ceiling),
            "INV-MAIN-003: idle WFI arms clamped TIMER_INFINITY before pause",
        );
        disp_state.paused = true;
        disp_state.pause_seq = nextSeq();
    }
    pub fn releaseLocksForCrash() void {
        ziguard.assert(
            !disp_state.panic_reported,
            "INV-MAIN-003: panic releases console locks BEFORE printing",
        );
        disp_state.locks_released_for_crash = true;
    }
    pub fn reportPanic(msg: []const u8, ret_addr: usize) void {
        ziguard.assert(
            disp_state.locks_released_for_crash and
                std.mem.eql(u8, msg, disp_state.expected_panic_msg),
            "INV-MAIN-003: panic report runs after unlock with exact msg",
        );
        disp_state.panic_reported = true;
        disp_state.panic_ret_addr = ret_addr;
    }
};

pub export fn proof_main_dispatch_loop_and_panic() void {
    disp_state = .{};
    var saw_parked = false;
    var saw_native = false;
    var saw_emulated = false;
    var saw_idled = false;
    var saw_clamped = false;

    // Carry disp_state across 3 dispatch loop iterations (external interrupts,
    // yields, and host_stopping transitions evolve persistent state).
    for (0..3) |_| {
        disp_state.resetStepFlags();
        if (!disp_state.host_stopping) {
            disp_state.host_stopping = ziguard.any(bool);
        }
        // External event may yield active vCore or inject MSIP between steps.
        if (ziguard.any(bool)) disp_state.active_vc = null;
        disp_state.sched_result = if (ziguard.any(bool))
            ziguard.anyRange(u8, 1, 4)
        else
            null;
        disp_state.now = ziguard.any(u64);
        disp_state.clamp_ceiling = ziguard.any(u64);
        disp_state.timer_info.is_emulated = ziguard.any(bool);
        disp_state.timer_info.timer_scheduled = ziguard.any(bool);
        disp_state.timer_info.timer_target = ziguard.any(u64);
        if (ziguard.any(bool)) disp_state.msip_pending = true;

        const had_active = disp_state.active_vc != null;
        const action = hv_main.dispatchStepWith(MockDispatchOps);

        if (disp_state.host_stopping) {
            saw_parked = true;
            ziguard.assert(
                action == .parked and disp_state.parked and
                    !disp_state.status_emitted and
                    !disp_state.scheduled and !disp_state.ran_native and
                    !disp_state.ran_emulated and !disp_state.paused,
                "INV-MAIN-003: host_stopping parks immediately without run",
            );
        } else {
            ziguard.assert(
                disp_state.scheduled == !had_active and
                    disp_state.status_emitted,
                "INV-MAIN-003: schedule() iff no active & status emitted",
            );
            if (disp_state.clamp_ceiling < disp_state.last_raw_timer) {
                saw_clamped = true;
            }
            if (disp_state.active_vc != null) {
                ziguard.assert(
                    disp_state.last_raw_timer >= disp_state.now and
                        disp_state.last_timer ==
                            @min(
                                disp_state.last_raw_timer,
                                disp_state.clamp_ceiling,
                            ),
                    "INV-MAIN-003: raw timer >= now and hardware gets clamped",
                );
                if (disp_state.timer_info.is_emulated) {
                    saw_emulated = true;
                    ziguard.assert(
                        action == .ran_emulated and disp_state.ran_emulated,
                        "INV-MAIN-003: emulated vCore enters emulated runner",
                    );
                } else {
                    saw_native = true;
                    ziguard.assert(
                        action == .ran_native and disp_state.ran_native,
                        "INV-MAIN-003: native vCore enters hw_run_vcore",
                    );
                }
            } else {
                saw_idled = true;
                ziguard.assert(
                    action == .idled and disp_state.paused and
                        !disp_state.msip_pending and
                        disp_state.shootdown_serviced and
                        disp_state.pause_seq > 0 and
                        disp_state.pause_seq < disp_state.clear_msip_seq and
                        disp_state.clear_msip_seq < disp_state.shootdown_seq,
                    "INV-MAIN-003: idle orders pause<clearMsip<shootdown",
                );
            }
        }
    }

    // Verify crash-safe panic lock ordering, message forwarding, & null ra.
    disp_state = .{};
    const alt_msg = ziguard.any(bool);
    const pmsg: []const u8 = if (alt_msg) "fatal-trap" else "test-panic";
    disp_state.expected_panic_msg = pmsg;
    const has_ra = ziguard.any(bool);
    const ra_val = ziguard.any(usize);
    const ra_opt: ?usize = if (has_ra) ra_val else null;
    hv_main.handlePanicWith(MockDispatchOps, pmsg, ra_opt);
    ziguard.assert(
        disp_state.locks_released_for_crash and disp_state.panic_reported and
            disp_state.panic_ret_addr == (if (has_ra) ra_val else 0),
        "INV-MAIN-003: handlePanicWith unlocks before report & forwards msg/ra",
    );

    ziguard.cover(saw_parked);
    ziguard.cover(saw_native and saw_clamped);
    ziguard.cover(saw_emulated);
    ziguard.cover(saw_idled and saw_clamped);
    ziguard.cover(!has_ra and alt_msg);
}
