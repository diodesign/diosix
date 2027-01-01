// Formal verification proofs for RISC-V SBI Hart State Management (HSM)
// state transitions, atomic CAS exclusivity, error rollback, lock symmetry,
// and lost-wakeup-free WFI suspend (`hypervisor/core/sbi/standard/hsm.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const vcore = hv.vcore;
const hsm = hv.sbi_standard_hsm;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const VcSlot = struct {
    state: vcore.VirtualCoreState = .stopped,
    is_emu: bool = false,
    emu_running: bool = false,
    wfi_blocked: bool = false,
    in_blocked_q: bool = false,
    queued_count: u8 = 0,
    mepc_advances: u8 = 0,
    mepc_commits: u8 = 0,
    yield_count: u8 = 0,
    cfg_entry: usize = 0,
    cfg_opaque: usize = 0,
};

const HsmState = struct {
    vcs: [2]VcSlot = .{ .{}, .{} },
    guest_valid: bool = true,
    die_before_lock: bool = false,
    fail_emu_init: bool = false,
    wakeup_before: bool = false,
    wakeup_after_block: bool = false,
    wakeup_checks: u8 = 0,

    blocked_lock_depth: i8 = 0,
    lifecycle_lock_depth: i8 = 0,
    wake_idle_calls: u8 = 0,
    expected_hart_id: usize = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var hst: HsmState = .{};

const MockHsmOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;

    pub fn setResult(_: u8, _: u8, err: isize, val: usize) void {
        hst.replied = true;
        hst.reply_err = err;
        hst.reply_val = val;
    }
    pub fn hasPendingSuspendWakeup(_: u8) bool {
        const n = hst.wakeup_checks;
        hst.wakeup_checks += 1;
        return if (n == 0) hst.wakeup_before else hst.wakeup_after_block;
    }
    pub fn isEmulated(vc: u8) bool {
        return hst.vcs[vc].is_emu;
    }
    pub fn advanceMepcOnly(vc: u8, delta: usize) void {
        ziguard.assert(delta == 4, "INV-HSM-001: ecall instruction is 4 bytes");
        hst.vcs[vc].mepc_advances += 1;
    }
    pub fn commitMepc(vc: u8) void {
        hst.vcs[vc].mepc_commits += 1;
    }
    pub fn getState(vc: u8) vcore.VirtualCoreState {
        return hst.vcs[vc].state;
    }
    pub fn setState(vc: u8, st: vcore.VirtualCoreState) void {
        hst.vcs[vc].state = st;
    }
    pub fn isGuestValid(_: u8) bool {
        return hst.guest_valid;
    }
    pub fn lockBlockedQueue() usize {
        ziguard.assert(
            hst.blocked_lock_depth == 0,
            "INV-HSM-002: no recursive blocked_lock acquisition",
        );
        hst.blocked_lock_depth += 1;
        return 1;
    }
    pub fn unlockBlockedQueue(tok: usize) void {
        ziguard.assert(
            tok == 1 and hst.blocked_lock_depth == 1,
            "INV-HSM-002: balanced blocked_lock release",
        );
        hst.blocked_lock_depth -= 1;
    }
    pub fn enqueueWfiBlocked(vc: u8) void {
        ziguard.assert(
            hst.blocked_lock_depth == 1,
            "INV-HSM-002: enqueueWfiBlocked requires blocked_lock held",
        );
        hst.vcs[vc].state = .blocked;
        hst.vcs[vc].in_blocked_q = true;
        hst.vcs[vc].wfi_blocked = true;
    }
    pub fn tryWake(vc: u8) bool {
        if (hst.vcs[vc].state == .blocked and hst.vcs[vc].in_blocked_q) {
            hst.vcs[vc].state = .ready;
            hst.vcs[vc].in_blocked_q = false;
            hst.vcs[vc].wfi_blocked = false;
            return true;
        }
        return false;
    }
    pub fn queueVcore(vc: u8) void {
        hst.vcs[vc].queued_count += 1;
    }
    pub fn yieldVcore(vc: u8) void {
        ziguard.assert(
            hst.blocked_lock_depth == 0 and hst.lifecycle_lock_depth == 0,
            "INV-HSM-002: yieldVcore never called with locks held",
        );
        hst.vcs[vc].yield_count += 1;
    }
    pub fn wakeIdleCores() void {
        hst.wake_idle_calls += 1;
    }
    pub fn findGuestVcore(_: u8, hid: usize) ?u8 {
        if (hid < 2) return @intCast(hid);
        return null;
    }
    pub fn casStoppedToBlocked(vc: u8) bool {
        if (hst.vcs[vc].state == .stopped) {
            hst.vcs[vc].state = .blocked;
            return true;
        }
        return false;
    }
    pub fn configureEmulatedStart(
        vc: u8,
        hart_id: usize,
        a1: usize,
        a2: usize,
    ) anyerror!void {
        ziguard.assert(
            hst.vcs[vc].state == .blocked and hart_id == hst.expected_hart_id,
            "INV-HSM-003: configureEmulatedStart holds .blocked & hart_id",
        );
        if (hst.fail_emu_init) return error.OutOfMemory;
        hst.vcs[vc].cfg_entry = a1;
        hst.vcs[vc].cfg_opaque = a2;
        hst.vcs[vc].emu_running = true;
        if (hst.die_before_lock) hst.guest_valid = false;
    }
    pub fn rollbackEmulatedRunning(vc: u8) void {
        hst.vcs[vc].emu_running = false;
    }
    pub fn configureNativeStart(vc: u8, a1: usize, a2: usize) void {
        ziguard.assert(
            hst.vcs[vc].state == .blocked,
            "INV-HSM-003: configureNativeStart holds .blocked claim",
        );
        hst.vcs[vc].cfg_entry = a1;
        hst.vcs[vc].cfg_opaque = a2;
        if (hst.die_before_lock) hst.guest_valid = false;
    }
    pub fn lockLifecycle(_: u8) usize {
        ziguard.assert(
            hst.lifecycle_lock_depth == 0,
            "INV-HSM-002: no recursive lifecycle_lock acquisition",
        );
        hst.lifecycle_lock_depth += 1;
        return 2;
    }
    pub fn unlockLifecycle(_: u8, tok: usize) void {
        ziguard.assert(
            tok == 2 and hst.lifecycle_lock_depth == 1,
            "INV-HSM-002: balanced lifecycle_lock release",
        );
        hst.lifecycle_lock_depth -= 1;
    }
};

pub export fn proof_hsm_state_machine_cas_rollback_and_suspend() void {
    const H = iface.HSM;
    const is_emu = ziguard.any(bool);

    // 1. Multi-step CBMC-chosen HSM call sequence on 2 vCores.
    const init_s0 = ziguard.any(vcore.VirtualCoreState);
    const init_s1 = ziguard.any(vcore.VirtualCoreState);
    hst = .{
        .vcs = .{
            .{
                .state = init_s0,
                .is_emu = is_emu,
                .emu_running = is_emu and init_s0 != .stopped,
            },
            .{
                .state = init_s1,
                .is_emu = is_emu,
                .emu_running = is_emu and init_s1 != .stopped,
            },
        },
        .guest_valid = ziguard.any(bool),
    };

    const StepKind = enum(u8) { start, stop, status, suspend_op, unknown };
    var saw_start_ok = false;
    var saw_start_busy = false;
    var saw_start_rollback = false;
    var saw_suspend_wakeup_race = false;
    var saw_suspend_block = false;

    for (0..3) |_| {
        const kind = ziguard.any(StepKind);
        const a0 = ziguard.any(usize);
        const a1 = ziguard.any(usize);
        const a2 = ziguard.any(usize);
        const func: usize = switch (kind) {
            .start => H.HART_START,
            .stop => H.HART_STOP,
            .status => H.HART_GET_STATUS,
            .suspend_op => H.HART_SUSPEND,
            .unknown => ziguard.anyRange(usize, 4, 15),
        };

        const pre_v0 = hst.vcs[0];
        const pre_v1 = hst.vcs[1];
        const pre_valid = hst.guest_valid;
        const die_mid = ziguard.any(bool);
        const fail_emu = ziguard.any(bool);
        const wake_pre = ziguard.any(bool);
        const wake_post = ziguard.any(bool);

        hst.die_before_lock = die_mid;
        hst.fail_emu_init = fail_emu;
        hst.wakeup_before = wake_pre;
        hst.wakeup_after_block = wake_post;
        hst.wakeup_checks = 0;
        hst.wake_idle_calls = 0;
        hst.expected_hart_id = a0;
        hst.replied = false;
        hst.reply_err = 0;
        hst.reply_val = 0;

        hsm.handleHsmWith(MockHsmOps, 0, 0, func, a0, a1, a2);

        // Universal lock symmetry & reply invariants after EVERY HSM step.
        ziguard.assert(
            hst.blocked_lock_depth == 0 and hst.lifecycle_lock_depth == 0 and
                hst.replied,
            "INV-HSM-002: all locks balanced and SBI result always written",
        );

        switch (kind) {
            .start => {
                if ((a1 & 1) != 0) {
                    ziguard.assert(
                        hst.reply_err == iface.ERR_INVALID_ADDRESS and
                            hst.vcs[0].state == pre_v0.state and
                            hst.vcs[1].state == pre_v1.state,
                        "INV-HSM-003: odd start_addr fails with INVALID_ADDR",
                    );
                } else if (a0 >= 2) {
                    ziguard.assert(
                        hst.reply_err == iface.ERR_INVALID_PARAM,
                        "INV-HSM-003: unknown hart_id fails with INVALID_PARAM",
                    );
                } else {
                    const pre_t = if (a0 == 0) pre_v0 else pre_v1;
                    const post_t = hst.vcs[a0];
                    if (pre_t.state != .stopped) {
                        saw_start_busy = true;
                        ziguard.assert(
                            hst.reply_err == iface.ERR_ALREADY_AVAILABLE and
                                post_t.state == pre_t.state and
                                post_t.queued_count == pre_t.queued_count,
                            "INV-HSM-003: active hart -> ALREADY_AVAILABLE",
                        );
                    } else if (!pre_valid) {
                        saw_start_rollback = true;
                        ziguard.assert(
                            hst.reply_err == iface.ERR_DENIED and
                                post_t.state == .stopped and
                                post_t.queued_count == pre_t.queued_count,
                            "INV-HSM-003: dying guest rolls back to .stopped",
                        );
                    } else if (is_emu and fail_emu) {
                        saw_start_rollback = true;
                        ziguard.assert(
                            hst.reply_err == iface.ERR_FAILED and
                                post_t.state == .stopped and
                                !post_t.emu_running and
                                post_t.queued_count == pre_t.queued_count,
                            "INV-HSM-003: emu init fail rolls back to .stopped",
                        );
                    } else if (die_mid) {
                        saw_start_rollback = true;
                        ziguard.assert(
                            hst.reply_err == iface.ERR_DENIED and
                                post_t.state == .stopped and
                                !post_t.emu_running and
                                post_t.queued_count == pre_t.queued_count,
                            "INV-HSM-003: mid-start death rolls back state+emu",
                        );
                    } else {
                        saw_start_ok = true;
                        const exp_q = pre_t.queued_count + 1;
                        ziguard.assert(
                            hst.reply_err == iface.SUCCESS and
                                post_t.state == .ready and
                                post_t.emu_running == is_emu and
                                post_t.queued_count == exp_q and
                                post_t.cfg_entry == a1 and
                                post_t.cfg_opaque == a2 and
                                hst.wake_idle_calls == 1,
                            "INV-HSM-003: HART_START moves stopped->ready",
                        );
                    }
                }
            },
            .stop => {
                ziguard.assert(
                    hst.reply_err == iface.SUCCESS and
                        hst.vcs[0].state == .stopped and
                        !hst.vcs[0].emu_running and
                        hst.vcs[0].yield_count == pre_v0.yield_count + 1 and
                        hst.vcs[0].mepc_advances == pre_v0.mepc_advances +
                            @intFromBool(!is_emu),
                    "INV-HSM-004: HART_STOP transitions to .stopped and yields",
                );
            },
            .status => {
                if (a0 >= 2) {
                    ziguard.assert(
                        hst.reply_err == iface.ERR_INVALID_PARAM,
                        "INV-HSM-005: status on unknown hart -> INVALID_PARAM",
                    );
                } else {
                    const exp: usize = switch (hst.vcs[a0].state) {
                        .ready, .running => H.STATUS_STARTED,
                        .blocked => H.STATUS_SUSPENDED,
                        .stopped => H.STATUS_STOPPED,
                    };
                    ziguard.assert(
                        hst.reply_err == iface.SUCCESS and hst.reply_val == exp,
                        "INV-HSM-005: HART_GET_STATUS exact mapping",
                    );
                }
            },
            .suspend_op => {
                if ((a0 & hsm.HSM_SUSPEND_NON_RETENTIVE_BIT) != 0) {
                    ziguard.assert(
                        hst.reply_err == iface.ERR_NOT_SUPPORTED and
                            hst.vcs[0].yield_count == pre_v0.yield_count and
                            hst.vcs[0].mepc_commits == pre_v0.mepc_commits +
                                @intFromBool(!is_emu),
                        "INV-HSM-006: non-retentive suspend returns NOT_SUPP",
                    );
                } else if (a0 != 0) {
                    ziguard.assert(
                        hst.reply_err == iface.ERR_INVALID_PARAM and
                            hst.vcs[0].yield_count == pre_v0.yield_count and
                            hst.vcs[0].mepc_commits == pre_v0.mepc_commits +
                                @intFromBool(!is_emu),
                        "INV-HSM-006: unknown suspend_type -> INVALID_PARAM",
                    );
                } else if (wake_pre) {
                    ziguard.assert(
                        hst.reply_err == iface.SUCCESS and
                            hst.vcs[0].yield_count == pre_v0.yield_count and
                            hst.vcs[0].mepc_commits == pre_v0.mepc_commits +
                                @intFromBool(!is_emu),
                        "INV-HSM-006: pending wakeup returns without blocking",
                    );
                } else if (pre_v0.state == .stopped or !pre_valid) {
                    ziguard.assert(
                        hst.reply_err == iface.SUCCESS and
                            hst.vcs[0].state == pre_v0.state and
                            hst.vcs[0].in_blocked_q == pre_v0.in_blocked_q and
                            hst.vcs[0].yield_count == pre_v0.yield_count,
                        "INV-HSM-006: stopped/dying hart aborts suspend safely",
                    );
                } else if (wake_post) {
                    saw_suspend_wakeup_race = true;
                    const exp_q = pre_v0.queued_count + 1;
                    ziguard.assert(
                        hst.reply_err == iface.SUCCESS and
                            hst.vcs[0].state == .ready and
                            !hst.vcs[0].in_blocked_q and
                            hst.vcs[0].queued_count == exp_q and
                            hst.vcs[0].yield_count == pre_v0.yield_count + 1,
                        "INV-HSM-006: concurrent wakeup never lost in suspend",
                    );
                } else {
                    saw_suspend_block = true;
                    ziguard.assert(
                        hst.reply_err == iface.SUCCESS and
                            hst.vcs[0].state == .blocked and
                            hst.vcs[0].in_blocked_q and
                            hst.vcs[0].wfi_blocked and
                            hst.vcs[0].yield_count == pre_v0.yield_count + 1,
                        "INV-HSM-006: retentive suspend blocks and yields",
                    );
                }
            },
            .unknown => {
                ziguard.assert(
                    hst.reply_err == iface.ERR_NOT_SUPPORTED and
                        hst.vcs[0].state == pre_v0.state and
                        hst.vcs[1].state == pre_v1.state,
                    "INV-HSM-001: unknown HSM FID fails closed",
                );
            },
        }
    }

    ziguard.cover(saw_start_ok);
    ziguard.cover(saw_start_busy);
    ziguard.cover(saw_start_rollback);
    ziguard.cover(saw_suspend_wakeup_race);
    ziguard.cover(saw_suspend_block);
}
