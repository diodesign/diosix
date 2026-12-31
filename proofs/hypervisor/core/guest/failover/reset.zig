// Formal verification proofs for Steward golden reset state machine,
// lock ordering, and adversarial mid-spin state changes
// (`hypervisor/core/guest/failover.zig`, INV-FLV-007..008).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const hv = @import("hv");
const guest = hv.guest;
const vcore = hv.vcore;
const failover = hv.guest_failover;
const golden_policy = hv.guest_golden_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockResetState = struct {
    state: guest.GuestState,
    active_spins_left: u8,
    die_on_spin: bool,
    reload_err: u8, // 0=ok, 1=integrity, 2=missing, 3=oom
    restored_entry: usize,
    restored_dtb: usize,
    golden_busy: bool = false,
    stop_calls: u8 = 0,
    reload_calls: u8 = 0,
    reset_count: usize = 0,
    queues_cleared: bool = false,
    ran_entry: usize = 0,
    ran_dtb: usize = 0,
    did_run: bool = false,
    phase: u8 = 0, // 0=init, 1=reloaded, 2=cleared, 3=ran
};

const MockResetOps = struct {
    pub const Ctx = *MockResetState;
    pub const Err = golden_policy.GoldenError;
    pub fn stopVcores(s: Ctx) void {
        ziguard.assert(
            !s.golden_busy and s.phase == 0,
            "INV-FLV-007: stopVcores executes strictly outside golden_busy",
        );
        s.stop_calls += 1;
    }
    pub fn acquireGoldenOp(s: Ctx) void {
        ziguard.assert(
            !s.golden_busy,
            "INV-FLV-007: acquireGoldenOp never double-acquires busy guard",
        );
        s.golden_busy = true;
    }
    pub fn releaseGoldenOp(s: Ctx) void {
        ziguard.assert(
            s.golden_busy,
            "INV-FLV-007: releaseGoldenOp matches prior acquire",
        );
        s.golden_busy = false;
    }
    pub fn hasAnyActiveVcore(s: Ctx) bool {
        ziguard.assert(
            s.golden_busy,
            "INV-FLV-007: hasAnyActiveVcore checks quiescence under busy",
        );
        if (s.active_spins_left > 0) {
            s.active_spins_left -= 1;
            if (s.die_on_spin and s.active_spins_left == 0) {
                // Adversarial concurrent transition to .dying during spin loop.
                s.state = .dying;
            }
            return true;
        }
        return false;
    }
    pub fn loadState(s: Ctx) guest.GuestState {
        ziguard.assert(
            s.golden_busy and s.active_spins_left == 0,
            "INV-FLV-007: loadState checked under golden_busy after quiesce",
        );
        return s.state;
    }
    pub fn wipeAndReloadLocked(s: Ctx) Err!golden_policy.RestoredBootState {
        ziguard.assert(
            s.golden_busy and s.phase == 0 and s.state != .dying,
            "INV-FLV-007: wipeAndReloadLocked runs first under golden_busy",
        );
        s.reload_calls += 1;
        return switch (s.reload_err) {
            0 => {
                s.phase = 1;
                return .{ .entry = s.restored_entry, .dtb = s.restored_dtb };
            },
            1 => error.GoldenIntegrityFailed,
            2 => error.MissingGoldenImage,
            else => error.OutOfMemory,
        };
    }
    pub fn recordResetAndClearQueues(s: Ctx) void {
        ziguard.assert(
            s.golden_busy and s.phase == 1,
            "INV-FLV-008: recordResetAndClearQueues under busy after reload",
        );
        s.reset_count +|= 1;
        s.queues_cleared = true;
        s.phase = 2;
    }
    pub fn resetForRun(s: Ctx, entry: usize, dtb: usize) void {
        ziguard.assert(
            s.golden_busy and s.phase == 2,
            "INV-FLV-008: resetForRun strictly after reload & queue clear",
        );
        s.ran_entry = entry;
        s.ran_dtb = dtb;
        s.did_run = true;
        s.phase = 3;
    }
};

pub export fn proof_failover_steward_reset_state_machine() void {
    // 1. End-to-end properties of vCore active, entry override, & standby gate.
    const vc_st = ziguard.any(vcore.VirtualCoreState);
    const is_nat = ziguard.any(bool);
    const has_cpu = ziguard.any(bool);
    const queued = ziguard.any(bool);
    const active = failover.isVcoreActiveForReset(
        vc_st,
        is_nat,
        has_cpu,
        queued,
    );
    if (vc_st != .stopped) {
        ziguard.assert(active, "INV-FLV-007: non-stopped vCore is active");
    }
    if (is_nat and (has_cpu or queued)) {
        ziguard.assert(active, "INV-FLV-007: native running/queued is active");
    }
    if (vc_st == .stopped and (!is_nat or (!has_cpu and !queued))) {
        ziguard.assert(!active, "INV-FLV-007: drained stopped vCore inactive");
    }

    const ov_entry = ziguard.any(usize);
    const rest_entry = ziguard.any(usize);
    const chosen = failover.resolveStewardResetEntry(ov_entry, rest_entry);
    ziguard.assert(
        (ov_entry != 0 and chosen == ov_entry) or
            (ov_entry == 0 and chosen == rest_entry),
        "INV-FLV-007: reset entry honors non-zero override else golden entry",
    );

    const is_stby = ziguard.any(bool);
    const gst = ziguard.any(guest.GuestState);
    const cmode = ziguard.any(sbi.ContainmentMode);
    const cand = failover.isStandbyCandidate(is_stby, gst, cmode);
    ziguard.assert(
        !cand or (is_stby and gst == .valid and cmode != .jail),
        "INV-FLV-007: standby candidate must be designated, valid, unjailed",
    );
    ziguard.assert(
        !(is_stby and gst == .valid and cmode != .jail) or cand,
        "INV-FLV-007: healthy designated standby is accepted",
    );

    // 2. Full resetStewardWith state-machine with adversarial spin-loop dying.
    const die_spin = ziguard.any(bool);
    var st = MockResetState{
        .state = gst,
        .active_spins_left = ziguard.anyRange(u8, 0, 2),
        .die_on_spin = die_spin,
        .reload_err = ziguard.anyRange(u8, 0, 3),
        .restored_entry = rest_entry,
        .restored_dtb = ziguard.any(usize),
    };
    const orig_spins = st.active_spins_left;
    const res = failover.resetStewardWith(MockResetOps, &st, ov_entry);

    ziguard.assert(
        !st.golden_busy,
        "INV-FLV-008: golden_busy is always released on every exit path",
    );
    ziguard.assert(
        st.stop_calls == orig_spins + 1,
        "INV-FLV-008: reset spins until zero active vCores under golden_busy",
    );
    if (st.state == .dying) {
        ziguard.assert(
            (if (res) |_| false else |e| e == error.GuestDying) and
                st.reload_calls == 0 and st.reset_count == 0 and
                !st.queues_cleared and !st.did_run,
            "INV-FLV-008: dying Steward (incl mid-spin) fails before reload",
        );
    } else if (st.reload_err != 0) {
        ziguard.assert(
            (if (res) |_| false else |_| true) and
                st.reload_calls == 1 and st.reset_count == 0 and
                !st.queues_cleared and !st.did_run,
            "INV-FLV-008: failed golden reload never clears queues or boots",
        );
    } else {
        ziguard.assert(
            (if (res) |_| true else |_| false) and
                st.reload_calls == 1 and st.reset_count == 1 and
                st.queues_cleared and st.did_run and st.phase == 3 and
                st.ran_entry == chosen and st.ran_dtb == st.restored_dtb,
            "INV-FLV-008: verified reload clears queues & boots exact entry",
        );
    }

    ziguard.cover(gst == .valid and die_spin and orig_spins > 0);
    ziguard.cover(gst == .dying);
    ziguard.cover(st.state == .valid and st.reload_err == 1);
    ziguard.cover(st.state == .valid and st.reload_err == 0 and
        orig_spins == 2);
    ziguard.cover(ov_entry != 0 and st.did_run);
    ziguard.cover(ov_entry == 0 and st.did_run);
}
