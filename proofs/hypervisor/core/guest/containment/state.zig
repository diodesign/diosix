// Formal verification proofs for M-mode containment state transitions,
// monotonic epoch/heartbeat counters, raw mode decoding, and enforcement
// (`hypervisor/core/guest/containment.zig`, INV-CNT-004..005).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const hv = @import("hv");
const containment = hv.containment;
const policy = hv.containment_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_containment_counters_and_raw_modes() void {
    // 1. Saturating monotonic u64 increment never overflows or wraps to 0.
    const init_val = ziguard.any(u64);
    var ctr: u64 = init_val;
    const after1 = containment.saturatingIncrementU64(&ctr);
    ziguard.assert(
        ctr == after1 and after1 >= init_val,
        "INV-CNT-004: saturatingIncrementU64 is monotonically non-decreasing",
    );
    if (init_val < std.math.maxInt(u64)) {
        ziguard.assert(
            after1 == init_val + 1,
            "INV-CNT-004: counter increments strictly below maxInt(u64)",
        );
    } else {
        ziguard.assert(
            after1 == std.math.maxInt(u64),
            "INV-CNT-004: counter saturates at maxInt(u64) without wrap",
        );
    }

    // 2. Global containment epoch and root heartbeat reset & saturation.
    containment.resetContainmentStateForTest();
    ziguard.assert(
        containment.getContainmentEpoch() == 0 and
            containment.getRootHeartbeatTicks() == 0,
        "INV-CNT-004: reset zeroes containment epoch and heartbeat ticks",
    );
    const seed_ep = ziguard.any(u64);
    const seed_hb = ziguard.any(u64);
    containment.seedContainmentStateForTest(seed_ep, seed_hb);
    containment.recordRootHeartbeat();
    const e1 = containment.bumpContainmentEpoch();
    ziguard.assert(
        containment.getRootHeartbeatTicks() == (seed_hb +| 1) and
            e1 == (seed_ep +| 1) and
            containment.getContainmentEpoch() == (seed_ep +| 1),
        "INV-CNT-004: heartbeat & epoch saturate cleanly from any u64 seed",
    );

    // 3. Raw containment mode decoding fails closed to .jail for > 2.
    const raw = ziguard.any(u8);
    var raw_slot: u8 = raw;
    const dec = containment.decodeRawMode(raw);
    const loaded = containment.loadModeFromRaw(&raw_slot);
    ziguard.assert(
        dec == loaded,
        "INV-CNT-004: loadModeFromRaw matches decodeRawMode",
    );
    switch (raw) {
        0 => ziguard.assert(
            dec == .normal,
            "INV-CNT-004: raw byte 0 decodes to .normal",
        ),
        1 => ziguard.assert(
            dec == .restricted,
            "INV-CNT-004: raw byte 1 decodes to .restricted",
        ),
        2 => ziguard.assert(
            dec == .jail,
            "INV-CNT-004: raw byte 2 decodes to .jail",
        ),
        else => ziguard.assert(
            dec == .jail,
            "INV-CNT-004: unknown raw containment byte fails closed to .jail",
        ),
    }

    ziguard.cover(init_val == 0);
    ziguard.cover(init_val == std.math.maxInt(u64) - 1);
    ziguard.cover(init_val == std.math.maxInt(u64));
    ziguard.cover(seed_ep == std.math.maxInt(u64));
    ziguard.cover(seed_hb == std.math.maxInt(u64));
    ziguard.cover(raw == 0);
    ziguard.cover(raw == 1);
    ziguard.cover(raw == 2);
    ziguard.cover(raw > 2);
}

pub export fn proof_containment_set_escalate_and_enforce() void {
    // 1. CBMC-chosen multi-step sequence of setModeRaw, escalateModeRaw,
    //    evaluateEnforceDiosixCall, recordRootHeartbeat, & bumpContainmentEpoch
    //    from symbolic initial epochs/heartbeats (incl. maxInt(u64)).
    const init_ep = ziguard.any(u64);
    const init_hb = ziguard.any(u64);
    containment.seedContainmentStateForTest(init_ep, init_hb);
    var shadow_ep: u64 = init_ep;
    var shadow_hb: u64 = init_hb;

    var slot: u8 = ziguard.any(u8);
    var did_set_change = false;
    var did_set_noop = false;
    var did_escalate = false;
    var did_corrupt_noop = false;

    const Op = enum(u8) {
        set_mode,
        escalate_mode,
        enforce_call,
        heartbeat,
        bump_epoch,
    };

    for (0..4) |_| {
        const op = ziguard.any(Op);
        switch (op) {
            .set_mode => {
                const prev_raw = slot;
                const target = ziguard.any(sbi.ContainmentMode);
                const changed = containment.setModeRaw(&slot, target);
                ziguard.assert(
                    slot == @backingInt(target),
                    "INV-CNT-005: setModeRaw stores exact target mode byte",
                );
                if (prev_raw != @backingInt(target)) {
                    did_set_change = true;
                    shadow_ep +|= 1;
                    ziguard.assert(
                        changed,
                        "INV-CNT-005: setModeRaw returns true on byte change",
                    );
                } else {
                    did_set_noop = true;
                    ziguard.assert(
                        !changed,
                        "INV-CNT-005: idempotent setModeRaw returns false",
                    );
                }
            },
            .escalate_mode => {
                const prev_raw = slot;
                const prev_eff = containment.loadModeFromRaw(&slot);
                const min_mode = ziguard.any(sbi.ContainmentMode);
                const escalated = containment.escalateModeRaw(&slot, min_mode);
                const after_eff = containment.loadModeFromRaw(&slot);
                ziguard.assert(
                    @backingInt(after_eff) >= @backingInt(prev_eff) and
                        @backingInt(after_eff) >= @backingInt(min_mode),
                    "INV-CNT-005: escalateModeRaw is monotonic & >= min_mode",
                );
                if (prev_raw < @backingInt(min_mode)) {
                    did_escalate = true;
                    shadow_ep +|= 1;
                    ziguard.assert(
                        escalated and slot == @backingInt(min_mode),
                        "INV-CNT-005: escalation stores min_mode & bumps epoch",
                    );
                } else {
                    if (prev_raw > 2) did_corrupt_noop = true;
                    ziguard.assert(
                        !escalated and slot == prev_raw,
                        "INV-CNT-005: stricter/corrupt mode is never weakened",
                    );
                }
            },
            .enforce_call => {
                const eff = containment.loadModeFromRaw(&slot);
                const fid = ziguard.any(usize);
                const a1 = ziguard.any(usize);
                const enf = containment.evaluateEnforceDiosixCall(eff, fid, a1);
                const pol = policy.evaluateDiosixSbi(fid, a1, eff);
                // Exact equivalence for ALL allowed AND ALL denied calls
                // (known trapping, known silent, reserved GUI, and unknown).
                ziguard.assert(
                    enf.allowed == pol.allowed and
                        enf.not_supported == pol.not_supported and
                        enf.record_trap == (!pol.allowed and pol.record_trap),
                    "INV-CNT-005: enforce matches policy & trap on ALL calls",
                );
                if (enf.allowed) {
                    ziguard.assert(
                        !enf.record_trap and !enf.not_supported,
                        "INV-CNT-005: allowed call never traps or unsupported",
                    );
                }
            },
            .heartbeat => {
                containment.recordRootHeartbeat();
                shadow_hb +|= 1;
            },
            .bump_epoch => {
                const got = containment.bumpContainmentEpoch();
                shadow_ep +|= 1;
                ziguard.assert(
                    got == shadow_ep,
                    "INV-CNT-005: bumpContainmentEpoch matches saturated count",
                );
            },
        }
        ziguard.assert(
            containment.getContainmentEpoch() == shadow_ep and
                containment.getRootHeartbeatTicks() == shadow_hb,
            "INV-CNT-005: global epoch & heartbeat stay exact across sequence",
        );
    }

    // 2. Explicit known denied FID trap assertions in .restricted and .jail
    //    so dropping record_trap on known FIDs immediately fails CBMC.
    const D = sbi.DIOSIX;
    const known_restricted = [_]usize{
        D.RUN,
        D.MAP_CHILD_MMIO,
        D.DELEGATE_CHILD_IRQ,
    };
    inline for (known_restricted) |kfid| {
        const d_r = containment.evaluateEnforceDiosixCall(.restricted, kfid, 0);
        const d_j = containment.evaluateEnforceDiosixCall(.jail, kfid, 0);
        ziguard.assert(
            !d_r.allowed and d_r.record_trap and !d_r.not_supported and
                !d_j.allowed and d_j.record_trap and !d_j.not_supported,
            "INV-CNT-005: RUN/MAP_CHILD_MMIO/DELEGATE_IRQ trap when denied",
        );
    }
    const set_man_r = containment.evaluateEnforceDiosixCall(
        .restricted,
        D.SET_MANIFEST,
        0,
    );
    const set_man_j = containment.evaluateEnforceDiosixCall(
        .jail,
        D.SET_MANIFEST,
        0,
    );
    ziguard.assert(
        set_man_r.allowed and !set_man_r.record_trap and
            !set_man_j.allowed and set_man_j.record_trap and
            !set_man_j.not_supported,
        "INV-CNT-005: SET_MANIFEST allowed in restricted, traps in jail",
    );
    const net_recv_j = containment.evaluateEnforceDiosixCall(
        .jail,
        D.NET_RECV,
        0,
    );
    ziguard.assert(
        !net_recv_j.allowed and !net_recv_j.record_trap and
            !net_recv_j.not_supported,
        "INV-CNT-005: NET_RECV fails silently without trap in jail",
    );
    const unk = containment.evaluateEnforceDiosixCall(.normal, 0xffff_0000, 0);
    ziguard.assert(
        !unk.allowed and unk.not_supported and unk.record_trap,
        "INV-CNT-005: unknown FID fails closed with trap & not_supported",
    );

    ziguard.cover(did_set_change);
    ziguard.cover(did_set_noop);
    ziguard.cover(did_escalate);
    ziguard.cover(did_corrupt_noop);
    ziguard.cover(init_ep == std.math.maxInt(u64));
    ziguard.cover(init_hb == std.math.maxInt(u64));
}
