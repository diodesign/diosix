// Formal verification proofs for immutable SHA-384 golden Steward image
// capture, write-once seal immutability, digest fail-closed enforcement,
// rollback on reload failure, lock ordering, and carveout/offset bounds
// (`hypervisor/core/guest/golden.zig` & `golden/policy.zig`, INV-GLD-001..006).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const guest = hv.guest;
const golden = hv.guest_golden;
const policy = hv.guest_golden_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockGoldenState = struct {
    state: guest.GuestState,
    valid: bool,
    sealed: bool,
    charter_sealed: bool,
    fail_capture: bool,
    fail_reload: bool,
    block_count: usize = 2,
    stored_digest: [policy.SHA384_LEN]u8,
    expected_digest: [policy.SHA384_LEN]u8,
    busy: std.atomic.Value(bool) = .init(false),
    lc_locked: bool = false,
    entry: usize,
    dtb: usize,
    init_entry: usize = 0x8000_0000,
    init_dtb: usize = 0x8010_0000,
    captured_count: u8 = 0,
    wipe_count: u8 = 0,
    installed_pages: usize = 0,
    quota_pages: usize = 0,
    tlbs_invalidated: bool = false,
    next_digest_seed: u8 = 0,
};

const MockCaptureOps = struct {
    pub const Ctx = *MockGoldenState;
    pub const Err = error{ GuestDying, OutOfMemory };
    pub fn acquireBusy(s: Ctx) void {
        ziguard.assert(
            !s.lc_locked,
            "INV-GLD-006: golden_busy acquired strictly before lifecycle_lock",
        );
        const ok = golden.tryAcquireGoldenBusyFlag(&s.busy);
        ziguard.assert(ok, "INV-GLD-006: capture acquires uncontended busy");
    }
    pub fn releaseBusy(s: Ctx) void {
        ziguard.assert(
            !s.lc_locked,
            "INV-GLD-006: lifecycle_lock released before releasing busy",
        );
        golden.releaseGoldenBusyFlag(&s.busy);
    }
    pub fn lockLifecycle(s: Ctx) usize {
        ziguard.assert(
            s.busy.load(.acquire) and !s.lc_locked,
            "INV-GLD-006: golden_busy -> lifecycle_lock order enforced",
        );
        s.lc_locked = true;
        return 1;
    }
    pub fn unlockLifecycle(s: Ctx, tok: usize) void {
        ziguard.assert(
            s.busy.load(.acquire) and s.lc_locked and tok == 1,
            "INV-GLD-006: balanced lifecycle unlock while holding busy",
        );
        s.lc_locked = false;
    }
    pub fn loadState(s: Ctx) guest.GuestState {
        ziguard.assert(s.lc_locked, "INV-GLD-006: loadState under lc_lock");
        return s.state;
    }
    pub fn isGoldenValid(s: Ctx) bool {
        return s.valid;
    }
    pub fn isGoldenSealed(s: Ctx) bool {
        return s.sealed;
    }
    pub fn markSealed(s: Ctx) void {
        ziguard.assert(
            s.busy.load(.acquire) and s.lc_locked,
            "INV-GLD-006: markSealed under busy -> lc_lock",
        );
        s.sealed = true;
    }
    pub fn captureAndInstall(
        s: Ctx,
        entry: usize,
        dtb: usize,
        lock_sealed: bool,
    ) Err!void {
        ziguard.assert(
            s.busy.load(.acquire) and s.lc_locked,
            "INV-GLD-006: captureAndInstall under busy -> lc_lock",
        );
        if (s.fail_capture) return error.OutOfMemory;
        s.entry = entry;
        s.dtb = dtb;
        s.block_count = 2;
        s.stored_digest = @splat(s.next_digest_seed);
        s.expected_digest = @splat(s.next_digest_seed);
        s.valid = true;
        s.sealed = lock_sealed;
        s.captured_count += 1;
    }
};

const MockReloadOps = struct {
    pub const Ctx = *MockGoldenState;
    pub fn loadState(s: Ctx) guest.GuestState {
        return s.state;
    }
    pub fn isGoldenValid(s: Ctx) bool {
        return s.valid;
    }
    pub fn verifyDigest(s: Ctx) bool {
        if (!policy.isValidBlockCount(s.block_count)) return false;
        return policy.digestMatches(s.stored_digest, s.expected_digest);
    }
    pub fn isCharterSealed(s: Ctx) bool {
        return s.charter_sealed;
    }
    pub fn wipeRam(s: Ctx) void {
        s.wipe_count += 1;
        s.installed_pages = 0;
        s.quota_pages = 0;
    }
    pub fn loadInitialBootState(s: Ctx) policy.RestoredBootState {
        return .{ .entry = s.init_entry, .dtb = s.init_dtb };
    }
    pub fn loadGoldenBootState(s: Ctx) policy.RestoredBootState {
        return .{ .entry = s.entry, .dtb = s.dtb };
    }
    pub fn invalidateTlbs(s: Ctx) void {
        ziguard.assert(
            s.installed_pages == s.block_count,
            "INV-GLD-003: TLB shootdown runs only after full page reload",
        );
        s.tlbs_invalidated = true;
    }
    pub fn reloadGoldenPages(s: Ctx) policy.GoldenError!void {
        if (!policy.isValidBlockCount(s.block_count)) {
            return error.GoldenIntegrityFailed;
        }
        s.installed_pages = 1;
        s.quota_pages = 1;
        if (s.fail_reload) return error.OutOfMemory;
        s.installed_pages = s.block_count;
        s.quota_pages = s.block_count;
    }
};

pub export fn proof_golden_capture_and_reload_state_machine() void {
    // 1. Atomic golden_busy flag mutual exclusion.
    var busy = std.atomic.Value(bool).init(false);
    ziguard.assert(
        golden.tryAcquireGoldenBusyFlag(&busy) and
            !golden.tryAcquireGoldenBusyFlag(&busy),
        "INV-GLD-006: golden_busy CAS enforces mutual exclusion",
    );
    golden.releaseGoldenBusyFlag(&busy);
    ziguard.assert(
        golden.tryAcquireGoldenBusyFlag(&busy),
        "INV-GLD-006: releaseGoldenBusyFlag allows subsequent acquire",
    );

    // 2. Exhaustive single-step captureStewardWith outcomes (all branches).
    const orig_entry = ziguard.any(usize);
    const orig_dtb = ziguard.any(usize);
    const new_entry = ziguard.any(usize);
    const new_dtb = ziguard.any(usize);
    const lock_sealed = ziguard.any(bool);
    const base_dig: [policy.SHA384_LEN]u8 = @splat(ziguard.any(u8));

    var st = MockGoldenState{
        .state = ziguard.any(guest.GuestState),
        .valid = ziguard.any(bool),
        .sealed = ziguard.any(bool),
        .charter_sealed = ziguard.any(bool),
        .fail_capture = ziguard.any(bool),
        .fail_reload = false,
        .stored_digest = base_dig,
        .expected_digest = base_dig,
        .entry = orig_entry,
        .dtb = orig_dtb,
        .next_digest_seed = ziguard.any(u8),
    };
    const was_sealed = st.sealed;
    const was_valid = st.valid;

    const cap_res = golden.captureStewardWith(
        MockCaptureOps,
        &st,
        new_entry,
        new_dtb,
        lock_sealed,
    );
    ziguard.assert(
        !st.busy.load(.acquire) and !st.lc_locked,
        "INV-GLD-006: captureStewardWith always releases busy & lc locks",
    );
    if (st.state == .dying) {
        ziguard.assert(
            (if (cap_res) |_| false else |e| e == error.GuestDying) and
                st.sealed == was_sealed and st.valid == was_valid and
                st.entry == orig_entry and st.dtb == orig_dtb and
                st.captured_count == 0,
            "INV-GLD-001: dying capture leaves sealed/valid/entry untouched",
        );
    } else if (was_sealed) {
        ziguard.assert(
            (if (cap_res) |_| true else |_| false) and
                st.captured_count == 0 and st.entry == orig_entry and
                st.dtb == orig_dtb and st.sealed,
            "INV-GLD-001: sealed golden image is immutable against recapture",
        );
    } else if (was_valid and lock_sealed) {
        ziguard.assert(
            (if (cap_res) |_| true else |_| false) and
                st.sealed and st.captured_count == 0 and
                st.entry == orig_entry and st.dtb == orig_dtb,
            "INV-GLD-001: locking existing valid image seals without recapture",
        );
    } else if (st.fail_capture) {
        ziguard.assert(
            (if (cap_res) |_| false else |e| e == error.OutOfMemory) and
                !st.sealed and st.valid == was_valid and
                st.entry == orig_entry and st.dtb == orig_dtb and
                st.captured_count == 0,
            "INV-GLD-001: failed capture leaves sealed=false & entry untouched",
        );
    } else {
        ziguard.assert(
            (if (cap_res) |_| true else |_| false) and
                st.valid and st.sealed == lock_sealed and
                st.entry == new_entry and st.dtb == new_dtb and
                st.captured_count == 1,
            "INV-GLD-001: fresh capture installs entry/dtb & records seal flag",
        );
    }

    // 3. CBMC-chosen multi-step sequence of capture / tamper / reload / die.
    const Op = enum(u8) { capture, tamper_digest, reload, die };
    const init_dig: [policy.SHA384_LEN]u8 = @splat(ziguard.any(u8));
    var seq = MockGoldenState{
        .state = .valid,
        .valid = false,
        .sealed = false,
        .charter_sealed = ziguard.any(bool),
        .fail_capture = false,
        .fail_reload = false,
        .stored_digest = init_dig,
        .expected_digest = init_dig,
        .entry = 0,
        .dtb = 0,
    };
    var ever_sealed = false;
    var sealed_entry: usize = 0;
    var sealed_dtb: usize = 0;
    var tampered = false;

    for (0..4) |_| {
        const op = ziguard.any(Op);
        switch (op) {
            .capture => {
                seq.fail_capture = ziguard.any(bool);
                const e = ziguard.any(usize);
                const d = ziguard.any(usize);
                const do_seal = ziguard.any(bool);
                seq.next_digest_seed = ziguard.any(u8);
                const r = golden.captureStewardWith(
                    MockCaptureOps,
                    &seq,
                    e,
                    d,
                    do_seal,
                );
                ziguard.assert(
                    !seq.busy.load(.acquire) and !seq.lc_locked,
                    "INV-GLD-006: multi-step capture releases locks",
                );
                if (seq.state == .dying) {
                    ziguard.assert(
                        if (r) |_| false else |err| err == error.GuestDying,
                        "INV-GLD-001: dying guest rejects capture in sequence",
                    );
                } else {
                    if (!ever_sealed and seq.sealed) {
                        ever_sealed = true;
                        sealed_entry = seq.entry;
                        sealed_dtb = seq.dtb;
                    }
                    tampered = !policy.digestMatches(
                        seq.stored_digest,
                        seq.expected_digest,
                    );
                }
            },
            .tamper_digest => {
                const idx = ziguard.anyRange(usize, 0, policy.SHA384_LEN - 1);
                const mask = ziguard.anyRange(u8, 1, 255);
                seq.stored_digest[idx] ^= mask;
                tampered = !policy.digestMatches(
                    seq.stored_digest,
                    seq.expected_digest,
                );
            },
            .reload => {
                seq.fail_reload = ziguard.any(bool);
                seq.tlbs_invalidated = false;
                const wipes_before = seq.wipe_count;
                const r = policy.wipeAndReloadWith(MockReloadOps, &seq);
                if (seq.state == .dying) {
                    const is_dying = if (r) |_|
                        false
                    else |err|
                        err == error.GuestDying;
                    ziguard.assert(
                        is_dying and seq.wipe_count == wipes_before,
                        "INV-GLD-002: dying reload aborts before wiping",
                    );
                } else if (seq.valid and tampered) {
                    ziguard.assert(
                        (if (r) |_| false else |err| err ==
                            error.GoldenIntegrityFailed) and
                            seq.wipe_count == wipes_before + 1 and
                            seq.installed_pages == 0 and
                            seq.quota_pages == 0 and !seq.tlbs_invalidated,
                        "INV-GLD-002: tampered digest always rejected & wiped",
                    );
                } else if (!seq.valid and seq.charter_sealed) {
                    ziguard.assert(
                        (if (r) |_| false else |err| err ==
                            error.MissingGoldenImage) and
                            seq.wipe_count == wipes_before + 1 and
                            seq.installed_pages == 0,
                        "INV-GLD-002: sealed charter rejects missing golden",
                    );
                } else if (!seq.valid) {
                    const b = r catch unreachable;
                    ziguard.assert(
                        b.entry == seq.init_entry and b.dtb == seq.init_dtb and
                            seq.wipe_count == wipes_before + 1,
                        "INV-GLD-002: unsealed fallback returns initial boot",
                    );
                } else if (seq.fail_reload) {
                    ziguard.assert(
                        (if (r) |_| false else |err| err ==
                            error.OutOfMemory) and
                            seq.wipe_count == wipes_before + 2 and
                            seq.installed_pages == 0 and
                            seq.quota_pages == 0 and !seq.tlbs_invalidated,
                        "INV-GLD-003: reload OOM errdefer re-wipes cleanly",
                    );
                } else {
                    const b = r catch unreachable;
                    ziguard.assert(
                        seq.wipe_count == wipes_before + 1 and
                            seq.installed_pages == seq.block_count and
                            seq.quota_pages == seq.block_count and
                            seq.tlbs_invalidated and
                            b.entry == seq.entry and b.dtb == seq.dtb,
                        "INV-GLD-003: verified reload installs & shoots TLBs",
                    );
                }
            },
            .die => {
                seq.state = .dying;
            },
        }
        if (ever_sealed) {
            ziguard.assert(
                seq.sealed and seq.entry == sealed_entry and
                    seq.dtb == sealed_dtb,
                "INV-GLD-001: sealed golden image remains immutable forever",
            );
        }
    }

    ziguard.cover(st.state == .dying);
    ziguard.cover(st.state != .dying and !was_sealed and st.fail_capture);
    ziguard.cover(st.state != .dying and !was_sealed and !st.fail_capture);
    ziguard.cover(ever_sealed and tampered);
    ziguard.cover(ever_sealed and seq.state == .dying);
    ziguard.cover(seq.valid and seq.fail_reload and !tampered);
}
