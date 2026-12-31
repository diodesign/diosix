// Formal verification proofs for Guest DRAM fault math and execution
// reset/stop state machines (`hypervisor/core/guest/manifest/exec.zig`,
// INV-GST-013..014).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const guest = hv.guest;
const vcore = hv.vcore;
const exec = hv.guest_manifest_exec;
const sv39x4 = hv.sv39x4;
const physmem = hv.physmem;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockResetState = struct {
    state: guest.GuestState,
    num_vcores: u8,
    devices_reset: bool = false,
    vcores_reset: bool = false,
    entry: usize = 0,
    dtb: usize = 0,
    vc_entry: [3]usize = @splat(0),
    vc_dtb: [3]usize = @splat(0),
    vc_state: [3]vcore.VirtualCoreState = @splat(.stopped),
    vc_reset_count: u8 = 0,
    queued_idx: ?u8 = null,
    queue_calls: u8 = 0,
};

const MockVcoreResetOps = struct {
    pub const Ctx = *MockResetState;
    pub const VcorePtr = u8;
    pub fn firstVcore(s: Ctx) ?u8 {
        return if (s.num_vcores > 0) 0 else null;
    }
    pub fn nextVcore(s: Ctx, idx: u8) ?u8 {
        return if (idx + 1 < s.num_vcores) idx + 1 else null;
    }
    pub fn resetVcore(s: Ctx, idx: u8, entry: usize, dtb: usize) void {
        s.vc_reset_count += 1;
        s.vc_entry[idx] = entry;
        s.vc_dtb[idx] = dtb;
    }
    pub fn setVcoreState(
        s: Ctx,
        idx: u8,
        st: vcore.VirtualCoreState,
    ) void {
        s.vc_state[idx] = st;
    }
    pub fn queueVcore(s: Ctx, idx: u8) void {
        s.queued_idx = idx;
        s.queue_calls += 1;
    }
};

const MockResetOps = struct {
    pub const Ctx = *MockResetState;
    pub fn loadState(s: *MockResetState) guest.GuestState {
        return s.state;
    }
    pub fn resetGuestDevices(
        s: *MockResetState,
        entry: usize,
        dtb: usize,
    ) void {
        ziguard.assert(
            !s.devices_reset and !s.vcores_reset,
            "INV-GST-014: resetGuestDevices runs strictly before resetVcores",
        );
        s.devices_reset = true;
        s.entry = entry;
        s.dtb = dtb;
    }
    pub fn resetVcores(
        s: *MockResetState,
        entry: usize,
        dtb: usize,
        queue_primary: bool,
    ) void {
        ziguard.assert(
            s.devices_reset and !s.vcores_reset,
            "INV-GST-014: resetVcores runs strictly after resetGuestDevices",
        );
        s.vcores_reset = true;
        exec.resetVcoreListWith(
            MockVcoreResetOps,
            s,
            entry,
            dtb,
            queue_primary,
        );
    }
};

pub export fn proof_manifest_exec_reset_stop_and_dram_fault() void {
    // 1. DRAM fault range, quota reconciliation, and GPA cursor progress.
    const page_gpa = ziguard.any(usize);
    const base_gpa = ziguard.any(usize);
    const range_size = ziguard.any(usize);
    const in_dram = exec.isGpaInDramRange(page_gpa, base_gpa, range_size);
    if (range_size == 0 or page_gpa < base_gpa) {
        ziguard.assert(
            !in_dram,
            "INV-GST-013: empty range or GPA < base_gpa fails closed",
        );
    } else {
        ziguard.assert(
            in_dram == ((page_gpa - base_gpa) < range_size),
            "INV-GST-013: DRAM GPA range check is exact without overflow",
        );
    }

    const reserved = ziguard.any(usize);
    const mapped = ziguard.any(usize);
    switch (exec.reconcileFaultQuota(reserved, mapped)) {
        .none => ziguard.assert(
            reserved == mapped,
            "INV-GST-013: .none iff reserved == mapped",
        ),
        .release => |n| ziguard.assert(
            mapped < reserved and reserved - n == mapped,
            "INV-GST-013: .release restores exact excess reservation",
        ),
        .consume => |n| ziguard.assert(
            mapped > reserved and reserved + n == mapped,
            "INV-GST-013: .consume charges exact extra mapped pages",
        ),
    }

    const next_gpa = exec.nextDramFaultGpa(page_gpa, mapped);
    if (next_gpa) |ng| {
        ziguard.assert(
            ng > page_gpa,
            "INV-GST-013: nextDramFaultGpa makes strict forward progress",
        );
        if (mapped > 1) {
            ziguard.assert(
                (ng & (sv39x4.MEGAPAGE_SIZE - 1)) == 0,
                "INV-GST-013: megapage step lands on 2 MiB boundary",
            );
        } else {
            ziguard.assert(
                ng == page_gpa + physmem.PageSize,
                "INV-GST-013: 4 KiB step advances by PageSize",
            );
        }
    }

    // 2. vCore started and stop-wait predicates.
    const running_cpu: ?usize = if (ziguard.any(bool))
        ziguard.any(usize)
    else
        null;
    const my_cpu = ziguard.any(usize);
    const is_queued = ziguard.any(bool);
    const active_stop = exec.isVcoreActiveForStop(
        running_cpu,
        my_cpu,
        is_queued,
    );
    ziguard.assert(
        active_stop ==
            (is_queued or (running_cpu != null and running_cpu.? != my_cpu)),
        "INV-GST-014: stop waits iff vCore is queued or running remotely",
    );

    const lq = ziguard.any(u64);
    const ld = ziguard.any(u64);
    ziguard.assert(
        !exec.isVcoreStartedSnapshot(.stopped, 0, 0) and
            exec.isVcoreStartedSnapshot(.ready, 0, 0) and
            (lq == 0 or exec.isVcoreStartedSnapshot(.stopped, lq, 0)) and
            (ld == 0 or exec.isVcoreStartedSnapshot(.stopped, 0, ld)),
        "INV-GST-014: isVcoreStartedSnapshot detects non-stopped or run ticks",
    );

    // 3. Locked reset state machine calling production resetVcoreListWith.
    const st_val = ziguard.any(guest.GuestState);
    const n_vc = ziguard.anyRange(u8, 0, 3);
    const queue_p = ziguard.any(bool);
    const entry = ziguard.any(usize);
    const dtb = ziguard.any(usize);
    var rstate = MockResetState{
        .state = st_val,
        .num_vcores = n_vc,
        .vc_state = @splat(ziguard.any(vcore.VirtualCoreState)),
    };
    const ok = exec.executeResetForRunLocked(
        MockResetOps,
        &rstate,
        entry,
        dtb,
        queue_p,
    );
    if (st_val == .dying) {
        ziguard.assert(
            !ok and !rstate.devices_reset and !rstate.vcores_reset and
                rstate.vc_reset_count == 0 and rstate.queue_calls == 0,
            "INV-GST-014: executeResetForRunLocked refuses dying resurrection",
        );
    } else {
        ziguard.assert(
            ok and rstate.devices_reset and rstate.vcores_reset and
                rstate.entry == entry and rstate.dtb == dtb and
                rstate.vc_reset_count == n_vc,
            "INV-GST-014: non-dying reset initializes devices then all vCores",
        );
        const want_q = queue_p and n_vc > 0;
        ziguard.assert(
            (rstate.queue_calls == 1 and rstate.queued_idx == 0) == want_q and
                (rstate.queue_calls == 0) == !want_q,
            "INV-GST-014: primary vCore 0 queued iff queue_primary & n_vc > 0",
        );
        for (0..3) |i| {
            if (i < n_vc) {
                const exp_st: vcore.VirtualCoreState =
                    if (i == 0) .ready else .stopped;
                ziguard.assert(
                    rstate.vc_entry[i] == entry and rstate.vc_dtb[i] == dtb and
                        rstate.vc_state[i] == exp_st,
                    "INV-GST-014: primary .ready & secondaries .stopped",
                );
            }
        }
    }

    ziguard.cover(in_dram);
    ziguard.cover(!in_dram);
    ziguard.cover(mapped > 1 and next_gpa != null);
    ziguard.cover(mapped <= 1 and next_gpa == null);
    ziguard.cover(st_val == .dying);
    ziguard.cover(st_val == .valid and queue_p and n_vc == 2);
    ziguard.cover(st_val == .restarting and !queue_p and n_vc == 0);
}
