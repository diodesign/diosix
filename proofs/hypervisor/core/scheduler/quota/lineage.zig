// Formal verification proofs for multiplicative lineage pCPU shares,
// monotonic rolling-window budgets, ancestor runtime charging, and runqueue
// wait accounting (`hypervisor/core/scheduler/quota.zig`, INV-SCH-004..005).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const sbi_iface = @import("interface").sbi;
const guest = hv.guest;
const vcore = hv.vcore;
const quota = hv.scheduler_quota;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockGuest = struct {
    id: usize = 0,
    parent: ?*MockGuest = null,
    pcpu_quota_pct: u32 = 100,
    delegated_pcpu_pct: u32 = 0,
    window_id: u64 = 0,
    window_ticks_used: u64 = 0,
    subtree_window_ticks_used: u64 = 0,
    throttled_window_id: u64 = std.math.maxInt(u64),
    throttled_windows: u32 = 0,
    vcore_count: u64 = 1,
};

const MockVcoreSlot = struct {
    g: *MockGuest,
    last_dispatched_time: u64 = 0,
    active_ticks: u64 = 0,
    vruntime: u64 = 0,
    weight: u64 = vcore.WEIGHT_NORMAL,
};

var mock_guests: [3]MockGuest = undefined;
var dummy_anchor: u64 align(@alignOf(guest.Guest)) = 0;

const LineageEnv = struct {
    online_cores: usize = 1,
    now: u64 = 0,
    ref_acquires: [3]u16 = .{ 0, 0, 0 },
    ref_releases: [3]u16 = .{ 0, 0, 0 },
};

var lenv: LineageEnv = .{};

fn refsBalanced() bool {
    return lenv.ref_acquires[0] == lenv.ref_releases[0] and
        lenv.ref_acquires[1] == lenv.ref_releases[1] and
        lenv.ref_acquires[2] == lenv.ref_releases[2];
}

fn specSubtreeShareBp(idx: usize) u64 {
    var share: u32 = @intCast(quota.FULL_SHARE_BP);
    const p2: u32 = @min(mock_guests[2].pcpu_quota_pct, 100);
    const p1: u32 = @min(mock_guests[1].pcpu_quota_pct, 100);
    const p0: u32 = @min(mock_guests[0].pcpu_quota_pct, 100);
    if (idx == 2) {
        share = (share * p2) / 100;
        share = (share * p1) / 100;
        share = (share * p0) / 100;
    } else if (idx == 1) {
        share = (share * p1) / 100;
        share = (share * p0) / 100;
    } else {
        share = (share * p0) / 100;
    }
    if (share > quota.FULL_SHARE_BP) share = @intCast(quota.FULL_SHARE_BP);
    if (share < quota.MIN_SHARE_BP) share = @intCast(quota.MIN_SHARE_BP);
    return share;
}

fn specSelfShareBp(sub: u64, idx: usize) u64 {
    const cap: u32 = sbi_iface.maxChildPcpuPctFor(
        mock_guests[idx].pcpu_quota_pct,
    );
    const del: u32 = @min(mock_guests[idx].delegated_pcpu_pct, cap);
    const retained: u32 = 100 -| del;
    const raw: u32 = (@as(u32, @intCast(sub)) * retained) / 100;
    return if (raw < quota.MIN_SHARE_BP) quota.MIN_SHARE_BP else raw;
}

fn specShareBudget(cores: usize, share_bp: u64) u64 {
    // PCPU_WINDOW_TICKS (200_000) == 20 * FULL_SHARE_BP (10_000) exactly.
    const per_bp: u64 = (quota.PCPU_WINDOW_TICKS / quota.FULL_SHARE_BP) *
        @as(u64, @intCast(cores));
    const raw = per_bp * share_bp;
    return if (raw < 1) 1 else raw;
}

const MockLineageOps = struct {
    pub const GuestPtr = *MockGuest;
    pub const GuestConstPtr = *const MockGuest;
    pub const VCorePtr = *MockVcoreSlot;

    pub fn onlineCoreCount() usize {
        return lenv.online_cores;
    }
    pub fn loadPcpuQuotaPct(g: GuestConstPtr) u32 {
        return g.pcpu_quota_pct;
    }
    pub fn loadDelegatedPcpuPct(g: GuestConstPtr) u32 {
        return g.delegated_pcpu_pct;
    }
    pub fn hasParent(g: GuestConstPtr) bool {
        return g.parent != null;
    }
    pub fn acquireParentConst(g: GuestConstPtr) ?GuestPtr {
        if (g.parent) |p| {
            ziguard.assert(p.id < 3, "INV-SCH-004: parent id in range");
            lenv.ref_acquires[p.id] +|= 1;
            return p;
        }
        return null;
    }
    pub fn acquireParentMut(g: GuestPtr) ?GuestPtr {
        return acquireParentConst(g);
    }
    pub fn releaseGuestRef(g: GuestPtr) void {
        ziguard.assert(
            g.id < 3 and lenv.ref_releases[g.id] < lenv.ref_acquires[g.id],
            "INV-SCH-004: excess per-guest releaseGuestRef",
        );
        lenv.ref_releases[g.id] +|= 1;
    }
    pub fn windowIdPtr(g: GuestPtr) *u64 {
        return &g.window_id;
    }
    pub fn windowTicksUsedPtr(g: GuestPtr) *u64 {
        return &g.window_ticks_used;
    }
    pub fn subtreeTicksUsedPtr(g: GuestPtr) *u64 {
        return &g.subtree_window_ticks_used;
    }
    pub fn throttledWindowIdPtr(g: GuestPtr) *u64 {
        return &g.throttled_window_id;
    }
    pub fn throttledWindowsPtr(g: GuestPtr) *u32 {
        return &g.throttled_windows;
    }
    pub fn readTime() u64 {
        return lenv.now;
    }
    pub fn vcGuest(vc: VCorePtr) GuestPtr {
        return vc.g;
    }
    pub fn vcGuestConst(vc: VCorePtr) GuestConstPtr {
        return vc.g;
    }
    pub fn vcLastDispatchedPtr(vc: VCorePtr) *u64 {
        return &vc.last_dispatched_time;
    }
    pub fn vcActiveTicksPtr(vc: VCorePtr) *u64 {
        return &vc.active_ticks;
    }
    pub fn vcVruntimePtr(vc: VCorePtr) *u64 {
        return &vc.vruntime;
    }
    pub fn vcWeight(vc: VCorePtr) u64 {
        return vc.weight;
    }
    pub fn guestVcoreCount(g: GuestConstPtr) u64 {
        return g.vcore_count;
    }
};

fn initSymbolicHierarchy(comptime use_pct_table: bool) void {
    lenv = .{};
    lenv.online_cores = ziguard.anyRange(usize, 1, 8);
    inline for (0..3) |i| {
        mock_guests[i] = .{
            .id = i,
            .parent = if (i == 0) null else &mock_guests[i - 1],
            .pcpu_quota_pct = if (use_pct_table and i > 0)
                PCTS[ziguard.any(u3)]
            else
                ziguard.anyRange(u32, 0, 120),
            .delegated_pcpu_pct = if (i == 2)
                0
            else if (use_pct_table)
                DELS[ziguard.any(u2)]
            else
                ziguard.anyRange(u32, 0, 100),
            .window_id = ziguard.anyRange(u64, 0, 5),
            .window_ticks_used = ziguard.any(u32),
            .subtree_window_ticks_used = ziguard.any(u32),
            .vcore_count = ziguard.anyRange(u64, 0, 4),
        };
    }
}

fn assertFloorDiv100WithMin(got: u64, num: u64) void {
    if (num < quota.MIN_SHARE_BP * 100) {
        ziguard.assert(
            got == quota.MIN_SHARE_BP,
            "INV-SCH-004: sub-floor share clamps to MIN_SHARE_BP",
        );
    } else {
        ziguard.assert(
            got <= quota.FULL_SHARE_BP and
                got * 100 <= num and num < (got + 1) * 100,
            "INV-SCH-004: exact floor(num / 100) multiplicative share",
        );
    }
}

fn checkShareLevel(comptime lvl: usize) void {
    const p0: u64 = @min(mock_guests[0].pcpu_quota_pct, 100);
    const p1: u64 = @min(mock_guests[1].pcpu_quota_pct, 100);
    const p2: u64 = @min(mock_guests[2].pcpu_quota_pct, 100);
    const raw0 = 100 * p0;
    const raw1 = p1 * p0;
    const got_sub = quota.effectiveSubtreeShareBpWith(
        MockLineageOps,
        &mock_guests[lvl],
    );
    if (comptime (lvl == 0)) {
        ziguard.assert(
            got_sub == @max(quota.MIN_SHARE_BP, raw0),
            "INV-SCH-004: root subtree share == max(100, 100 * p0)",
        );
    } else if (comptime (lvl == 1)) {
        ziguard.assert(
            got_sub == @max(quota.MIN_SHARE_BP, raw1),
            "INV-SCH-004: child subtree share == max(100, p1 * p0)",
        );
    } else {
        assertFloorDiv100WithMin(got_sub, p2 * p1 * p0);
    }
    const got_self = quota.effectiveSelfShareBpWith(
        MockLineageOps,
        &mock_guests[lvl],
    );
    const cap: u64 = sbi_iface.maxChildPcpuPctFor(
        mock_guests[lvl].pcpu_quota_pct,
    );
    const del: u64 = @min(@as(u64, mock_guests[lvl].delegated_pcpu_pct), cap);
    assertFloorDiv100WithMin(got_self, got_sub * (100 -| del));
    ziguard.assert(refsBalanced(), "INV-SCH-004: per-guest refs balanced");
}

pub export fn proof_quota_lineage_exact_shares() void {
    hal.proof.initHavoc();
    initSymbolicHierarchy(true);

    // 1. Exact multiplicative share math across 3-level lineage + per-guest
    //    refcount balance (root pcpu_quota_pct exhaustive over [0, 120]).
    const lvl = ziguard.anyRange(u2, 0, 2);
    switch (lvl) {
        0 => checkShareLevel(0),
        1 => checkShareLevel(1),
        2 => checkShareLevel(2),
        else => unreachable,
    }

    // 2. Top-level guest unthrottled bypass vs throttled root check (lvl == 0).
    var hit_bypass = false;
    var hit_root_throttled = false;
    if (lvl == 0) {
        const cur_win: u64 = ziguard.anyRange(u64, 0, 5);
        const now_ticks: u64 = cur_win * quota.PCPU_WINDOW_TICKS;
        const total_win: u64 = quota.PCPU_WINDOW_TICKS *
            @as(u64, @intCast(lenv.online_cores));
        const old_w0 = mock_guests[0].window_id;
        const eff_u0: u64 = if (cur_win > old_w0)
            0
        else
            mock_guests[0].window_ticks_used;
        const eff_s0: u64 = if (cur_win > old_w0)
            0
        else
            mock_guests[0].subtree_window_ticks_used;
        const p0: u64 = @min(mock_guests[0].pcpu_quota_pct, 100);
        const sub0 = @max(quota.MIN_SHARE_BP, 100 * p0);
        const self0 = quota.effectiveSelfShareBpWith(
            MockLineageOps,
            &mock_guests[0],
        );
        const top_unthrottled = mock_guests[0].pcpu_quota_pct >= 100 and
            mock_guests[0].delegated_pcpu_pct == 0;
        const top_exp = top_unthrottled or
            ((eff_u0 < specShareBudget(lenv.online_cores, self0)) and
                (eff_s0 < specShareBudget(lenv.online_cores, sub0)));
        const top_allowed = quota.isWithinPcpuQuotaWith(
            MockLineageOps,
            &mock_guests[0],
            now_ticks,
        );
        ziguard.assert(
            top_allowed == top_exp and refsBalanced(),
            "INV-SCH-004: top-level guest unthrottled bypass & quota exact",
        );
        hit_bypass = top_unthrottled and eff_u0 >= total_win;
        hit_root_throttled = !top_unthrottled and !top_allowed;
    }

    ziguard.cover(hit_bypass);
    ziguard.cover(hit_root_throttled);
    ziguard.cover(lvl == 1);
    ziguard.cover(lvl == 2);
    hal.proof.assertQuiescent();
}

const PCTS = [_]u32{ 0, 10, 25, 50, 75, 90, 100, 120 };
const DELS = [_]u32{ 0, 20, 50, 90 };

pub export fn proof_quota_lineage_window_and_budget() void {
    hal.proof.initHavoc();
    lenv = .{};
    lenv.online_cores = ziguard.anyRange(usize, 1, 4);
    inline for (0..3) |i| {
        mock_guests[i] = .{
            .id = i,
            .parent = if (i == 0) null else &mock_guests[i - 1],
            .pcpu_quota_pct = PCTS[ziguard.any(u3)],
            .delegated_pcpu_pct = if (i == 2) 0 else DELS[ziguard.any(u2)],
            .window_id = ziguard.anyRange(u64, 0, 5),
            .window_ticks_used = ziguard.any(u32),
            .subtree_window_ticks_used = ziguard.any(u32),
        };
    }

    const exp_sub0 = specSubtreeShareBp(0);
    const exp_sub1 = specSubtreeShareBp(1);
    const exp_sub2 = specSubtreeShareBp(2);
    const exp_self2 = specSelfShareBp(exp_sub2, 2);

    var old_win: [3]u64 = undefined;
    var old_used: [3]u64 = undefined;
    var old_sub: [3]u64 = undefined;
    inline for (0..3) |i| {
        old_win[i] = mock_guests[i].window_id;
        old_used[i] = mock_guests[i].window_ticks_used;
        old_sub[i] = mock_guests[i].subtree_window_ticks_used;
    }
    const cur_win: u64 = ziguard.anyRange(u64, 0, 5);
    const now_ticks: u64 = cur_win * quota.PCPU_WINDOW_TICKS;

    var eff_used: [3]u64 = undefined;
    var eff_sub: [3]u64 = undefined;
    inline for (0..3) |i| {
        eff_used[i] = if (cur_win > old_win[i]) 0 else old_used[i];
        eff_sub[i] = if (cur_win > old_win[i]) 0 else old_sub[i];
    }
    const self_ok = eff_used[2] < specShareBudget(lenv.online_cores, exp_self2);
    const sub2_ok = eff_sub[2] < specShareBudget(lenv.online_cores, exp_sub2);
    const sub1_ok = eff_sub[1] < specShareBudget(lenv.online_cores, exp_sub1);
    const sub0_ok = eff_sub[0] < specShareBudget(lenv.online_cores, exp_sub0);
    const exp_allowed = self_ok and sub2_ok and sub1_ok and sub0_ok;

    const allowed = quota.isWithinPcpuQuotaWith(
        MockLineageOps,
        &mock_guests[2],
        now_ticks,
    );
    ziguard.assert(
        allowed == exp_allowed and refsBalanced() and
            mock_guests[2].window_id == @max(old_win[2], cur_win),
        "INV-SCH-004: isWithinPcpuQuota iff self+ancestor budgets & refs",
    );
    if (cur_win < old_win[2]) {
        ziguard.assert(
            mock_guests[2].window_ticks_used == old_used[2] and
                mock_guests[2].subtree_window_ticks_used == old_sub[2],
            "INV-SCH-004: lagging SMP timestamp NEVER wipes window usage",
        );
    }
    if (!allowed) {
        const th_after = mock_guests[2].throttled_windows;
        // Repeated check in same or older window must NOT double-count!
        const older_now = if (now_ticks >= quota.PCPU_WINDOW_TICKS)
            now_ticks - quota.PCPU_WINDOW_TICKS
        else
            now_ticks;
        _ = quota.isWithinPcpuQuotaWith(
            MockLineageOps,
            &mock_guests[2],
            older_now,
        );
        ziguard.assert(
            th_after == 1 and
                mock_guests[2].throttled_windows == 1 and refsBalanced(),
            "INV-SCH-004: throttled_windows counts once, never doubles",
        );
    }

    ziguard.cover(cur_win < old_win[2]);
    ziguard.cover(cur_win > old_win[2]);
    ziguard.cover(!self_ok);
    ziguard.cover(self_ok and sub2_ok and !sub1_ok);
    ziguard.cover(self_ok and sub2_ok and sub1_ok and !sub0_ok);
    ziguard.cover(allowed);
    hal.proof.assertQuiescent();
}

pub export fn proof_quota_lineage_runtime_and_wait() void {
    hal.proof.initHavoc();
    initSymbolicHierarchy(false);

    // 1. Active runtime accounting charges self + every ancestor & advances vr.
    const acc_win = ziguard.anyRange(u64, 0, 2);
    const disp_win = ziguard.anyRange(u64, 0, 2);
    const disp_t = disp_win * quota.PCPU_WINDOW_TICKS +
        ziguard.anyRange(u64, 0, 20_000);
    lenv.now = acc_win * quota.PCPU_WINDOW_TICKS +
        ziguard.anyRange(u64, 0, 20_000);
    var pre_win: [3]u64 = undefined;
    var pre_sub: [3]u64 = undefined;
    const pre_self_used = mock_guests[2].window_ticks_used;
    inline for (0..3) |i| {
        pre_win[i] = mock_guests[i].window_id;
        pre_sub[i] = mock_guests[i].subtree_window_ticks_used;
    }

    var slot = MockVcoreSlot{
        .g = &mock_guests[2],
        .last_dispatched_time = disp_t,
        .vruntime = ziguard.any(u32),
        .weight = if (ziguard.any(bool))
            vcore.WEIGHT_HIGH
        else
            vcore.WEIGHT_NORMAL,
    };
    const min_vr = std.atomic.Value(u64).init(ziguard.any(u32));
    const prev_vr = slot.vruntime;
    quota.accountRuntimeWith(MockLineageOps, &slot, &min_vr);
    const max_lead = min_vr.load(.monotonic) +| (riscv.TIMESLICE_TICKS *| 4);
    ziguard.assert(
        refsBalanced() and slot.vruntime <= max_lead,
        "INV-SCH-005: accountRuntime balances refs & caps vruntime lead",
    );
    const pos_el = disp_t > 0 and lenv.now > disp_t;
    if (pos_el) {
        const elapsed = lenv.now - disp_t;
        const base_self = if (acc_win > pre_win[2]) 0 else pre_self_used;
        ziguard.assert(
            slot.active_ticks == elapsed and
                slot.last_dispatched_time == lenv.now and
                mock_guests[2].window_ticks_used == base_self + elapsed,
            "INV-SCH-005: positive elapsed charges active & self window",
        );
        inline for (0..3) |i| {
            const base_sub = if (acc_win > pre_win[i]) 0 else pre_sub[i];
            ziguard.assert(
                mock_guests[i].window_id == @max(pre_win[i], acc_win) and
                    mock_guests[i].subtree_window_ticks_used ==
                        base_sub + elapsed and
                    (i == 2 or acc_win <= pre_win[i] or
                        mock_guests[i].window_ticks_used == 0),
                "INV-SCH-005: rollover & elapsed charged across lineage",
            );
        }
    } else {
        ziguard.assert(
            slot.active_ticks == 0 and
                mock_guests[2].window_ticks_used == pre_self_used,
            "INV-SCH-005: non-monotonic/zero dispatch adds zero active/self",
        );
    }
    if (prev_vr <= max_lead) {
        ziguard.assert(
            slot.vruntime >= prev_vr,
            "INV-SCH-005: vruntime never regresses below prev_vr",
        );
    }

    // 2. consumeRunqueueWait single-consume atomicity.
    const anc: *guest.Guest = @ptrCast(&dummy_anchor);
    var wvc = vcore.VirtualCore.initRaw(1, anc, 0, .riscv64, 0, 0, 0, .normal);
    const entered = ziguard.anyRange(u64, 0, 5000);
    const pop_now = ziguard.anyRange(u64, 0, 5000);
    wvc.runqueue_entered_at = entered;
    quota.consumeRunqueueWait(&wvc, pop_now);
    const has_w = entered > 0 and pop_now > entered;
    const exp_w = if (has_w) pop_now - entered else 0;
    ziguard.assert(
        wvc.runqueue_entered_at == 0 and wvc.wait_ticks == exp_w,
        "INV-SCH-005: consumeRunqueueWait accumulates exact wait & zeroes ts",
    );
    quota.consumeRunqueueWait(&wvc, pop_now + 1000);
    ziguard.assert(
        wvc.wait_ticks == exp_w,
        "INV-SCH-005: second consumeRunqueueWait is strictly idempotent",
    );

    ziguard.cover(pos_el and acc_win > pre_win[2]);
    ziguard.cover(pos_el and acc_win > pre_win[0]);
    ziguard.cover(pos_el and disp_win < acc_win);
    ziguard.cover(!pos_el);
    ziguard.cover(has_w);
    ziguard.cover(!has_w);
    hal.proof.assertQuiescent();
}
