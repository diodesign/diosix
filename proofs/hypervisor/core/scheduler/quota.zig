// Formal proofs for scheduler quota-window and share arithmetic (INV-SCH-002).
//
// Proves `scheduler/quota/budget.zig` called directly by `scheduler/quota.zig`:
// exact Euclidean window IDs, multiplicative subtree share bounds, overflow-
// free SMP rolling budgets, non-underflowing wait/active deltas, effective
// weights, and bounded vruntime advancement.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const budget = hv.sched_quota_budget;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_sched_quota_window_and_share_bounds() void {
    // 1. Exact Euclidean window ID floor across 32-bit ticks (w*D <= t <
    // (w+1)*D implies both monotonicity and exact period increment).
    const t: u64 = ziguard.any(u32);
    const w = budget.windowId(t);
    const base = w * budget.PCPU_WINDOW_TICKS;
    ziguard.assert(
        base <= t and (t - base) < budget.PCPU_WINDOW_TICKS,
        "INV-SCH-002: windowId is exact floor(now / PCPU_WINDOW_TICKS)",
    );

    // 2. Multiplicative subtree share across 3-level hierarchy with arbitrary
    // u32 percentages never overflows and stays in [MIN, FULL] bp.
    const p0 = ziguard.any(u32);
    const p1 = ziguard.any(u32);
    const p2 = ziguard.any(u32);
    const h0 = budget.subtreeShareHop(budget.FULL_SHARE_BP, p0);
    const h1 = budget.subtreeShareHop(h0, p1);
    const h2 = budget.subtreeShareHop(h1, p2);
    const final_bp = budget.finalizeSubtreeShareBp(h2);
    ziguard.assert(
        h0 <= budget.FULL_SHARE_BP,
        "INV-SCH-002: subtreeShareHop never exceeds FULL_SHARE_BP",
    );
    ziguard.assert(
        final_bp >= budget.MIN_SHARE_BP and final_bp <= budget.FULL_SHARE_BP,
        "INV-SCH-002: finalized subtree share stays in [100, 10000] bp",
    );

    // 3. Unthrottled top-level fast-path predicate.
    const has_parent = ziguard.any(bool);
    const q_pct = ziguard.any(u32);
    const d_pct = ziguard.any(u32);
    const fast = budget.isUnthrottledTopLevel(has_parent, q_pct, d_pct);
    ziguard.assert(
        fast == (!has_parent and q_pct >= 100 and d_pct == 0),
        "INV-SCH-002: top-level bypass triggers iff unparented, >=100%, 0 del",
    );

    ziguard.cover(w == 0 and t > 0);
    ziguard.cover(w > 0);
    ziguard.cover(final_bp == budget.MIN_SHARE_BP and p2 == 0);
    ziguard.cover(final_bp == budget.FULL_SHARE_BP and p0 >= 100);
    ziguard.cover(fast);
}

pub export fn proof_sched_quota_budget_and_deltas() void {
    // 1. SMP core scaling: monotonicity up to 65,535 cores + u64 saturation.
    const cores_a: u64 = ziguard.any(u16);
    const cores_b: u64 = ziguard.any(u16);
    const win_a = budget.totalWindowTicks(cores_a);
    const win_b = budget.totalWindowTicks(cores_b);
    ziguard.assert(
        win_a >= budget.PCPU_WINDOW_TICKS,
        "INV-SCH-002: totalWindowTicks floors at 1 core (PCPU_WINDOW_TICKS)",
    );
    if (cores_a <= cores_b) {
        ziguard.assert(
            win_a <= win_b,
            "INV-SCH-002: totalWindowTicks is monotonic in online core count",
        );
    }
    const big_cores = ziguard.any(u64);
    const big_win = budget.totalWindowTicks(big_cores);
    ziguard.assert(
        big_win >= budget.PCPU_WINDOW_TICKS,
        "INV-SCH-002: full-u64 totalWindowTicks saturates safely",
    );

    // 2. Exact share budget bounds and floor check on 0..15 cores and 0..127%.
    const sm_cores: u64 = ziguard.any(u4);
    const sm_win = budget.totalWindowTicks(sm_cores);
    const pct: u64 = ziguard.any(u7);
    const share_bp: u64 = pct * 100;
    const bud = budget.shareBudgetTicks(sm_win, share_bp);
    const eff_share: u64 = @min(share_bp, budget.FULL_SHARE_BP);
    const exact_num = sm_win * eff_share;
    ziguard.assert(
        bud >= 1 and bud <= sm_win,
        "INV-SCH-002: shareBudgetTicks stays within [1, totalWindowTicks]",
    );
    if (exact_num >= budget.FULL_SHARE_BP) {
        const lhs = bud * budget.FULL_SHARE_BP;
        ziguard.assert(
            lhs <= exact_num and (exact_num - lhs) < budget.FULL_SHARE_BP,
            "INV-SCH-002: shareBudgetTicks is exact floor of win * share / 10k",
        );
    } else {
        ziguard.assert(
            bud == 1,
            "INV-SCH-002: zero share floors safely at 1 tick",
        );
    }

    const used = ziguard.any(u64);
    ziguard.assert(
        budget.isWithinBudget(used, bud) == (used < bud),
        "INV-SCH-002: isWithinBudget enforces strict ceiling used < budget",
    );

    // 3. Full-u64 wait and active tick deltas never underflow.
    const start = ziguard.any(u64);
    const now = ziguard.any(u64);
    const wd = budget.waitDelta(start, now);
    const ad = budget.activeDelta(start, now);
    if (start > 0 and now > start) {
        ziguard.assert(
            wd == now - start and ad == now - start,
            "INV-SCH-002: positive timestamps yield exact elapsed tick delta",
        );
    } else {
        ziguard.assert(
            wd == 0 and ad == budget.MIN_RUNTIME_DELTA,
            "INV-SCH-002: zero or non-monotonic timestamps never underflow",
        );
    }

    ziguard.cover(cores_a == 0);
    ziguard.cover(big_win == std.math.maxInt(u64));
    ziguard.cover(pct == 0);
    ziguard.cover(pct >= 100 and bud == sm_win);
    ziguard.cover(start > 0 and now > start);
    ziguard.cover(start > 0 and now <= start);
}

pub export fn proof_sched_quota_weight_and_vruntime() void {
    // 1. Effective weight bounds & exact floor across scheduler tiers.
    const w_sel = ziguard.any(u2);
    const raw_w: u64 = switch (w_sel) {
        0 => 0,
        1 => 512,
        2 => 1024,
        3 => 2048,
    };
    const nice_0: u64 = 1024;
    const share_pct: u64 = ziguard.any(u7);
    const share_bp: u64 = share_pct * 100;
    const vcores: u64 = ziguard.any(u4);

    const ew = budget.effectiveWeight(raw_w, nice_0, share_bp, vcores);
    const base_w: u64 = if (raw_w > 0) raw_w else nice_0;
    const eff_vc: u64 = @max(@as(u64, 1), vcores);
    const eff_share: u64 = @min(share_bp, budget.FULL_SHARE_BP);
    const num = base_w * eff_share;
    const den = budget.FULL_SHARE_BP * eff_vc;

    ziguard.assert(
        ew >= 1 and ew <= base_w,
        "INV-SCH-002: effectiveWeight stays within [1, base_weight]",
    );
    if (num >= den) {
        const lhs = ew * den;
        ziguard.assert(
            lhs <= num and (num - lhs) < den,
            "INV-SCH-002: effectiveWeight matches exact floor(w*bp/(10k*vc))",
        );
    } else {
        ziguard.assert(
            ew == 1,
            "INV-SCH-002: fractional effectiveWeight floors safely at 1",
        );
    }

    // 2. Bounded vruntime advancement across full u64 prev_vr/min_vr/slice
    // and zero eff_weight div-by-zero protection.
    const prev_vr = ziguard.any(u64);
    const actual_time: u64 = ziguard.any(u10);
    const eff_w: u64 = ziguard.any(u8); // Includes 0 for div-by-zero check.
    const min_vr = ziguard.any(u64);
    const slice = ziguard.any(u64);
    const next_vr = budget.advanceVruntime(
        prev_vr,
        actual_time,
        nice_0,
        eff_w,
        min_vr,
        slice,
    );
    const max_lead = min_vr +| (slice *| 4);
    ziguard.assert(
        next_vr <= max_lead,
        "INV-SCH-002: advanceVruntime never exceeds min_vruntime + 4*slice",
    );
    if (prev_vr <= max_lead) {
        ziguard.assert(
            next_vr >= prev_vr,
            "INV-SCH-002: advanceVruntime never regresses below prev_vr",
        );
    }

    ziguard.cover(raw_w == 0 and vcores == 0);
    ziguard.cover(num >= den and vcores > 1);
    ziguard.cover(eff_w == 0 and next_vr == max_lead);
    ziguard.cover(prev_vr < next_vr and next_vr < max_lead);
    ziguard.cover(prev_vr > max_lead and next_vr == max_lead);
}
