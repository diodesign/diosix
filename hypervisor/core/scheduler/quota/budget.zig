// Pure scheduler quota-window, share, and virtual-runtime arithmetic kernel.
//
// Called directly by `scheduler/quota.zig` so M-mode proportional-share
// budgets and vruntime advancement are overflow-free across all u64/u32 inputs
// and directly verifiable by CBMC.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const PCPU_WINDOW_TICKS: u64 = 200_000; // 20 ms at 10 MHz.
pub const FULL_SHARE_BP: u64 = 10_000; // 100.00% in basis points.
pub const MIN_SHARE_BP: u64 = 100; // 1.00% floor in basis points.
pub const MIN_RUNTIME_DELTA: u64 = 1;

/// Maps a monotonic hardware tick counter to its rolling quota window ID.
pub inline fn windowId(now: u64) u64 {
    return now / PCPU_WINDOW_TICKS;
}

/// Applies one ancestor quota percentage hop (`raw_pct`, clamped to 100%)
/// to a running multiplicative subtree share in basis points.
pub inline fn subtreeShareHop(share_bp: u64, raw_pct: u32) u64 {
    const clamped_share: u32 = @intCast(@min(share_bp, FULL_SHARE_BP));
    const pct: u32 = @min(raw_pct, 100);
    return @as(u64, (clamped_share * pct) / 100);
}

/// Enforces the 1% minimum share floor (`MIN_SHARE_BP`) and 100% ceiling
/// (`FULL_SHARE_BP`) on a computed subtree share.
pub inline fn finalizeSubtreeShareBp(share_bp: u64) u64 {
    const capped: u64 = @min(share_bp, FULL_SHARE_BP);
    return @max(MIN_SHARE_BP, capped);
}

/// Returns true iff a top-level guest has an unthrottled 100% quota with no
/// delegated child share and can skip rolling-window budget arithmetic.
pub inline fn isUnthrottledTopLevel(
    has_parent: bool,
    quota_pct: u32,
    delegated_pct: u32,
) bool {
    return !has_parent and quota_pct >= 100 and delegated_pct == 0;
}

/// Total tick capacity available across all online physical cores in one
/// rolling window, clamped to at least 1 core and saturating on overflow.
pub inline fn totalWindowTicks(online_cores: u64) u64 {
    const cores: u64 = @max(@as(u64, 1), online_cores);
    return PCPU_WINDOW_TICKS *| cores;
}

const MAX_DIRECT_SCALE_TOTAL: u64 = std.math.maxInt(u64) / FULL_SHARE_BP;

/// Computes exact `floor(total * min(share_bp, FULL_SHARE_BP) / FULL_SHARE_BP)`
/// across all `u64` values without `u128` division or intermediate overflow.
inline fn scaleByShareBp(total: u64, share_bp: u64) u64 {
    const clamped_share: u64 = @min(share_bp, FULL_SHARE_BP);
    if (total <= MAX_DIRECT_SCALE_TOTAL) {
        return (total * clamped_share) / FULL_SHARE_BP;
    }
    const q = total / FULL_SHARE_BP;
    const r = total % FULL_SHARE_BP;
    return (q * clamped_share) + ((r * clamped_share) / FULL_SHARE_BP);
}

/// Tick budget granted for `share_bp` within `total_win_ticks` without
/// intermediate `u64` overflow, with a minimum budget of 1 tick.
pub fn shareBudgetTicks(total_win_ticks: u64, share_bp: u64) u64 {
    return @max(@as(u64, 1), scaleByShareBp(total_win_ticks, share_bp));
}

/// Returns true iff `used_ticks` is strictly below `budget_ticks`.
pub inline fn isWithinBudget(used_ticks: u64, budget_ticks: u64) bool {
    return used_ticks < budget_ticks;
}

/// Computes elapsed runqueue wait ticks without underflow (`now <= entered`).
pub inline fn waitDelta(entered_at: u64, now: u64) u64 {
    if (entered_at > 0 and now > entered_at) {
        return now - entered_at;
    }
    return 0;
}

/// Computes elapsed active execution ticks with a minimum delta of 1 tick.
pub inline fn activeDelta(last_dispatched: u64, now: u64) u64 {
    if (last_dispatched > 0 and now > last_dispatched) {
        return now - last_dispatched;
    }
    return MIN_RUNTIME_DELTA;
}

/// Computes the effective proportional-share weight of a vCore in
/// `[1, maxInt(u64)]` without `u64` overflow or division by zero, using the
/// exact floor identity `floor(A / (B * C)) == floor(floor(A / B) / C)`.
pub fn effectiveWeight(
    raw_weight: u64,
    nice_0_weight: u64,
    share_bp: u64,
    vcore_count: u64,
) u64 {
    const fallback: u64 = @max(@as(u64, 1), nice_0_weight);
    const base_weight: u64 = if (raw_weight > 0) raw_weight else fallback;
    const vcores: u64 = @max(@as(u64, 1), vcore_count);
    const scaled = scaleByShareBp(base_weight, share_bp);
    return @max(@as(u64, 1), scaled / vcores);
}

/// Advances a vCore's virtual runtime safely without overflow or div-by-zero,
/// clamping to `min_vruntime +| (timeslice_ticks *| 4)`.
pub fn advanceVruntime(
    prev_vr: u64,
    actual_time: u64,
    nice_0_weight: u64,
    eff_weight: u64,
    min_vr: u64,
    timeslice_ticks: u64,
) u64 {
    const denom: u64 = @max(@as(u64, 1), eff_weight);
    const delta = (actual_time *| nice_0_weight) / denom;
    var next_vr = prev_vr +| delta;
    const max_lead = min_vr +| (timeslice_ticks *| 4);
    if (next_vr > max_lead) next_vr = max_lead;
    return next_vr;
}

test "scheduler quota budget kernel: shares, budgets, weights, and vruntime" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expectEqual(@as(u64, 0), windowId(199_999));
    try t.expectEqual(@as(u64, 1), windowId(200_000));
    var s = subtreeShareHop(FULL_SHARE_BP, 100);
    s = subtreeShareHop(s, 50);
    s = subtreeShareHop(s, 25);
    try t.expectEqual(@as(u64, 1250), finalizeSubtreeShareBp(s));
    try t.expectEqual(
        @as(u64, MIN_SHARE_BP),
        finalizeSubtreeShareBp(subtreeShareHop(FULL_SHARE_BP, 0)),
    );

    try t.expect(isUnthrottledTopLevel(false, 100, 0));
    try t.expect(!isUnthrottledTopLevel(true, 100, 0));
    try t.expect(!isUnthrottledTopLevel(false, 100, 10));

    const win4 = totalWindowTicks(4);
    try t.expectEqual(@as(u64, 800_000), win4);
    try t.expectEqual(@as(u64, 300_000), shareBudgetTicks(win4, 3750));
    try t.expectEqual(
        @as(u64, std.math.maxInt(u64)),
        shareBudgetTicks(std.math.maxInt(u64), FULL_SHARE_BP),
    );
    try t.expectEqual(@as(u64, 2500), waitDelta(1000, 3500));
    try t.expectEqual(@as(u64, 0), waitDelta(3500, 1000));
    try t.expectEqual(@as(u64, MIN_RUNTIME_DELTA), activeDelta(0, 500));

    const ew = effectiveWeight(1024, 1024, 5000, 2);
    try t.expectEqual(@as(u64, 256), ew);
    const vr = advanceVruntime(100, 1000, 1024, ew, 0, 25_000);
    try t.expectEqual(@as(u64, 4100), vr);
    const clamped = advanceVruntime(100, 1_000_000, 1024, 1, 50, 25_000);
    try t.expectEqual(@as(u64, 100_050), clamped);
}
