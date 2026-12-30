// Formal verification proofs for GAP-113 pCPU delegation quota arithmetic.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;

pub const panic = ziguard.panic;

// Note: CBMC's MiniSat bit-blaster times out (>30s) when equating two
// syntactically distinct 64-bit multiply/divide circuits (`* 90 / 100` vs
// `* 100`) over all 32 unconstrained bits. This harness proves overflow
// freedom, strict parent retention, and dyadic 90% envelope bounds across
// all u32; exact tight floor (`100 * max <= 90 * total < 100 * (max + 1)`),
// conservation, and monotonicity are proved on the low and high slices below.
pub export fn proof_pcpu_cap_full_u32_safety() void {
    const total = ziguard.any(u32);
    const max_child = sbi.maxChildPcpuPctFor(total);
    const min_ret = sbi.minRetainedPcpuPct(total);

    ziguard.assert(
        max_child <= total,
        "INV-QUO-001: maxChildPcpuPctFor never overflows or exceeds total",
    );
    ziguard.assert(
        min_ret <= total,
        "INV-QUO-001: minRetainedPcpuPct never overflows or exceeds total",
    );
    if (total == 0) {
        ziguard.assert(
            max_child == 0 and min_ret == 0,
            "INV-QUO-001: zero total yields zero child cap and retention",
        );
    } else {
        ziguard.assert(
            max_child < total and min_ret > 0,
            "INV-QUO-001: non-zero parent always retains positive pCPU share",
        );
    }
    // 3/32 (9.375%) <= 10% and 7/8 (87.5%) <= 90% for all u32.
    const min_floor: u32 = (total >> 4) + (total >> 5);
    const max_lower: u32 = total -| (total >> 3) -| 1;
    ziguard.assert(
        max_child <= total - min_floor and max_child >= max_lower,
        "INV-QUO-001: maxChild stays within [87.5% - 1, 90.625%] across u32",
    );
    ziguard.assert(
        min_ret >= min_floor,
        "INV-QUO-001: minRetained is at least 9.375% across all u32",
    );

    ziguard.cover(total == 0);
    ziguard.cover(total == 100);
    ziguard.cover(total == std.math.maxInt(u32));
}

pub export fn proof_pcpu_cap_bounds_and_monotonic() void {
    const a = ziguard.anyRange(u32, 0, 1023);
    const b = ziguard.anyRange(u32, 0, 1023);
    // ASSUME(precondition): Order the symbolic pair so a <= b for monotonicity.
    ziguard.assume(a <= b);

    const cap_a = sbi.maxChildPcpuPctFor(a);
    const cap_b = sbi.maxChildPcpuPctFor(b);
    const ret_a = sbi.minRetainedPcpuPct(a);

    ziguard.assert(cap_a <= a, "INV-QUO-001: child cap <= total");
    const lhs: u64 = @as(u64, cap_a) * 100;
    const rhs: u64 = @as(u64, a) * @as(u64, sbi.MAX_CHILD_PCPU_QUOTA_PCT);
    ziguard.assert(lhs <= rhs, "INV-QUO-001: 100 * max <= 90 * total");
    ziguard.assert(
        rhs - lhs < 100,
        "INV-QUO-001: max is tight floor of 90% of total",
    );
    ziguard.assert(
        ret_a + cap_a == a,
        "INV-QUO-001: minRetained + maxChild == total",
    );
    ziguard.assert(
        cap_a <= cap_b,
        "INV-QUO-001: maxChildPcpuPctFor is monotonic",
    );

    ziguard.cover(a == 0);
    ziguard.cover(a == 100 and cap_a == 90 and ret_a == 10);
    ziguard.cover(a < b and cap_a == cap_b);
    ziguard.cover(a < b and cap_a < cap_b);
}

pub export fn proof_pcpu_cap_high_u32_boundary() void {
    const lo: u32 = 0xffff_ff00;
    const hi: u32 = std.math.maxInt(u32);
    const a = ziguard.anyRange(u32, lo, hi);
    const b = ziguard.anyRange(u32, lo, hi);
    // ASSUME(precondition): Order the high-u32 pair so a <= b for monotonicity.
    ziguard.assume(a <= b);

    const cap_a = sbi.maxChildPcpuPctFor(a);
    const cap_b = sbi.maxChildPcpuPctFor(b);
    const ret_a = sbi.minRetainedPcpuPct(a);

    ziguard.assert(cap_a <= a, "INV-QUO-001: high-u32 child cap <= total");
    const lhs: u64 = @as(u64, cap_a) * 100;
    const rhs: u64 = @as(u64, a) * @as(u64, sbi.MAX_CHILD_PCPU_QUOTA_PCT);
    ziguard.assert(lhs <= rhs, "INV-QUO-001: high-u32 100 * max <= 90 * total");
    ziguard.assert(
        rhs - lhs < 100,
        "INV-QUO-001: high-u32 tight floor of 90%",
    );
    ziguard.assert(
        @as(u64, ret_a) + @as(u64, cap_a) == @as(u64, a),
        "INV-QUO-001: high-u32 minRetained + maxChild == total",
    );
    ziguard.assert(
        cap_a <= cap_b,
        "INV-QUO-001: high-u32 maxChildPcpuPctFor is monotonic",
    );

    ziguard.cover(a == lo);
    ziguard.cover(b == hi);
    ziguard.cover(a < b and cap_a < cap_b);
}
