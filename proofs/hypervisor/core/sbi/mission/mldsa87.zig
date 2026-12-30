// Formal verification proofs for ML-DSA-87 bounded arithmetic & unpackers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const mldsa = @import("hv").mission_mldsa87;

pub const panic = ziguard.panic;

pub export fn proof_mldsa87_modular_reduction_bounds() void {
    // 1. Montgomery reduction bounds over full valid domain x < Q * 2^32.
    const x = ziguard.any(u64);
    // ASSUME(precondition): FIPS 204 Montgomery reduction requires x < Q * 2^32
    // for every product of bounded polynomial coefficients.
    ziguard.assume(x < (@as(u64, mldsa.Q) << 32));
    const r = mldsa.montReduceLe2Q(x);
    ziguard.assert(
        r < 2 * mldsa.Q,
        "INV-MLD-001: montReduceLe2Q result strictly below 2*Q",
    );
    const r_shifted: u64 = @as(u64, r) << 32;
    ziguard.assert(
        r_shifted >= x,
        "INV-MLD-001: montReduceLe2Q scaled result never underflows x",
    );
    ziguard.assert(
        r_shifted - x <= @as(u64, 0xffff_ffff) * @as(u64, mldsa.Q),
        "INV-MLD-001: montReduceLe2Q adjustment bounded by (2^32 - 1) * Q",
    );

    // Montgomery congruence without 64-bit modulo: for any residue a < Q - 1
    // and multiple k < 2^16, (a * 2^32 + k * Q) reduces back to a (mod Q).
    const a = ziguard.anyRange(u32, 0, mldsa.Q - 2);
    const k: u64 = ziguard.any(u16);
    const x_cong = (@as(u64, a) << 32) + k * @as(u64, mldsa.Q);
    const r_cong = mldsa.montReduceLe2Q(x_cong);
    ziguard.assert(
        r_cong < 2 * mldsa.Q and mldsa.le2qModQ(r_cong) == a,
        "INV-MLD-001: montReduceLe2Q recovers exact residue mod Q",
    );

    // 2. Barrett-like le2Q and canonical le2qModQ over all u32 inputs.
    const u = ziguard.any(u32);
    const y = mldsa.le2Q(u);
    ziguard.assert(
        y < 2 * mldsa.Q,
        "INV-MLD-002: le2Q reduces every u32 strictly below 2*Q",
    );
    const quotient: u64 = @as(u64, u >> 23);
    ziguard.assert(
        @as(u64, y) + quotient * mldsa.Q == @as(u64, u),
        "INV-MLD-002: le2Q preserves exact residue class mod Q",
    );

    const z = mldsa.le2qModQ(y);
    const expected_z = if (y >= mldsa.Q) y - mldsa.Q else y;
    ziguard.assert(
        z < mldsa.Q and z == expected_z,
        "INV-MLD-002: le2qModQ maps [0, 2*Q) canonically into [0, Q)",
    );

    ziguard.cover(x == 0);
    ziguard.cover(r >= mldsa.Q);
    ziguard.cover(r < mldsa.Q and x > 0);
    ziguard.cover(k > 0 and r_cong >= mldsa.Q);
    ziguard.cover(y >= mldsa.Q);
    ziguard.cover(y < mldsa.Q and u >= mldsa.Q);
}

pub export fn proof_mldsa87_centered_and_use_hint_bounds() void {
    // 1. centeredToPositive over full 20-bit unpacked range [0, 2*GAMMA1).
    const val = ziguard.anyRange(u32, 0, (2 * mldsa.GAMMA1) - 1);
    const c = mldsa.centeredToPositive(val);
    ziguard.assert(
        c < mldsa.Q,
        "INV-MLD-003: centeredToPositive output strictly below Q",
    );
    const exp_c = if (val <= mldsa.GAMMA1)
        mldsa.GAMMA1 - val
    else
        mldsa.Q - (val - mldsa.GAMMA1);
    ziguard.assert(
        c == exp_c,
        "INV-MLD-003: centeredToPositive computes (GAMMA1 - val) mod Q",
    );

    // 2. useHint87 over full canonical residue domain [0, Q) and any hint byte.
    const rp = ziguard.anyRange(u32, 0, mldsa.Q - 1);
    const hint = ziguard.any(u8);
    const w0 = mldsa.useHint87(rp, 0);
    const wh = mldsa.useHint87(rp, hint);

    ziguard.assert(
        w0 <= 15 and wh <= 15,
        "INV-MLD-004: useHint87 outputs fit in 4-bit W1 range [0, 15]",
    );
    const half_q: i64 = @intCast((mldsa.Q - 1) / 2);
    const raw_a0: i64 = @as(i64, rp) - @as(i64, w0) * @as(i64, mldsa.ALPHA);
    const a0: i64 = if (raw_a0 > half_q)
        raw_a0 - @as(i64, mldsa.Q)
    else
        raw_a0;
    const g2: i64 = @intCast(mldsa.GAMMA2);
    ziguard.assert(
        a0 >= -g2 and a0 <= g2,
        "INV-MLD-004: useHint87 low bits stay within [-GAMMA2, +GAMMA2]",
    );
    if (hint == 0) {
        ziguard.assert(
            wh == w0,
            "INV-MLD-004: zero hint preserves decomposed high bits",
        );
    } else {
        const exp_wh = if (a0 > 0) (w0 + 1) & 15 else (w0 -% 1) & 15;
        ziguard.assert(
            wh == exp_wh,
            "INV-MLD-004: non-zero hint adjusts high bits by +/-1 mod 16",
        );
    }

    ziguard.cover(val <= mldsa.GAMMA1);
    ziguard.cover(val > mldsa.GAMMA1);
    ziguard.cover(hint == 0);
    ziguard.cover(hint != 0 and a0 > 0);
    ziguard.cover(hint != 0 and a0 <= 0);
    ziguard.cover(hint != 0 and w0 == 15 and wh == 0);
    ziguard.cover(hint != 0 and w0 == 0 and wh == 15);
}

pub export fn proof_mldsa87_validate_hints_canonical() void {
    const omega: usize = 4;
    const k: usize = 3;
    var hb: [omega + k]u8 = undefined;
    for (0..hb.len) |i| hb[i] = ziguard.any(u8);

    const ok = mldsa.validateHintsCap(omega, k, &hb);

    const s0 = hb[omega + 0];
    const s1 = hb[omega + 1];
    const s2 = hb[omega + 2];
    var spec_ok = (s0 <= s1 and s1 <= s2 and s2 <= omega);
    if (spec_ok) {
        for (0..omega) |idx| {
            const in_r0 = idx > 0 and idx < s0;
            const in_r1 = idx > s0 and idx < s1;
            const in_r2 = idx > s1 and idx < s2;
            if ((in_r0 or in_r1 or in_r2) and hb[idx] <= hb[idx - 1]) {
                spec_ok = false;
            }
            if (idx >= s2 and hb[idx] != 0) {
                spec_ok = false;
            }
        }
    }

    ziguard.assert(
        ok == spec_ok,
        "INV-MLD-005: validateHints enforces sorted zero-padded hints",
    );

    ziguard.cover(ok and s2 == omega);
    ziguard.cover(ok and s2 == 0);
    ziguard.cover(!ok and s2 > omega);
    ziguard.cover(!ok and s1 < s0);
    ziguard.cover(!ok and s2 < omega and hb[omega - 1] != 0);
    ziguard.cover(!ok and s0 >= 2 and hb[1] <= hb[0]);
}

pub export fn proof_mldsa87_unpack_z_checked_bounds() void {
    var buf: [10]u8 = undefined;
    for (0..buf.len) |i| buf[i] = ziguard.any(u8);

    var out: [4]u32 = undefined;
    const ok = mldsa.unpackZPolyCap(2, &out, &buf);

    var pair0: [2]u32 = undefined;
    const p0_ok = mldsa.unpackZPairChecked(buf[0..5], &pair0);
    ziguard.assert(
        pair0[0] == out[0] and pair0[1] == out[1],
        "INV-MLD-006: unpackZPolyCap matches unpackZPairChecked coefficients",
    );

    const raws = [4]u32{
        @as(u32, buf[0]) | (@as(u32, buf[1]) << 8) |
            ((@as(u32, buf[2]) & 0xf) << 16),
        (@as(u32, buf[2]) >> 4) | (@as(u32, buf[3]) << 4) |
            (@as(u32, buf[4]) << 12),
        @as(u32, buf[5]) | (@as(u32, buf[6]) << 8) |
            ((@as(u32, buf[7]) & 0xf) << 16),
        (@as(u32, buf[7]) >> 4) | (@as(u32, buf[8]) << 4) |
            (@as(u32, buf[9]) << 12),
    };
    const hi_bound = 2 * mldsa.GAMMA1 - mldsa.BETA;
    var spec_ok = true;
    for (0..4) |idx| {
        ziguard.assert(
            out[idx] < mldsa.Q,
            "INV-MLD-006: unpacked z coefficient strictly below Q",
        );
        const in_bounds = raws[idx] > mldsa.BETA and raws[idx] < hi_bound;
        if (!in_bounds) spec_ok = false;
    }
    const p0_spec = (raws[0] > mldsa.BETA and raws[0] < hi_bound) and
        (raws[1] > mldsa.BETA and raws[1] < hi_bound);

    ziguard.assert(
        p0_ok == p0_spec,
        "INV-MLD-006: unpackZPairChecked enforces strict norm < GAMMA1 - BETA",
    );
    ziguard.assert(
        ok == spec_ok,
        "INV-MLD-006: unpackZPolyCap accepts iff every z coeff satisfies bound",
    );

    ziguard.cover(ok);
    ziguard.cover(!ok and raws[0] == mldsa.BETA);
    ziguard.cover(!ok and raws[1] == hi_bound);
    ziguard.cover(ok and raws[2] == mldsa.GAMMA1);
    ziguard.cover(p0_ok and !ok);
}
