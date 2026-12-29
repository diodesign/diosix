// Formal verification proofs for Mission Governance policy, quorum, and stake.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const policy = @import("hv").mission_policy;

pub const panic = ziguard.panic;

pub export fn proof_mission_ransomware_guard_monotonic() void {
    const F = sbi.MissionFlags;
    const destr = F.DESTRUCTIVE_ENCRYPT | F.DESTRUCTIVE_WIPE;

    // Full-u32 totality & monotonic flag/threshold/zero-floor invariants.
    const st = policy.MissionPolicy{
        .flags = ziguard.any(u32),
        .min_total_replicas = ziguard.any(u32),
        .stake_quorum_pct = ziguard.any(u8),
        .max_stepdown_pct = ziguard.any(u8),
    };
    const args = policy.MissionPolicy{
        .flags = ziguard.any(u32),
        .min_total_replicas = ziguard.any(u32),
        .stake_quorum_pct = ziguard.any(u8),
        .max_stepdown_pct = ziguard.any(u8),
    };

    const ok = policy.passesRansomwareGuardPolicy(st, args);
    const prot = (st.flags & F.PROTECT_REPLICAS) != 0;
    const enc = (st.flags & F.FORBID_UNRATIFIED_ENCRYPT) != 0;

    if (ok) {
        if (prot) {
            ziguard.assert(
                (args.flags & F.PROTECT_REPLICAS) != 0,
                "INV-MSN-001: PROTECT_REPLICAS cannot be cleared once active",
            );
            ziguard.assert(
                args.max_stepdown_pct <= st.max_stepdown_pct,
                "INV-MSN-001: max_stepdown_pct cannot be relaxed",
            );
            ziguard.assert(
                args.stake_quorum_pct >= st.stake_quorum_pct,
                "INV-MSN-001: stake_quorum_pct cannot be lowered",
            );
            if (st.min_total_replicas > 0) {
                ziguard.assert(
                    args.min_total_replicas > 0,
                    "INV-MSN-001: protected replica floor cannot drop to zero",
                );
            }
        }
        if (enc) {
            ziguard.assert(
                (args.flags & F.FORBID_UNRATIFIED_ENCRYPT) != 0,
                "INV-MSN-001: FORBID_UNRATIFIED_ENCRYPT cannot be cleared",
            );
            ziguard.assert(
                (args.flags & destr) == 0,
                "INV-MSN-001: destructive encrypt/wipe blocked when protected",
            );
        }
    }

    ziguard.cover(ok and prot and enc and
        args.min_total_replicas >= st.min_total_replicas);
    ziguard.cover(!ok and prot and (args.flags & F.PROTECT_REPLICAS) == 0);
    ziguard.cover(!ok and prot and args.min_total_replicas == 0 and
        st.min_total_replicas > 0);
    ziguard.cover(!ok and enc and (args.flags & destr) != 0);
    ziguard.cover(ok and !prot and !enc);
}

pub export fn proof_mission_ransomware_stepdown_exact() void {
    const F = sbi.MissionFlags;
    const cur_r: u32 = ziguard.any(u8);
    const nxt_r: u32 = ziguard.any(u8);
    const sd = ziguard.anyRange(u8, 0, 100);
    const st = policy.MissionPolicy{
        .flags = F.PROTECT_REPLICAS,
        .min_total_replicas = cur_r,
        .stake_quorum_pct = 67,
        .max_stepdown_pct = sd,
    };
    const args = policy.MissionPolicy{
        .flags = F.PROTECT_REPLICAS,
        .min_total_replicas = nxt_r,
        .stake_quorum_pct = 67,
        .max_stepdown_pct = sd,
    };
    const ok = policy.passesRansomwareGuardPolicy(st, args);
    const exp = if (cur_r > 0 and nxt_r == 0)
        false
    else if (nxt_r < cur_r)
        (@as(u32, cur_r - nxt_r) * 100 <= @as(u32, cur_r) * @as(u32, sd))
    else
        true;
    ziguard.assert(
        ok == exp,
        "INV-MSN-001: replica stepdown matches exact max_stepdown_pct bound",
    );

    ziguard.cover(ok and nxt_r < cur_r);
    ziguard.cover(!ok and nxt_r > 0 and nxt_r < cur_r);
    ziguard.cover(ok and nxt_r >= cur_r);
}

pub export fn proof_mission_quorum_and_zero_bytes() void {
    // 1. Exact threshold, monotonicity, unanimity, and fail-closed checks.
    const pct_m = ziguard.anyRange(u8, 1, 100);
    const elig: u64 = ziguard.any(u8);
    const appr: u64 = ziguard.any(u8);
    const extra: u64 = ziguard.any(u8);
    const trunc = ziguard.any(bool);

    const t_m = policy.TallyResult{
        .eligible_stake_pages = elig,
        .approved_stake_pages = appr,
        .truncated = trunc,
    };
    const pass_m = policy.passesMissionQuorumPct(pct_m, t_m);

    if (trunc or elig == 0) {
        ziguard.assert(
            !pass_m,
            "INV-MSN-002: truncated or zero-eligible tally fails closed",
        );
    }
    if (appr == 0) {
        ziguard.assert(
            !pass_m,
            "INV-MSN-002: zero approved stake cannot pass non-zero quorum",
        );
    }
    if (pct_m == 100 and !trunc and elig > 0) {
        ziguard.assert(
            pass_m == (appr >= elig),
            "INV-MSN-002: 100% quorum requires unanimous eligible stake",
        );
    }

    var t_more = t_m;
    t_more.approved_stake_pages = appr + extra;
    if (pass_m) {
        ziguard.assert(
            policy.passesMissionQuorumPct(pct_m, t_more),
            "INV-MSN-002: passesMissionQuorum is monotonic in approved stake",
        );
    }
    const pct_strict =
        @min(@as(u8, 100), pct_m +| ziguard.anyRange(u8, 0, 50));
    if (!pass_m) {
        ziguard.assert(
            !policy.passesMissionQuorumPct(pct_strict, t_m),
            "INV-MSN-002: raising stake_quorum_pct cannot turn fail into pass",
        );
    }

    // 2. High-u64 boundary overflow freedom (no u128 overflow at maxInt(u64)).
    const t_hi = policy.TallyResult{
        .eligible_stake_pages = std.math.maxInt(u64),
        .approved_stake_pages = std.math.maxInt(u64),
        .truncated = false,
    };
    ziguard.assert(
        policy.passesMissionQuorumPct(100, t_hi),
        "INV-MSN-002: maxInt(u64) unanimous tally passes without overflow",
    );

    // 3. Exact biconditional for isZeroBytes on symbolic slice length 0..8.
    var buf: [8]u8 = undefined;
    for (0..8) |i| buf[i] = ziguard.any(u8);
    const len = ziguard.anyRange(usize, 0, 8);
    const got_zero = policy.isZeroBytes(buf[0..len]);
    var exp_zero = true;
    for (0..len) |i| {
        if (buf[i] != 0) exp_zero = false;
    }
    ziguard.assert(
        got_zero == exp_zero,
        "INV-MSN-003: isZeroBytes matches exact all-zero byte predicate",
    );

    ziguard.cover(pass_m and pct_m == 67);
    ziguard.cover(pass_m and pct_m == 100);
    ziguard.cover(!pass_m and trunc);
    ziguard.cover(!pass_m and elig == 0);
    ziguard.cover(!pass_m and !trunc and elig > 0);
    ziguard.cover(got_zero and len == 0);
    ziguard.cover(got_zero and len == 8);
    ziguard.cover(!got_zero and len > 0);
}

pub export fn proof_mission_retained_stake_conservation() void {
    const has_parent = ziguard.any(bool);
    const has_stake = ziguard.any(bool);
    const owned = ziguard.any(usize);

    const children = [3]policy.ChildStake{
        .{
            .valid = ziguard.any(bool),
            .has_voting_stake = ziguard.any(bool),
            .committed_ram_pages = ziguard.any(usize),
        },
        .{
            .valid = ziguard.any(bool),
            .has_voting_stake = ziguard.any(bool),
            .committed_ram_pages = ziguard.any(usize),
        },
        .{
            .valid = ziguard.any(bool),
            .has_voting_stake = ziguard.any(bool),
            .committed_ram_pages = ziguard.any(usize),
        },
    };

    var delegated: usize = 0;
    var exact_sum: u128 = 0;
    for (children) |ch| {
        delegated = policy.accumulateDelegatedStake(delegated, ch);
        if (ch.valid and ch.has_voting_stake) {
            exact_sum += ch.committed_ram_pages;
        }
    }

    const retained = policy.computeRetainedStake(
        has_parent,
        has_stake,
        owned,
        delegated,
    );

    ziguard.assert(
        retained <= owned,
        "INV-MSN-004: retained stake never exceeds owned committed RAM",
    );
    if (!has_parent or !has_stake) {
        ziguard.assert(
            retained == 0,
            "INV-MSN-004: root and non-voting guests hold zero voting stake",
        );
    } else if (exact_sum <= owned) {
        ziguard.assert(
            @as(u128, retained) + exact_sum == @as(u128, owned),
            "INV-MSN-004: parent retained + valid voter children == owned RAM",
        );
    } else {
        ziguard.assert(
            retained == 0,
            "INV-MSN-004: over-delegated stake saturates cleanly to zero",
        );
    }

    ziguard.cover(has_parent and has_stake and exact_sum > 0 and
        exact_sum < owned and !children[1].has_voting_stake);
    ziguard.cover(!has_parent and owned > 0);
    ziguard.cover(has_parent and !has_stake and owned > 0);
    ziguard.cover(has_parent and has_stake and exact_sum > owned);
}
