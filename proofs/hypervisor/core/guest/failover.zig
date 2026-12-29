// Formal verification proofs for Standby Root failover reparenting & epochs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const plan = @import("hv").failover_plan;
const quorum = @import("hv").charter_quorum;

pub const panic = ziguard.panic;

pub export fn proof_failover_eligibility_capacity_and_depth() void {
    // 1. Fail-closed Standby Root promotion eligibility gate.
    const pre = plan.PromotionPrecheck{
        .old_root_active = ziguard.any(bool),
        .old_root_has_parent = ziguard.any(bool),
        .standby_is_standby_root = ziguard.any(bool),
        .standby_valid = ziguard.any(bool),
        .standby_parent_is_old_root = ziguard.any(bool),
        .standby_jailed = ziguard.any(bool),
    };
    const elig = plan.canPromoteStandby(pre);
    const exp_elig = pre.old_root_active and !pre.old_root_has_parent and
        pre.standby_is_standby_root and pre.standby_valid and
        pre.standby_parent_is_old_root and !pre.standby_jailed;
    ziguard.assert(
        elig == exp_elig,
        "INV-FLV-001: canPromoteStandby enforces all root & standby gates",
    );

    // 2. Overflow-free handle capacity pre-check across all usize.
    const max_h = ziguard.any(usize);
    const used_h = ziguard.any(usize);
    const need_h = ziguard.any(usize);
    const cap_ok = plan.hasSlotCapacity(max_h, used_h, need_h);
    if (used_h >= max_h) {
        ziguard.assert(
            cap_ok == (need_h == 0),
            "INV-FLV-002: full/over-used table permits only zero transfers",
        );
    } else {
        ziguard.assert(
            cap_ok == (need_h <= max_h - used_h),
            "INV-FLV-002: hasSlotCapacity exact without arithmetic overflow",
        );
    }

    // 3. MAX_REPARENT_DEPTH strict termination across all usize depths.
    const depth = ziguard.any(usize);
    const next_d = plan.nextReparentDepth(depth);
    if (depth < plan.MAX_REPARENT_DEPTH) {
        ziguard.assert(
            next_d != null and next_d.? == depth + 1 and
                next_d.? <= plan.MAX_REPARENT_DEPTH,
            "INV-FLV-003: nextReparentDepth increments strictly up to limit",
        );
    } else {
        ziguard.assert(
            next_d == null,
            "INV-FLV-003: nextReparentDepth halts at >= MAX_REPARENT_DEPTH",
        );
    }

    ziguard.cover(elig);
    ziguard.cover(!elig and pre.standby_jailed and pre.standby_valid);
    ziguard.cover(cap_ok and used_h < max_h and need_h > 0);
    ziguard.cover(!cap_ok and used_h > max_h and need_h > 0);
    ziguard.cover(depth == 0);
    ziguard.cover(depth == plan.MAX_REPARENT_DEPTH - 1);
    ziguard.cover(depth == plan.MAX_REPARENT_DEPTH);
    ziguard.cover(depth == std.math.maxInt(usize));
}

pub export fn proof_failover_static_cid_and_upstream_remap() void {
    // 1. Static CID slot preservation is bijective and collision-free.
    const static_n = ziguard.anyRange(usize, 1, 64);
    const cid1 = ziguard.any(usize);
    const cid2 = ziguard.any(usize);

    const idx1 = plan.staticCidSlotIndex(cid1, static_n);
    const idx2 = plan.staticCidSlotIndex(cid2, static_n);
    const in1 = cid1 >= sbi.CID_FIRST_CHILD and
        cid1 - sbi.CID_FIRST_CHILD < static_n;
    ziguard.assert(
        (idx1 != null) == in1,
        "INV-FLV-004: staticCidSlotIndex accepts iff in [2, 2+static_n)",
    );
    if (idx1) |slot1| {
        ziguard.assert(
            slot1 < static_n and slot1 + sbi.CID_FIRST_CHILD == cid1,
            "INV-FLV-004: staticCidSlotIndex round-trips exact child CID",
        );
        if (idx2) |slot2| {
            if (cid1 != cid2) {
                ziguard.assert(
                    slot1 != slot2,
                    "INV-FLV-004: distinct child CIDs never share static slot",
                );
            }
        }
    }

    // 2. RemapFallback(4) bounds and resolveNetUpstreamCid precedence.
    var fb = plan.RemapFallback(4){};
    var pushed_cnt: usize = 0;
    for (0..5) |_| {
        const old_c = ziguard.anyRange(usize, 2, 10);
        const new_c = ziguard.anyRange(usize, 2, 10);
        const before_len = fb.len;
        const ok = fb.push(old_c, new_c);
        if (old_c == new_c or before_len >= 4) {
            ziguard.assert(
                !ok and fb.len == before_len,
                "INV-FLV-005: RemapFallback rejects identity or full push",
            );
        } else {
            ziguard.assert(
                ok and fb.len == before_len + 1 and
                    fb.entries[before_len].old_cid == old_c and
                    fb.entries[before_len].new_cid == new_c,
                "INV-FLV-005: RemapFallback records remap within capacity",
            );
            pushed_cnt += 1;
        }
    }
    ziguard.assert(
        fb.len == pushed_cnt and fb.len <= 4,
        "INV-FLV-005: RemapFallback length never exceeds capacity",
    );

    const dyn = [2]plan.CidRemap{
        .{
            .old_cid = ziguard.anyRange(usize, 2, 10),
            .new_cid = ziguard.anyRange(usize, 2, 10),
        },
        .{
            .old_cid = ziguard.anyRange(usize, 2, 10),
            .new_cid = ziguard.anyRange(usize, 2, 10),
        },
    };
    const up = ziguard.anyRange(usize, 0, 11);
    const resolved = plan.resolveNetUpstreamCid(up, &dyn, fb.slice());

    if (up == 0) {
        ziguard.assert(
            resolved == null,
            "INV-FLV-005: upstream CID 0 (parent/direct) is never remapped",
        );
    } else if (up == dyn[0].old_cid) {
        ziguard.assert(
            resolved != null and resolved.? == dyn[0].new_cid,
            "INV-FLV-005: dynamic remap entry 0 takes precedence",
        );
    } else if (up == dyn[1].old_cid) {
        ziguard.assert(
            resolved != null and resolved.? == dyn[1].new_cid,
            "INV-FLV-005: dynamic remap entry 1 takes precedence over fallback",
        );
    } else {
        var exp_fb: ?usize = null;
        for (fb.slice()) |r| {
            if (up == r.old_cid) {
                exp_fb = r.new_cid;
                break;
            }
        }
        ziguard.assert(
            resolved == exp_fb,
            "INV-FLV-005: fallback remap matches first recorded entry or null",
        );
    }

    ziguard.cover(idx1 != null and idx2 != null and cid1 != cid2);
    ziguard.cover(idx1 == null and cid1 < sbi.CID_FIRST_CHILD);
    ziguard.cover(fb.len == 4);
    ziguard.cover(up == 0);
    ziguard.cover(up != 0 and up == dyn[0].old_cid);
    ziguard.cover(up != 0 and up != dyn[0].old_cid and up != dyn[1].old_cid and
        resolved != null);
    ziguard.cover(up != 0 and resolved == null);
}

pub export fn proof_failover_epoch_monotonic() void {
    var st = quorum.QuorumState{};
    const before = ziguard.any(u64);
    st.failover_epoch = before;

    const after1 = st.incrementFailoverEpoch();
    ziguard.assert(
        st.failover_epoch == after1 and after1 >= before,
        "INV-FLV-006: failover_epoch is monotonically non-decreasing",
    );
    if (before < std.math.maxInt(u64)) {
        ziguard.assert(
            after1 == before + 1,
            "INV-FLV-006: failover_epoch increments strictly below maxInt",
        );
    } else {
        ziguard.assert(
            after1 == std.math.maxInt(u64),
            "INV-FLV-006: failover_epoch saturates at maxInt without wrap",
        );
    }

    const after2 = st.incrementFailoverEpoch();
    ziguard.assert(
        st.failover_epoch == after2 and after2 >= after1 and after2 >= before,
        "INV-FLV-006: consecutive failover epochs remain monotonic",
    );

    ziguard.cover(before == 0);
    ziguard.cover(before > 0 and before < std.math.maxInt(u64) - 1);
    ziguard.cover(before == std.math.maxInt(u64) - 1);
    ziguard.cover(before == std.math.maxInt(u64));
}
