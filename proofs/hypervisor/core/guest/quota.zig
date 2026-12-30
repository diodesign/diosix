// Formal verification proofs for GAP-113 pCPU delegation 1-induction.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const pcpu = @import("hv").quota_pcpu;

pub const panic = ziguard.panic;

pub export fn proof_pcpu_induction_base() void {
    const root = pcpu.initRoot();
    ziguard.assert(
        pcpu.satisfiesNodeInvariant(root),
        "INV-QUO-002: initial Root pCPU state satisfies node invariant",
    );

    const p_quota = ziguard.anyRange(u32, 0, 1023);
    const p_com = ziguard.anyRange(u32, 0, 1023);
    const p_del = ziguard.anyRange(u32, 0, 1023);
    var parent = pcpu.PcpuNode{
        .quota_pct = p_quota,
        .committed_pct = p_com,
        .delegated_pct = p_del,
    };
    // ASSUME(precondition): Inductive hypothesis assumes parent holds node
    // invariant before granting an initial child.
    ziguard.assume(pcpu.satisfiesNodeInvariant(parent));

    const snap = parent;
    if (pcpu.grantInitialChild(&parent)) |child| {
        ziguard.assert(
            child.quota_pct >= 1,
            "INV-QUO-002: initial child grant is always >= 1%",
        );
        ziguard.assert(
            pcpu.satisfiesEdgeInvariant(parent, child, snap.delegated_pct),
            "INV-QUO-002: grantInitialChild preserves edge invariant",
        );
        ziguard.assert(
            parent.delegated_pct == snap.delegated_pct + child.committed_pct,
            "INV-QUO-002: grantInitialChild conserves delegated sum",
        );
        const share = pcpu.effectiveSelfShareBp(
            pcpu.FULL_SHARE_BP,
            parent.quota_pct,
            parent.delegated_pct,
        );
        ziguard.assert(
            share >= pcpu.MIN_SHARE_BP and share <= pcpu.FULL_SHARE_BP,
            "INV-QUO-002: retained self share stays in [MIN, FULL] bp",
        );
    } else |_| {
        ziguard.assert(
            parent.delegated_pct == snap.delegated_pct and
                parent.quota_pct == snap.quota_pct,
            "INV-QUO-002: failed grantInitialChild does not mutate parent",
        );
        ziguard.assert(
            snap.delegated_pct >= pcpu.maxDelegable(snap.quota_pct),
            "INV-QUO-002: grantInitialChild fails only at delegation cap",
        );
    }

    ziguard.cover(snap.quota_pct == 100 and snap.delegated_pct == 0);
    ziguard.cover(snap.quota_pct == 100 and snap.delegated_pct == 85);
    ziguard.cover(snap.quota_pct == 100 and snap.delegated_pct == 90);
}

pub export fn proof_pcpu_delegate_step_inductive() void {
    const p_quota = ziguard.anyRange(u32, 0, 1023);
    const p_com = ziguard.anyRange(u32, 0, 1023);
    const p_del = ziguard.anyRange(u32, 0, 1023);
    const c_quota = ziguard.anyRange(u32, 0, 1023);
    const c_com = ziguard.anyRange(u32, 0, 1023);
    const c_del = ziguard.anyRange(u32, 0, 1023);
    const other = ziguard.anyRange(u32, 0, 1023);
    const req = ziguard.anyRange(u32, 0, 1023);

    var parent = pcpu.PcpuNode{
        .quota_pct = p_quota,
        .committed_pct = p_com,
        .delegated_pct = p_del,
    };
    var child = pcpu.PcpuNode{
        .quota_pct = c_quota,
        .committed_pct = c_com,
        .delegated_pct = c_del,
    };
    // ASSUME(precondition): Inductive hypothesis assumes the parent-child edge
    // invariant holds before delegateChild.
    ziguard.assume(pcpu.satisfiesEdgeInvariant(parent, child, other));

    const p_before = parent;
    const c_before = child;
    const ok = if (pcpu.delegateChild(&parent, &child, req)) |_|
        true
    else |_|
        false;

    if (ok) {
        ziguard.assert(
            child.quota_pct == req and child.quota_pct >= 1,
            "INV-QUO-002: accepted delegateChild sets child >= 1%",
        );
        ziguard.assert(
            pcpu.satisfiesEdgeInvariant(parent, child, other),
            "INV-QUO-002: delegateChild preserves edge invariant",
        );
        ziguard.assert(
            parent.delegated_pct == other + req,
            "INV-QUO-002: delegateChild updates delegated sum exactly",
        );
    } else {
        ziguard.assert(
            parent.delegated_pct == p_before.delegated_pct and
                child.quota_pct == c_before.quota_pct and
                child.committed_pct == c_before.committed_pct,
            "INV-QUO-002: rejected delegateChild mutates neither node",
        );
    }

    ziguard.cover(ok and req > c_before.quota_pct);
    ziguard.cover(ok and req < c_before.quota_pct);
    ziguard.cover(!ok and req == 0);
    ziguard.cover(!ok and req > 0);
}

pub export fn proof_pcpu_reduce_self_and_reclaim_inductive() void {
    const p_quota = ziguard.anyRange(u32, 0, 1023);
    const p_com = ziguard.anyRange(u32, 0, 1023);
    const p_del = ziguard.anyRange(u32, 0, 1023);
    const c_quota = ziguard.anyRange(u32, 0, 1023);
    const c_com = ziguard.anyRange(u32, 0, 1023);
    const c_del = ziguard.anyRange(u32, 0, 1023);
    const other = ziguard.anyRange(u32, 0, 1023);
    const req = ziguard.anyRange(u32, 0, 1023);

    var parent = pcpu.PcpuNode{
        .quota_pct = p_quota,
        .committed_pct = p_com,
        .delegated_pct = p_del,
    };
    var child = pcpu.PcpuNode{
        .quota_pct = c_quota,
        .committed_pct = c_com,
        .delegated_pct = c_del,
    };
    // ASSUME(precondition): Inductive hypothesis assumes the parent-child edge
    // invariant holds before reduceSelf and reclaimChild.
    ziguard.assume(pcpu.satisfiesEdgeInvariant(parent, child, other));

    const c_before = child;
    const reduced = if (pcpu.reduceSelf(&child, req)) |_| true else |_| false;
    if (reduced) {
        ziguard.assert(
            child.quota_pct == req and req >= 1 and req <= c_before.quota_pct,
            "INV-QUO-002: reduceSelf shrinks quota within [1, old]",
        );
        ziguard.assert(
            pcpu.satisfiesEdgeInvariant(parent, child, other),
            "INV-QUO-002: reduceSelf preserves edge invariant",
        );
    } else {
        ziguard.assert(
            child.quota_pct == c_before.quota_pct,
            "INV-QUO-002: rejected reduceSelf leaves quota unchanged",
        );
    }

    pcpu.reclaimChild(&parent, &child);
    ziguard.assert(
        child.quota_pct == 0 and child.committed_pct == 0,
        "INV-QUO-002: reclaimChild zeroes child quota and committed",
    );
    ziguard.assert(
        parent.delegated_pct == other,
        "INV-QUO-002: reclaimChild refunds exact committed share",
    );
    ziguard.assert(
        pcpu.satisfiesNodeInvariant(parent),
        "INV-QUO-002: reclaimChild preserves parent node invariant",
    );

    ziguard.cover(reduced and req < c_before.quota_pct);
    ziguard.cover(!reduced and req > c_before.quota_pct);
    ziguard.cover(!reduced and req > 0 and req <= c_before.quota_pct);
}

pub export fn proof_pcpu_failover_conservation_inductive() void {
    var old_root = pcpu.initRoot();
    const stby_com = ziguard.anyRange(u32, 1, 90);
    const stby_quota = ziguard.anyRange(u32, 1, 90);
    const stby_del = ziguard.anyRange(u32, 0, 90);
    const sib_com = ziguard.anyRange(u32, 0, 90);
    const other_rest = ziguard.anyRange(u32, 0, 90);

    // ASSUME(precondition): Standby edge invariant keeps quota <= committed.
    ziguard.assume(stby_quota <= stby_com);
    // ASSUME(precondition): Old root delegated shares stay within the 90% cap.
    ziguard.assume(stby_com + sib_com + other_rest <= 90);
    old_root.delegated_pct = stby_com + sib_com + other_rest;

    var standby = pcpu.PcpuNode{
        .quota_pct = stby_quota,
        .committed_pct = stby_com,
        .delegated_pct = stby_del,
    };
    // ASSUME(precondition): Inductive hypothesis assumes standby satisfies the
    // node invariant before promotion.
    ziguard.assume(pcpu.satisfiesNodeInvariant(standby));

    const sibling = pcpu.PcpuNode{
        .quota_pct = sib_com,
        .committed_pct = sib_com,
        .delegated_pct = 0,
    };

    pcpu.promoteStandbyRoot(&old_root, &standby);
    ziguard.assert(
        standby.quota_pct == 100 and standby.committed_pct == 0,
        "INV-QUO-002: promoted Standby Root gets 100% root quota",
    );
    ziguard.assert(
        pcpu.satisfiesNodeInvariant(standby),
        "INV-QUO-002: promoted Standby Root satisfies node invariant",
    );

    const rep_ok = if (pcpu.reparentChild(&old_root, &standby, &sibling)) |_|
        true
    else |_|
        false;
    ziguard.assert(
        rep_ok,
        "INV-QUO-002: failover reparentChild always fits under 90% root cap",
    );
    ziguard.assert(
        standby.delegated_pct + other_rest <= 90,
        "INV-QUO-002: failover conserves delegated sum <= 90% cap",
    );
    ziguard.assert(
        pcpu.satisfiesNodeInvariant(standby) and
            pcpu.satisfiesNodeInvariant(old_root),
        "INV-QUO-002: failover preserves both root node invariants",
    );

    ziguard.cover(stby_del > 0 and sib_com > 0);
    ziguard.cover(stby_com + sib_com + other_rest == 90);
}

pub export fn proof_pcpu_full_u32_totality() void {
    var parent = pcpu.PcpuNode{
        .quota_pct = ziguard.any(u32),
        .committed_pct = ziguard.any(u32),
        .delegated_pct = ziguard.any(u32),
    };
    var child = pcpu.PcpuNode{
        .quota_pct = ziguard.any(u32),
        .committed_pct = ziguard.any(u32),
        .delegated_pct = ziguard.any(u32),
    };
    const req = ziguard.any(u32);
    const sub_bp = ziguard.any(u64);

    _ = pcpu.delegateChild(&parent, &child, req) catch {};
    _ = pcpu.reduceSelf(&child, req) catch {};
    _ = pcpu.reparentChild(&parent, &child, &child) catch {};
    pcpu.reclaimChild(&parent, &child);

    const share = pcpu.effectiveSelfShareBp(
        sub_bp,
        parent.quota_pct,
        parent.delegated_pct,
    );
    ziguard.assert(
        share >= pcpu.MIN_SHARE_BP and share <= pcpu.FULL_SHARE_BP,
        "INV-QUO-002: effectiveSelfShareBp never overflows or drops below 1%",
    );

    ziguard.cover(req == std.math.maxInt(u32));
    ziguard.cover(sub_bp == std.math.maxInt(u64));
}
