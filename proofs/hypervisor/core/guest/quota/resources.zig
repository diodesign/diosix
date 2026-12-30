// Formal verification 1-induction proofs for RAM (INV-QUO-003) and vCPU
// (INV-QUO-004) hierarchical quota conservation, reclaim, failover & totality.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const res = @import("hv").quota_resources;

pub const panic = ziguard.panic;

pub export fn proof_ram_induction_base_and_delegate() void {
    var parent = res.RamNode{
        .max_pages = ziguard.any(u64),
        .committed_pages = ziguard.any(u64),
        .delegated_pages = ziguard.any(u64),
        .own_used_pages = ziguard.any(u64),
    };
    var child = res.RamNode{
        .max_pages = ziguard.any(u64),
        .committed_pages = ziguard.any(u64),
        .delegated_pages = ziguard.any(u64),
        .own_used_pages = ziguard.any(u64),
    };
    const other = ziguard.any(u64);
    const req = ziguard.any(u64);
    // ASSUME(precondition): Inductive hypothesis assumes the RAM edge invariant
    // holds before delegateRam.
    ziguard.assume(res.satisfiesRamEdgeInvariant(parent, child, other));

    const p_before = parent;
    const c_before = child;
    const del_res = res.delegateRam(&parent, &child, req);
    if (del_res) |out| {
        ziguard.assert(
            child.max_pages == req and child.max_pages >= res.MIN_RAM_PAGES and
                child.max_pages >= child.delegated_pages,
            "INV-QUO-003: accepted delegateRam keeps child & grandchild cap",
        );
        ziguard.assert(
            parent.delegated_pages == other + req and
                parent.own_used_pages + parent.delegated_pages <=
                    parent.max_pages,
            "INV-QUO-003: delegateRam conserves parent RAM ceiling exactly",
        );
        if (out == .ok) {
            ziguard.assert(
                res.satisfiesRamEdgeInvariant(parent, child, other),
                "INV-QUO-003: ok delegateRam preserves full edge invariant",
            );
        } else {
            ziguard.assert(
                child.own_used_pages + child.delegated_pages > req,
                "INV-QUO-003: oom_terminate fires only when in-use > new cap",
            );
        }
    } else |_| {
        ziguard.assert(
            parent.delegated_pages == p_before.delegated_pages and
                child.max_pages == c_before.max_pages and
                child.committed_pages == c_before.committed_pages,
            "INV-QUO-003: rejected delegateRam mutates neither parent/child",
        );
    }

    const ok_ok = if (del_res) |o| o == .ok else |_| false;
    const ok_oom = if (del_res) |o| o == .oom_terminate else |_| false;
    const denied = if (del_res) |_| false else |_| true;
    ziguard.cover(ok_ok and req > c_before.max_pages);
    ziguard.cover(ok_oom and req < c_before.max_pages);
    ziguard.cover(denied and req > 0 and req < c_before.delegated_pages);
    ziguard.cover(denied and req == 0);
}

pub export fn proof_ram_reduce_and_reclaim() void {
    var parent = res.RamNode{
        .max_pages = ziguard.any(u64),
        .committed_pages = ziguard.any(u64),
        .delegated_pages = ziguard.any(u64),
        .own_used_pages = ziguard.any(u64),
    };
    var child = res.RamNode{
        .max_pages = ziguard.any(u64),
        .committed_pages = ziguard.any(u64),
        .delegated_pages = ziguard.any(u64),
        .own_used_pages = ziguard.any(u64),
    };
    const other = ziguard.any(u64);
    const req = ziguard.any(u64);
    // ASSUME(precondition): Inductive hypothesis assumes the RAM edge invariant
    // holds before reduceSelfRam and reclaimChildRam.
    ziguard.assume(res.satisfiesRamEdgeInvariant(parent, child, other));

    const c_before = child;
    const reduced = if (res.reduceSelfRam(&child, req)) |_| true else |_| false;
    if (reduced) {
        ziguard.assert(
            child.max_pages == req and req >= res.MIN_RAM_PAGES and
                req <= c_before.max_pages,
            "INV-QUO-003: reduceSelfRam shrinks ceiling within [1, old]",
        );
        ziguard.assert(
            res.satisfiesRamEdgeInvariant(parent, child, other),
            "INV-QUO-003: reduceSelfRam preserves edge invariant",
        );
    } else {
        ziguard.assert(
            child.max_pages == c_before.max_pages,
            "INV-QUO-003: rejected reduceSelfRam leaves ceiling unchanged",
        );
    }

    res.reclaimChildRam(&parent, &child);
    ziguard.assert(
        child.committed_pages == 0 and child.max_pages == 0 and
            parent.delegated_pages == other and
            res.satisfiesRamNodeInvariant(parent),
        "INV-QUO-003: reclaimChildRam refunds exact committed RAM safely",
    );

    ziguard.cover(reduced and req < c_before.max_pages);
    ziguard.cover(!reduced and req > c_before.max_pages);
    ziguard.cover(!reduced and req > 0 and req <= c_before.max_pages);
}

pub export fn proof_ram_failover_conservation() void {
    // 24-bit page counts cover up to 64 GiB RAM per node; full 64-bit u64
    // overflow totality is proven in `proof_ram_and_vcpu_full_totality`.
    const root_own: u64 = ziguard.any(u24);
    const stby_own: u64 = ziguard.any(u24);
    const stby_del: u64 = ziguard.any(u24);
    const stby_unused: u64 = ziguard.any(u24);
    const sib_com: u64 = ziguard.any(u24);
    const rest_com: u64 = ziguard.any(u24);
    const root_slack: u64 = ziguard.any(u24);

    const stby_max = stby_own + stby_del;
    const stby_com = stby_max + stby_unused;
    const del_all = stby_com + sib_com + rest_com;
    const root_max = root_own + del_all + root_slack;
    // ASSUME(precondition): Booted root VM always holds at least MIN_RAM_PAGES.
    ziguard.assume(root_max >= res.MIN_RAM_PAGES);

    var old_root = res.RamNode{
        .max_pages = root_max,
        .committed_pages = 0,
        .delegated_pages = del_all,
        .own_used_pages = root_own,
    };
    var standby = res.RamNode{
        .max_pages = stby_max,
        .committed_pages = stby_com,
        .delegated_pages = stby_del,
        .own_used_pages = stby_own,
    };
    const sibling = res.RamNode{
        .max_pages = sib_com,
        .committed_pages = sib_com,
        .delegated_pages = 0,
        .own_used_pages = 0,
    };

    res.promoteStandbyRootRam(&old_root, &standby);
    ziguard.assert(
        standby.max_pages == root_max and
            standby.committed_pages == stby_com and
            res.satisfiesRamNodeInvariant(standby),
        "INV-QUO-003: promoteStandbyRootRam inherits ceiling & preserves stake",
    );
    const rep_ok = if (res.reparentChildRam(&old_root, &standby, &sibling)) |_|
        true
    else |_|
        false;
    ziguard.assert(
        rep_ok and
            standby.own_used_pages + standby.delegated_pages + rest_com <=
                root_max and
            res.satisfiesRamNodeInvariant(standby) and
            res.satisfiesRamNodeInvariant(old_root),
        "INV-QUO-003: failover reparentChildRam conserves RAM under root cap",
    );

    ziguard.cover(stby_del > 0 and sib_com > 0 and rest_com > 0);
    ziguard.cover(del_all == root_max and root_own == 0);
}

pub export fn proof_vcpu_induction_base_and_delegate() void {
    const r_max = ziguard.anyRange(u32, 1, res.MAX_GUEST_VCPUS);
    const r_own = ziguard.anyRange(u32, 0, res.MAX_GUEST_VCPUS);
    // ASSUME(precondition): Reachable parent vCPUs never exceed max_vcpus.
    ziguard.assume(r_own <= r_max);
    var p_init = res.VcpuNode{
        .max_vcpus = r_max,
        .used_vcpus = r_own,
        .own_vcpus = r_own,
    };
    const init_v = ziguard.any(u32);
    if (res.grantInitialChildVcpus(&p_init, init_v)) |ch| {
        ziguard.assert(
            res.satisfiesVcpuEdgeInvariant(p_init, ch, 0),
            "INV-QUO-004: grantInitialChildVcpus preserves edge invariant",
        );
    } else |_| {
        ziguard.assert(
            p_init.used_vcpus == r_own,
            "INV-QUO-004: failed grantInitialChildVcpus does not mutate",
        );
    }

    var parent = res.VcpuNode{
        .max_vcpus = ziguard.any(u32),
        .used_vcpus = ziguard.any(u32),
        .own_vcpus = ziguard.any(u32),
    };
    var child = res.VcpuNode{
        .max_vcpus = ziguard.any(u32),
        .used_vcpus = ziguard.any(u32),
        .own_vcpus = ziguard.any(u32),
    };
    const other = ziguard.any(u32);
    const req = ziguard.any(u32);
    const grow = ziguard.any(bool);
    // ASSUME(precondition): Inductive hypothesis assumes the vCPU edge
    // invariant holds before delegateVcpus.
    ziguard.assume(res.satisfiesVcpuEdgeInvariant(parent, child, other));

    const p_before = parent;
    const c_before = child;
    const del_res = res.delegateVcpus(&parent, &child, req, grow);
    if (del_res) |added| {
        ziguard.assert(
            child.max_vcpus <= parent.max_vcpus and
                child.max_vcpus <= res.MAX_GUEST_VCPUS and
                child.max_vcpus >= 1,
            "INV-QUO-004: accepted delegateVcpus bounds child within [1, max]",
        );
        ziguard.assert(
            res.satisfiesVcpuEdgeInvariant(parent, child, other),
            "INV-QUO-004: delegateVcpus preserves vCPU edge invariant",
        );
        ziguard.assert(
            parent.used_vcpus == p_before.used_vcpus + added and
                child.own_vcpus == c_before.own_vcpus + added,
            "INV-QUO-004: delegateVcpus accounts added vCores without leak",
        );
    } else |_| {
        ziguard.assert(
            parent.used_vcpus == p_before.used_vcpus and
                child.max_vcpus == c_before.max_vcpus and
                child.used_vcpus == c_before.used_vcpus and
                child.own_vcpus == c_before.own_vcpus,
            "INV-QUO-004: rejected delegateVcpus mutates neither node",
        );
    }

    const ok = if (del_res) |_| true else |_| false;
    ziguard.cover(ok and grow and child.own_vcpus > c_before.own_vcpus);
    ziguard.cover(ok and !grow and child.max_vcpus < c_before.max_vcpus);
    ziguard.cover(!ok and req == 0);
    ziguard.cover(!ok and req > 0 and req <= res.MAX_GUEST_VCPUS);
}

pub export fn proof_vcpu_reduce_reclaim_and_failover() void {
    const parent = res.VcpuNode{
        .max_vcpus = ziguard.any(u32),
        .used_vcpus = ziguard.any(u32),
        .own_vcpus = ziguard.any(u32),
    };
    var child = res.VcpuNode{
        .max_vcpus = ziguard.any(u32),
        .used_vcpus = ziguard.any(u32),
        .own_vcpus = ziguard.any(u32),
    };
    const other = ziguard.any(u32);
    const req = ziguard.any(u32);
    // ASSUME(precondition): Inductive hypothesis assumes the vCPU edge
    // invariant holds before reduceSelfVcpus.
    ziguard.assume(res.satisfiesVcpuEdgeInvariant(parent, child, other));

    const c_before = child;
    const reduced = if (res.reduceSelfVcpus(&child, req)) |_|
        true
    else |_|
        false;
    if (reduced) {
        ziguard.assert(
            child.max_vcpus <= c_before.max_vcpus and
                res.satisfiesVcpuEdgeInvariant(parent, child, other),
            "INV-QUO-004: reduceSelfVcpus shrinks ceiling & keeps invariant",
        );
    } else {
        ziguard.assert(
            child.max_vcpus == c_before.max_vcpus,
            "INV-QUO-004: rejected reduceSelfVcpus leaves ceiling unchanged",
        );
    }

    // Standby Root failover vCPU conservation.
    const root_max = ziguard.anyRange(u32, 1, res.MAX_GUEST_VCPUS);
    const root_own = ziguard.anyRange(u32, 0, res.MAX_GUEST_VCPUS);
    const stby_used = ziguard.anyRange(u32, 0, res.MAX_GUEST_VCPUS);
    const stby_own = ziguard.anyRange(u32, 0, res.MAX_GUEST_VCPUS);
    const sib_used = ziguard.anyRange(u32, 0, res.MAX_GUEST_VCPUS);
    const rest_used = ziguard.anyRange(u32, 0, res.MAX_GUEST_VCPUS);

    // ASSUME(precondition): Standby own vCPUs never exceed subtree used vCPUs.
    ziguard.assume(stby_own <= stby_used);
    // ASSUME(precondition): Old root vCPU conservation invariant holds prior to
    // standby failover.
    ziguard.assume(root_own + stby_used + sib_used + rest_used <= root_max);

    var old_root = res.VcpuNode{
        .max_vcpus = root_max,
        .used_vcpus = root_own + stby_used + sib_used + rest_used,
        .own_vcpus = root_own,
    };
    var standby = res.VcpuNode{
        .max_vcpus = stby_used,
        .used_vcpus = stby_used,
        .own_vcpus = stby_own,
    };
    const sibling = res.VcpuNode{
        .max_vcpus = sib_used,
        .used_vcpus = sib_used,
        .own_vcpus = sib_used,
    };

    res.promoteStandbyRootVcpus(&old_root, &standby);
    ziguard.assert(
        standby.max_vcpus == root_max and
            res.satisfiesVcpuNodeInvariant(standby),
        "INV-QUO-004: promoteStandbyRootVcpus inherits ceiling safely",
    );
    const rep_ok =
        if (res.reparentChildVcpus(&old_root, &standby, &sibling)) |delta|
            delta == sibling.used_vcpus
        else |_|
            false;
    ziguard.assert(
        rep_ok and
            standby.used_vcpus + rest_used <= root_max and
            res.satisfiesVcpuNodeInvariant(standby) and
            res.satisfiesVcpuNodeInvariant(old_root),
        "INV-QUO-004: failover reparentChildVcpus conserves vCPU ceiling",
    );

    ziguard.cover(reduced and child.max_vcpus < c_before.max_vcpus);
    ziguard.cover(!reduced and req > 0 and req < c_before.used_vcpus);
    ziguard.cover(stby_used > 0 and sib_used > 0 and rest_used > 0);
}

pub export fn proof_ram_and_vcpu_full_totality() void {
    var r_p = res.RamNode{
        .max_pages = ziguard.any(u64),
        .committed_pages = ziguard.any(u64),
        .delegated_pages = ziguard.any(u64),
        .own_used_pages = ziguard.any(u64),
    };
    var r_c = res.RamNode{
        .max_pages = ziguard.any(u64),
        .committed_pages = ziguard.any(u64),
        .delegated_pages = ziguard.any(u64),
        .own_used_pages = ziguard.any(u64),
    };
    const req_ram = ziguard.any(u64);
    const bytes = ziguard.any(u64);
    if (res.ramPagesToBytes(req_ram)) |b| {
        ziguard.assert(
            res.ramBytesToPages(b) == req_ram,
            "INV-QUO-003: ramPagesToBytes/ramBytesToPages round-trips cleanly",
        );
    }
    const avail = res.computeAvailRamPages(
        r_p.max_pages,
        r_p.own_used_pages,
        r_p.delegated_pages,
        r_c.committed_pages,
        bytes,
    );
    ziguard.assert(
        avail <= r_p.max_pages,
        "INV-QUO-003: computeAvailRamPages never exceeds parent ceiling",
    );
    _ = res.delegateRam(&r_p, &r_c, req_ram) catch {};
    _ = res.reduceSelfRam(&r_c, req_ram) catch {};
    res.promoteStandbyRootRam(&r_p, &r_c);
    _ = res.reparentChildRam(&r_p, &r_c, &r_c) catch {};
    res.reclaimChildRam(&r_p, &r_c);

    var v_p = res.VcpuNode{
        .max_vcpus = ziguard.any(u32),
        .used_vcpus = ziguard.any(u32),
        .own_vcpus = ziguard.any(u32),
    };
    var v_c = res.VcpuNode{
        .max_vcpus = ziguard.any(u32),
        .used_vcpus = ziguard.any(u32),
        .own_vcpus = ziguard.any(u32),
    };
    const req_v = ziguard.any(u32);
    _ = res.grantInitialChildVcpus(&v_p, req_v) catch {};
    _ = res.delegateVcpus(&v_p, &v_c, req_v, ziguard.any(bool)) catch {};
    _ = res.reduceSelfVcpus(&v_c, req_v) catch {};
    res.promoteStandbyRootVcpus(&v_p, &v_c);
    _ = res.reparentChildVcpus(&v_p, &v_c, &v_c) catch {};

    ziguard.cover(req_ram == std.math.maxInt(u64));
    ziguard.cover(req_v == std.math.maxInt(u32));
}
