// Formal verification proofs for atomic QuotaSet snapshot, delegation, and
// Standby Root failover adapters (`core/guest/quota/nodes.zig`,
// INV-QUO-013..014).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const quota = hv.guest_quota;
const nodes = hv.guest_quota_nodes;
const pcpu = hv.quota_pcpu;
const res = hv.quota_resources;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_nodes_snapshot_and_delegate_adapters() void {
    // 1. Atomic snapshot load/store round-trips & clamping across full domain.
    var qs = quota.QuotaSet{
        .max_ram_pages = ziguard.any(usize),
        .used_ram_pages = ziguard.any(usize),
        .committed_ram_pages = ziguard.any(usize),
        .delegated_ram_pages = ziguard.any(usize),
        .max_vcpus = ziguard.any(usize),
        .used_vcpus = ziguard.any(usize),
        .pcpu_quota_pct = ziguard.any(u32),
        .committed_pcpu_pct = ziguard.any(u32),
        .delegated_pcpu_pct = ziguard.any(u32),
    };
    const own_u = ziguard.any(u64);
    const rn = nodes.loadRamNodeFromSet(&qs, own_u);
    ziguard.assert(
        rn.max_pages == qs.max_ram_pages and
            rn.committed_pages == qs.committed_ram_pages and
            rn.delegated_pages == qs.delegated_ram_pages and
            rn.own_used_pages == own_u,
        "INV-QUO-013: loadRamNodeFromSet snapshots all RAM fields exactly",
    );

    const own_v = ziguard.any(usize);
    const vn = nodes.loadVcpuNodeFromSet(&qs, own_v);
    ziguard.assert(
        vn.max_vcpus <= res.MAX_GUEST_VCPUS and
            vn.max_vcpus == @min(qs.max_vcpus, res.MAX_GUEST_VCPUS) and
            vn.used_vcpus == @min(qs.used_vcpus, std.math.maxInt(u32)) and
            vn.own_vcpus == @min(own_v, std.math.maxInt(u32)),
        "INV-QUO-013: loadVcpuNodeFromSet clamps vCPU counters without panic",
    );

    const pn_in = pcpu.PcpuNode{
        .quota_pct = ziguard.any(u32),
        .committed_pct = ziguard.any(u32),
        .delegated_pct = ziguard.any(u32),
    };
    nodes.storePcpuNodeToSet(&qs, pn_in);
    const pn_out = nodes.loadPcpuNodeFromSet(&qs);
    ziguard.assert(
        pn_out.quota_pct == pn_in.quota_pct and
            pn_out.committed_pct == pn_in.committed_pct and
            pn_out.delegated_pct == pn_in.delegated_pct,
        "INV-QUO-013: storePcpuNodeToSet/loadPcpuNodeFromSet round-trip exact",
    );

    // 2. End-to-end delegate adapter composition with resources.delegateRam.
    const tgt_q = quota.QuotaSet{
        .max_ram_pages = ziguard.any(usize),
        .used_ram_pages = ziguard.any(usize),
        .committed_ram_pages = ziguard.any(usize),
        .delegated_ram_pages = ziguard.any(usize),
    };
    const avail_raw = ziguard.any(usize);
    const p_raw = nodes.loadParentRamForDelegateFromSets(
        &qs,
        &tgt_q,
        avail_raw,
    );
    ziguard.assert(
        p_raw.own_used_pages <= qs.max_ram_pages,
        "INV-QUO-013: loadParentRamForDelegateFromSets never exceeds max",
    );

    const other_del = qs.delegated_ram_pages -| tgt_q.committed_ram_pages;
    const max_avail = qs.max_ram_pages -| other_del;
    const avail = @min(avail_raw, max_avail);
    var p_del = nodes.loadParentRamForDelegateFromSets(&qs, &tgt_q, avail);

    const pmp_started = ziguard.any(bool);
    const range_sz = ziguard.any(usize);
    var c_del = nodes.loadChildRamForDelegateFromSet(
        &tgt_q,
        pmp_started,
        range_sz,
    );
    const pmp_pages: usize = if (pmp_started)
        @intCast(res.ramBytesToPages(range_sz))
    else
        0;
    const floor_in_use = @max(tgt_q.used_ram_pages, pmp_pages);
    ziguard.assert(
        c_del.own_used_pages == (floor_in_use -| tgt_q.delegated_ram_pages),
        "INV-QUO-013: loadChildRamForDelegateFromSet preserves PMP RAM floor",
    );

    const req_ram = ziguard.any(u64);
    const del_res = res.delegateRam(&p_del, &c_del, req_ram);
    if (req_ram > avail) {
        ziguard.assert(
            if (del_res) |_| false else |e| e == error.AccessDenied,
            "INV-QUO-013: delegateRam denies req_ram > avail (no overcommit)",
        );
    }
    if (del_res) |outcome| {
        const expect_oom = req_ram < floor_in_use;
        ziguard.assert(
            req_ram >= res.MIN_RAM_PAGES and req_ram <= avail and
                req_ram >= tgt_q.delegated_ram_pages and
                (outcome == .oom_terminate) == expect_oom,
            "INV-QUO-013: delegateRam OOM-terminates iff req < max(used, pmp)",
        );
    } else |_| {}

    ziguard.cover(qs.max_vcpus > res.MAX_GUEST_VCPUS);
    ziguard.cover(req_ram > avail and req_ram <= max_avail);
    ziguard.cover(if (del_res) |o|
        o == .oom_terminate and pmp_started and pmp_pages > tgt_q.used_ram_pages
    else |_|
        false);
    ziguard.cover(if (del_res) |o|
        o == .oom_terminate and !pmp_started
    else |_|
        false);
    ziguard.cover(if (del_res) |o| o == .ok else |_| false);
}

pub export fn proof_nodes_failover_promote_and_reparent_conservation() void {
    // 1. Inductive Standby Root failover conservation across pCPU, RAM, & vCPU.
    const stby_pcpu_com = ziguard.anyRange(u32, 1, 90);
    const stby_pcpu_q = ziguard.anyRange(u32, 1, 90);
    const stby_pcpu_del = ziguard.anyRange(u32, 0, 90);
    const sib_pcpu_com = ziguard.anyRange(u32, 0, 90);
    // ASSUME(precondition): Inductive pCPU edge & node invariants hold before
    // Standby Root failover promotion.
    ziguard.assume(stby_pcpu_q <= stby_pcpu_com);
    // ASSUME(precondition): Standby pCPU delegation respects its 90% child cap.
    ziguard.assume(stby_pcpu_del <= pcpu.maxDelegable(stby_pcpu_q));
    // ASSUME(precondition): Old root delegated pCPU stays within 90% cap.
    ziguard.assume(stby_pcpu_com + sib_pcpu_com <= 90);

    const root_own_ram: usize = ziguard.any(u20);
    const stby_own_ram: usize = ziguard.any(u20);
    const stby_del_ram: usize = ziguard.any(u20);
    const sib_com_ram: usize = ziguard.any(u20);
    const stby_com_ram = stby_own_ram + stby_del_ram;
    const root_max_ram = root_own_ram + stby_com_ram + sib_com_ram + 1;

    const root_max_v: usize = ziguard.anyRange(usize, 1, res.MAX_GUEST_VCPUS);
    const root_own_v: usize = ziguard.anyRange(usize, 0, res.MAX_GUEST_VCPUS);
    const stby_used_v: usize = ziguard.anyRange(usize, 0, res.MAX_GUEST_VCPUS);
    const sib_used_v: usize = ziguard.anyRange(usize, 0, res.MAX_GUEST_VCPUS);
    // ASSUME(precondition): Old root vCPU conservation invariant holds before
    // Standby Root failover.
    ziguard.assume(root_own_v + stby_used_v + sib_used_v <= root_max_v);

    var old_q = quota.QuotaSet{
        .max_ram_pages = root_max_ram,
        .delegated_ram_pages = stby_com_ram + sib_com_ram,
        .max_vcpus = root_max_v,
        .used_vcpus = root_own_v + stby_used_v + sib_used_v,
        .pcpu_quota_pct = 100,
        .delegated_pcpu_pct = stby_pcpu_com + sib_pcpu_com,
    };
    var stby_q = quota.QuotaSet{
        .max_ram_pages = stby_com_ram,
        .committed_ram_pages = stby_com_ram,
        .delegated_ram_pages = stby_del_ram,
        .max_vcpus = stby_used_v,
        .used_vcpus = stby_used_v,
        .pcpu_quota_pct = stby_pcpu_q,
        .committed_pcpu_pct = stby_pcpu_com,
        .delegated_pcpu_pct = stby_pcpu_del,
    };
    const sib_q = quota.QuotaSet{
        .max_ram_pages = sib_com_ram,
        .committed_ram_pages = sib_com_ram,
        .max_vcpus = sib_used_v,
        .used_vcpus = sib_used_v,
        .pcpu_quota_pct = sib_pcpu_com,
        .committed_pcpu_pct = sib_pcpu_com,
    };

    nodes.promoteStandbyQuotaSets(&old_q, root_own_v, &stby_q, stby_used_v);
    ziguard.assert(
        stby_q.pcpu_quota_pct == 100 and stby_q.committed_pcpu_pct == 0 and
            stby_q.max_ram_pages == root_max_ram and
            stby_q.committed_ram_pages == stby_com_ram and
            stby_q.max_vcpus == root_max_v and
            old_q.delegated_pcpu_pct == sib_pcpu_com and
            old_q.delegated_ram_pages == sib_com_ram and
            old_q.used_vcpus == root_own_v + sib_used_v,
        "INV-QUO-014: promoteStandbyQuotaSets inherits ceilings & keeps stake",
    );

    const mv_pcpu = nodes.reparentChildPcpuSets(&stby_q, &sib_q);
    const mv_ram = nodes.reparentChildRamSets(&stby_q, stby_own_ram, &sib_q);
    const mv_vcpu = nodes.reparentChildVcpuSets(
        &stby_q,
        stby_used_v,
        &sib_q,
        sib_used_v,
    );
    ziguard.assert(
        mv_pcpu == sib_pcpu_com and stby_q.delegated_pcpu_pct <= 90 and
            mv_ram == sib_com_ram and
            stby_own_ram + stby_q.delegated_ram_pages <= root_max_ram and
            mv_vcpu == sib_used_v and stby_q.used_vcpus <= root_max_v,
        "INV-QUO-014: reparent adapters conserve pCPU, RAM, & vCPU ceilings",
    );

    // 2. Unconstrained fallback pass: monotonic saturating postconditions.
    var bad_stby = quota.QuotaSet{
        .max_ram_pages = ziguard.any(usize),
        .delegated_ram_pages = ziguard.any(usize),
        .max_vcpus = ziguard.any(usize),
        .used_vcpus = ziguard.any(usize),
        .pcpu_quota_pct = ziguard.any(u32),
        .delegated_pcpu_pct = ziguard.any(u32),
    };
    const bad_ch = quota.QuotaSet{
        .committed_ram_pages = ziguard.any(usize),
        .used_vcpus = ziguard.any(usize),
        .committed_pcpu_pct = ziguard.any(u32),
    };
    const pcpu_before = bad_stby.delegated_pcpu_pct;
    const ram_before = bad_stby.delegated_ram_pages;
    const vcpu_before = bad_stby.used_vcpus;

    const bad_mv_pcpu = nodes.reparentChildPcpuSets(&bad_stby, &bad_ch);
    const bad_mv_ram = nodes.reparentChildRamSets(
        &bad_stby,
        ziguard.any(usize),
        &bad_ch,
    );
    const bad_mv_vcpu = nodes.reparentChildVcpuSets(&bad_stby, 0, &bad_ch, 0);
    const exp_bad_vcpu: usize = @min(
        bad_ch.used_vcpus,
        std.math.maxInt(u32),
    );
    ziguard.assert(
        bad_mv_pcpu == bad_ch.committed_pcpu_pct and
            bad_stby.delegated_pcpu_pct == (pcpu_before +| bad_mv_pcpu) and
            bad_stby.delegated_pcpu_pct >= pcpu_before and
            bad_mv_ram == bad_ch.committed_ram_pages and
            bad_stby.delegated_ram_pages == (ram_before +| bad_mv_ram) and
            bad_stby.delegated_ram_pages >= ram_before and
            bad_mv_vcpu == exp_bad_vcpu and
            bad_stby.used_vcpus == (vcpu_before +| bad_mv_vcpu) and
            bad_stby.used_vcpus >= vcpu_before,
        "INV-QUO-014: fallback reparent saturates monotonically without wrap",
    );

    ziguard.cover(stby_pcpu_del > 0 and sib_pcpu_com > 0);
    ziguard.cover(stby_del_ram > 0 and sib_com_ram > 0);
    ziguard.cover(stby_used_v > 0 and sib_used_v > 0);
    ziguard.cover(pcpu_before == std.math.maxInt(u32) and bad_mv_pcpu > 0);
    ziguard.cover(ram_before == std.math.maxInt(usize) and bad_mv_ram > 0);
}
