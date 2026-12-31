// Formal verification proofs for Guest quota target dispatch, GPA aperture
// ceilings, failover/DMA/PMP gates, and depth/descendant bounds
// (`hypervisor/core/guest/quota.zig` & `quota/policy.zig`, INV-QUO-005..008).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const hv = @import("hv");
const quota = hv.guest_quota;
const policy = hv.guest_quota_policy;
const res_mod = hv.quota_resources;
const sbi_core = hv.sbi;
const sv39x4 = hv.sv39x4;
const physmem = hv.physmem;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockQuotaNode = struct {
    is_self_node: bool,
    child_ptr: ?*MockQuotaNode = null,
    expected_cid: usize = 0,
    is_dma: bool = false,
    is_pmp: bool = false,
    apply_fails: bool = false,
    ref_balance: i32 = 0,
    reconfig_held: bool = false,
    reconfig_used: bool = false,
    applied: bool = false,
};

const MockSetQuotaOps = struct {
    pub const NodePtr = *MockQuotaNode;
    pub const Err = error{ InvalidParam, AccessDenied };

    pub fn apply(tgt: NodePtr, ceil: NodePtr, args: sbi.QuotaArgs) Err!void {
        ziguard.assert(
            ceil.is_self_node,
            "INV-QUO-005: ceiling argument is always the caller self_node",
        );
        ziguard.assert(
            args.target_cid == ceil.expected_cid,
            "INV-QUO-005: apply receives exact requested target_cid",
        );
        if (args.target_cid == sbi.CID_SELF) {
            ziguard.assert(
                tgt == ceil and tgt.is_self_node and !tgt.reconfig_held,
                "INV-QUO-005: CID_SELF applies to self_node without child lock",
            );
        } else {
            const want_guard = tgt.is_dma or tgt.is_pmp;
            ziguard.assert(
                tgt != ceil and !tgt.is_self_node and
                    tgt.reconfig_held == want_guard and
                    tgt.ref_balance == 1,
                "INV-QUO-005: child apply holds ref & exact reconfig guard",
            );
        }
        tgt.applied = true;
        if (tgt.apply_fails) return error.AccessDenied;
    }
    pub fn acquireChild(s: NodePtr, cid: usize) ?NodePtr {
        ziguard.assert(
            s.is_self_node and cid == s.expected_cid,
            "INV-QUO-005: acquireChild looks up exact CID on self_node",
        );
        const ch = s.child_ptr orelse return null;
        ch.ref_balance += 1;
        return ch;
    }
    pub fn releaseRef(n: NodePtr) void {
        ziguard.assert(
            !n.is_self_node,
            "INV-QUO-005: releaseRef targets child",
        );
        n.ref_balance -= 1;
    }
    pub fn isDmaTrusted(n: NodePtr) bool {
        return n.is_dma;
    }
    pub fn isPmpFallback(n: NodePtr) bool {
        return n.is_pmp;
    }
    pub fn acquireRamReconfig(n: NodePtr) void {
        ziguard.assert(
            !n.is_self_node and !n.reconfig_held,
            "INV-QUO-005: reconfig lock targets child non-reentrantly",
        );
        n.reconfig_held = true;
        n.reconfig_used = true;
    }
    pub fn releaseRamReconfig(n: NodePtr) void {
        ziguard.assert(
            !n.is_self_node and n.reconfig_held,
            "INV-QUO-005: balanced child reconfig unlock",
        );
        n.reconfig_held = false;
    }
};

pub export fn proof_quota_target_dispatch_and_gpa_bounds() void {
    // 1. CID classification forbids parent quota modification (CID_PARENT=0).
    const cid = ziguard.any(usize);
    const kind = quota.classifySetQuotaTarget(cid);
    switch (kind) {
        .self => ziguard.assert(
            cid == sbi.CID_SELF,
            "INV-QUO-005: .self matches CID_SELF exclusively",
        ),
        .child => ziguard.assert(
            cid >= sbi.CID_FIRST_CHILD,
            "INV-QUO-005: .child matches CID >= CID_FIRST_CHILD",
        ),
        .denied => ziguard.assert(
            cid == sbi.CID_PARENT,
            "INV-QUO-005: CID_PARENT is always denied",
        ),
    }

    // 2. maxChildPcpuPctFor ceiling & monotonicity.
    const p_tot = ziguard.any(u32);
    const cap_pct = quota.maxChildPcpuPctFor(p_tot);
    ziguard.assert(
        cap_pct <= p_tot and (p_tot > 100 or cap_pct <= 90),
        "INV-QUO-005: maxChildPcpuPctFor never exceeds parent or 90% cap",
    );

    // 3. Logical GPA bounds: exact acceptance AND rejection equivalence.
    const base_gpa = ziguard.any(usize);
    const base_hpa = ziguard.any(usize);
    const pages_u64 = ziguard.any(u64);
    const cap = policy.logicalGpaCap(base_hpa);
    if (base_hpa == 0) {
        ziguard.assert(
            cap <= sbi_core.DIOSIX_CHILD_MEM_BASE and cap <= sv39x4.MAX_GPA,
            "INV-QUO-006: demand-paged GPA cap never enters child-mem aperture",
        );
    } else {
        ziguard.assert(
            cap == sv39x4.MAX_GPA,
            "INV-QUO-006: identity-mapped GPA cap equals Sv39x4 MAX_GPA",
        );
    }

    const exp_bytes: ?usize = blk: {
        const b64 = std.math.mul(u64, pages_u64, physmem.PageSize) catch
            break :blk null;
        const bsz = std.math.cast(usize, b64) orelse break :blk null;
        const end_gpa = std.math.add(usize, base_gpa, bsz) catch
            break :blk null;
        if (end_gpa > cap) break :blk null;
        break :blk bsz;
    };
    const log_res = policy.checkedLogicalRangeBytesFor(
        base_gpa,
        base_hpa,
        pages_u64,
    );
    if (log_res) |bytes| {
        ziguard.assert(
            exp_bytes != null and bytes == exp_bytes.?,
            "INV-QUO-006: accepted logical RAM matches exact in-bounds bytes",
        );
    } else |err| {
        ziguard.assert(
            err == error.InvalidParam and exp_bytes == null,
            "INV-QUO-006: overflowing or over-cap logical RAM fails closed",
        );
    }

    const pages_sz = ziguard.any(usize);
    const clamped = policy.clampedRamRangeBytesFor(
        base_gpa,
        base_hpa,
        pages_sz,
    );
    ziguard.assert(
        clamped <= (cap -| base_gpa),
        "INV-QUO-006: clampedRamRangeBytesFor stays within cap -| base_gpa",
    );

    // 4. setQuotaWith with distinct self_node & child_node handles.
    const cid_case = ziguard.anyRange(u8, 0, 2);
    const sym_child_cid = ziguard.anyRange(usize, sbi.CID_FIRST_CHILD, 1024);
    const test_cid: usize = switch (cid_case) {
        0 => sbi.CID_PARENT,
        1 => sbi.CID_SELF,
        else => sym_child_cid,
    };
    const child_found = ziguard.any(bool);
    const apply_fails = ziguard.any(bool);
    var child_node = MockQuotaNode{
        .is_self_node = false,
        .is_dma = ziguard.any(bool),
        .is_pmp = ziguard.any(bool),
        .apply_fails = apply_fails,
    };
    var self_node = MockQuotaNode{
        .is_self_node = true,
        .child_ptr = if (child_found) &child_node else null,
        .expected_cid = test_cid,
        .apply_fails = apply_fails,
    };
    const res = quota.setQuotaWith(MockSetQuotaOps, &self_node, .{
        .target_cid = test_cid,
    });
    ziguard.assert(
        self_node.ref_balance == 0 and child_node.ref_balance == 0 and
            !self_node.reconfig_held and !child_node.reconfig_held,
        "INV-QUO-005: setQuotaWith balances child ref & reconfig lock always",
    );
    if (cid_case == 0) {
        ziguard.assert(
            (if (res) |_| false else |e| e == error.AccessDenied) and
                !self_node.applied and !child_node.applied,
            "INV-QUO-005: CID_PARENT fails with AccessDenied without apply",
        );
    } else if (cid_case == 1) {
        const res_ok = if (res) |_| true else |_| false;
        ziguard.assert(
            self_node.applied and !child_node.applied and
                res_ok == !apply_fails,
            "INV-QUO-005: CID_SELF dispatches strictly to self_node",
        );
    } else if (!child_found) {
        ziguard.assert(
            (if (res) |_| false else |e| e == error.InvalidParam) and
                !child_node.applied and !child_node.reconfig_used,
            "INV-QUO-005: missing child CID fails with InvalidParam",
        );
    } else {
        const want_guard = child_node.is_dma or child_node.is_pmp;
        ziguard.assert(
            quota.needsRamReconfigGuard(child_node.is_dma, child_node.is_pmp) ==
                want_guard,
            "INV-QUO-005: needsRamReconfigGuard holds iff DMA or PMP",
        );
        const res_ok = if (res) |_| true else |_| false;
        ziguard.assert(
            child_node.applied and !self_node.applied and
                child_node.reconfig_used == want_guard and
                res_ok == !apply_fails,
            "INV-QUO-005: child apply obeys reconfig guard & error propagation",
        );
    }

    ziguard.cover(kind == .self);
    ziguard.cover(kind == .child);
    ziguard.cover(kind == .denied);
    ziguard.cover(exp_bytes != null and base_hpa == 0 and pages_u64 > 0);
    ziguard.cover(exp_bytes == null and base_hpa == 0);
    ziguard.cover(cid_case == 1 and !apply_fails);
    ziguard.cover(cid_case == 2 and child_found and child_node.reconfig_used and
        apply_fails);
    ziguard.cover(cid_case == 2 and !child_found);
}

fn specChildRamPolicyOk(
    is_dma: bool,
    started: bool,
    is_pmp: bool,
    req_ram: u64,
    tgt_com: usize,
    req_log: u64,
    cur_rng: usize,
    cur_max: usize,
    avail: usize,
) bool {
    if (req_ram > 0) {
        const r = std.math.cast(usize, req_ram) orelse return false;
        if (is_dma and started and r != tgt_com) return false;
    }
    if (is_dma and !started and req_log > 0 and req_ram > 0 and
        req_log > req_ram)
    {
        return false;
    }
    if (is_pmp and !started) {
        const log_p: usize = if (req_log > 0)
            std.math.cast(usize, req_log) orelse return false
        else if (req_ram > 0)
            std.math.cast(usize, req_ram) orelse return false
        else
            @intCast(res_mod.ramBytesToPages(cur_rng));
        const q_p: usize = if (req_ram > 0)
            std.math.cast(usize, req_ram) orelse return false
        else
            cur_max;
        if (log_p > q_p or log_p > avail) return false;
    }
    return true;
}

pub export fn proof_quota_gates_child_ram_depth_and_descendants() void {
    // 1. Failover reparenting & parent/state gate.
    const is_self = ziguard.any(bool);
    const ceil_rep = ziguard.any(bool);
    const tgt_rep = ziguard.any(bool);
    const tgt_valid = ziguard.any(bool);
    const tgt_parent_ok = ziguard.any(bool);
    const gate_ok = if (policy.validateApplyQuotaGate(
        is_self,
        ceil_rep,
        tgt_rep,
        tgt_valid,
        tgt_parent_ok,
    )) |_| true else |_| false;
    const exp_gate = !ceil_rep and !tgt_rep and
        (is_self or (tgt_valid and tgt_parent_ok));
    ziguard.assert(
        gate_ok == exp_gate,
        "INV-QUO-007: applyQuota gate blocks failover races & invalid targets",
    );

    // 2. Child RAM policy: exact equivalence across ALL DMA & PMP branches.
    const is_dma = ziguard.any(bool);
    const started = ziguard.any(bool);
    const is_pmp = ziguard.any(bool);
    const req_ram = ziguard.any(u64);
    const tgt_com = ziguard.any(usize);
    const req_log = ziguard.any(u64);
    const cur_rng = ziguard.any(usize);
    const cur_max = ziguard.any(usize);
    const avail = ziguard.any(usize);
    const pol_ok = if (policy.validateChildRamPolicy(
        is_dma,
        started,
        is_pmp,
        req_ram,
        tgt_com,
        req_log,
        cur_rng,
        cur_max,
        avail,
    )) |_| true else |_| false;
    const exp_pol = specChildRamPolicyOk(
        is_dma,
        started,
        is_pmp,
        req_ram,
        tgt_com,
        req_log,
        cur_rng,
        cur_max,
        avail,
    );
    ziguard.assert(
        pol_ok == exp_pol,
        "INV-QUO-007: validateChildRamPolicy matches all DMA/PMP branches",
    );

    // 3. Self own RAM & contiguous RAM predicate.
    const own_u = ziguard.any(usize);
    const tot_u = ziguard.any(usize);
    const del_r = ziguard.any(usize);
    const eff_own = policy.computeEffectiveSelfOwnRam(own_u, tot_u, del_r);
    ziguard.assert(
        eff_own >= own_u and eff_own >= (tot_u -| del_r),
        "INV-QUO-007: computeEffectiveSelfOwnRam bounds own usage safely",
    );
    ziguard.assert(
        policy.needsContiguousRam(started, is_dma, is_pmp) ==
            (!started and (is_pmp or is_dma)),
        "INV-QUO-007: contiguous RAM requested only for unstarted DMA/PMP",
    );

    // 4. Child depth & descendant ceiling monotonic enforcement.
    const req_d = ziguard.any(u64);
    const tgt_cur_d = ziguard.any(usize);
    const ceil_max_d = ziguard.any(usize);
    const tgt_max_d = ziguard.any(usize);
    const next_d = policy.computeNextChildDepth(
        is_self,
        req_d,
        tgt_cur_d,
        ceil_max_d,
        tgt_max_d,
    );
    ziguard.assert(
        next_d <= ceil_max_d and (!is_self or next_d <= tgt_max_d),
        "INV-QUO-008: child depth never exceeds ceiling or grows on self",
    );
    if (req_d == sbi.QUOTA_ZERO_SENTINEL) {
        ziguard.assert(
            next_d <= tgt_cur_d,
            "INV-QUO-008: QUOTA_ZERO_SENTINEL locks depth at current_depth",
        );
    }

    const req_desc = ziguard.any(u64);
    const ceil_desc = ziguard.any(usize);
    const tgt_used_desc = ziguard.any(usize);
    const tgt_max_desc = ziguard.any(usize);
    const desc_res = policy.computeNextMaxDescendants(
        is_self,
        req_desc,
        ceil_desc,
        tgt_used_desc,
        tgt_max_desc,
    );
    if (desc_res) |nd| {
        ziguard.assert(
            nd <= ceil_desc and (!is_self or nd <= tgt_max_desc) and
                (!is_self or nd >= tgt_used_desc),
            "INV-QUO-008: max_descendants respects ceiling, floor, & no-grow",
        );
        if (req_desc == sbi.QUOTA_ZERO_SENTINEL) {
            ziguard.assert(
                nd == 0,
                "INV-QUO-008: QUOTA_ZERO_SENTINEL sets max_descendants to 0",
            );
        }
    } else |err| {
        ziguard.assert(
            err == error.AccessDenied and is_self,
            "INV-QUO-008: self-descendant reduction below used fails closed",
        );
    }

    ziguard.cover(gate_ok);
    ziguard.cover(!gate_ok and ceil_rep);
    ziguard.cover(!pol_ok and is_dma and started);
    ziguard.cover(!pol_ok and is_pmp and !started and req_ram == 0 and
        req_log > 0);
    ziguard.cover(!pol_ok and is_pmp and !started and req_log == 0 and
        req_ram > 0);
    ziguard.cover(!pol_ok and is_pmp and !started and req_log == 0 and
        req_ram == 0);
    ziguard.cover(pol_ok and !started and is_pmp);
    ziguard.cover(req_d == sbi.QUOTA_ZERO_SENTINEL);
    ziguard.cover(req_desc == sbi.QUOTA_ZERO_SENTINEL);
    ziguard.cover(if (desc_res) |_| false else |_| true);
}
