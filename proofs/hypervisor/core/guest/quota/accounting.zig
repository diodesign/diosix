// Formal verification proofs for atomic hierarchical RAM, vCPU, and descendant
// quota accounting, saturating counters, rollback reservation, and failover-
// safe committed reclaim (`hypervisor/core/guest/quota/accounting.zig`,
// INV-QUO-009..012).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const quota = hv.guest_quota;
const acc = hv.guest_quota_accounting;
const res = hv.quota_resources;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

fn fitsNoOverflow(used: usize, req: usize, max: usize) bool {
    const sum = std.math.add(usize, used, req) catch return false;
    return sum <= max;
}

pub export fn proof_accounting_atomics_inherit_and_node_checks() void {
    // 1. Saturating atomic add/sub never wrap around to 0 or underflow.
    var u_sz = ziguard.any(usize);
    const u_sz0 = u_sz;
    const d_sz = ziguard.any(usize);
    acc.atomicAddUsize(&u_sz, d_sz);
    ziguard.assert(
        u_sz == (u_sz0 +| d_sz) and u_sz >= u_sz0,
        "INV-QUO-009: atomicAddUsize saturates without wrap-to-zero",
    );
    const sub_sz = ziguard.any(usize);
    const before_sub = u_sz;
    acc.atomicSubSatUsize(&u_sz, sub_sz);
    ziguard.assert(
        u_sz == (before_sub -| sub_sz) and u_sz <= before_sub,
        "INV-QUO-009: atomicSubSatUsize saturates at 0 without underflow",
    );

    var u_32 = ziguard.any(u32);
    const u_32_0 = u_32;
    const d_32 = ziguard.any(u32);
    acc.atomicAddU32(&u_32, d_32);
    ziguard.assert(
        u_32 == (u_32_0 +| d_32) and u_32 >= u_32_0,
        "INV-QUO-009: atomicAddU32 saturates without wrap-to-zero",
    );
    const sub_32 = ziguard.any(u32);
    const b32 = u_32;
    acc.atomicSubSatU32(&u_32, sub_32);
    ziguard.assert(
        u_32 == (b32 -| sub_32) and u_32 <= b32,
        "INV-QUO-009: atomicSubSatU32 saturates at 0 without underflow",
    );

    // 2. inheritParentQuotaSet saturates depth/descendants & zeroes usage.
    const parent_q = quota.QuotaSet{
        .max_ram_pages = ziguard.any(usize),
        .used_ram_pages = ziguard.any(usize),
        .committed_ram_pages = ziguard.any(usize),
        .delegated_ram_pages = ziguard.any(usize),
        .max_vcpus = ziguard.any(usize),
        .used_vcpus = ziguard.any(usize),
        .pcpu_quota_pct = ziguard.any(u32),
        .committed_pcpu_pct = ziguard.any(u32),
        .delegated_pcpu_pct = ziguard.any(u32),
        .max_child_depth = ziguard.any(usize),
        .current_depth = ziguard.any(usize),
        .max_descendants = ziguard.any(usize),
        .used_descendants = ziguard.any(usize),
    };
    const child_q = acc.inheritParentQuotaSet(&parent_q);
    ziguard.assert(
        child_q.max_ram_pages == parent_q.max_ram_pages and
            child_q.max_vcpus == parent_q.max_vcpus and
            child_q.pcpu_quota_pct == parent_q.pcpu_quota_pct and
            child_q.current_depth == (parent_q.current_depth +| 1) and
            child_q.max_descendants == (parent_q.max_descendants -| 1) and
            child_q.used_ram_pages == 0 and
            child_q.committed_ram_pages == 0 and
            child_q.delegated_ram_pages == 0 and
            child_q.used_vcpus == 0 and
            child_q.used_descendants == 0,
        "INV-QUO-009: inheritParentQuotaSet saturates bounds & zeroes usage",
    );

    // 3. Independent full-usize overflow-safe node quota equivalence.
    const req_r = ziguard.any(usize);
    const req_v = ziguard.any(usize);
    const req_d = ziguard.any(usize);
    const ok_r = acc.checkRamQuotaNode(&parent_q, req_r);
    const ok_v = acc.checkVcpuQuotaNode(&parent_q, req_v);
    const ok_all = acc.checkQuotaNode(&parent_q, req_r, req_v, req_d);
    const exp_r = fitsNoOverflow(
        parent_q.used_ram_pages,
        req_r,
        parent_q.max_ram_pages,
    );
    const exp_v = fitsNoOverflow(
        parent_q.used_vcpus,
        req_v,
        parent_q.max_vcpus,
    );
    const exp_desc = fitsNoOverflow(
        parent_q.used_descendants,
        1,
        parent_q.max_descendants,
    );
    const exp_all = exp_r and exp_v and req_d <= parent_q.max_child_depth and
        exp_desc;
    ziguard.assert(
        ok_r == exp_r and ok_v == exp_v and ok_all == exp_all,
        "INV-QUO-010: RAM, vCPU, & full node checks match overflow-safe spec",
    );

    var used_slot = parent_q.used_ram_pages;
    const max_slot = parent_q.max_ram_pages;
    const res_ok = acc.tryReserveSingleRam(&used_slot, &max_slot, req_r);
    if (req_r == 0) {
        ziguard.assert(
            res_ok and used_slot == parent_q.used_ram_pages,
            "INV-QUO-010: zero-page reservation succeeds without mutation",
        );
    } else if (res_ok) {
        ziguard.assert(
            exp_r and used_slot == parent_q.used_ram_pages + req_r and
                used_slot <= max_slot,
            "INV-QUO-010: accepted tryReserveSingleRam stays <= max_ram_pages",
        );
    } else {
        ziguard.assert(
            !exp_r and used_slot == parent_q.used_ram_pages,
            "INV-QUO-010: rejected tryReserveSingleRam leaves counter intact",
        );
    }

    // 4. Parent own & available RAM totals exact specification.
    const ch_used = ziguard.any(usize);
    const is_pmp = ziguard.any(bool);
    const rng_sz = ziguard.any(usize);
    const own = acc.computeOwnRamPagesFromTotals(
        parent_q.used_ram_pages,
        ch_used,
        is_pmp,
        rng_sz,
    );
    const pmp_pages: usize = if (is_pmp)
        @intCast(res.ramBytesToPages(rng_sz))
    else
        0;
    const exp_own = @max(parent_q.used_ram_pages -| ch_used, pmp_pages);
    const target_q = quota.QuotaSet{
        .committed_ram_pages = ziguard.any(usize),
        .used_ram_pages = ziguard.any(usize),
    };
    const avail = acc.computeParentAvailFromTotals(
        &parent_q,
        &target_q,
        ch_used,
        is_pmp,
        rng_sz,
    );
    const other_del = parent_q.delegated_ram_pages -|
        target_q.committed_ram_pages;
    const other_used = ch_used -| target_q.used_ram_pages;
    const exp_avail = parent_q.max_ram_pages -|
        (exp_own +| @max(other_del, other_used));
    ziguard.assert(
        avail == exp_avail and own == exp_own,
        "INV-QUO-010: parent own & available RAM totals match exact spec",
    );

    const ram_ovf = std.math.add(usize, parent_q.used_ram_pages, req_r) ==
        error.Overflow;
    const vcpu_ovf = std.math.add(usize, parent_q.used_vcpus, req_v) ==
        error.Overflow;
    ziguard.cover(u_sz0 == std.math.maxInt(usize) and d_sz > 0);
    ziguard.cover(parent_q.current_depth == std.math.maxInt(usize));
    ziguard.cover(parent_q.max_descendants == 0);
    ziguard.cover(ram_ovf and !ok_r);
    ziguard.cover(vcpu_ovf and !ok_v);
    ziguard.cover(!ok_v and ok_r);
    ziguard.cover(ok_all);
    ziguard.cover(res_ok and req_r > 0);
    ziguard.cover(!res_ok and req_r > 0);
}

const ModelNode = struct {
    q: quota.QuotaSet = .{},
    parent: ?u8 = null,
    refs: i32 = 0,
    locked: bool = false,
};

var tree: [3]ModelNode = undefined;
var stale_parent_rem: u8 = 0;
var enforce_reclaim_locks: bool = false;
var next_anc_captured_locked: bool = false;

const ModelOps = struct {
    pub const NodePtr = u8;
    pub fn quotasConst(idx: u8) *const quota.QuotaSet {
        return &tree[idx].q;
    }
    pub fn quotasMut(idx: u8) *quota.QuotaSet {
        if (enforce_reclaim_locks) {
            ziguard.assert(
                tree[idx].locked,
                "INV-QUO-012: reclaim mutates quotas only while locked",
            );
        }
        return &tree[idx].q;
    }
    pub fn acquireParent(idx: u8) ?u8 {
        const p = tree[idx].parent orelse return null;
        tree[p].refs += 1;
        return p;
    }
    pub fn acquireParentAllowDying(idx: u8) ?u8 {
        if (enforce_reclaim_locks and idx != 2) {
            next_anc_captured_locked = tree[idx].locked;
        }
        if (stale_parent_rem > 0 and idx == 2) {
            stale_parent_rem -= 1;
            tree[1].refs += 1;
            return 1;
        }
        const p = tree[idx].parent orelse return null;
        tree[p].refs += 1;
        return p;
    }
    pub fn releaseRef(idx: u8) void {
        tree[idx].refs -= 1;
    }
    pub fn lockPair(p: u8, s: u8) [2]usize {
        ziguard.assert(
            !tree[p].locked and !tree[s].locked,
            "INV-QUO-012: reclaim locks non-reentrant",
        );
        tree[p].locked = true;
        tree[s].locked = true;
        return .{ p, s };
    }
    pub fn unlockPair(p: u8, s: u8, _: [2]usize) void {
        ziguard.assert(
            tree[p].locked and tree[s].locked,
            "INV-QUO-012: reclaim balanced unlock",
        );
        tree[s].locked = false;
        tree[p].locked = false;
    }
    pub fn isCurrentParent(s: u8, p: u8) bool {
        return tree[s].parent == p;
    }
    pub fn clearParent(s: u8) void {
        ziguard.assert(
            tree[s].locked,
            "INV-QUO-012: reclaim clears parent only while locked",
        );
        tree[s].parent = null;
    }
};

fn refsBalanced() bool {
    return tree[0].refs == 0 and tree[1].refs == 0 and tree[2].refs == 0;
}

pub export fn proof_accounting_hierarchy_reserve_mutate_and_reclaim() void {
    // 3-level hierarchy: 0 (root) -> 1 (steward) -> 2 (leaf).
    const r0_max = ziguard.anyRange(usize, 0, 16);
    const r0_used = ziguard.anyRange(usize, 0, 16);
    const r1_max = ziguard.anyRange(usize, 0, 16);
    const r1_used = ziguard.anyRange(usize, 0, 16);
    const r2_max = ziguard.anyRange(usize, 0, 16);
    const r2_used = ziguard.anyRange(usize, 0, 16);
    const v0_max = ziguard.anyRange(usize, 0, 8);
    const v0_used = ziguard.anyRange(usize, 0, 8);
    const v1_max = ziguard.anyRange(usize, 0, 8);
    const v1_used = ziguard.anyRange(usize, 0, 8);
    const v2_max = ziguard.anyRange(usize, 0, 8);
    const v2_used = ziguard.anyRange(usize, 0, 8);
    const req = ziguard.anyRange(usize, 0, 8);
    const req_v = ziguard.anyRange(usize, 0, 4);
    const req_d = ziguard.anyRange(usize, 0, 5);

    const p0_del_pcpu = ziguard.any(u32);
    const p0_del_ram = ziguard.any(usize);
    const p1_del_pcpu = ziguard.any(u32);
    const p1_del_ram = ziguard.any(usize);
    const c2_com_pcpu = ziguard.any(u32);
    const c2_com_ram = ziguard.any(usize);

    tree = .{
        .{ .parent = null, .q = .{
            .max_ram_pages = r0_max,
            .used_ram_pages = r0_used,
            .max_vcpus = v0_max,
            .used_vcpus = v0_used,
            .max_child_depth = 4,
            .max_descendants = 4,
            .used_descendants = 1,
            .delegated_pcpu_pct = p0_del_pcpu,
            .delegated_ram_pages = p0_del_ram,
        } },
        .{ .parent = 0, .q = .{
            .max_ram_pages = r1_max,
            .used_ram_pages = r1_used,
            .max_vcpus = v1_max,
            .used_vcpus = v1_used,
            .max_child_depth = 4,
            .max_descendants = 4,
            .used_descendants = 1,
            .delegated_pcpu_pct = p1_del_pcpu,
            .delegated_ram_pages = p1_del_ram,
        } },
        .{ .parent = 1, .q = .{
            .max_ram_pages = r2_max,
            .used_ram_pages = r2_used,
            .max_vcpus = v2_max,
            .used_vcpus = v2_used,
            .max_child_depth = 4,
            .max_descendants = 4,
            .used_descendants = 0,
            .pcpu_quota_pct = c2_com_pcpu,
            .committed_pcpu_pct = c2_com_pcpu,
            .committed_ram_pages = c2_com_ram,
        } },
    };
    stale_parent_rem = 0;
    enforce_reclaim_locks = false;

    // 1. Hierarchical checkChainWith across .ram, .vcpus, and .full queries.
    const chk_ram = acc.checkChainWith(ModelOps, 4, 2, .{ .ram = req });
    const chk_v = acc.checkChainWith(ModelOps, 4, 2, .{ .vcpus = req_v });
    const chk_all = acc.checkChainWith(ModelOps, 4, 2, .{
        .full = .{ .ram = req, .vcpus = req_v, .depth = req_d },
    });
    const fits_ram = (r0_used + req <= r0_max) and
        (r1_used + req <= r1_max) and (r2_used + req <= r2_max);
    const fits_v = (v0_used + req_v <= v0_max) and
        (v1_used + req_v <= v1_max) and (v2_used + req_v <= v2_max);
    const fits_full = fits_ram and fits_v and req_d <= 4;
    ziguard.assert(
        chk_ram == fits_ram and chk_v == fits_v and chk_all == fits_full and
            refsBalanced(),
        "INV-QUO-011: checkChainWith enforces .ram/.vcpus/.full & refs",
    );

    // 2. max_depth cap fail-closed rollback on 3-node chain with max_depth=2.
    const cap_chk = acc.checkChainWith(ModelOps, 2, 2, .{ .ram = 0 });
    const cap_res = acc.tryReserveRamChainWith(ModelOps, 2, 2, 1);
    ziguard.assert(
        !cap_chk and !cap_res and refsBalanced() and
            tree[0].q.used_ram_pages == r0_used and
            tree[1].q.used_ram_pages == r1_used and
            tree[2].q.used_ram_pages == r2_used,
        "INV-QUO-011: max_depth overflow fails closed & rolls back RAM/refs",
    );

    // 3. All-or-nothing tryReserveRamChainWith & mutateQuotaChainWith release.
    const reserved = acc.tryReserveRamChainWith(ModelOps, 4, 2, req);
    ziguard.assert(
        refsBalanced(),
        "INV-QUO-011: tryReserveRamChainWith always balances all refcounts",
    );
    if (req == 0 or fits_ram) {
        ziguard.assert(
            reserved and
                tree[0].q.used_ram_pages == r0_used + req and
                tree[1].q.used_ram_pages == r1_used + req and
                tree[2].q.used_ram_pages == r2_used + req,
            "INV-QUO-011: accepted reservation increments every node exactly",
        );
        acc.mutateQuotaChainWith(ModelOps, 4, 2, req, 0, false);
        ziguard.assert(
            tree[0].q.used_ram_pages == r0_used and
                tree[1].q.used_ram_pages == r1_used and
                tree[2].q.used_ram_pages == r2_used and refsBalanced(),
            "INV-QUO-011: release restores exact hierarchical RAM counts",
        );
    } else {
        ziguard.assert(
            !reserved and
                tree[0].q.used_ram_pages == r0_used and
                tree[1].q.used_ram_pages == r1_used and
                tree[2].q.used_ram_pages == r2_used,
            "INV-QUO-011: failed reservation rolls back ALL ancestors exactly",
        );
    }

    // 4. adjustAncestorsVcpusWith updates strictly ancestors, not leaf.
    acc.adjustAncestorsVcpusWith(ModelOps, 4, 2, 2, true);
    ziguard.assert(
        tree[2].q.used_vcpus == v2_used and
            tree[1].q.used_vcpus == v1_used + 2 and
            tree[0].q.used_vcpus == v0_used + 2 and refsBalanced(),
        "INV-QUO-011: adjustAncestorsVcpusWith updates ancestors only",
    );
    acc.adjustAncestorsVcpusWith(ModelOps, 4, 2, 2, false);
    ziguard.assert(
        tree[1].q.used_vcpus == v1_used and tree[0].q.used_vcpus == v0_used and
            refsBalanced(),
        "INV-QUO-011: ancestor vCPU decrement reverses cleanly",
    );

    // 5. reclaimCommittedWith: normal, failover retry, null parent, & retries.
    const reclaim_case = ziguard.anyRange(u8, 0, 3);
    switch (reclaim_case) {
        0 => {},
        1 => {
            tree[2].parent = 0;
            stale_parent_rem = 1;
        },
        2 => {
            tree[2].parent = null;
        },
        else => {
            tree[2].parent = 0;
            stale_parent_rem = 3;
        },
    }
    next_anc_captured_locked = false;
    enforce_reclaim_locks = true;
    const refunded = acc.reclaimCommittedWith(ModelOps, 2, 2);
    enforce_reclaim_locks = false;
    ziguard.assert(
        !tree[0].locked and !tree[1].locked and !tree[2].locked,
        "INV-QUO-012: reclaim always unlocks all nodes on exit",
    );
    switch (reclaim_case) {
        0 => {
            ziguard.assert(
                refunded != null and refunded.?.parent == 1 and
                    refunded.?.next_ancestor == 0 and
                    tree[2].parent == null and next_anc_captured_locked,
                "INV-QUO-012: direct reclaim clears parent & captures anc",
            );
            ModelOps.releaseRef(refunded.?.parent);
            ModelOps.releaseRef(refunded.?.next_ancestor.?);
            ziguard.assert(
                refsBalanced() and
                    tree[2].q.committed_pcpu_pct == 0 and
                    tree[2].q.committed_ram_pages == 0 and
                    tree[1].q.delegated_pcpu_pct ==
                        (p1_del_pcpu -| c2_com_pcpu) and
                    tree[1].q.delegated_ram_pages ==
                        (p1_del_ram -| c2_com_ram),
                "INV-QUO-012: direct reclaim refunds exact symbolic shares",
            );
        },
        1 => {
            ziguard.assert(
                refunded != null and refunded.?.parent == 0 and
                    refunded.?.next_ancestor == null and
                    tree[2].parent == null and next_anc_captured_locked,
                "INV-QUO-012: stale retry clears parent & captures null anc",
            );
            ModelOps.releaseRef(refunded.?.parent);
            ziguard.assert(
                refsBalanced() and
                    tree[2].q.committed_pcpu_pct == 0 and
                    tree[2].q.committed_ram_pages == 0 and
                    tree[1].q.delegated_pcpu_pct == p1_del_pcpu and
                    tree[1].q.delegated_ram_pages == p1_del_ram and
                    tree[0].q.delegated_pcpu_pct ==
                        (p0_del_pcpu -| c2_com_pcpu) and
                    tree[0].q.delegated_ram_pages ==
                        (p0_del_ram -| c2_com_ram),
                "INV-QUO-012: stale parent intact; true parent refunded exact",
            );
        },
        else => {
            ziguard.assert(
                refunded == null and refsBalanced() and
                    tree[2].q.committed_pcpu_pct == c2_com_pcpu and
                    tree[2].q.committed_ram_pages == c2_com_ram and
                    tree[1].q.delegated_pcpu_pct == p1_del_pcpu and
                    tree[1].q.delegated_ram_pages == p1_del_ram and
                    tree[0].q.delegated_pcpu_pct == p0_del_pcpu and
                    tree[0].q.delegated_ram_pages == p0_del_ram,
                "INV-QUO-012: null parent or retry cap leaves quotas intact",
            );
        },
    }

    ziguard.cover(req > 0 and fits_ram);
    ziguard.cover(req > 0 and !fits_ram and (r2_used + req <= r2_max));
    ziguard.cover(r2_used + 1 <= r2_max and r1_used + 1 <= r1_max);
    ziguard.cover(chk_v and !chk_all);
    ziguard.cover(!chk_v and chk_ram);
    ziguard.cover(reclaim_case == 0);
    ziguard.cover(reclaim_case == 1);
    ziguard.cover(reclaim_case == 2);
    ziguard.cover(reclaim_case == 3);
}
