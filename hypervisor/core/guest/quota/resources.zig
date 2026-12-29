// Pure RAM (pages/bytes) and vCPU hierarchical quota delegation kernels and
// executable invariants (INV-QUO-003, INV-QUO-004).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sbi = @import("interface").sbi;

pub const PAGE_SIZE: u64 = 0x1000;
pub const MIN_RAM_PAGES: u64 = 1;
pub const MAX_GUEST_VCPUS: u32 = sbi.MAX_GUEST_VCPUS;

pub const RamNode = struct {
    max_pages: u64,
    committed_pages: u64,
    delegated_pages: u64,
    own_used_pages: u64 = 0,
};

pub const VcpuNode = struct {
    max_vcpus: u32,
    used_vcpus: u32,
    own_vcpus: u32,
};

pub const DelegateRamOutcome = enum {
    ok,
    oom_terminate,
};

/// Overflow-safe conversion from 4 KiB page count to `ram_quota_bytes`.
pub fn ramPagesToBytes(pages: u64) ?u64 {
    return std.math.mul(u64, pages, PAGE_SIZE) catch null;
}

/// Floor conversion from `ram_quota_bytes` to 4 KiB page count.
pub fn ramBytesToPages(bytes: u64) u64 {
    return bytes / PAGE_SIZE;
}

/// Pure parent available RAM calculation shared with `quota/accounting.zig`.
pub fn computeAvailRamPages(
    parent_max: u64,
    parent_own_used: u64,
    parent_delegated: u64,
    target_committed: u64,
    other_children_used: u64,
) u64 {
    const other_del = parent_delegated -| target_committed;
    const other_com: u64 = @max(other_del, other_children_used);
    return parent_max -| (parent_own_used +| other_com);
}

/// Pure executable RAM node invariant (INV-QUO-003): own in-use pages plus
/// delegated child commitments never overflow or exceed `max_pages`.
pub fn satisfiesRamNodeInvariant(node: RamNode) bool {
    const total = std.math.add(
        u64,
        node.own_used_pages,
        node.delegated_pages,
    ) catch return false;
    return total <= node.max_pages;
}

/// Pure executable RAM parent-child edge invariant (INV-QUO-003).
pub fn satisfiesRamEdgeInvariant(
    parent: RamNode,
    child: RamNode,
    other_committed: u64,
) bool {
    if (!satisfiesRamNodeInvariant(parent)) return false;
    if (!satisfiesRamNodeInvariant(child)) return false;
    if (child.max_pages > child.committed_pages) return false;
    if (other_committed > parent.delegated_pages) return false;
    return (parent.delegated_pages - other_committed) == child.committed_pages;
}

/// Plans and applies a parent-to-child RAM quota update (`INV-QUO-003`).
/// Rejects zero requests, grandchild delegated floor violations, parent
/// ceiling overcommit, and u64 overflow without mutating `parent` or `child`.
/// Returns `.oom_terminate` if `child`'s own in-use pages now exceed the
/// lowered ceiling (triggering immediate OOM eviction in `quota.zig`).
pub fn delegateRam(
    parent: *RamNode,
    child: *RamNode,
    req_pages: u64,
) error{AccessDenied}!DelegateRamOutcome {
    if (req_pages < MIN_RAM_PAGES) return error.AccessDenied;
    if (req_pages < child.delegated_pages) return error.AccessDenied;
    const other_com = parent.delegated_pages -| child.committed_pages;
    const new_del = std.math.add(u64, other_com, req_pages) catch
        return error.AccessDenied;
    const parent_need = std.math.add(
        u64,
        parent.own_used_pages,
        new_del,
    ) catch return error.AccessDenied;
    if (parent_need > parent.max_pages) return error.AccessDenied;
    child.max_pages = req_pages;
    child.committed_pages = req_pages;
    parent.delegated_pages = new_del;
    const child_need = std.math.add(
        u64,
        child.own_used_pages,
        child.delegated_pages,
    ) catch return .oom_terminate;
    return if (child_need > req_pages) .oom_terminate else .ok;
}

/// Applies a guest's self-initiated RAM quota reduction without mutating on
/// error (`INV-QUO-003`).
pub fn reduceSelfRam(self: *RamNode, req_pages: u64) error{AccessDenied}!void {
    if (req_pages < MIN_RAM_PAGES or req_pages > self.max_pages) {
        return error.AccessDenied;
    }
    const floor_ram = std.math.add(
        u64,
        self.own_used_pages,
        self.delegated_pages,
    ) catch return error.AccessDenied;
    if (req_pages < floor_ram) return error.AccessDenied;
    self.max_pages = req_pages;
}

/// Reclaims a terminating child's committed RAM pages back to its parent
/// without underflow (`INV-QUO-003`).
pub fn reclaimChildRam(parent: *RamNode, child: *RamNode) void {
    const committed = child.committed_pages;
    child.committed_pages = 0;
    child.max_pages = 0;
    child.own_used_pages = 0;
    parent.delegated_pages -|= committed;
}

/// Promotes a Standby Root child's RAM ceiling to `old_root.max_pages`,
/// preserving `standby.committed_pages` for voting-stake accounting while
/// refunding it from `old_root.delegated_pages`.
pub fn promoteStandbyRootRam(old_root: *RamNode, standby: *RamNode) void {
    old_root.delegated_pages -|= standby.committed_pages;
    standby.max_pages = old_root.max_pages;
}

/// Transfers a surviving child's committed RAM budget from `old_root` to the
/// promoted `standby` root without overflow or ceiling violation.
pub fn reparentChildRam(
    old_root: *RamNode,
    standby: *RamNode,
    child: *const RamNode,
) error{QuotaExceeded}!void {
    const new_del = std.math.add(
        u64,
        standby.delegated_pages,
        child.committed_pages,
    ) catch return error.QuotaExceeded;
    const need = std.math.add(u64, standby.own_used_pages, new_del) catch
        return error.QuotaExceeded;
    if (need > standby.max_pages) return error.QuotaExceeded;
    standby.delegated_pages = new_del;
    old_root.delegated_pages -|= child.committed_pages;
}

/// Pure executable vCPU node invariant (INV-QUO-004).
pub fn satisfiesVcpuNodeInvariant(node: VcpuNode) bool {
    return node.max_vcpus <= MAX_GUEST_VCPUS and
        node.own_vcpus <= node.used_vcpus and
        node.used_vcpus <= node.max_vcpus;
}

/// Pure executable vCPU parent-child edge invariant (INV-QUO-004).
pub fn satisfiesVcpuEdgeInvariant(
    parent: VcpuNode,
    child: VcpuNode,
    other_children_used: u32,
) bool {
    if (!satisfiesVcpuNodeInvariant(parent)) return false;
    if (!satisfiesVcpuNodeInvariant(child)) return false;
    if (child.max_vcpus > parent.max_vcpus) return false;
    const ch_sum = std.math.add(
        u32,
        other_children_used,
        child.used_vcpus,
    ) catch return false;
    const total = std.math.add(u32, parent.own_vcpus, ch_sum) catch
        return false;
    return total == parent.used_vcpus;
}

/// Allocates initial vCPUs for a newly created child under `parent`'s ceiling.
pub fn grantInitialChildVcpus(
    parent: *VcpuNode,
    initial_vcpus: u32,
) error{QuotaExceeded}!VcpuNode {
    const new_used = std.math.add(u32, parent.used_vcpus, initial_vcpus) catch
        return error.QuotaExceeded;
    if (new_used > parent.max_vcpus) return error.QuotaExceeded;
    parent.used_vcpus = new_used;
    return .{
        .max_vcpus = parent.max_vcpus,
        .used_vcpus = initial_vcpus,
        .own_vcpus = initial_vcpus,
    };
}

/// Plans and applies a parent-to-child `max_vcpus` update (`INV-QUO-004`),
/// clamping to `parent.max_vcpus`, refusing floors below active/subtree vCPUs,
/// and optionally growing child vCores (`grow_vcores = true`) atomically.
/// Returns the number of newly attached vCores; leaves both nodes untouched
/// on error.
pub fn delegateVcpus(
    parent: *VcpuNode,
    child: *VcpuNode,
    req_max: u32,
    grow_vcores: bool,
) error{ InvalidParam, AccessDenied }!u32 {
    if (req_max == 0 or req_max > MAX_GUEST_VCPUS) return error.InvalidParam;
    const eff_max: u32 = @min(parent.max_vcpus, req_max);
    if (eff_max == 0) return error.AccessDenied;
    const floor_v: u32 = @max(child.own_vcpus, child.used_vcpus);
    if (eff_max < floor_v) return error.AccessDenied;
    if (grow_vcores and eff_max > child.own_vcpus) {
        const extra = eff_max - child.own_vcpus;
        const c_new = std.math.add(u32, child.used_vcpus, extra) catch
            return error.AccessDenied;
        if (c_new > eff_max) return error.AccessDenied;
        const p_new = std.math.add(u32, parent.used_vcpus, extra) catch
            return error.AccessDenied;
        if (p_new > parent.max_vcpus) return error.AccessDenied;
        child.max_vcpus = eff_max;
        child.own_vcpus = eff_max;
        child.used_vcpus = c_new;
        parent.used_vcpus = p_new;
        return extra;
    }
    child.max_vcpus = eff_max;
    return 0;
}

/// Applies a guest's self-initiated `max_vcpus` reduction (`INV-QUO-004`).
pub fn reduceSelfVcpus(
    self: *VcpuNode,
    req_max: u32,
) error{ InvalidParam, AccessDenied }!void {
    if (req_max == 0 or req_max > MAX_GUEST_VCPUS) return error.InvalidParam;
    const eff_max: u32 = @min(self.max_vcpus, req_max);
    if (eff_max == 0) return error.AccessDenied;
    const floor_v: u32 = @max(self.own_vcpus, self.used_vcpus);
    if (eff_max < floor_v) return error.AccessDenied;
    self.max_vcpus = eff_max;
}

/// Promotes a Standby Root child's vCPU ceiling to `old_root.max_vcpus` and
/// detaches its subtree usage from `old_root`.
pub fn promoteStandbyRootVcpus(old_root: *VcpuNode, standby: *VcpuNode) void {
    old_root.used_vcpus -|= standby.used_vcpus;
    standby.max_vcpus = old_root.max_vcpus;
}

/// Transfers a surviving child's subtree vCPU usage from `old_root` to the
/// promoted `standby` root without overflow or ceiling violation.
/// Returns the validated transferred vCPU delta (`child.used_vcpus`).
pub fn reparentChildVcpus(
    old_root: *VcpuNode,
    standby: *VcpuNode,
    child: *const VcpuNode,
) error{QuotaExceeded}!u32 {
    const new_used = std.math.add(
        u32,
        standby.used_vcpus,
        child.used_vcpus,
    ) catch return error.QuotaExceeded;
    if (new_used > standby.max_vcpus) return error.QuotaExceeded;
    standby.used_vcpus = new_used;
    old_root.used_vcpus -|= child.used_vcpus;
    return child.used_vcpus;
}

test "quota/resources: RAM & vCPU delegation, self-reduce, reclaim, failover" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expectEqual(@as(?u64, 4096 * 16), ramPagesToBytes(16));
    try t.expectEqual(@as(?u64, null), ramPagesToBytes(std.math.maxInt(u64)));
    try t.expectEqual(@as(u64, 16), ramBytesToPages(4096 * 16 + 123));

    var r_root = RamNode{
        .max_pages = 100,
        .committed_pages = 0,
        .delegated_pages = 0,
        .own_used_pages = 10,
    };
    var r_c1 = RamNode{
        .max_pages = 0,
        .committed_pages = 0,
        .delegated_pages = 0,
        .own_used_pages = 0,
    };
    try t.expectEqual(
        DelegateRamOutcome.ok,
        try delegateRam(&r_root, &r_c1, 40),
    );
    try t.expect(satisfiesRamEdgeInvariant(r_root, r_c1, 0));
    try t.expectEqual(
        DelegateRamOutcome.ok,
        try delegateRam(&r_root, &r_c1, 50),
    );
    try t.expectError(error.AccessDenied, delegateRam(&r_root, &r_c1, 91));
    // Grandchild floor cannot be violated by parent dial-down.
    r_c1.delegated_pages = 25;
    try t.expectError(error.AccessDenied, delegateRam(&r_root, &r_c1, 20));
    r_c1.delegated_pages = 0;
    // Dialing below child's own in-use pages signals OOM eviction.
    r_c1.own_used_pages = 30;
    try t.expectEqual(
        DelegateRamOutcome.oom_terminate,
        try delegateRam(&r_root, &r_c1, 20),
    );
    r_c1.own_used_pages = 10;
    try t.expectEqual(
        DelegateRamOutcome.ok,
        try delegateRam(&r_root, &r_c1, 50),
    );
    try reduceSelfRam(&r_c1, 30);
    try t.expect(satisfiesRamEdgeInvariant(r_root, r_c1, 0));

    var r_stby = RamNode{
        .max_pages = 30,
        .committed_pages = 30,
        .delegated_pages = 10,
        .own_used_pages = 0,
    };
    r_root.delegated_pages = 80;
    promoteStandbyRootRam(&r_root, &r_stby);
    try reparentChildRam(&r_root, &r_stby, &r_c1);
    try t.expectEqual(@as(u64, 60), r_stby.delegated_pages);
    try t.expectEqual(@as(u64, 30), r_stby.committed_pages);
    reclaimChildRam(&r_stby, &r_c1);
    try t.expectEqual(@as(u64, 10), r_stby.delegated_pages);

    var v_root = VcpuNode{ .max_vcpus = 8, .used_vcpus = 1, .own_vcpus = 1 };
    var v_c1 = try grantInitialChildVcpus(&v_root, 2);
    try t.expect(satisfiesVcpuEdgeInvariant(v_root, v_c1, 0));
    try t.expectEqual(@as(u32, 1), try delegateVcpus(&v_root, &v_c1, 3, true));
    try t.expectError(
        error.AccessDenied,
        delegateVcpus(&v_root, &v_c1, 2, false),
    );
    try reduceSelfVcpus(&v_c1, 3);
    var v_stby = try grantInitialChildVcpus(&v_root, 2);
    promoteStandbyRootVcpus(&v_root, &v_stby);
    try t.expectEqual(
        @as(u32, 3),
        try reparentChildVcpus(&v_root, &v_stby, &v_c1),
    );
    try t.expectEqual(@as(u32, 5), v_stby.used_vcpus);
}
