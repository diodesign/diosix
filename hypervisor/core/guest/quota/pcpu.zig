// Pure GAP-113 pCPU quota delegation kernel and executable invariants.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sbi = @import("interface").sbi;

pub const FULL_SHARE_BP: u64 = 10_000;
pub const MIN_SHARE_BP: u64 = 100;
pub const ROOT_PCPU_QUOTA_PCT: u32 = 100;
pub const DEFAULT_CHILD_PCPU_QUOTA_PCT: u32 = sbi.DEFAULT_CHILD_PCPU_QUOTA_PCT;

pub const PcpuNode = struct {
    quota_pct: u32,
    committed_pct: u32,
    delegated_pct: u32,
};

pub fn initRoot() PcpuNode {
    return .{
        .quota_pct = ROOT_PCPU_QUOTA_PCT,
        .committed_pct = 0,
        .delegated_pct = 0,
    };
}

pub fn maxDelegable(total: u32) u32 {
    return sbi.maxChildPcpuPctFor(total);
}

pub fn minRetained(total: u32) u32 {
    return sbi.minRetainedPcpuPct(total);
}

/// Pure executable node invariant (INV-QUO-002): delegated share never exceeds
/// 90% of total quota and retained share meets or exceeds the minimum floor.
pub fn satisfiesNodeInvariant(node: PcpuNode) bool {
    const cap = maxDelegable(node.quota_pct);
    if (node.delegated_pct > cap) return false;
    return (node.quota_pct - node.delegated_pct) >= minRetained(node.quota_pct);
}

/// Pure executable parent-child edge invariant (INV-QUO-002).
pub fn satisfiesEdgeInvariant(
    parent: PcpuNode,
    child: PcpuNode,
    other_committed: u32,
) bool {
    if (!satisfiesNodeInvariant(parent)) return false;
    if (!satisfiesNodeInvariant(child)) return false;
    if (child.quota_pct > child.committed_pct) return false;
    if (other_committed > parent.delegated_pct) return false;
    return (parent.delegated_pct - other_committed) == child.committed_pct;
}

/// Computes the initial pCPU quota grant for a newly created child guest.
/// Leaves `parent` untouched on `error.QuotaExceeded`.
pub fn grantInitialChild(parent: *PcpuNode) error{QuotaExceeded}!PcpuNode {
    const cap = maxDelegable(parent.quota_pct);
    if (parent.delegated_pct >= cap) return error.QuotaExceeded;
    const rem = cap - parent.delegated_pct;
    const pct: u32 = @max(
        @as(u32, 1),
        @min(DEFAULT_CHILD_PCPU_QUOTA_PCT, rem),
    );
    parent.delegated_pct += pct;
    return .{
        .quota_pct = pct,
        .committed_pct = pct,
        .delegated_pct = 0,
    };
}

/// Plans and applies a parent-to-child pCPU quota update.
/// Rejects zero requests, cap violations, grandchild overcommit, and u32
/// overflow without mutating `parent` or `child`.
pub fn delegateChild(
    parent: *PcpuNode,
    child: *PcpuNode,
    req_pct: u32,
) error{AccessDenied}!void {
    if (req_pct == 0) return error.AccessDenied;
    const cap = maxDelegable(parent.quota_pct);
    if (req_pct > cap) return error.AccessDenied;
    if (child.delegated_pct > maxDelegable(req_pct)) return error.AccessDenied;
    const other_pct = parent.delegated_pct -| child.committed_pct;
    const new_del = std.math.add(u32, other_pct, req_pct) catch
        return error.AccessDenied;
    if (new_del > cap) return error.AccessDenied;
    child.quota_pct = req_pct;
    child.committed_pct = req_pct;
    parent.delegated_pct = new_del;
}

/// Plans and applies a guest's self-initiated pCPU quota reduction.
/// Leaves `self` untouched on `error.AccessDenied`.
pub fn reduceSelf(self: *PcpuNode, req_pct: u32) error{AccessDenied}!void {
    if (req_pct == 0 or req_pct > self.quota_pct) return error.AccessDenied;
    if (self.delegated_pct > maxDelegable(req_pct)) return error.AccessDenied;
    self.quota_pct = req_pct;
}

/// Reclaims a terminating child's committed pCPU share back to its parent.
pub fn reclaimChild(parent: *PcpuNode, child: *PcpuNode) void {
    const committed = child.committed_pct;
    child.committed_pct = 0;
    child.quota_pct = 0;
    parent.delegated_pct -|= committed;
}

/// Promotes a Standby Root child to top-of-tree Root (`quota_pct = 100`),
/// refunding its committed share from `old_root` while preserving its own
/// delegated subtree total.
pub fn promoteStandbyRoot(old_root: *PcpuNode, standby: *PcpuNode) void {
    const stby_com = standby.committed_pct;
    standby.committed_pct = 0;
    old_root.delegated_pct -|= stby_com;
    standby.quota_pct = ROOT_PCPU_QUOTA_PCT;
}

/// Transfers a surviving child's committed pCPU share from `old_root` to the
/// promoted `standby` root without overflow or cap violation.
pub fn reparentChild(
    old_root: *PcpuNode,
    standby: *PcpuNode,
    child: *const PcpuNode,
) error{QuotaExceeded}!void {
    const new_del = std.math.add(
        u32,
        standby.delegated_pct,
        child.committed_pct,
    ) catch return error.QuotaExceeded;
    if (new_del > maxDelegable(standby.quota_pct)) {
        return error.QuotaExceeded;
    }
    standby.delegated_pct = new_del;
    old_root.delegated_pct -|= child.committed_pct;
}

/// Computes a guest's retained self pCPU share in basis points (`[100, 10000]`)
/// with overflow-free arithmetic.
pub fn effectiveSelfShareBp(
    subtree_bp: u64,
    quota_pct: u32,
    delegated_pct: u32,
) u64 {
    const clamped_sub: u64 = @min(subtree_bp, FULL_SHARE_BP);
    const cap: u64 = maxDelegable(quota_pct);
    const del_pct: u64 = @min(@as(u64, delegated_pct), cap);
    const retained_pct: u64 = 100 -| del_pct;
    return @max(MIN_SHARE_BP, (clamped_sub * retained_pct) / 100);
}

test "quota/pcpu: delegation, self-reduce, reclaim, failover, and share bp" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    var root = initRoot();
    try t.expect(satisfiesNodeInvariant(root));
    try t.expectEqual(@as(u32, 90), maxDelegable(100));
    try t.expectEqual(@as(u32, 10), minRetained(100));

    var c1 = try grantInitialChild(&root);
    try t.expectEqual(@as(u32, 20), c1.quota_pct);
    try t.expect(satisfiesEdgeInvariant(root, c1, 0));

    try delegateChild(&root, &c1, 50);
    try t.expect(satisfiesEdgeInvariant(root, c1, 0));
    try t.expectError(error.AccessDenied, delegateChild(&root, &c1, 91));
    try t.expectError(error.AccessDenied, delegateChild(&root, &c1, 0));

    const gc = try grantInitialChild(&c1);
    try t.expect(satisfiesEdgeInvariant(c1, gc, 0));
    try t.expectError(error.AccessDenied, delegateChild(&root, &c1, 20));
    try t.expectError(error.AccessDenied, reduceSelf(&c1, 20));
    try reduceSelf(&c1, 30);
    try t.expect(satisfiesEdgeInvariant(root, c1, 0));

    var standby = try grantInitialChild(&root);
    try delegateChild(&root, &standby, 40);
    var stby_child = try grantInitialChild(&standby);
    try t.expect(satisfiesEdgeInvariant(standby, stby_child, 0));

    promoteStandbyRoot(&root, &standby);
    try reparentChild(&root, &standby, &c1);
    try t.expect(satisfiesNodeInvariant(standby));
    try t.expectEqual(@as(u32, 70), standby.delegated_pct);
    try t.expectEqual(@as(u32, 0), root.delegated_pct);

    reclaimChild(&standby, &c1);
    reclaimChild(&standby, &stby_child);
    try t.expectEqual(@as(u32, 0), standby.delegated_pct);

    try t.expectEqual(@as(u64, 5000), effectiveSelfShareBp(10_000, 100, 50));
    try t.expectEqual(@as(u64, 100), effectiveSelfShareBp(0, 100, 90));
    try t.expectEqual(
        @as(u64, 1000),
        effectiveSelfShareBp(std.math.maxInt(u64), 100, 90),
    );
}
