// Atomic hierarchical RAM, vCPU, and descendant quota accounting helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest_mod = @import("../../guest.zig");
const quota_mod = @import("../quota.zig");
pub const resources = @import("resources.zig");
const nodes = @import("nodes.zig");

pub const MAX_TREE_DEPTH: usize = 256;
const Guest = guest_mod.Guest;
const QSet = quota_mod.QuotaSet;

/// Atomically snapshots inheritable quota ceilings from `p_q` for a new child,
/// keeping all per-guest usage and delegation counters zeroed without overflow.
pub fn inheritParentQuotaSet(p_q: *const QSet) QSet {
    return .{
        .max_ram_pages = @atomicLoad(usize, &p_q.max_ram_pages, .acquire),
        .max_vcpus = @atomicLoad(usize, &p_q.max_vcpus, .acquire),
        .pcpu_quota_pct = @atomicLoad(u32, &p_q.pcpu_quota_pct, .acquire),
        .max_child_depth = @atomicLoad(usize, &p_q.max_child_depth, .acquire),
        .current_depth = @atomicLoad(usize, &p_q.current_depth, .acquire) +| 1,
        .max_descendants = @atomicLoad(
            usize,
            &p_q.max_descendants,
            .acquire,
        ) -| 1,
    };
}

pub fn inheritParentQuotas(p: *const Guest) QSet {
    return inheritParentQuotaSet(&p.quotas);
}

fn atomicAddSat(comptime T: type, ptr: *T, delta: T) void {
    if (delta == 0) return;
    var cur = @atomicLoad(T, ptr, .monotonic);
    while (cur < std.math.maxInt(T)) {
        const next = cur +| delta;
        if (@cmpxchgWeak(T, ptr, cur, next, .monotonic, .monotonic)) |actual| {
            cur = actual;
        } else return;
    }
}

fn atomicSubSat(comptime T: type, ptr: *T, delta: T) void {
    if (delta == 0) return;
    var cur = @atomicLoad(T, ptr, .monotonic);
    while (cur > 0) {
        const next = cur -| delta;
        if (@cmpxchgWeak(T, ptr, cur, next, .monotonic, .monotonic)) |actual| {
            cur = actual;
        } else return;
    }
}

pub fn atomicAddUsize(ptr: *usize, delta: usize) void {
    atomicAddSat(usize, ptr, delta);
}

pub fn atomicSubSatUsize(ptr: *usize, delta: usize) void {
    atomicSubSat(usize, ptr, delta);
}

pub fn atomicAddU32(ptr: *u32, delta: u32) void {
    atomicAddSat(u32, ptr, delta);
}

pub fn atomicSubSatU32(ptr: *u32, delta: u32) void {
    atomicSubSat(u32, ptr, delta);
}

pub fn checkRamQuotaNode(
    q: *const quota_mod.QuotaSet,
    ram_pages: usize,
) bool {
    const used = @atomicLoad(usize, &q.used_ram_pages, .acquire);
    const max = @atomicLoad(usize, &q.max_ram_pages, .acquire);
    const next = std.math.add(usize, used, ram_pages) catch return false;
    return next <= max;
}

pub fn checkVcpuQuotaNode(q: *const quota_mod.QuotaSet, vcpus: usize) bool {
    const used = @atomicLoad(usize, &q.used_vcpus, .acquire);
    const max = @atomicLoad(usize, &q.max_vcpus, .acquire);
    const next = std.math.add(usize, used, vcpus) catch return false;
    return next <= max;
}

pub fn checkQuotaNode(
    q: *const quota_mod.QuotaSet,
    ram_pages: usize,
    vcpus: usize,
    depth: usize,
) bool {
    if (!checkRamQuotaNode(q, ram_pages)) return false;
    if (!checkVcpuQuotaNode(q, vcpus)) return false;
    if (depth > @atomicLoad(usize, &q.max_child_depth, .acquire)) return false;
    const used_desc = @atomicLoad(usize, &q.used_descendants, .acquire);
    const max_desc = @atomicLoad(usize, &q.max_descendants, .acquire);
    const new_desc = std.math.add(usize, used_desc, 1) catch return false;
    return new_desc <= max_desc;
}

/// Atomically reserves `pages` in `ptr` iff `ptr.* + pages <= max_ptr.*`
/// without integer overflow.
pub fn tryReserveSingleRam(
    ptr: *usize,
    max_ptr: *const usize,
    pages: usize,
) bool {
    if (pages == 0) return true;
    var cur = @atomicLoad(usize, ptr, .acquire);
    while (true) {
        const max_p = @atomicLoad(usize, max_ptr, .acquire);
        const next = std.math.add(usize, cur, pages) catch return false;
        if (next > max_p) return false;
        if (@cmpxchgWeak(usize, ptr, cur, next, .acq_rel, .acquire)) |obs| {
            cur = obs;
            continue;
        }
        return true;
    }
}

pub const QuotaCheckQuery = union(enum) {
    full: struct { ram: usize, vcpus: usize, depth: usize },
    ram: usize,
    vcpus: usize,
};

pub fn checkChainWith(
    comptime Ops: type,
    comptime max_depth: usize,
    start: Ops.NodePtr,
    query: QuotaCheckQuery,
) bool {
    var cur_owned: ?Ops.NodePtr = null;
    defer if (cur_owned) |p| Ops.releaseRef(p);
    var cur: ?Ops.NodePtr = start;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= max_depth) return false;
        const q = Ops.quotasConst(g);
        const ok = switch (query) {
            .full => |f| checkQuotaNode(q, f.ram, f.vcpus, f.depth),
            .ram => |r| checkRamQuotaNode(q, r),
            .vcpus => |v| checkVcpuQuotaNode(q, v),
        };
        if (!ok) return false;
        const next = Ops.acquireParent(g);
        if (cur_owned) |prev| Ops.releaseRef(prev);
        cur_owned = next;
        cur = next;
    }
    return true;
}

/// Atomically reserves `ram_pages` along `start` and every ancestor, rolling
/// back all partial reservations and releasing all acquired refs on failure.
pub fn tryReserveRamChainWith(
    comptime Ops: type,
    comptime max_depth: usize,
    start: Ops.NodePtr,
    ram_pages: usize,
) bool {
    if (ram_pages == 0) return true;
    var chain: [max_depth]Ops.NodePtr = undefined;
    var reserved_depth: usize = 0;
    defer {
        var i: usize = 1;
        while (i < reserved_depth) : (i += 1) Ops.releaseRef(chain[i]);
    }
    var cur: ?Ops.NodePtr = start;
    while (cur) |g| {
        const q = Ops.quotasMut(g);
        if (reserved_depth >= max_depth or !tryReserveSingleRam(
            &q.used_ram_pages,
            &q.max_ram_pages,
            ram_pages,
        )) {
            if (reserved_depth > 0) Ops.releaseRef(g);
            while (reserved_depth > 0) {
                reserved_depth -= 1;
                atomicSubSatUsize(
                    &Ops.quotasMut(chain[reserved_depth]).used_ram_pages,
                    ram_pages,
                );
                if (reserved_depth > 0) Ops.releaseRef(chain[reserved_depth]);
            }
            return false;
        }
        chain[reserved_depth] = g;
        reserved_depth += 1;
        cur = Ops.acquireParent(g);
    }
    return true;
}

pub fn mutateQuotaChainWith(
    comptime Ops: type,
    comptime max_depth: usize,
    start: Ops.NodePtr,
    ram_pages: usize,
    vcpus: usize,
    comptime is_add: bool,
) void {
    var cur_owned: ?Ops.NodePtr = null;
    defer if (cur_owned) |p| Ops.releaseRef(p);
    var cur: ?Ops.NodePtr = start;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= max_depth) break;
        const q = Ops.quotasMut(g);
        if (is_add) {
            atomicAddUsize(&q.used_ram_pages, ram_pages);
            atomicAddUsize(&q.used_vcpus, vcpus);
        } else {
            atomicSubSatUsize(&q.used_ram_pages, ram_pages);
            atomicSubSatUsize(&q.used_vcpus, vcpus);
        }
        const next = Ops.acquireParentAllowDying(g);
        if (cur_owned) |prev| Ops.releaseRef(prev);
        cur_owned = next;
        cur = next;
    }
}

pub fn adjustAncestorsVcpusWith(
    comptime Ops: type,
    comptime max_depth: usize,
    start: Ops.NodePtr,
    delta: usize,
    is_add: bool,
) void {
    var cur = Ops.acquireParentAllowDying(start);
    var hops: usize = 0;
    while (cur) |anc| : (hops += 1) {
        defer Ops.releaseRef(anc);
        if (hops >= max_depth) break;
        const q = Ops.quotasMut(anc);
        if (is_add) {
            atomicAddUsize(&q.used_vcpus, delta);
        } else {
            atomicSubSatUsize(&q.used_vcpus, delta);
        }
        cur = Ops.acquireParentAllowDying(anc);
    }
}

pub fn computeOwnRamPagesFromTotals(
    total_used: usize,
    children_used: usize,
    is_pmp_fallback: bool,
    range_size: usize,
) usize {
    const raw_own = total_used -| children_used;
    return if (is_pmp_fallback)
        @max(raw_own, @as(usize, @intCast(
            resources.ramBytesToPages(range_size),
        )))
    else
        raw_own;
}

pub fn computeParentAvailFromTotals(
    ceil_q: *const quota_mod.QuotaSet,
    target_q: *const quota_mod.QuotaSet,
    children_used: usize,
    is_pmp_fallback: bool,
    range_size: usize,
) usize {
    const total_used = @atomicLoad(usize, &ceil_q.used_ram_pages, .monotonic);
    const own_used = computeOwnRamPagesFromTotals(
        total_used,
        children_used,
        is_pmp_fallback,
        range_size,
    );
    const del_ram = @atomicLoad(usize, &ceil_q.delegated_ram_pages, .acquire);
    const tgt_com = @atomicLoad(usize, &target_q.committed_ram_pages, .acquire);
    const tgt_used = @atomicLoad(usize, &target_q.used_ram_pages, .monotonic);
    const ceil_max = @atomicLoad(usize, &ceil_q.max_ram_pages, .acquire);
    return @intCast(resources.computeAvailRamPages(
        ceil_max,
        own_used,
        del_ram,
        tgt_com,
        children_used -| tgt_used,
    ));
}

pub fn reclaimCommittedFromSets(
    parent_q: *quota_mod.QuotaSet,
    self_q: *quota_mod.QuotaSet,
) void {
    var p_node = nodes.loadPcpuNodeFromSet(parent_q);
    var s_node = nodes.loadPcpuNodeFromSet(self_q);
    quota_mod.pcpu_mod.reclaimChild(&p_node, &s_node);
    nodes.storePcpuNodeToSet(self_q, s_node);
    @atomicStore(
        u32,
        &parent_q.delegated_pcpu_pct,
        p_node.delegated_pct,
        .release,
    );
    var p_ram = nodes.loadRamNodeFromSet(parent_q, 0);
    var s_ram = nodes.loadRamNodeFromSet(self_q, 0);
    resources.reclaimChildRam(&p_ram, &s_ram);
    @atomicStore(
        usize,
        &self_q.committed_ram_pages,
        @intCast(s_ram.committed_pages),
        .release,
    );
    @atomicStore(
        usize,
        &parent_q.delegated_ram_pages,
        @intCast(p_ram.delegated_pages),
        .release,
    );
}

pub fn ReclaimResult(comptime NodePtr: type) type {
    return struct {
        parent: NodePtr,
        next_ancestor: ?NodePtr,
    };
}

/// Atomically claims `self_node`'s committed pCPU and RAM quotas from its true
/// locked parent, clears `self_node`'s parent pointer, and snapshots `p`'s own
/// next ancestor while holding `p.quota_lock -> self_node.quota_lock`.
pub fn reclaimCommittedWith(
    comptime Ops: type,
    comptime max_retries: ?usize,
    self_node: Ops.NodePtr,
) ?ReclaimResult(Ops.NodePtr) {
    var attempt: usize = 0;
    while (true) : (attempt += 1) {
        if (max_retries) |limit| {
            if (attempt >= limit) return null;
        }
        const p = Ops.acquireParentAllowDying(self_node) orelse return null;
        const tok = Ops.lockPair(p, self_node);
        if (!Ops.isCurrentParent(self_node, p)) {
            Ops.unlockPair(p, self_node, tok);
            Ops.releaseRef(p);
            continue;
        }
        reclaimCommittedFromSets(Ops.quotasMut(p), Ops.quotasMut(self_node));
        Ops.clearParent(self_node);
        const next_anc = Ops.acquireParentAllowDying(p);
        Ops.unlockPair(p, self_node, tok);
        return .{ .parent = p, .next_ancestor = next_anc };
    }
}

const GuestChainOps = struct {
    pub const NodePtr = *Guest;
    pub fn quotasConst(g: NodePtr) *const QSet {
        return &g.quotas;
    }
    pub fn quotasMut(g: NodePtr) *QSet {
        return &g.quotas;
    }
    pub fn acquireParent(g: NodePtr) ?NodePtr {
        return g.acquireParent();
    }
    pub fn acquireParentAllowDying(g: NodePtr) ?NodePtr {
        return g.acquireParentAllowDying();
    }
    pub fn releaseRef(g: NodePtr) void {
        g.releaseRef();
    }
    pub fn lockPair(p: NodePtr, s: NodePtr) [2]usize {
        return .{ p.quota_lock.lock(), s.quota_lock.lock() };
    }
    pub fn unlockPair(p: NodePtr, s: NodePtr, tok: [2]usize) void {
        s.quota_lock.unlock(tok[1]);
        p.quota_lock.unlock(tok[0]);
    }
    pub fn isCurrentParent(s: NodePtr, p: NodePtr) bool {
        return s.loadParent() == p;
    }
    pub fn clearParent(s: NodePtr) void {
        @atomicStore(?*Guest, &s.parent, null, .release);
    }
};

pub fn checkQuota(self: *const Guest, ram: usize, vcpus: usize, d: usize) bool {
    const q: QuotaCheckQuery = .{
        .full = .{ .ram = ram, .vcpus = vcpus, .depth = d },
    };
    return checkChainWith(GuestChainOps, MAX_TREE_DEPTH, @constCast(self), q);
}

pub fn checkRamQuota(self: *const Guest, ram_pages: usize) bool {
    const q: QuotaCheckQuery = .{ .ram = ram_pages };
    return checkChainWith(GuestChainOps, MAX_TREE_DEPTH, @constCast(self), q);
}

pub fn checkVcpuQuota(self: *const Guest, vcpus: usize) bool {
    const q: QuotaCheckQuery = .{ .vcpus = vcpus };
    return checkChainWith(GuestChainOps, MAX_TREE_DEPTH, @constCast(self), q);
}

pub fn tryReserveRamQuota(self: *Guest, pages: usize) bool {
    return tryReserveRamChainWith(GuestChainOps, MAX_TREE_DEPTH, self, pages);
}

pub fn consumeQuota(self: *Guest, ram_pages: usize, vcpus: usize) void {
    mutateQuotaChainWith(
        GuestChainOps,
        MAX_TREE_DEPTH,
        self,
        ram_pages,
        vcpus,
        true,
    );
}

pub fn releaseQuota(self: *Guest, ram_pages: usize, vcpus: usize) void {
    mutateQuotaChainWith(
        GuestChainOps,
        MAX_TREE_DEPTH,
        self,
        ram_pages,
        vcpus,
        false,
    );
}

pub fn adjustAncestorsVcpus(tgt: *const Guest, delta: usize, add: bool) void {
    const g = @constCast(tgt);
    adjustAncestorsVcpusWith(GuestChainOps, MAX_TREE_DEPTH, g, delta, add);
}

fn sumChildrenRamLocked(ceil: *const Guest) usize {
    var children_used: usize = 0;
    var it = ceil.children.start;
    while (it) |node| : (it = node.next) {
        children_used +|= @atomicLoad(
            usize,
            &node.contents.quotas.used_ram_pages,
            .monotonic,
        );
    }
    return children_used;
}

pub fn computeParentOwnRamPagesLocked(ceil: *const Guest) usize {
    return computeOwnRamPagesFromTotals(
        @atomicLoad(usize, &ceil.quotas.used_ram_pages, .monotonic),
        sumChildrenRamLocked(ceil),
        ceil.space.mode == .pmp_fallback,
        ceil.space.range_size,
    );
}

pub fn computeParentOwnRamPages(ceil: *Guest) usize {
    const s = ceil.tree_lock.lock();
    defer ceil.tree_lock.unlock(s);
    return computeParentOwnRamPagesLocked(ceil);
}

pub fn computeParentAvailRamPages(ceil: *Guest, target: *const Guest) usize {
    const children_used = blk: {
        const s = ceil.tree_lock.lock();
        defer ceil.tree_lock.unlock(s);
        break :blk sumChildrenRamLocked(ceil);
    };
    return computeParentAvailFromTotals(
        &ceil.quotas,
        &target.quotas,
        children_used,
        ceil.space.mode == .pmp_fallback,
        ceil.space.range_size,
    );
}

pub const loadRamNode = nodes.loadRamNode;
pub const loadVcpuNode = nodes.loadVcpuNode;
pub const loadPcpuNode = nodes.loadPcpuNode;
pub const storePcpuNode = nodes.storePcpuNode;

pub fn reclaimCommittedFromParent(self: *Guest) ?ReclaimResult(*Guest) {
    return reclaimCommittedWith(GuestChainOps, null, self);
}

test "guest/quota/accounting declarations and submodule tests" {
    _ = resources;
    std.testing.refAllDecls(@This());
    _ = @import("accounting/tests.zig");
}
