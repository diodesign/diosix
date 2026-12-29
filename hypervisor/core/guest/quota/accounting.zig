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

/// Atomically snapshots inheritable quota ceilings from `p` for a new child,
/// keeping all per-guest usage and delegation counters zeroed.
pub fn inheritParentQuotas(p: *const guest_mod.Guest) quota_mod.QuotaSet {
    return .{
        .max_ram_pages = @atomicLoad(usize, &p.quotas.max_ram_pages, .acquire),
        .max_vcpus = @atomicLoad(usize, &p.quotas.max_vcpus, .acquire),
        .pcpu_quota_pct = @atomicLoad(u32, &p.quotas.pcpu_quota_pct, .acquire),
        .max_child_depth = @atomicLoad(
            usize,
            &p.quotas.max_child_depth,
            .acquire,
        ),
        .current_depth = @atomicLoad(
            usize,
            &p.quotas.current_depth,
            .acquire,
        ) + 1,
        .max_descendants = @atomicLoad(
            usize,
            &p.quotas.max_descendants,
            .acquire,
        ) -| 1,
    };
}

pub fn atomicAddUsize(ptr: *usize, delta: usize) void {
    if (delta == 0) return;
    _ = @atomicRmw(usize, ptr, .Add, delta, .monotonic);
}

fn atomicSubSat(comptime T: type, ptr: *T, delta: T) void {
    if (delta == 0) return;
    var cur = @atomicLoad(T, ptr, .monotonic);
    while (cur > 0) {
        const next = cur -| delta;
        if (@cmpxchgWeak(T, ptr, cur, next, .monotonic, .monotonic)) |actual| {
            cur = actual;
        } else {
            return;
        }
    }
}

pub fn atomicSubSatUsize(ptr: *usize, delta: usize) void {
    atomicSubSat(usize, ptr, delta);
}

pub fn atomicAddU32(ptr: *u32, delta: u32) void {
    if (delta == 0) return;
    _ = @atomicRmw(u32, ptr, .Add, delta, .monotonic);
}

pub fn atomicSubSatU32(ptr: *u32, delta: u32) void {
    atomicSubSat(u32, ptr, delta);
}

pub fn checkQuota(
    self: *const guest_mod.Guest,
    ram_pages: usize,
    vcpus: usize,
    depth: usize,
) bool {
    var cur_owned: ?*guest_mod.Guest = null;
    defer if (cur_owned) |p| p.releaseRef();
    var cur: ?*const guest_mod.Guest = self;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) return false;
        const used_ram = @atomicLoad(usize, &g.quotas.used_ram_pages, .acquire);
        const max_ram = @atomicLoad(usize, &g.quotas.max_ram_pages, .acquire);
        const new_ram = std.math.add(usize, used_ram, ram_pages) catch
            return false;
        if (new_ram > max_ram) return false;

        const used_v = @atomicLoad(usize, &g.quotas.used_vcpus, .acquire);
        const max_v = @atomicLoad(usize, &g.quotas.max_vcpus, .acquire);
        const new_v = std.math.add(usize, used_v, vcpus) catch return false;
        if (new_v > max_v) return false;

        const max_d = @atomicLoad(usize, &g.quotas.max_child_depth, .acquire);
        if (depth > max_d) return false;

        const used_desc = @atomicLoad(
            usize,
            &g.quotas.used_descendants,
            .acquire,
        );
        const max_desc = @atomicLoad(
            usize,
            &g.quotas.max_descendants,
            .acquire,
        );
        const new_desc = std.math.add(usize, used_desc, 1) catch return false;
        if (new_desc > max_desc) return false;

        const next = g.acquireParent();
        if (cur_owned) |prev| prev.releaseRef();
        cur_owned = next;
        cur = next;
    }
    return true;
}

pub fn checkRamQuota(self: *const guest_mod.Guest, ram_pages: usize) bool {
    var cur_owned: ?*guest_mod.Guest = null;
    defer if (cur_owned) |p| p.releaseRef();
    var cur: ?*const guest_mod.Guest = self;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) return false;
        const used_ram = @atomicLoad(usize, &g.quotas.used_ram_pages, .acquire);
        const max_ram = @atomicLoad(usize, &g.quotas.max_ram_pages, .acquire);
        const new_ram = std.math.add(usize, used_ram, ram_pages) catch
            return false;
        if (new_ram > max_ram) return false;
        const next = g.acquireParent();
        if (cur_owned) |prev| prev.releaseRef();
        cur_owned = next;
        cur = next;
    }
    return true;
}

pub fn checkVcpuQuota(self: *const guest_mod.Guest, vcpus: usize) bool {
    var cur_owned: ?*guest_mod.Guest = null;
    defer if (cur_owned) |p| p.releaseRef();
    var cur: ?*const guest_mod.Guest = self;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) return false;
        const used_v = @atomicLoad(usize, &g.quotas.used_vcpus, .acquire);
        const max_v = @atomicLoad(usize, &g.quotas.max_vcpus, .acquire);
        const new_v = std.math.add(usize, used_v, vcpus) catch return false;
        if (new_v > max_v) return false;
        const next = g.acquireParent();
        if (cur_owned) |prev| prev.releaseRef();
        cur_owned = next;
        cur = next;
    }
    return true;
}

fn tryReserveSingleRam(ptr: *usize, max_ptr: *const usize, pages: usize) bool {
    if (pages == 0) return true;
    var cur = @atomicLoad(usize, ptr, .acquire);
    while (true) {
        const max_p = @atomicLoad(usize, max_ptr, .acquire);
        const next = std.math.add(usize, cur, pages) catch return false;
        if (next > max_p) return false;
        if (@cmpxchgWeak(
            usize,
            ptr,
            cur,
            next,
            .acq_rel,
            .acquire,
        )) |observed| {
            cur = observed;
            continue;
        }
        return true;
    }
}

/// Atomically reserves `ram_pages` along `self` and every ancestor, rolling
/// back partial reservations on any limit violation so SMP vCPUs never race.
pub fn tryReserveRamQuota(
    self: *guest_mod.Guest,
    ram_pages: usize,
) bool {
    if (ram_pages == 0) return true;
    var chain: [MAX_TREE_DEPTH]*guest_mod.Guest = undefined;
    var reserved_depth: usize = 0;
    defer {
        var i: usize = 1;
        while (i < reserved_depth) : (i += 1) {
            chain[i].releaseRef();
        }
    }
    var cur: ?*guest_mod.Guest = self;
    while (cur) |g| {
        if (reserved_depth >= MAX_TREE_DEPTH or
            !tryReserveSingleRam(
                &g.quotas.used_ram_pages,
                &g.quotas.max_ram_pages,
                ram_pages,
            ))
        {
            if (g != self) g.releaseRef();
            while (reserved_depth > 0) {
                reserved_depth -= 1;
                atomicSubSatUsize(
                    &chain[reserved_depth].quotas.used_ram_pages,
                    ram_pages,
                );
                if (reserved_depth > 0) chain[reserved_depth].releaseRef();
            }
            return false;
        }
        chain[reserved_depth] = g;
        reserved_depth += 1;
        cur = g.acquireParent();
    }
    return true;
}

pub fn consumeQuota(
    self: *guest_mod.Guest,
    ram_pages: usize,
    vcpus: usize,
) void {
    var cur_owned: ?*guest_mod.Guest = null;
    defer if (cur_owned) |p| p.releaseRef();
    var cur: ?*guest_mod.Guest = self;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) break;
        if (ram_pages > 0) {
            _ = @atomicRmw(
                usize,
                &g.quotas.used_ram_pages,
                .Add,
                ram_pages,
                .monotonic,
            );
        }
        if (vcpus > 0) {
            _ = @atomicRmw(
                usize,
                &g.quotas.used_vcpus,
                .Add,
                vcpus,
                .monotonic,
            );
        }
        const next = g.acquireParentAllowDying();
        if (cur_owned) |prev| prev.releaseRef();
        cur_owned = next;
        cur = next;
    }
}

pub fn releaseQuota(
    self: *guest_mod.Guest,
    ram_pages: usize,
    vcpus: usize,
) void {
    var cur_owned: ?*guest_mod.Guest = null;
    defer if (cur_owned) |p| p.releaseRef();
    var cur: ?*guest_mod.Guest = self;
    var hops: usize = 0;
    while (cur) |g| : (hops += 1) {
        if (hops >= MAX_TREE_DEPTH) break;
        atomicSubSatUsize(&g.quotas.used_ram_pages, ram_pages);
        atomicSubSatUsize(&g.quotas.used_vcpus, vcpus);
        const next = g.acquireParentAllowDying();
        if (cur_owned) |prev| prev.releaseRef();
        cur_owned = next;
        cur = next;
    }
}

pub fn adjustAncestorsVcpus(
    target: *const guest_mod.Guest,
    delta: usize,
    is_add: bool,
) void {
    var cur = target.acquireParentAllowDying();
    var hops: usize = 0;
    while (cur) |anc| : (hops += 1) {
        defer anc.releaseRef();
        if (hops >= MAX_TREE_DEPTH) break;
        if (is_add) {
            atomicAddUsize(&anc.quotas.used_vcpus, delta);
        } else {
            atomicSubSatUsize(&anc.quotas.used_vcpus, delta);
        }
        cur = anc.acquireParentAllowDying();
    }
}

/// Computes `ceil`'s own in-use RAM pages (excluding children) with
/// `ceil.tree_lock` already held by the caller.
pub fn computeParentOwnRamPagesLocked(ceil: *const guest_mod.Guest) usize {
    var children_used: usize = 0;
    var it = ceil.children.start;
    while (it) |node| : (it = node.next) {
        children_used +|= @atomicLoad(
            usize,
            &node.contents.quotas.used_ram_pages,
            .monotonic,
        );
    }
    const total_used = @atomicLoad(
        usize,
        &ceil.quotas.used_ram_pages,
        .monotonic,
    );
    const raw_own = total_used -| children_used;
    return if (ceil.space.mode == .pmp_fallback)
        @max(raw_own, @as(usize, @intCast(
            resources.ramBytesToPages(ceil.space.range_size),
        )))
    else
        raw_own;
}

pub fn computeParentOwnRamPages(ceil: *guest_mod.Guest) usize {
    const s = ceil.tree_lock.lock();
    defer ceil.tree_lock.unlock(s);
    return computeParentOwnRamPagesLocked(ceil);
}

pub fn computeParentAvailRamPages(
    ceil: *guest_mod.Guest,
    target: *const guest_mod.Guest,
) usize {
    var children_used: usize = 0;
    {
        const s = ceil.tree_lock.lock();
        defer ceil.tree_lock.unlock(s);
        var it = ceil.children.start;
        while (it) |node| : (it = node.next) {
            children_used +|= @atomicLoad(
                usize,
                &node.contents.quotas.used_ram_pages,
                .monotonic,
            );
        }
    }
    const total_used = @atomicLoad(
        usize,
        &ceil.quotas.used_ram_pages,
        .monotonic,
    );
    const raw_own = total_used -| children_used;
    const own_used = if (ceil.space.mode == .pmp_fallback)
        @max(raw_own, @as(usize, @intCast(
            resources.ramBytesToPages(ceil.space.range_size),
        )))
    else
        raw_own;
    const del_ram =
        @atomicLoad(usize, &ceil.quotas.delegated_ram_pages, .acquire);
    const tgt_com =
        @atomicLoad(usize, &target.quotas.committed_ram_pages, .acquire);
    const tgt_used =
        @atomicLoad(usize, &target.quotas.used_ram_pages, .monotonic);
    const ceil_max =
        @atomicLoad(usize, &ceil.quotas.max_ram_pages, .acquire);
    return @intCast(resources.computeAvailRamPages(
        ceil_max,
        own_used,
        del_ram,
        tgt_com,
        children_used -| tgt_used,
    ));
}

pub const loadRamNode = nodes.loadRamNode;
pub const loadVcpuNode = nodes.loadVcpuNode;
pub const loadPcpuNode = nodes.loadPcpuNode;
pub const storePcpuNode = nodes.storePcpuNode;

/// Atomically claims `self`'s committed pCPU and RAM quotas from its true
/// current parent under `p.quota_lock -> self.quota_lock`, retrying if
/// Standby Root failover reparents `self` concurrently. Returns a refcounted
/// handle to the parent that was refunded (caller must `releaseRef()`).
pub fn reclaimCommittedFromParent(self: *guest_mod.Guest) ?*guest_mod.Guest {
    while (true) {
        const p = self.acquireParentAllowDying() orelse return null;
        const p_ql = p.quota_lock.lock();
        const s_ql = self.quota_lock.lock();
        if (self.loadParent() != p) {
            self.quota_lock.unlock(s_ql);
            p.quota_lock.unlock(p_ql);
            p.releaseRef();
            continue;
        }
        var p_node = quota_mod.loadPcpuNode(p);
        var s_node = quota_mod.loadPcpuNode(self);
        quota_mod.pcpu_mod.reclaimChild(&p_node, &s_node);
        quota_mod.storePcpuNode(self, s_node);
        @atomicStore(
            u32,
            &p.quotas.delegated_pcpu_pct,
            p_node.delegated_pct,
            .release,
        );
        var p_ram = loadRamNode(p, 0);
        var s_ram = loadRamNode(self, 0);
        resources.reclaimChildRam(&p_ram, &s_ram);
        const sc: usize = @intCast(s_ram.committed_pages);
        const pd: usize = @intCast(p_ram.delegated_pages);
        @atomicStore(usize, &self.quotas.committed_ram_pages, sc, .release);
        @atomicStore(usize, &p.quotas.delegated_ram_pages, pd, .release);
        self.quota_lock.unlock(s_ql);
        p.quota_lock.unlock(p_ql);
        return p;
    }
}

test "guest/quota/accounting: atomic RAM reservation prevents overshoot" {
    _ = resources;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const physmem = @import("../../physmem.zig");
    const scheduler = @import("../../scheduler.zig");
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(t.allocator, 64);
    defer phys.deinit();

    const a = t.allocator;
    const p = try guest_mod.createGuest(a, true, true, null, 0, 0, 0, .riscv64);
    defer p.deinit();
    p.quotas.max_ram_pages = 8;
    const c = try p.createChild(false, .riscv64, 1);
    defer c.deinit();
    c.quotas.max_ram_pages = 6;

    try t.expect(tryReserveRamQuota(c, 5));
    try t.expect(!tryReserveRamQuota(c, 2));
    try t.expectEqual(@as(usize, 5), c.quotas.used_ram_pages);
    try t.expectEqual(@as(usize, 5), p.quotas.used_ram_pages);
    releaseQuota(c, 5, 0);
    try t.expectEqual(@as(usize, 0), c.quotas.used_ram_pages);

    // GAP-011: lowering a child's max_vcpus below its current vCPU count or
    // used_vcpus must be denied rather than leaking ancestor vCPU quota.
    try p.setQuota(.{ .target_cid = c.local_cid, .max_vcpus = 3 });
    try t.expectEqual(@as(usize, 3), c.getVcoreCount());
    try t.expectEqual(@as(usize, 3), p.quotas.used_vcpus);
    try t.expectError(
        error.AccessDenied,
        p.setQuota(.{ .target_cid = c.local_cid, .max_vcpus = 1 }),
    );
    try t.expectEqual(@as(usize, 3), c.quotas.used_vcpus);
    c.terminateWithCode(0);
    try t.expectEqual(@as(usize, 0), p.quotas.used_vcpus);

    // GAP-011: Partial addVcore OOM inside setQuota accounts attached vCPUs.
    var fail_alloc = std.testing.FailingAllocator.init(t.allocator, .{});
    const fa = fail_alloc.allocator();
    const root2 =
        try guest_mod.createGuest(fa, true, true, null, 0, 0, 0, .riscv64);
    defer root2.deinit();
    const c2 = try root2.createChild(false, .riscv64, 1);
    defer c2.deinit();
    fail_alloc.fail_index = fail_alloc.alloc_index + 2;
    try t.expectError(
        error.OutOfMemory,
        root2.setQuota(.{ .target_cid = c2.local_cid, .max_vcpus = 3 }),
    );
    try t.expectEqual(@as(usize, 2), c2.getVcoreCount());
    try t.expectEqual(
        @as(usize, 2),
        @atomicLoad(usize, &root2.quotas.used_vcpus, .acquire),
    );
}
