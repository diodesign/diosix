// Parent/child lineage hierarchy, two-column CID/vcore lookup tables,
// cascading termination, and Steward/Standby Root failover for Guest VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const passthrough = @import("../passthrough.zig");
const vcore = @import("../vcore.zig");
const physmem = @import("../physmem.zig");
const pcore = @import("../pcore.zig");
const guest_mod = @import("../guest.zig");
const net_mod = @import("net.zig");
const quota_mod = @import("quota.zig");
const sbi = @import("interface").sbi;
pub const table = @import("lineage/table.zig");
pub const cascade = @import("lineage/cascade.zig");
pub const tryBeginTerminate = cascade.tryBeginTerminate;
pub const terminateSubtreeCascade = cascade.terminateSubtreeCascade;

const Guest = guest_mod.Guest;
const VCore = vcore.VirtualCore;
const VCoreID = vcore.VirtualCoreID;
const MAX_DEPTH = quota_mod.accounting_mod.MAX_TREE_DEPTH;

pub const routeVsockPacket = net_mod.routeVsockPacket;

pub const STATIC_CHILD_HANDLES: usize = table.STATIC_CHILD_HANDLES;
pub const DYNAMIC_CHILD_BUCKETS: usize = table.DYNAMIC_CHILD_BUCKETS;
pub const MAX_CHILD_HANDLES: usize = table.MAX_CHILD_HANDLES;
pub const STATIC_VCORES: usize = table.STATIC_VCORES;
pub const VCORE_HASH_BUCKETS: usize = table.VCORE_HASH_BUCKETS;

const GuestHandleOps = struct {
    pub fn getCid(n: *Guest) usize {
        return n.local_cid;
    }
    pub fn setCid(n: *Guest, cid: usize) void {
        n.local_cid = cid;
    }
    pub fn getNext(n: *Guest) ?*Guest {
        return n.child_handle_next;
    }
    pub fn setNext(n: *Guest, next: ?*Guest) void {
        n.child_handle_next = next;
    }
};

const GuestVcoreOps = struct {
    pub fn getId(v: *VCore) VCoreID {
        return v.id;
    }
    pub fn getNext(v: *VCore) ?*VCore {
        return v.lookup_next;
    }
    pub fn setNext(v: *VCore, next: ?*VCore) void {
        v.lookup_next = next;
    }
    pub fn storeStatic(slot: *?*VCore, v: *VCore) void {
        @atomicStore(?*VCore, slot, v, .release);
    }
    pub fn loadStatic(slot: *const ?*VCore) ?*VCore {
        return @atomicLoad(?*VCore, slot, .acquire);
    }
};

const GuestChildTable = table.ChildTable(
    *Guest,
    STATIC_CHILD_HANDLES,
    DYNAMIC_CHILD_BUCKETS,
    MAX_CHILD_HANDLES,
    GuestHandleOps,
);
const GuestVcoreTable = table.VcoreTable(
    *VCore,
    STATIC_VCORES,
    VCORE_HASH_BUCKETS,
    GuestVcoreOps,
);
pub fn lookupChildLocked(self: *const Guest, cid: usize) ?*Guest {
    return GuestChildTable.lookup(
        &self.child_static_handles,
        &self.child_dynamic_buckets,
        cid,
    );
}
pub fn allocChildHandle(self: *Guest, child: *Guest) !usize {
    return allocChildHandleImpl(self, child, false);
}
pub fn allocChildHandleForFailover(self: *Guest, child: *Guest) !usize {
    return allocChildHandleImpl(self, child, true);
}
pub fn allocChildHandleLocked(
    self: *Guest,
    child: *Guest,
    allow_during_failover: bool,
) !usize {
    return GuestChildTable.alloc(
        &self.child_static_handles,
        &self.child_dynamic_buckets,
        &self.next_static_handle,
        &self.next_dynamic_handle,
        self.failover_reparenting.load(.acquire),
        allow_during_failover,
        child,
    );
}
fn allocChildHandleImpl(
    self: *Guest,
    child: *Guest,
    allow_during_failover: bool,
) !usize {
    const s = self.tree_lock.lock();
    defer self.tree_lock.unlock(s);
    return allocChildHandleLocked(self, child, allow_during_failover);
}
pub fn freeChildHandle(self: *Guest, child: *Guest) void {
    const s = self.tree_lock.lock();
    defer self.tree_lock.unlock(s);
    GuestChildTable.free(
        &self.child_static_handles,
        &self.child_dynamic_buckets,
        child,
    );
}
pub fn getGuestByCid(self: *Guest, cid: usize) ?*Guest {
    return switch (guest_mod.classifyCid(cid)) {
        .parent => self.loadParent(),
        .self => self,
        .child_static, .child_dynamic => blk: {
            const s = self.tree_lock.lock();
            defer self.tree_lock.unlock(s);
            break :blk lookupChildLocked(self, cid);
        },
        .invalid => null,
    };
}
/// Pure active-root check: `global_root` takes precedence over `has_parent`.
pub fn isActiveRootWith(
    global_root: ?*const Guest,
    self: *const Guest,
    has_parent: bool,
) bool {
    if (global_root) |root| return root == self;
    return !has_parent;
}
/// Returns true only if `self` is the active top-of-tree Root VM. Falls
/// back to `!self.hasParent()` in unit tests where `global_root_vm` is unset.
pub fn isActiveRoot(self: *const Guest) bool {
    const g = guest_mod.loadGlobalRootVm();
    return isActiveRootWith(g, self, self.hasParent());
}

pub fn registerVcoreLookupLocked(self: *Guest, vid: VCoreID, vc: *VCore) void {
    GuestVcoreTable.register(
        &self.vcore_static,
        &self.vcore_dynamic_buckets,
        vid,
        vc,
    );
}
pub fn registerVcoreLookup(self: *Guest, vid: VCoreID, vc: *VCore) void {
    const s = self.vcores_lock.lock();
    defer self.vcores_lock.unlock(s);
    registerVcoreLookupLocked(self, vid, vc);
}
pub fn findVcoreLocked(self: *const Guest, vid: VCoreID) ?*VCore {
    return GuestVcoreTable.find(
        &self.vcore_static,
        &self.vcore_dynamic_buckets,
        vid,
    );
}
pub fn findVcore(self: *const Guest, vid: VCoreID) ?*VCore {
    switch (guest_mod.classifyVcoreId(vid)) {
        .static_slot => |idx| return @atomicLoad(
            ?*VCore,
            &self.vcore_static[idx],
            .acquire,
        ),
        .dynamic_bucket => {
            const s = @constCast(self).vcores_lock.lock();
            defer @constCast(self).vcores_lock.unlock(s);
            return findVcoreLocked(self, vid);
        },
    }
}

pub fn resolveChildArchBaseGpa(
    target_arch: guest_mod.TargetArch,
) error{UnsupportedGuestArchitecture}!usize {
    return switch (target_arch) {
        .riscv64, .riscv32 => guest_mod.CHILD_RV_BASE_GPA,
        .x86_64, .aarch64 => error.UnsupportedGuestArchitecture,
    };
}
pub fn normalizeChildVcpus(vcpu_count: usize) usize {
    return if (vcpu_count > 0) vcpu_count else 1;
}
pub fn computeChildRangeSize(max_ram_pages: usize) usize {
    return std.math.mul(usize, max_ram_pages, physmem.PageSize) catch
        std.math.maxInt(usize);
}
pub fn computeChildInheritedDepth(
    parent_depth: usize,
    max_child_depth: usize,
) error{QuotaExceeded}!usize {
    const next_depth = std.math.add(usize, parent_depth, 1) catch
        return error.QuotaExceeded;
    if (next_depth > max_child_depth or
        next_depth > quota_mod.accounting_mod.MAX_TREE_DEPTH)
    {
        return error.QuotaExceeded;
    }
    return next_depth;
}
pub fn computeChildMaxDescendants(parent_max_descendants: usize) usize {
    return parent_max_descendants -| 1;
}

pub fn createChild(
    self: *guest_mod.Guest,
    is_trusted: bool,
    target_arch: guest_mod.TargetArch,
    vcpu_count: usize,
) !*guest_mod.Guest {
    const num_vcpus = normalizeChildVcpus(vcpu_count);
    const child_base_gpa = try resolveChildArchBaseGpa(target_arch);

    const self_depth = @atomicLoad(usize, &self.quotas.current_depth, .acquire);
    const self_max_depth =
        @atomicLoad(usize, &self.quotas.max_child_depth, .acquire);
    const next_depth =
        try computeChildInheritedDepth(self_depth, self_max_depth);
    if (self.failover_reparenting.load(.acquire) or
        @atomicLoad(u32, &self.quotas.delegated_pcpu_pct, .acquire) >=
            quota_mod.maxChildPcpuPct(self) or
        !self.checkQuota(0, 0, next_depth))
    {
        return error.QuotaExceeded;
    }

    const self_max_ram =
        @atomicLoad(usize, &self.quotas.max_ram_pages, .acquire);
    const child_range_size = computeChildRangeSize(self_max_ram);

    // Initialize detached child and all vCores privately before publishing
    // into `self`'s handle table/children list so concurrent failover or
    // quota mutations never observe a half-initialized child.
    const child_id = quota_mod.allocGuestId();
    const child = try Guest.init(
        self.allocator,
        child_id,
        is_trusted,
        false,
        null,
        child_base_gpa,
        0,
        child_range_size,
        target_arch,
    );
    errdefer child.deinit();
    for (0..num_vcpus) |vc_id| {
        const vc = try child.addVcore(@intCast(vc_id), 0, 0, .normal, null);
        vc.setState(.stopped);
    }
    const ChildNode = @import("../dsa.zig").LinkedList(*Guest).Node;
    const node = try self.allocator.create(ChildNode);
    errdefer self.allocator.destroy(node);
    {
        const p_ql = self.quota_lock.lock();
        const c_ql = child.quota_lock.lock();
        defer {
            child.quota_lock.unlock(c_ql);
            self.quota_lock.unlock(p_ql);
        }
        if (self.failover_reparenting.load(.acquire) or
            self.loadState() != .valid) return error.QuotaExceeded;
        var p_node = quota_mod.loadPcpuNode(self);
        const child_pcpu = try quota_mod.pcpu_mod.grantInitialChild(&p_node);
        var p_vcpu = quota_mod.accounting_mod.loadVcpuNode(self);
        const num_v32 = std.math.cast(u32, num_vcpus) orelse
            return error.QuotaExceeded;
        _ = try quota_mod.resources_mod.grantInitialChildVcpus(
            &p_vcpu,
            num_v32,
        );
        const t_flags = self.tree_lock.lock();
        defer self.tree_lock.unlock(t_flags);

        const pq = &self.quotas;
        const cq = &child.quotas;
        const cur_depth = @atomicLoad(usize, &pq.current_depth, .acquire);
        const max_d = @atomicLoad(usize, &pq.max_child_depth, .acquire);
        const child_depth = try computeChildInheritedDepth(cur_depth, max_d);
        const cid = try allocChildHandleLocked(self, child, false);
        const max_ram = @atomicLoad(usize, &pq.max_ram_pages, .acquire);
        const max_vc = @atomicLoad(usize, &pq.max_vcpus, .acquire);
        const max_desc = @atomicLoad(usize, &pq.max_descendants, .acquire);
        @atomicStore(usize, &cq.max_ram_pages, max_ram, .release);
        @atomicStore(usize, &cq.max_vcpus, max_vc, .release);
        @atomicStore(usize, &cq.max_child_depth, max_d, .release);
        @atomicStore(usize, &cq.current_depth, child_depth, .release);
        @atomicStore(
            usize,
            &cq.max_descendants,
            computeChildMaxDescendants(max_desc),
            .release,
        );
        @atomicStore(u32, &cq.pcpu_quota_pct, child_pcpu.quota_pct, .release);
        @atomicStore(
            u32,
            &cq.committed_pcpu_pct,
            child_pcpu.committed_pct,
            .release,
        );
        @atomicStore(
            u32,
            &pq.delegated_pcpu_pct,
            p_node.delegated_pct,
            .release,
        );
        quota_mod.atomicAddUsize(&pq.used_descendants, 1);
        quota_mod.atomicAddUsize(&pq.used_vcpus, num_vcpus);
        child.local_cid = cid;
        quota_mod.manifest_mod.initVirtualDevices(child);
        @atomicStore(?*guest_mod.Guest, &child.parent, self, .release);
        node.* = .{ .next = null, .previous = null, .contents = child };
        self.children.pushEnd(node);
        child.child_node = node;
    }

    // Account strict ancestors (grandparent+); `self` was updated atomically.
    var p_opt = self.acquireParentAllowDying();
    var hops: usize = 0;
    while (p_opt) |p| : (hops += 1) {
        defer p.releaseRef();
        if (hops >= quota_mod.accounting_mod.MAX_TREE_DEPTH) break;
        quota_mod.atomicAddUsize(&p.quotas.used_descendants, 1);
        quota_mod.atomicAddUsize(&p.quotas.used_vcpus, num_vcpus);
        p_opt = p.acquireParentAllowDying();
    }
    return child;
}

const GuestTerminateOps = struct {
    pub const NodePtr = *guest_mod.Guest;

    pub fn beginTerminate(self: *guest_mod.Guest, exit_code: usize) bool {
        const ls = self.lifecycle_lock.lock();
        defer self.lifecycle_lock.unlock(ls);
        return tryBeginTerminate(&self.state, &self.exit_code, exit_code);
    }

    pub fn popNextChild(self: *guest_mod.Guest) ?*guest_mod.Guest {
        while (true) {
            const s = self.tree_lock.lock();
            const node = self.children.popStart() orelse {
                self.tree_lock.unlock(s);
                return null;
            };
            const ch = node.contents;
            ch.child_node = null;
            self.allocator.destroy(node);
            const ok = ch.tryAcquireRefAllowDying();
            self.tree_lock.unlock(s);
            if (ok) return ch;
        }
    }

    pub fn detachOverflowParent(parent: *Guest, child: *Guest) void {
        @atomicStore(?*Guest, &child.parent, null, .release);
        parent.freeChildHandle(child);
    }

    pub fn pushOverflow(head: *?*Guest, tail: *?*Guest, child: *Guest) void {
        child.cascade_overflow_next = null;
        @atomicStore(bool, &child.cascade_overflow_queued, true, .release);
        if (tail.*) |t| {
            t.cascade_overflow_next = child;
        } else {
            head.* = child;
        }
        tail.* = child;
    }

    pub fn popOverflow(head: *?*Guest, tail: *?*Guest) ?*Guest {
        const node = head.* orelse return null;
        head.* = node.cascade_overflow_next;
        if (head.* == null) tail.* = null;
        node.cascade_overflow_next = null;
        @atomicStore(bool, &node.cascade_overflow_queued, false, .release);
        return node;
    }

    pub fn isInOverflow(child: *Guest) bool {
        return @atomicLoad(bool, &child.cascade_overflow_queued, .acquire);
    }

    pub fn releaseChildRef(child: *Guest) void {
        child.releaseRef();
    }
    pub fn maybeAutoReap(child: *Guest) void {
        if (@atomicLoad(bool, &child.auto_reap_on_cascade, .acquire)) {
            child.deinit();
        }
    }
    pub fn stopAndReleaseResources(self: *Guest, exit_code: usize) void {
        self.stop();
        passthrough.releaseAllForGuest(self);
        pcore.broadcastIpi();

        const reclaim = quota_mod.reclaimCommittedFromParent(self);
        defer if (reclaim) |r| r.parent.releaseRef();
        if (reclaim) |r| {
            const p = r.parent;
            p.security_events.purgeCid(self.local_cid);
            p.ctrl_rx.purgeCid(self.local_cid);
            self.ctrl_rx.clear();
            p.events.push(.{
                .cid = self.local_cid,
                .event_type = @backingInt(sbi.EventType.child_terminated),
                .exit_code = @truncate(exit_code),
            });
            p.freeChildHandle(self);
            const ChildNode = @import("../dsa.zig").LinkedList(*Guest).Node;
            var detached: ?*ChildNode = null;
            {
                const s = p.tree_lock.lock();
                defer p.tree_lock.unlock(s);
                if (self.child_node) |node| {
                    p.children.remove(node);
                    self.child_node = null;
                    detached = node;
                }
            }
            if (detached) |node| p.allocator.destroy(node);
        }

        const ram_r = @atomicLoad(usize, &self.quotas.used_ram_pages, .acquire);
        const vcpu_r = @atomicLoad(usize, &self.quotas.used_vcpus, .acquire);
        var anc_owned: ?*Guest = if (reclaim) |r| r.next_ancestor else null;
        defer if (anc_owned) |a| a.releaseRef();
        if (reclaim) |r| {
            const p = r.parent;
            quota_mod.atomicSubSatUsize(&p.quotas.used_ram_pages, ram_r);
            quota_mod.atomicSubSatUsize(&p.quotas.used_vcpus, vcpu_r);
            quota_mod.atomicSubSatUsize(&p.quotas.used_descendants, 1);
            var p_opt: ?*Guest = anc_owned;
            var hops: usize = 1;
            while (p_opt) |anc| : (hops += 1) {
                if (hops >= MAX_DEPTH) break;
                quota_mod.atomicSubSatUsize(&anc.quotas.used_ram_pages, ram_r);
                quota_mod.atomicSubSatUsize(&anc.quotas.used_vcpus, vcpu_r);
                quota_mod.atomicSubSatUsize(&anc.quotas.used_descendants, 1);
                const next = blk: {
                    const aq = anc.quota_lock.lock();
                    defer anc.quota_lock.unlock(aq);
                    break :blk anc.acquireParentAllowDying();
                };
                if (anc_owned) |prev| prev.releaseRef();
                anc_owned = next;
                p_opt = next;
            }
        }
        @atomicStore(?*Guest, &self.parent, null, .release);
        self.unregisterResources();
    }
};

pub fn terminateWithCode(self: *Guest, exit_code: usize) void {
    // Valid trees span depth `0..MAX_DEPTH` (`MAX_DEPTH + 1` levels total).
    terminateSubtreeCascade(GuestTerminateOps, MAX_DEPTH + 1, self, exit_code);
}

pub fn testTerminateWithCap(
    self: *Guest,
    comptime stack_cap: usize,
    exit_code: usize,
) void {
    comptime std.debug.assert(@import("builtin").is_test);
    terminateSubtreeCascade(GuestTerminateOps, stack_cap, self, exit_code);
}

pub const failover_mod = @import("failover.zig");
pub const resetSteward = failover_mod.resetSteward;
pub const acquireStandbyRoot = failover_mod.acquireStandbyRoot;
pub const promoteStandbyRoot = failover_mod.promoteStandbyRoot;

test "guest/lineage declarations and submodule tests" {
    _ = table;
    _ = cascade;
    _ = failover_mod;
    _ = @import("lineage/tests.zig");
    std.testing.refAllDecls(@This());
}
