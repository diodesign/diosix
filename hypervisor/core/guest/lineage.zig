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

pub const routeVsockPacket = net_mod.routeVsockPacket;

pub const STATIC_CHILD_HANDLES: usize = 32;
pub const DYNAMIC_CHILD_BUCKETS: usize = 32;
pub const MAX_CHILD_HANDLES: usize = 4096;
pub const STATIC_VCORES: usize = 32;
pub const VCORE_HASH_BUCKETS: usize = 32;

pub fn allocChildHandle(
    self: *guest_mod.Guest,
    child: *guest_mod.Guest,
) !usize {
    return allocChildHandleImpl(self, child, false);
}

pub fn allocChildHandleForFailover(
    self: *guest_mod.Guest,
    child: *guest_mod.Guest,
) !usize {
    return allocChildHandleImpl(self, child, true);
}

pub fn allocChildHandleLocked(
    self: *guest_mod.Guest,
    child: *guest_mod.Guest,
    allow_during_failover: bool,
) !usize {
    if (!allow_during_failover and self.failover_reparenting.load(.acquire)) {
        return error.QuotaExceeded;
    }

    // Column 1: static ring for handles 0..31 (CIDs 2..33), advancing
    // monotonically via next_static_handle to avoid immediate CID reuse.
    for (0..STATIC_CHILD_HANDLES) |_| {
        const idx = self.next_static_handle;
        self.next_static_handle = (idx + 1) % STATIC_CHILD_HANDLES;
        if (self.child_static_handles[idx] == null) {
            self.child_static_handles[idx] = child;
            child.child_handle_next = null;
            const cid = idx + sbi.CID_FIRST_CHILD;
            child.local_cid = cid;
            return cid;
        }
    }

    // Column 2: dynamic chained hash table for handles 32..4095.
    const dynamic_count = MAX_CHILD_HANDLES - STATIC_CHILD_HANDLES;
    for (0..dynamic_count) |_| {
        const handle_idx = self.next_dynamic_handle;
        self.next_dynamic_handle += 1;
        if (self.next_dynamic_handle >= MAX_CHILD_HANDLES) {
            self.next_dynamic_handle = STATIC_CHILD_HANDLES;
        }

        const cand_cid = handle_idx + sbi.CID_FIRST_CHILD;
        const bucket = handle_idx % DYNAMIC_CHILD_BUCKETS;

        var in_use = false;
        var curr = self.child_dynamic_buckets[bucket];
        while (curr) |c| {
            if (c.local_cid == cand_cid) {
                in_use = true;
                break;
            }
            curr = c.child_handle_next;
        }

        if (!in_use) {
            child.child_handle_next = self.child_dynamic_buckets[bucket];
            self.child_dynamic_buckets[bucket] = child;
            child.local_cid = cand_cid;
            return cand_cid;
        }
    }

    return error.QuotaExceeded;
}

fn allocChildHandleImpl(
    self: *guest_mod.Guest,
    child: *guest_mod.Guest,
    allow_during_failover: bool,
) !usize {
    const s = self.tree_lock.lock();
    defer self.tree_lock.unlock(s);
    return allocChildHandleLocked(self, child, allow_during_failover);
}

pub fn freeChildHandle(
    self: *guest_mod.Guest,
    child: *guest_mod.Guest,
) void {
    const s = self.tree_lock.lock();
    defer self.tree_lock.unlock(s);

    const cid = child.local_cid;
    if (cid >= sbi.CID_FIRST_CHILD) {
        const handle_idx = cid - sbi.CID_FIRST_CHILD;
        if (handle_idx < STATIC_CHILD_HANDLES) {
            if (self.child_static_handles[handle_idx] == child) {
                self.child_static_handles[handle_idx] = null;
                return;
            }
        } else if (handle_idx < MAX_CHILD_HANDLES) {
            const bucket = handle_idx % DYNAMIC_CHILD_BUCKETS;
            var curr = self.child_dynamic_buckets[bucket];
            var prev: ?*guest_mod.Guest = null;
            while (curr) |c| {
                if (c == child) {
                    if (prev) |p| {
                        p.child_handle_next = c.child_handle_next;
                    } else {
                        self.child_dynamic_buckets[bucket] =
                            c.child_handle_next;
                    }
                    c.child_handle_next = null;
                    return;
                }
                prev = c;
                curr = c.child_handle_next;
            }
        }
    }
}

pub fn getGuestByCid(self: *guest_mod.Guest, cid: usize) ?*guest_mod.Guest {
    if (cid == sbi.CID_PARENT) {
        return self.loadParent();
    } else if (cid == sbi.CID_SELF) {
        return self;
    } else if (cid >= sbi.CID_FIRST_CHILD) {
        const s = self.tree_lock.lock();
        defer self.tree_lock.unlock(s);

        const handle_idx = cid - sbi.CID_FIRST_CHILD;
        if (handle_idx < STATIC_CHILD_HANDLES) {
            return self.child_static_handles[handle_idx];
        } else if (handle_idx < MAX_CHILD_HANDLES) {
            const bucket = handle_idx % DYNAMIC_CHILD_BUCKETS;
            var curr = self.child_dynamic_buckets[bucket];
            while (curr) |c| {
                if (c.local_cid == cid) return c;
                curr = c.child_handle_next;
            }
        }
    }
    return null;
}

/// Returns true only if `self` is the active top-of-tree Root VM. Falls
/// back to `!self.hasParent()` in unit tests where `global_root_vm` is unset.
pub fn isActiveRoot(self: *const guest_mod.Guest) bool {
    if (guest_mod.loadGlobalRootVm()) |root| return root == self;
    return !self.hasParent();
}

pub fn registerVcoreLookupLocked(
    self: *guest_mod.Guest,
    vid: vcore.VirtualCoreID,
    vc: *vcore.VirtualCore,
) void {
    if (vid < STATIC_VCORES) {
        @atomicStore(
            ?*vcore.VirtualCore,
            &self.vcore_static[vid],
            vc,
            .release,
        );
    } else {
        const bucket = vid % VCORE_HASH_BUCKETS;
        vc.lookup_next = self.vcore_dynamic_buckets[bucket];
        self.vcore_dynamic_buckets[bucket] = vc;
    }
}

pub fn registerVcoreLookup(
    self: *guest_mod.Guest,
    vid: vcore.VirtualCoreID,
    vc: *vcore.VirtualCore,
) void {
    const s = self.vcores_lock.lock();
    defer self.vcores_lock.unlock(s);
    registerVcoreLookupLocked(self, vid, vc);
}

pub fn findVcoreLocked(
    self: *const guest_mod.Guest,
    vid: vcore.VirtualCoreID,
) ?*vcore.VirtualCore {
    if (vid < STATIC_VCORES) {
        return @atomicLoad(
            ?*vcore.VirtualCore,
            &self.vcore_static[vid],
            .acquire,
        );
    }
    const bucket = vid % VCORE_HASH_BUCKETS;
    var curr = self.vcore_dynamic_buckets[bucket];
    while (curr) |c| {
        if (c.id == vid) return c;
        curr = c.lookup_next;
    }
    return null;
}

pub fn findVcore(
    self: *const guest_mod.Guest,
    vid: vcore.VirtualCoreID,
) ?*vcore.VirtualCore {
    if (vid < STATIC_VCORES) {
        return @atomicLoad(
            ?*vcore.VirtualCore,
            &self.vcore_static[vid],
            .acquire,
        );
    }
    const s = @constCast(self).vcores_lock.lock();
    defer @constCast(self).vcores_lock.unlock(s);
    return findVcoreLocked(self, vid);
}

pub fn createChild(
    self: *guest_mod.Guest,
    is_trusted: bool,
    target_arch: guest_mod.TargetArch,
    vcpu_count: usize,
) !*guest_mod.Guest {
    const num_vcpus = if (vcpu_count > 0) vcpu_count else 1;
    const child_base_gpa: usize = switch (target_arch) {
        .riscv64, .riscv32 => guest_mod.CHILD_RV_BASE_GPA,
        .x86_64, .aarch64 => return error.UnsupportedGuestArchitecture,
    };

    const self_depth = @atomicLoad(usize, &self.quotas.current_depth, .acquire);
    if (self.failover_reparenting.load(.acquire) or
        @atomicLoad(u32, &self.quotas.delegated_pcpu_pct, .acquire) >=
            quota_mod.maxChildPcpuPct(self) or
        !self.checkQuota(0, 0, self_depth + 1))
    {
        return error.QuotaExceeded;
    }

    const self_max_ram =
        @atomicLoad(usize, &self.quotas.max_ram_pages, .acquire);
    const child_range_size = std.math.mul(
        usize,
        self_max_ram,
        physmem.PageSize,
    ) catch std.math.maxInt(usize);

    // Initialize detached child and all vCores privately before publishing
    // into `self`'s handle table/children list so concurrent failover or
    // quota mutations never observe a half-initialized child.
    const child_id = quota_mod.allocGuestId();
    const child = try guest_mod.Guest.init(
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

    const ChildNode = @import("../dsa.zig").LinkedList(*guest_mod.Guest).Node;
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
            self.loadState() != .valid)
        {
            return error.QuotaExceeded;
        }
        var p_node = quota_mod.loadPcpuNode(self);
        const child_pcpu = try quota_mod.pcpu_mod.grantInitialChild(&p_node);
        var p_vcpu = quota_mod.accounting_mod.loadVcpuNode(self);
        const num_v32 = std.math.cast(u32, num_vcpus) orelse
            return error.QuotaExceeded;
        _ = try quota_mod.resources_mod.grantInitialChildVcpus(
            &p_vcpu,
            num_v32,
        );

        // Hold `self.tree_lock` across handle allocation, device/quota init,
        // parent pointer store, and list insertion so concurrent
        // `acquireGuestByCid` never observes a half-initialized child.
        const t_flags = self.tree_lock.lock();
        defer self.tree_lock.unlock(t_flags);

        const cid = try allocChildHandleLocked(self, child, false);
        const pq = &self.quotas;
        const cq = &child.quotas;
        const cur_depth = @atomicLoad(usize, &pq.current_depth, .acquire);
        @atomicStore(
            usize,
            &cq.max_ram_pages,
            @atomicLoad(usize, &pq.max_ram_pages, .acquire),
            .release,
        );
        @atomicStore(
            usize,
            &cq.max_vcpus,
            @atomicLoad(usize, &pq.max_vcpus, .acquire),
            .release,
        );
        @atomicStore(
            usize,
            &cq.max_child_depth,
            @atomicLoad(usize, &pq.max_child_depth, .acquire),
            .release,
        );
        @atomicStore(usize, &cq.current_depth, cur_depth + 1, .release);
        @atomicStore(
            usize,
            &cq.max_descendants,
            @atomicLoad(usize, &pq.max_descendants, .acquire) -| 1,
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

pub fn terminateWithCode(self: *guest_mod.Guest, exit_code: usize) void {
    {
        const ls = self.lifecycle_lock.lock();
        defer self.lifecycle_lock.unlock(ls);
        if (self.loadState() == .dying) return;
        @atomicStore(
            guest_mod.GuestLifecycleState,
            &self.state,
            .dying,
            .seq_cst,
        );
        self.exit_code = exit_code;
    }

    while (true) {
        var next_child: ?*guest_mod.Guest = null;
        {
            const s = self.tree_lock.lock();
            defer self.tree_lock.unlock(s);
            if (self.children.popStart()) |node| {
                const ch = node.contents;
                ch.child_node = null;
                self.allocator.destroy(node);
                if (ch.tryAcquireRefAllowDying()) next_child = ch;
            }
        }
        const child = next_child orelse break;
        defer child.releaseRef();
        child.terminateWithCode(exit_code);
        if (@atomicLoad(bool, &child.auto_reap_on_cascade, .acquire)) {
            child.deinit();
        }
    }

    self.stop();
    passthrough.releaseAllForGuest(self);
    pcore.broadcastIpi();

    const parent_ref = quota_mod.reclaimCommittedFromParent(self);
    defer if (parent_ref) |p| p.releaseRef();
    if (parent_ref) |p| {
        p.security_events.purgeCid(self.local_cid);
        p.ctrl_rx.purgeCid(self.local_cid);
        self.ctrl_rx.clear();
        p.events.push(.{
            .cid = self.local_cid,
            .event_type = @backingInt(sbi.EventType.child_terminated),
            .exit_code = @truncate(exit_code),
        });
        p.freeChildHandle(self);
        const ChildNode =
            @import("../dsa.zig").LinkedList(*guest_mod.Guest).Node;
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

    const ram_reclaim = @atomicLoad(
        usize,
        &self.quotas.used_ram_pages,
        .acquire,
    );
    const vcpus_reclaim = @atomicLoad(usize, &self.quotas.used_vcpus, .acquire);
    var anc_owned: ?*guest_mod.Guest = null;
    defer if (anc_owned) |a| a.releaseRef();
    var p_opt: ?*guest_mod.Guest = parent_ref;
    var hops: usize = 0;
    while (p_opt) |p| : (hops += 1) {
        if (hops >= quota_mod.accounting_mod.MAX_TREE_DEPTH) break;
        quota_mod.atomicSubSatUsize(&p.quotas.used_ram_pages, ram_reclaim);
        quota_mod.atomicSubSatUsize(&p.quotas.used_vcpus, vcpus_reclaim);
        quota_mod.atomicSubSatUsize(&p.quotas.used_descendants, 1);
        const next = p.acquireParentAllowDying();
        if (anc_owned) |prev| prev.releaseRef();
        anc_owned = next;
        p_opt = next;
    }
    @atomicStore(?*guest_mod.Guest, &self.parent, null, .release);

    self.unregisterResources();
}

pub const failover_mod = @import("failover.zig");
pub const resetSteward = failover_mod.resetSteward;
pub const acquireStandbyRoot = failover_mod.acquireStandbyRoot;
pub const promoteStandbyRoot = failover_mod.promoteStandbyRoot;

test "guest/lineage declarations and submodule tests" {
    _ = failover_mod;
    _ = @import("lineage/tests.zig");
    std.testing.refAllDecls(@This());
}
