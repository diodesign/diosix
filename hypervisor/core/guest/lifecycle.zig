// Guest VM allocation, atomic reference counting, and teardown helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../atomic.zig");
const hal = @import("../hal.zig");
const passthrough = @import("../passthrough.zig");
const vcore = @import("../vcore.zig");
const dsa = @import("../dsa.zig");
const vm_space = @import("../vm.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const guest_mod = @import("../guest.zig");
const quota_mod = @import("quota.zig");
const sbi = @import("interface").sbi;

const Guest = guest_mod.Guest;
const GuestID = guest_mod.GuestID;
const GuestState = guest_mod.GuestState;
const TargetArch = guest_mod.TargetArch;

pub const MAX_PARENT_ACQUIRE_ATTEMPTS: usize = 4;

pub var active_guest_count = std.atomic.Value(usize).init(0);
pub var global_root_vm: ?*Guest = null;

pub fn resetLifecycleStateForTest() void {
    if (!builtin.is_test and hal.backend != .proof) {
        @compileError("resetLifecycleStateForTest is test/proof-only");
    }
    active_guest_count.store(0, .release);
    storeGlobalRootVm(null);
}

pub fn getActiveGuestCount() usize {
    return active_guest_count.load(.acquire);
}

/// Atomically increments `active_guest_count`, saturating at `maxInt(usize)`.
pub fn incrementActiveGuestCount() usize {
    var cur = active_guest_count.load(.acquire);
    while (cur < std.math.maxInt(usize)) {
        const next = cur + 1;
        if (active_guest_count.cmpxchgWeak(
            cur,
            next,
            .acq_rel,
            .acquire,
        )) |obs| {
            cur = obs;
            continue;
        }
        return next;
    }
    return std.math.maxInt(usize);
}

/// Atomically claims `counted_active` once and decrements `active_guest_count`
/// without ever underflowing below zero.
pub fn releaseActiveCountFlag(counted_active: *bool) bool {
    if (!@atomicRmw(bool, counted_active, .Xchg, false, .acq_rel)) {
        return false;
    }
    var cur = active_guest_count.load(.acquire);
    while (cur > 0) {
        if (active_guest_count.cmpxchgWeak(
            cur,
            cur - 1,
            .acq_rel,
            .acquire,
        )) |obs| {
            cur = obs;
            continue;
        }
        return true;
    }
    return true;
}

pub fn loadGlobalRootVm() ?*Guest {
    return @atomicLoad(?*Guest, &global_root_vm, .acquire);
}

pub fn storeGlobalRootVm(val: ?*Guest) void {
    @atomicStore(?*Guest, &global_root_vm, val, .release);
}

pub fn casGlobalRootVm(expected: ?*Guest, replacement: ?*Guest) bool {
    return @cmpxchgStrong(
        ?*Guest,
        &global_root_vm,
        expected,
        replacement,
        .acq_rel,
        .acquire,
    ) == null;
}

/// Atomically increments a non-zero refcount without resurrecting from 0 or
/// overflowing `maxInt(u32)`.
pub fn tryAcquireRefValue(refcount: *std.atomic.Value(u32)) bool {
    var cur = refcount.load(.acquire);
    while (cur > 0 and cur < std.math.maxInt(u32)) {
        if (refcount.cmpxchgWeak(cur, cur + 1, .acq_rel, .acquire)) |obs| {
            cur = obs;
            continue;
        }
        return true;
    }
    return false;
}

/// Atomically acquires a refcount iff `state` permits live references.
pub fn tryAcquireRefChecked(
    refcount: *std.atomic.Value(u32),
    state: *const GuestState,
) bool {
    const cur_state = @atomicLoad(GuestState, state, .acquire);
    if (!guest_mod.canAcquireLiveState(cur_state)) return false;
    return tryAcquireRefValue(refcount);
}

/// Atomically decrements a positive refcount without underflowing 0.
/// Returns `true` iff this release transitioned the refcount from 1 to 0.
pub fn releaseRefValue(refcount: *std.atomic.Value(u32)) bool {
    var cur = refcount.load(.acquire);
    while (cur > 0) {
        if (refcount.cmpxchgWeak(cur, cur - 1, .acq_rel, .acquire)) |obs| {
            cur = obs;
            continue;
        }
        return cur == 1;
    }
    return false;
}

/// Idempotent one-shot latch for `deinitGuest`. Returns `true` at most once.
pub fn claimDeinitOnce(deinit_started: *bool) bool {
    const res = @cmpxchgStrong(
        bool,
        deinit_started,
        false,
        true,
        .acq_rel,
        .acquire,
    );
    return res == null;
}

/// Atomically extracts and zeroes a guest VMID slot for teardown release.
pub fn takeVmidForTeardown(vmid_slot: *u16) u16 {
    return @atomicRmw(u16, vmid_slot, .Xchg, 0, .acq_rel);
}

pub fn tryAcquireRefAllowDying(self: *Guest) bool {
    return tryAcquireRefValue(&self.refcount);
}
pub fn tryAcquireRef(self: *Guest) bool {
    return tryAcquireRefChecked(&self.refcount, &self.state);
}
pub fn releaseRef(self: *Guest) void {
    if (releaseRefValue(&self.refcount)) destroyStorage(self);
}

/// Bounded parent-acquisition retry loop (`<= MAX_PARENT_ACQUIRE_ATTEMPTS`).
pub fn acquireParentLoop(
    comptime Ops: type,
    node: Ops.NodePtr,
    comptime allow_dying: bool,
) ?Ops.NodePtr {
    var attempts: usize = 0;
    while (attempts < MAX_PARENT_ACQUIRE_ATTEMPTS) : (attempts += 1) {
        const p = Ops.loadParent(node) orelse return null;
        const ok = if (allow_dying)
            Ops.tryAcquireAllowDying(p)
        else
            Ops.tryAcquireLive(p);
        if (ok) return p;
    }
    return null;
}

const GuestParentOps = struct {
    pub const NodePtr = *const Guest;
    pub fn loadParent(n: NodePtr) ?NodePtr {
        return @atomicLoad(?*Guest, &n.parent, .acquire);
    }
    pub fn tryAcquireLive(n: NodePtr) bool {
        return tryAcquireRef(@constCast(n));
    }
    pub fn tryAcquireAllowDying(n: NodePtr) bool {
        return tryAcquireRefAllowDying(@constCast(n));
    }
};

pub fn acquireParent(self: *const Guest) ?*Guest {
    const p = acquireParentLoop(GuestParentOps, self, false) orelse return null;
    return @constCast(p);
}
pub fn acquireParentAllowDying(self: *const Guest) ?*Guest {
    const p = acquireParentLoop(GuestParentOps, self, true) orelse return null;
    return @constCast(p);
}

/// Dispatches relative-CID refcount acquisition through `guest.classifyCid`.
pub fn acquireByCidWith(
    comptime Ops: type,
    self_node: Ops.NodePtr,
    cid: usize,
) ?Ops.NodePtr {
    return switch (guest_mod.classifyCid(cid)) {
        .parent => Ops.acquireParent(self_node),
        .self => if (Ops.tryAcquireSelf(self_node)) self_node else null,
        .child_static, .child_dynamic => Ops.acquireChildLocked(self_node, cid),
        .invalid => null,
    };
}

const GuestCidAcquireOps = struct {
    pub const NodePtr = *Guest;
    pub fn acquireParent(n: NodePtr) ?NodePtr {
        return @import("lifecycle.zig").acquireParent(n);
    }
    pub fn tryAcquireSelf(n: NodePtr) bool {
        return tryAcquireRef(n);
    }
    pub fn acquireChildLocked(n: NodePtr, cid: usize) ?NodePtr {
        const s = n.tree_lock.lock();
        defer n.tree_lock.unlock(s);
        const found = guest_mod.lineage_mod.lookupChildLocked(n, cid);
        if (found) |ch| {
            if (tryAcquireRef(ch)) return ch;
        }
        return null;
    }
};

pub fn acquireGuestByCid(self: *Guest, cid: usize) ?*Guest {
    return acquireByCidWith(GuestCidAcquireOps, self, cid);
}

pub fn initGuest(
    allocator: std.mem.Allocator,
    id: GuestID,
    is_trusted: bool,
    has_host_passthrough: bool,
    parent: ?*Guest,
    base_gpa: usize,
    base_hpa: usize,
    range_size: usize,
    target_arch: TargetArch,
) !*Guest {
    const vmid = try quota_mod.allocVmid();
    errdefer quota_mod.freeVmid(vmid);

    var space = try vm_space.GuestSpace.init(
        allocator,
        is_trusted,
        base_gpa,
        base_hpa,
        range_size,
    );
    errdefer space.deinit();

    const self = try allocator.create(Guest);
    errdefer allocator.destroy(self);

    self.* = .{
        .id = id,
        .state = .valid,
        .is_trusted = is_trusted,
        .has_host_passthrough = has_host_passthrough,
        .can_delegate_passthrough = guest_mod.initialCanDelegatePassthrough(
            is_trusted,
            has_host_passthrough,
        ),
        .target_arch = target_arch,
        .quotas = if (parent) |p|
            quota_mod.accounting_mod.inheritParentQuotas(p)
        else
            .{},
        .parent = parent,
        .children = .{ .start = null, .end = null },
        .vcores = .{ .start = null, .end = null },
        .vmid = vmid,
        .space = space,
        .uart = .{
            .guest_id = id,
            .out_ctx = self,
            .out_ctx_fn = Guest.guestUartOutputCtx,
            .in_ctx_fn = Guest.guestUartInputCtx,
            .peek_in_ctx_fn = Guest.guestUartHasInputCtx,
        },
        .allocator = allocator,
    };
    self.children.init();
    self.vcores.init();

    if (parent) |p| {
        const node = try allocator.create(dsa.LinkedList(*Guest).Node);
        errdefer allocator.destroy(node);
        self.local_cid = try p.allocChildHandle(self);
        errdefer p.freeChildHandle(self);
        node.* = .{ .next = null, .previous = null, .contents = self };
        {
            const s = p.tree_lock.lock();
            p.children.pushEnd(node);
            self.child_node = node;
            p.tree_lock.unlock(s);
        }
        var cur_owned: ?*Guest = null;
        defer if (cur_owned) |anc| anc.releaseRef();
        var p_anc: ?*Guest = p;
        var hops: usize = 0;
        while (p_anc) |anc| : (hops += 1) {
            if (hops >= quota_mod.accounting_mod.MAX_TREE_DEPTH) break;
            quota_mod.atomicAddUsize(&anc.quotas.used_descendants, 1);
            const next = anc.acquireParentAllowDying();
            if (cur_owned) |prev| prev.releaseRef();
            cur_owned = next;
            p_anc = next;
        }
    }

    quota_mod.manifest_mod.initVirtualDevices(self);
    _ = incrementActiveGuestCount();
    return self;
}

fn releaseActiveCount(self: *Guest) void {
    _ = releaseActiveCountFlag(&self.counted_active);
}

pub fn unregisterResources(self: *Guest) void {
    releaseActiveCount(self);
    self.clearManifest();

    _ = casGlobalRootVm(self, null);
    if (self.loadSteward()) {
        @import("../sbi/charter.zig").clearStewardVote(self.local_cid);
    }
}

pub fn destroyStorage(self: *Guest) void {
    // At refcount == 0 no external handle remains; ensure all vCPUs are
    // stopped and torn down before releasing Stage-2 space and VMID.
    @atomicStore(GuestState, &self.state, .dying, .seq_cst);
    self.stop();
    releaseActiveCount(self);

    var it_vcore = self.vcores.start;
    while (it_vcore) |node| {
        const next = node.next;
        node.contents.deinit();
        self.allocator.destroy(node.contents);
        self.allocator.destroy(node);
        it_vcore = next;
    }
    self.vcores.start = null;
    self.vcores.end = null;
    self.vcore_count.store(0, .release);
    self.vcore_static = @splat(null);
    self.vcore_dynamic_buckets = @splat(null);
    self.child_static_handles = @splat(null);
    self.child_dynamic_buckets = @splat(null);

    passthrough.releaseAllForGuest(self);
    self.golden_image.deinit();
    self.reservations.reset();
    self.rng.scrub();
    self.space.deinit();

    const vmid = takeVmidForTeardown(&self.vmid);
    if (vmid != 0) quota_mod.freeVmid(vmid);

    while (true) {
        var next_ch: ?*Guest = null;
        {
            const s = self.tree_lock.lock();
            defer self.tree_lock.unlock(s);
            while (self.children.popStart()) |node| {
                const ch = node.contents;
                @atomicStore(?*Guest, &ch.parent, null, .release);
                ch.child_node = null;
                self.allocator.destroy(node);
                if (tryAcquireRefAllowDying(ch)) {
                    next_ch = ch;
                    break;
                }
            }
        }
        const ch = next_ch orelse break;
        defer releaseRef(ch);
        if (@atomicLoad(bool, &ch.auto_reap_on_cascade, .acquire)) {
            ch.terminateWithCode(1);
            ch.deinit();
        }
    }

    if (quota_mod.reclaimCommittedFromParent(self)) |r| {
        const p = r.parent;
        defer releaseRef(p);
        if (r.next_ancestor) |anc| releaseRef(anc);
        p.freeChildHandle(self);
        var detached: ?*dsa.LinkedList(*Guest).Node = null;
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
    unregisterResources(self);
    self.allocator.destroy(self);
}

pub fn deinitGuest(self: *Guest) void {
    if (!claimDeinitOnce(&self.deinit_started)) return;
    releaseRef(self);
}

pub fn addVcore(
    self: *Guest,
    vid: vcore.VirtualCoreID,
    entry: usize,
    dtb: usize,
    priority: vcore.Priority,
    sched_queue: ?*const fn (*vcore.VirtualCore) void,
) !*vcore.VirtualCore {
    if (self.findVcore(vid) != null) return error.DuplicateVcore;
    const vc = try self.allocator.create(vcore.VirtualCore);
    errdefer self.allocator.destroy(vc);
    vc.* = try vcore.VirtualCore.initChecked(
        vid,
        self,
        entry,
        dtb,
        priority,
    );
    errdefer vc.deinit();
    vc.scheduler_node = .{ .contents = vc };
    vc.blocked_node.contents = @ptrCast(vc);
    if (vc.exec_path == .emulated) {
        vc.context[@backingInt(riscv.Register.a0)] = @intFromPtr(vc);
    }
    const VcNode = dsa.LinkedList(*vcore.VirtualCore).Node;
    const node = try self.allocator.create(VcNode);
    errdefer self.allocator.destroy(node);
    node.* = .{ .next = null, .previous = null, .contents = vc };

    {
        const vs = self.vcores_lock.lock();
        defer self.vcores_lock.unlock(vs);
        if (guest_mod.lineage_mod.findVcoreLocked(self, vid) != null) {
            return error.DuplicateVcore;
        }
        self.vcores.pushEnd(node);
        _ = self.vcore_count.fetchAdd(1, .release);
        _ = @atomicRmw(usize, &self.quotas.used_vcpus, .Add, 1, .monotonic);
        guest_mod.lineage_mod.registerVcoreLookupLocked(self, vid, vc);
    }
    if (sched_queue) |q| q(vc);
    return vc;
}

pub fn createGuest(
    allocator: std.mem.Allocator,
    is_trusted: bool,
    has_host_passthrough: bool,
    parent: ?*Guest,
    base_gpa: usize,
    base_hpa: usize,
    range_size: usize,
    target_arch: TargetArch,
) !*Guest {
    const id = quota_mod.allocGuestId();
    return try initGuest(
        allocator,
        id,
        is_trusted,
        has_host_passthrough,
        parent,
        base_gpa,
        base_hpa,
        range_size,
        target_arch,
    );
}

test "guest/lifecycle declarations and unit tests" {
    _ = @import("lifecycle/tests.zig");
    std.testing.refAllDecls(@This());
}
