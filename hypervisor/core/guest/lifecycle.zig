// Guest VM allocation, atomic reference counting, and teardown helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const atomic = @import("../atomic.zig");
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

pub var active_guest_count = std.atomic.Value(usize).init(0);

pub fn getActiveGuestCount() usize {
    return active_guest_count.load(.acquire);
}

pub fn loadGlobalRootVm() ?*Guest {
    const main = @import("../../main.zig");
    return @atomicLoad(?*Guest, &main.global_root_vm, .acquire);
}

pub fn storeGlobalRootVm(val: ?*Guest) void {
    const main = @import("../../main.zig");
    @atomicStore(?*Guest, &main.global_root_vm, val, .release);
}

pub fn casGlobalRootVm(expected: ?*Guest, replacement: ?*Guest) bool {
    const main = @import("../../main.zig");
    return @cmpxchgStrong(
        ?*Guest,
        &main.global_root_vm,
        expected,
        replacement,
        .acq_rel,
        .acquire,
    ) == null;
}

pub fn tryAcquireRefAllowDying(self: *Guest) bool {
    var cur = self.refcount.load(.acquire);
    while (cur > 0) {
        if (self.refcount.cmpxchgWeak(
            cur,
            cur + 1,
            .acq_rel,
            .acquire,
        )) |obs| {
            cur = obs;
            continue;
        }
        return true;
    }
    return false;
}

pub fn tryAcquireRef(self: *Guest) bool {
    if (@atomicLoad(GuestState, &self.state, .acquire) != .valid) {
        return false;
    }
    return tryAcquireRefAllowDying(self);
}

pub fn releaseRef(self: *Guest) void {
    if (self.refcount.fetchSub(1, .acq_rel) == 1) {
        destroyStorage(self);
    }
}

pub fn acquireParent(self: *const Guest) ?*Guest {
    var attempts: usize = 0;
    while (attempts < 4) : (attempts += 1) {
        const p = @atomicLoad(?*Guest, &self.parent, .acquire) orelse
            return null;
        if (tryAcquireRef(p)) return p;
    }
    return null;
}

pub fn acquireParentAllowDying(self: *const Guest) ?*Guest {
    var attempts: usize = 0;
    while (attempts < 4) : (attempts += 1) {
        const p = @atomicLoad(?*Guest, &self.parent, .acquire) orelse
            return null;
        if (tryAcquireRefAllowDying(p)) return p;
    }
    return null;
}

pub fn acquireGuestByCid(self: *Guest, cid: usize) ?*Guest {
    if (cid == sbi.CID_PARENT) {
        return acquireParent(self);
    } else if (cid == sbi.CID_SELF) {
        return if (tryAcquireRef(self)) self else null;
    } else if (cid >= sbi.CID_FIRST_CHILD) {
        const s = self.tree_lock.lock();
        defer self.tree_lock.unlock(s);

        const handle_idx = cid - sbi.CID_FIRST_CHILD;
        const found: ?*Guest = if (handle_idx < guest_mod.STATIC_CHILD_HANDLES)
            self.child_static_handles[handle_idx]
        else if (handle_idx < guest_mod.MAX_CHILD_HANDLES) blk: {
            const bucket = handle_idx % guest_mod.DYNAMIC_CHILD_BUCKETS;
            var curr = self.child_dynamic_buckets[bucket];
            while (curr) |c| {
                if (c.local_cid == cid) break :blk c;
                curr = c.child_handle_next;
            }
            break :blk null;
        } else null;
        if (found) |ch| {
            if (tryAcquireRef(ch)) return ch;
        }
    }
    return null;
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
        .can_delegate_passthrough = is_trusted and has_host_passthrough,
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
    _ = active_guest_count.fetchAdd(1, .release);
    return self;
}

fn releaseActiveCount(self: *Guest) void {
    if (@atomicRmw(bool, &self.counted_active, .Xchg, false, .acq_rel)) {
        _ = active_guest_count.fetchSub(1, .release);
    }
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

    const vmid = @atomicRmw(u16, &self.vmid, .Xchg, 0, .acq_rel);
    if (vmid != 0) quota_mod.freeVmid(vmid);

    while (true) {
        var next_ch: ?*Guest = null;
        {
            const s = self.tree_lock.lock();
            defer self.tree_lock.unlock(s);
            if (self.children.popStart()) |node| {
                const ch = node.contents;
                @atomicStore(?*Guest, &ch.parent, null, .release);
                ch.child_node = null;
                self.allocator.destroy(node);
                if (tryAcquireRefAllowDying(ch)) next_ch = ch;
            }
        }
        const ch = next_ch orelse break;
        defer releaseRef(ch);
        if (@atomicLoad(bool, &ch.auto_reap_on_cascade, .acquire)) {
            ch.terminateWithCode(1);
            ch.deinit();
        }
    }

    if (acquireParentAllowDying(self)) |p| {
        defer releaseRef(p);
        quota_mod.atomicSubSatU32(
            &p.quotas.delegated_pcpu_pct,
            self.quotas.pcpu_quota_pct,
        );
        quota_mod.atomicSubSatUsize(
            &p.quotas.delegated_ram_pages,
            self.quotas.committed_ram_pages,
        );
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
    if (@cmpxchgStrong(
        bool,
        &self.deinit_started,
        false,
        true,
        .acq_rel,
        .acquire,
    ) != null) return;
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

test "DSX-003: refcount keeps space & VMID alive until destroyStorage" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const physmem = @import("../physmem.zig");
    const scheduler = @import("../scheduler.zig");
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(t.allocator, 128);
    defer phys.deinit();

    const p = try createGuest(t.allocator, true, true, null, 0, 0, 0, .riscv64);
    defer p.deinit();
    const ch = try p.createChild(false, .riscv64, 1);
    const orig_vmid = ch.vmid;
    const held = p.acquireGuestByCid(ch.local_cid).?;
    try t.expectEqual(ch, held);
    try t.expectEqual(@as(u32, 2), ch.refcount.load(.acquire));

    ch.terminateWithCode(7);
    ch.deinit();
    try t.expectEqual(@as(u32, 1), held.refcount.load(.acquire));
    try t.expectEqual(GuestState.dying, held.loadState());
    try t.expect(held.space.paging != null);
    try t.expect(quota_mod.isVmidAllocated(orig_vmid));
    try t.expect(p.acquireGuestByCid(held.local_cid) == null);

    // Dying state is irreversible: tryResetForRun must refuse resurrection.
    try t.expect(!held.tryResetForRun(0x8020_0000, 0));
    try t.expectEqual(GuestState.dying, held.loadState());

    held.releaseRef();
    try t.expect(!quota_mod.isVmidAllocated(orig_vmid));
}

test "DSX-003: SMP race between tryResetAndQueuePrimary & terminateWithCode" {
    const t = std.testing;
    const physmem = @import("../physmem.zig");
    const scheduler = @import("../scheduler.zig");
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    const p = try createGuest(t.allocator, true, true, null, 0, 0, 0, .riscv64);
    defer p.deinit();

    var iter: usize = 0;
    while (iter < 16) : (iter += 1) {
        const ch = try p.createChild(false, .riscv64, 1);
        const orig_vmid = ch.vmid;
        const r1 = p.acquireGuestByCid(ch.local_cid).?;
        const r2 = p.acquireGuestByCid(ch.local_cid).?;

        const Race = struct {
            go: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
            child: *Guest,
        };
        var race = Race{ .child = ch };
        const Starter = struct {
            fn run(r: *Race) void {
                while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
                _ = r.child.tryResetAndQueuePrimary(0x8020_0000, 0);
            }
        };
        const Killer = struct {
            fn run(r: *Race) void {
                while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
                r.child.terminateWithCode(9);
            }
        };
        const th1 = try std.Thread.spawn(.{}, Starter.run, .{&race});
        const th2 = try std.Thread.spawn(.{}, Killer.run, .{&race});
        race.go.store(true, .release);
        th1.join();
        th2.join();

        try t.expectEqual(GuestState.dying, ch.loadState());
        try t.expect(!ch.tryResetAndQueuePrimary(0x8020_0000, 0));
        // If starter won before killer, killer's stop() dequeued vCPU 0.
        if (ch.findVcore(0)) |vc0| {
            try t.expect(!@atomicLoad(bool, &vc0.is_queued, .acquire));
        }
        try t.expect(quota_mod.isVmidAllocated(orig_vmid));
        r1.releaseRef();
        r2.releaseRef();
        ch.deinit();
        try t.expect(!quota_mod.isVmidAllocated(orig_vmid));
    }
}
