// Unit tests for Guest atomic refcounting and SMP teardown races.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest_mod = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const scheduler = @import("../../scheduler.zig");
const quota_mod = @import("../quota.zig");
const lifecycle = @import("../lifecycle.zig");

const Guest = guest_mod.Guest;
const GuestState = guest_mod.GuestState;

test "DSX-003: refcount keeps space & VMID alive until destroyStorage" {
    const t = std.testing;
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(t.allocator, 128);
    defer phys.deinit();

    const p = try lifecycle.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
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
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    const p = try lifecycle.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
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

test "DSX-003: destroyStorage drains remaining children past refcount-0 head" {
    const t = std.testing;
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(t.allocator, 128);
    defer phys.deinit();

    const p = try lifecycle.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    const c1 = try p.createChild(false, .riscv64, 1);
    const c2 = try p.createChild(false, .riscv64, 1);
    const c1_vmid = c1.vmid;
    const c2_vmid = c2.vmid;
    c2.auto_reap_on_cascade = true;
    const c2_ref = p.acquireGuestByCid(c2.local_cid).?;

    // Simulate c1 mid-destroyStorage (refcount == 0) ahead of c2 in children.
    c1.refcount.store(0, .release);
    p.deinit();

    try t.expect(c1.child_node == null);
    try t.expect(c1.loadParent() == null);
    try t.expect(c2.child_node == null);
    try t.expect(c2.loadParent() == null);
    try t.expectEqual(GuestState.dying, c2.loadState());
    try t.expect(c2.deinit_started);
    try t.expectEqual(@as(u32, 1), c2.refcount.load(.acquire));

    // Finish freeing c1 and c2 cleanly with zero leaks under testing.allocator.
    c1.refcount.store(1, .release);
    c1.deinit();
    c2_ref.releaseRef();
    try t.expect(!quota_mod.isVmidAllocated(c1_vmid));
    try t.expect(!quota_mod.isVmidAllocated(c2_vmid));
}
