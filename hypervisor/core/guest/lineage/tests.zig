// Unit tests for two-column vcore and child CID lookup tables.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const atomic = @import("../../atomic.zig");
const guest_mod = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const vcore = @import("../../vcore.zig");
const lineage = @import("../lineage.zig");

test "Two-column virtual core and child handle lookup tables" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var g: guest_mod.Guest = undefined;
    g.vcore_static = @splat(null);
    g.vcore_dynamic_buckets = @splat(null);
    g.vcores_lock = atomic.SpinLock.init();
    g.vcores.init();

    var vcs: [4]vcore.VirtualCore = undefined;
    const test_vids = [_]u32{ 0, 31, 32, 64 };
    for (test_vids, 0..) |vid, idx| {
        vcs[idx].id = vid;
        vcs[idx].lookup_next = null;
        lineage.registerVcoreLookup(&g, vid, &vcs[idx]);
        try testing.expectEqual(&vcs[idx], lineage.findVcore(&g, vid));
    }
    try testing.expect(lineage.findVcore(&g, 1) == null);
    try testing.expect(lineage.findVcore(&g, 33) == null);

    var phys_test = try physmem.initForTest(allocator, 128);
    defer phys_test.deinit();
    const hpa = try physmem.allocPage();
    const cg = guest_mod.createGuest;
    const parent = try cg(
        allocator,
        true,
        true,
        null,
        0x80000000,
        hpa,
        0x1000,
        .riscv64,
    );
    defer parent.deinit();

    _ = try parent.addVcore(0, 0, 0, .normal, null);
    try testing.expectError(
        error.DuplicateVcore,
        parent.addVcore(0, 0, 0, .normal, null),
    );
    _ = try parent.addVcore(42, 0, 0, .normal, null);
    try testing.expectError(
        error.DuplicateVcore,
        parent.addVcore(42, 0, 0, .normal, null),
    );

    const NUM_CHILDREN = 80;
    var dummy_children: [NUM_CHILDREN]guest_mod.Guest = undefined;
    var allocated_cids: [NUM_CHILDREN]usize = undefined;

    for (0..NUM_CHILDREN) |i| {
        dummy_children[i] = undefined;
        dummy_children[i].local_cid = 0;
        dummy_children[i].child_handle_next = null;
        allocated_cids[i] = try parent.allocChildHandle(&dummy_children[i]);
    }
    for (0..NUM_CHILDREN) |i| {
        try testing.expectEqual(
            &dummy_children[i],
            parent.getGuestByCid(allocated_cids[i]).?,
        );
    }

    parent.freeChildHandle(&dummy_children[5]);
    try testing.expect(parent.getGuestByCid(allocated_cids[5]) == null);
    parent.freeChildHandle(&dummy_children[6]);
    try testing.expect(parent.getGuestByCid(allocated_cids[6]) == null);
    parent.freeChildHandle(&dummy_children[45]);
    try testing.expect(parent.getGuestByCid(allocated_cids[45]) == null);

    parent.next_static_handle = 6;
    var new_child_static: guest_mod.Guest = undefined;
    new_child_static.local_cid = 0;
    new_child_static.child_handle_next = null;
    const next_cid = try parent.allocChildHandle(&new_child_static);
    try testing.expectEqual(allocated_cids[6], next_cid);

    var wrapped_child_static: guest_mod.Guest = undefined;
    wrapped_child_static.local_cid = 0;
    wrapped_child_static.child_handle_next = null;
    const wrapped_cid = try parent.allocChildHandle(&wrapped_child_static);
    try testing.expectEqual(allocated_cids[5], wrapped_cid);

    parent.next_dynamic_handle = 45;
    var reused_child: guest_mod.Guest = undefined;
    reused_child.local_cid = 0;
    reused_child.child_handle_next = null;
    const hole_cid = try parent.allocChildHandle(&reused_child);
    try testing.expectEqual(allocated_cids[45], hole_cid);
}

test "GAP-113: createChild OOM never double-subtracts & deinit reclaims full" {
    const t = std.testing;
    const quota_mod = @import("../quota.zig");
    const scheduler = @import("../../scheduler.zig");
    const sbi = @import("interface").sbi;

    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    // 1. FailingAllocator sweep across every allocation in createChild
    // (including addVcore OOM) never double-subtracts or leaks delegated pCPU.
    var fail_alloc = std.testing.FailingAllocator.init(t.allocator, .{});
    const fa = fail_alloc.allocator();
    const root = try guest_mod.createGuest(
        fa,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const keep = try root.createChild(false, .riscv64, 1);
    defer keep.deinit();
    try t.expectEqual(@as(u32, 20), root.quotas.delegated_pcpu_pct);
    try t.expectEqual(@as(usize, 1), root.quotas.used_descendants);

    var oom_hits: usize = 0;
    var step: usize = 0;
    while (step < 32) : (step += 1) {
        fail_alloc.fail_index = fail_alloc.alloc_index + step;
        if (root.createChild(false, .riscv64, 2)) |ok_child| {
            fail_alloc.fail_index = std.math.maxInt(usize);
            ok_child.deinit();
            break;
        } else |err| {
            fail_alloc.fail_index = std.math.maxInt(usize);
            try t.expectEqual(error.OutOfMemory, err);
            oom_hits += 1;
            try t.expectEqual(@as(u32, 20), root.quotas.delegated_pcpu_pct);
            try t.expectEqual(@as(usize, 1), root.quotas.used_descendants);
        }
    }
    try t.expect(oom_hits >= 4);

    // 2. Self-sandboxed child destroyed via deinit() without terminateWithCode
    // reclaims full committed_pcpu_pct (60%), not lowered pcpu_quota_pct (25%).
    const ch = try root.createChild(false, .riscv64, 1);
    try root.setQuota(.{ .target_cid = ch.local_cid, .pcpu_quota_pct = 60 });
    try t.expectEqual(@as(u32, 80), root.quotas.delegated_pcpu_pct);
    try ch.setQuota(.{ .target_cid = sbi.CID_SELF, .pcpu_quota_pct = 25 });
    try t.expectEqual(@as(u32, 25), ch.quotas.pcpu_quota_pct);
    try t.expectEqual(@as(u32, 60), ch.quotas.committed_pcpu_pct);
    ch.deinit();
    try t.expectEqual(@as(u32, 20), root.quotas.delegated_pcpu_pct);

    // 3. setQuota rejects a dying child (both via CID and direct in-lock
    // check) and rejects targets while failover_reparenting is active.
    const dying = try root.createChild(false, .riscv64, 1);
    defer dying.deinit();
    const d_cid = dying.local_cid;
    root.failover_reparenting.store(true, .release);
    try t.expectError(
        error.InvalidParam,
        quota_mod.testApplyQuotaToTarget(
            dying,
            root,
            .{ .target_cid = d_cid, .pcpu_quota_pct = 30 },
        ),
    );
    root.failover_reparenting.store(false, .release);
    dying.terminateWithCode(0);
    try t.expectError(
        error.InvalidParam,
        root.setQuota(.{ .target_cid = d_cid, .pcpu_quota_pct = 30 }),
    );
    try t.expectError(
        error.InvalidParam,
        quota_mod.testApplyQuotaToTarget(
            dying,
            root,
            .{ .target_cid = d_cid, .pcpu_quota_pct = 30 },
        ),
    );
    try t.expectEqual(@as(u32, 20), root.quotas.delegated_pcpu_pct);
}

test "GAP-113: SMP createChild, setQuota, and terminate preserve pCPU bounds" {
    const t = std.testing;
    const quota_mod = @import("../quota.zig");
    const scheduler = @import("../../scheduler.zig");

    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 512);
    defer phys.deinit();

    const parent = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer parent.deinit();
    const fixed = try parent.createChild(false, .riscv64, 1);
    defer fixed.deinit();

    const Race = struct {
        go: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        p: *guest_mod.Guest,
        cid: usize,
        over_cap: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    };
    var race = Race{ .p = parent, .cid = fixed.local_cid };
    const Spawner = struct {
        fn run(r: *Race) void {
            while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
            for (0..12) |_| {
                if (r.p.createChild(false, .riscv64, 1)) |ch| {
                    if (@atomicLoad(
                        u32,
                        &r.p.quotas.delegated_pcpu_pct,
                        .acquire,
                    ) > 90) {
                        r.over_cap.store(true, .release);
                    }
                    ch.terminateWithCode(0);
                    ch.deinit();
                } else |_| {}
            }
        }
    };
    const Dialer = struct {
        fn run(r: *Race) void {
            while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
            for (0..24) |i| {
                const pct: u64 = if ((i & 1) == 0) 60 else 20;
                r.p.setQuota(.{
                    .target_cid = r.cid,
                    .pcpu_quota_pct = pct,
                }) catch {};
                if (@atomicLoad(
                    u32,
                    &r.p.quotas.delegated_pcpu_pct,
                    .acquire,
                ) > 90) {
                    r.over_cap.store(true, .release);
                }
            }
        }
    };
    const t1 = try std.Thread.spawn(.{}, Spawner.run, .{&race});
    const t2 = try std.Thread.spawn(.{}, Spawner.run, .{&race});
    const t3 = try std.Thread.spawn(.{}, Dialer.run, .{&race});
    race.go.store(true, .release);
    t1.join();
    t2.join();
    t3.join();

    try t.expect(!race.over_cap.load(.acquire));
    try t.expectEqual(
        @atomicLoad(u32, &fixed.quotas.committed_pcpu_pct, .acquire),
        @atomicLoad(u32, &parent.quotas.delegated_pcpu_pct, .acquire),
    );
    fixed.terminateWithCode(0);
    try t.expectEqual(
        @as(u32, 0),
        @atomicLoad(u32, &parent.quotas.delegated_pcpu_pct, .acquire),
    );
}

test "GAP-113: CID_SELF pcpu_quota_pct self-sandboxing and 90% cap" {
    const t = std.testing;
    const quota_mod = @import("../quota.zig");
    const sbi = @import("interface").sbi;
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 128);
    defer phys.deinit();
    const root = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const child = try root.createChild(false, .riscv64, 1);
    defer child.deinit();
    try root.setQuota(.{ .target_cid = child.local_cid, .pcpu_quota_pct = 60 });
    try t.expectEqual(@as(u32, 90), quota_mod.maxChildPcpuPct(root));
    try t.expectError(
        error.AccessDenied,
        root.setQuota(.{ .target_cid = sbi.CID_SELF, .pcpu_quota_pct = 101 }),
    );
    // 60 delegated requires >= 67 total (floor(66*90/100)=59 < 60).
    try t.expectError(
        error.AccessDenied,
        root.setQuota(.{ .target_cid = sbi.CID_SELF, .pcpu_quota_pct = 66 }),
    );
    try root.setQuota(.{ .target_cid = sbi.CID_SELF, .pcpu_quota_pct = 70 });
    try t.expectEqual(@as(u32, 70), root.quotas.pcpu_quota_pct);
    try t.expectEqual(@as(u32, 63), quota_mod.maxChildPcpuPct(root));
    try t.expectError(
        error.AccessDenied,
        root.setQuota(.{ .target_cid = sbi.CID_SELF, .pcpu_quota_pct = 80 }),
    );
    try t.expectError(
        error.AccessDenied,
        root.setQuota(.{ .target_cid = child.local_cid, .pcpu_quota_pct = 64 }),
    );
    // Child self-lowers pCPU; termination still reclaims full committed 60%.
    try child.setQuota(.{ .target_cid = sbi.CID_SELF, .pcpu_quota_pct = 30 });
    try t.expectEqual(@as(u32, 30), child.quotas.pcpu_quota_pct);
    child.terminateWithCode(0);
    try t.expectEqual(@as(u32, 0), root.quotas.delegated_pcpu_pct);
}

test "GAP-113: SMP atomic child publication hides half-initialized CIDs" {
    const t = std.testing;
    const quota_mod = @import("../quota.zig");
    const scheduler = @import("../../scheduler.zig");
    const sbi = @import("interface").sbi;

    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    const parent = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer parent.deinit();

    const Race = struct {
        go: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        p: *guest_mod.Guest,
        bad: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        seen: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    };
    var race = Race{ .p = parent };
    const Observer = struct {
        fn run(r: *Race) void {
            while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
            while (!r.done.load(.acquire)) {
                var cid: usize = sbi.CID_FIRST_CHILD;
                while (cid < sbi.CID_FIRST_CHILD + 32) : (cid += 1) {
                    if (r.p.acquireGuestByCid(cid)) |ch| {
                        defer ch.releaseRef();
                        _ = r.seen.fetchAdd(1, .monotonic);
                        const par = ch.loadParent();
                        const cp = @atomicLoad(
                            u32,
                            &ch.quotas.committed_pcpu_pct,
                            .acquire,
                        );
                        const lcid = ch.local_cid;
                        const vcid = ch.vsock.guest_cid;
                        if (ch.loadState() == .valid) {
                            const ok = par == r.p and cp > 0 and
                                lcid == cid and vcid == cid;
                            if (!ok) _ = r.bad.fetchAdd(1, .monotonic);
                        }
                    }
                }
            }
        }
    };
    const obs1 = try std.Thread.spawn(.{}, Observer.run, .{&race});
    const obs2 = try std.Thread.spawn(.{}, Observer.run, .{&race});
    race.go.store(true, .release);

    var iter: usize = 0;
    while (iter < 2500) : (iter += 1) {
        const ch = try parent.createChild(false, .riscv64, 1);
        ch.terminateWithCode(0);
        ch.deinit();
    }
    race.done.store(true, .release);
    obs1.join();
    obs2.join();

    try t.expectEqual(@as(usize, 0), race.bad.load(.acquire));
    try t.expect(race.seen.load(.acquire) > 0);
    try t.expectEqual(
        @as(u32, 0),
        @atomicLoad(u32, &parent.quotas.delegated_pcpu_pct, .acquire),
    );
}
