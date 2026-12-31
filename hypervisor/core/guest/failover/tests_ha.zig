// Unit tests for DSX-007 Standby Root HA failover invariants & LIST_CHILDREN.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
const guest_mod = @import("../../guest.zig");
const failover = @import("../failover.zig");
const quota_mod = @import("../quota.zig");
const pcore = @import("../../pcore.zig");
const physmem = @import("../../physmem.zig");
const scheduler = @import("../../scheduler.zig");
const vcore = @import("../../vcore.zig");
const sbi_core = @import("../../sbi.zig");
const sbi = @import("interface").sbi;
const arch = @import("interface").riscv;

test "DSX-007: promoteStandbyRoot RAM, depth, passthrough & LIST_CHILDREN" {
    const t = std.testing;
    const alloc = t.allocator;

    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(alloc, 256);
    defer phys.deinit();

    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const root = try guest_mod.createGuest(
        alloc,
        true,
        true,
        null,
        0x8000_0000,
        0,
        0x1_0000,
        .riscv64,
    );
    defer root.deinit();
    _ = try root.addVcore(0, 0, 0, .normal, null);
    root.storeHostPassthrough(true);
    guest_mod.storeGlobalRootVm(root);
    defer guest_mod.storeGlobalRootVm(null);

    const standby = try root.createChild(true, .riscv64, 1);
    defer standby.deinit();
    standby.is_standby_root = true;
    standby.quotas.committed_ram_pages = 16;
    standby.quotas.used_ram_pages = 16;
    const spg = try physmem.allocPage();
    try standby.space.map(0xe000_0000, spg, physmem.PageSize, rw);
    physmem.decrementPageRef(spg);

    // Pre-existing child & grandchild under standby (depths 2 and 3 before).
    const stby_sub = try standby.createChild(false, .riscv64, 1);
    defer stby_sub.deinit();
    const stby_grand = try stby_sub.createChild(false, .riscv64, 1);
    defer stby_grand.deinit();
    try t.expectEqual(@as(usize, 2), stby_sub.quotas.current_depth);
    try t.expectEqual(@as(usize, 3), stby_grand.quotas.current_depth);

    // Two surviving direct children of old_root (one Steward with a Leaf).
    const stw1 = try root.createChild(false, .riscv64, 1);
    defer stw1.deinit();
    stw1.is_steward = true;
    stw1.net_assigned_ipv4 = 0x0a000302;
    const leaf1 = try stw1.createChild(false, .riscv64, 1);
    defer leaf1.deinit();
    try t.expectEqual(@as(usize, 2), leaf1.quotas.current_depth);

    const stw2 = try root.createChild(false, .riscv64, 2);
    defer stw2.deinit();
    stw2.is_steward = true;
    stw2.net_assigned_ipv4 = 0x0a000303;

    try failover.promoteStandbyRoot(root, standby);

    // 0. Zero old_root.used_vcpus double-debit (root keeps its 1 own vCore!).
    try t.expectEqual(@as(usize, 1), root.quotas.used_vcpus);
    try t.expectEqual(@as(usize, 7), standby.quotas.used_vcpus);
    // 1. committed_ram_pages MUST be preserved (never zeroed).
    try t.expectEqual(@as(usize, 16), standby.quotas.committed_ram_pages);
    // 2. Host peripheral passthrough authority cleanly transferred & revoked.
    try t.expect(standby.loadHostPassthrough());
    try t.expect(!root.loadHostPassthrough());
    // 3. Recursive current_depth normalized across entire promoted tree.
    try t.expectEqual(@as(usize, 0), standby.quotas.current_depth);
    try t.expectEqual(@as(usize, 1), stby_sub.quotas.current_depth);
    try t.expectEqual(@as(usize, 2), stby_grand.quotas.current_depth);
    try t.expectEqual(@as(usize, 1), stw1.quotas.current_depth);
    try t.expectEqual(@as(usize, 2), leaf1.quotas.current_depth);
    try t.expectEqual(@as(usize, 1), stw2.quotas.current_depth);

    // 4. DIOSIX.LIST_CHILDREN (FID 38) enumerates all 3 direct children.
    var s_vc = vcore.VirtualCore.init(0, standby, 0xe000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const a0_i = @backingInt(arch.Register.a0);
    const a1_i = @backingInt(arch.Register.a1);
    const a6_i = @backingInt(arch.Register.a6);
    const a7_i = @backingInt(arch.Register.a7);

    const args_gpa: usize = 0xe000_0000;
    const entries_gpa: usize = 0xe000_0100;
    try standby.space.writeGuestStruct(sbi.ListChildrenArgs, args_gpa, .{
        .entries_ptr = entries_gpa,
        .max_entries = 8,
        .start_index = 0,
    });
    ctx[a7_i] = sbi.EXT.DIOSIX;
    ctx[a6_i] = sbi.DIOSIX.LIST_CHILDREN;
    ctx[a0_i] = args_gpa;
    sbi_core.handle(&s_vc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[a0_i]);
    try t.expectEqual(@as(usize, 3), ctx[a1_i]);

    const res_args = try standby.space.readGuestStruct(
        sbi.ListChildrenArgs,
        args_gpa,
    );
    try t.expectEqual(@as(u32, 3), res_args.total_count);
    try t.expectEqual(@as(u32, 3), res_args.returned_count);

    var found_stw1 = false;
    var found_stw2 = false;
    for (0..3) |idx| {
        const ent = try standby.space.readGuestStruct(
            sbi.ChildSummary,
            entries_gpa + idx * @sizeOf(sbi.ChildSummary),
        );
        if (ent.cid == stw1.local_cid) {
            found_stw1 = true;
            try t.expect((ent.flags & sbi.ChildSummaryFlags.STEWARD) != 0);
            try t.expectEqual(@as(u32, 0x0a000302), ent.assigned_ipv4);
        } else if (ent.cid == stw2.local_cid) {
            found_stw2 = true;
            try t.expect((ent.flags & sbi.ChildSummaryFlags.STEWARD) != 0);
            try t.expectEqual(@as(u32, 0x0a000303), ent.assigned_ipv4);
            try t.expectEqual(@as(u64, 2), ent.vcpus);
        }
    }
    try t.expect(found_stw1 and found_stw2);

    // Jailed guest is denied LIST_CHILDREN.
    guest_mod.containment_mod.setGuestContainmentMode(standby, .jail);
    defer guest_mod.containment_mod.setGuestContainmentMode(standby, .normal);
    ctx[a0_i] = args_gpa;
    sbi_core.handle(&s_vc, &ctx);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    try t.expectEqual(denied, ctx[a0_i]);
}

test "DSX-007: promoteStandbyRoot reparents >32 dynamic-bucket children" {
    const t = std.testing;
    const alloc = t.allocator;

    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(alloc, 512);
    defer phys.deinit();

    const root = try guest_mod.createGuest(
        alloc,
        true,
        true,
        null,
        0x8000_0000,
        0,
        0x1_0000,
        .riscv64,
    );
    defer root.deinit();
    root.quotas.pcpu_quota_pct = 10_000;
    guest_mod.storeGlobalRootVm(root);
    defer guest_mod.storeGlobalRootVm(null);

    const standby = try root.createChild(true, .riscv64, 1);
    defer standby.deinit();
    standby.is_standby_root = true;

    // Create 70 children (31 static + 39 dynamic with hash-bucket collisions
    // across `child_dynamic_buckets[0..6]`) to exercise chained bucket links.
    const NUM_CHILDREN: usize = 70;
    var children: [NUM_CHILDREN]*guest_mod.Guest = undefined;
    var prev_cids: [NUM_CHILDREN]usize = undefined;
    var created: usize = 0;
    defer for (children[0..created]) |ch| ch.deinit();

    for (0..NUM_CHILDREN) |i| {
        const ch = try root.createChild(false, .riscv64, 1);
        children[i] = ch;
        prev_cids[i] = ch.local_cid;
        created += 1;
    }

    try failover.promoteStandbyRoot(root, standby);

    // Every single reparented child (static AND dynamic-bucket) MUST remain
    // reachable in `standby` by its assigned CID and absent from `old_root`.
    for (0..NUM_CHILDREN) |i| {
        const ch = children[i];
        try t.expectEqual(standby, ch.loadParent());
        try t.expectEqual(@as(usize, 1), ch.quotas.current_depth);
        try t.expectEqual(ch, standby.getGuestByCid(ch.local_cid).?);
        try t.expect(root.getGuestByCid(prev_cids[i]) == null);
    }
}

test "GAP-113: SMP promoteStandbyRoot vs setQuota, terminate & createChild" {
    const t = std.testing;
    const alloc = t.allocator;

    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(alloc, 512);
    defer phys.deinit();

    var iter: usize = 0;
    while (iter < 32) : (iter += 1) {
        const root = try guest_mod.createGuest(
            alloc,
            true,
            true,
            null,
            0x8000_0000,
            0,
            0x1_0000,
            .riscv64,
        );
        defer root.deinit();
        root.quotas.max_ram_pages = 256;
        guest_mod.storeGlobalRootVm(root);
        defer guest_mod.storeGlobalRootVm(null);

        const standby = try root.createChild(true, .riscv64, 1);
        defer standby.deinit();
        standby.is_standby_root = true;

        // Pre-existing child under standby collides with c1's CID (2) to
        // exercise the refcounted `net_upstream_cid` remap pass under races.
        const stby_sub = try standby.createChild(false, .riscv64, 1);
        defer stby_sub.deinit();

        const c1 = try root.createChild(false, .riscv64, 1);
        defer c1.deinit();
        const c2 = try root.createChild(false, .riscv64, 2);
        defer c2.deinit();
        c2.consumeQuota(4, 0);
        const c3 = try root.createChild(false, .riscv64, 1);
        defer c3.deinit();
        c3.setNetUpstreamCid(c1.local_cid);

        const Race = struct {
            go: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
            root: *guest_mod.Guest,
            standby: *guest_mod.Guest,
            stby_cid: usize,
            c1_cid: usize,
            victim: *guest_mod.Guest,
            extra: std.atomic.Value(?*guest_mod.Guest) =
                std.atomic.Value(?*guest_mod.Guest).init(null),
            over_cap: std.atomic.Value(bool) =
                std.atomic.Value(bool).init(false),
        };
        var race = Race{
            .root = root,
            .standby = standby,
            .stby_cid = standby.local_cid,
            .c1_cid = c1.local_cid,
            .victim = c2,
        };
        const Promoter = struct {
            fn run(r: *Race) void {
                while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
                failover.promoteStandbyRoot(r.root, r.standby) catch {};
            }
        };
        const Dialer = struct {
            fn run(r: *Race) void {
                while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
                for (0..24) |j| {
                    const pct: u64 = if ((j & 1) == 0) 40 else 20;
                    r.standby.setQuota(.{
                        .target_cid = r.c1_cid,
                        .pcpu_quota_pct = pct,
                    }) catch {};
                    r.root.setQuota(.{
                        .target_cid = r.stby_cid,
                        .max_ram_pages = 128,
                    }) catch {};
                    if (@atomicLoad(
                        u32,
                        &r.standby.quotas.delegated_pcpu_pct,
                        .acquire,
                    ) > 90) {
                        r.over_cap.store(true, .release);
                    }
                }
            }
        };
        const Killer = struct {
            fn run(r: *Race) void {
                while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
                r.victim.terminateWithCode(0);
            }
        };
        const Spawner = struct {
            fn run(r: *Race) void {
                while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
                if (r.root.createChild(false, .riscv64, 1)) |ch| {
                    r.extra.store(ch, .release);
                } else |_| {}
            }
        };
        const t1 = try std.Thread.spawn(.{}, Promoter.run, .{&race});
        const t2 = try std.Thread.spawn(.{}, Dialer.run, .{&race});
        const t3 = try std.Thread.spawn(.{}, Killer.run, .{&race});
        const t4 = try std.Thread.spawn(.{}, Spawner.run, .{&race});
        race.go.store(true, .release);
        t1.join();
        t2.join();
        t3.join();
        t4.join();

        const extra_opt = race.extra.load(.acquire);
        defer if (extra_opt) |ex| ex.deinit();

        try t.expect(!race.over_cap.load(.acquire));
        try t.expectEqual(@as(usize, 256), standby.quotas.max_ram_pages);
        try t.expectEqual(@as(u32, 100), standby.quotas.pcpu_quota_pct);
        try t.expectEqual(@as(u32, 0), standby.quotas.committed_pcpu_pct);
        const del = @atomicLoad(
            u32,
            &standby.quotas.delegated_pcpu_pct,
            .acquire,
        );
        try t.expect(del <= 90);

        const extra_on_stby = if (extra_opt) |ex|
            ex.loadParent() == standby
        else
            false;
        const exp_pcpu =
            @atomicLoad(u32, &stby_sub.quotas.committed_pcpu_pct, .acquire) +
            @atomicLoad(u32, &c1.quotas.committed_pcpu_pct, .acquire) +
            @atomicLoad(u32, &c3.quotas.committed_pcpu_pct, .acquire) +
            if (extra_on_stby)
                @atomicLoad(
                    u32,
                    &extra_opt.?.quotas.committed_pcpu_pct,
                    .acquire,
                )
            else
                0;
        try t.expectEqual(exp_pcpu, del);
        const exp_desc: usize = 3 + @as(usize, @intFromBool(extra_on_stby));
        try t.expectEqual(
            exp_desc,
            @atomicLoad(usize, &standby.quotas.used_descendants, .acquire),
        );
        const exp_vcpus: usize = 4 + @as(usize, @intFromBool(extra_on_stby));
        try t.expectEqual(
            exp_vcpus,
            @atomicLoad(usize, &standby.quotas.used_vcpus, .acquire),
        );
        try t.expectEqual(
            @as(usize, 0),
            @atomicLoad(usize, &standby.quotas.used_ram_pages, .acquire),
        );

        stby_sub.terminateWithCode(0);
        c1.terminateWithCode(0);
        c3.terminateWithCode(0);
        if (extra_opt) |ex| ex.terminateWithCode(0);

        try t.expectEqual(
            @as(u32, 0),
            @atomicLoad(u32, &standby.quotas.delegated_pcpu_pct, .acquire),
        );
        try t.expectEqual(
            @as(usize, 0),
            @atomicLoad(usize, &standby.quotas.used_descendants, .acquire),
        );
        try t.expectEqual(
            @as(usize, 1),
            @atomicLoad(usize, &standby.quotas.used_vcpus, .acquire),
        );
        try t.expectEqual(
            @as(usize, 0),
            @atomicLoad(usize, &standby.quotas.used_ram_pages, .acquire),
        );
    }
}

test "DSX-029: reparent error rolls back standby detach & never splits root" {
    const t = std.testing;
    const plan = @import("plan.zig");
    const Mock = struct {
        const Self = @This();
        old_trusted: bool = true,
        stby_trusted: bool = false,
        detached: bool = false,
        rolled_back: bool = false,
        revoked: bool = false,
        granted: bool = false,
        const Ops = struct {
            pub const Ctx = *Self;
            pub const Err = error{ InvalidParam, QuotaExceeded };
            pub fn lockFailover(_: Ctx) usize {
                return 1;
            }
            pub fn unlockFailover(_: Ctx, _: usize) void {}
            pub fn buildPrecheck(_: Ctx) plan.PromotionPrecheck {
                return .{
                    .old_root_active = true,
                    .old_root_has_parent = false,
                    .standby_is_standby_root = true,
                    .standby_valid = true,
                    .standby_parent_is_old_root = true,
                    .standby_jailed = false,
                };
            }
            pub fn setReparentingFlags(_: Ctx, _: bool) void {}
            pub fn quiesceAndRecheckLocked(_: Ctx) bool {
                return true;
            }
            pub fn measureCapacityLocked(_: Ctx) struct {
                used_slots: usize,
                need_slots: usize,
            } {
                return .{ .used_slots = 0, .need_slots = 1 };
            }
            pub fn detachStandbyAndPromoteQuotas(s: Ctx) void {
                s.detached = true;
            }
            pub fn rollbackStandbyDetachAndQuotas(s: Ctx) void {
                s.detached = false;
                s.rolled_back = true;
            }
            pub fn reparentAllChildrenAndRemap(_: Ctx) Err!void {
                return error.QuotaExceeded;
            }
            pub fn updateSubtreeDepths(_: Ctx) void {}
            pub fn revokeOldRootTrust(s: Ctx) void {
                s.old_trusted = false;
                s.revoked = true;
            }
            pub fn grantStandbyTrustAndSwapRoot(s: Ctx) void {
                s.stby_trusted = true;
                s.granted = true;
            }
            pub fn stopAndDropOldRootOutsideLock(_: Ctx) void {}
        };
    };
    var st = Mock{};
    try t.expectError(
        error.QuotaExceeded,
        failover.executePromoteHandoffWith(Mock.Ops, &st),
    );
    try t.expect(st.old_trusted and !st.stby_trusted);
    try t.expect(!st.detached and st.rolled_back and !st.revoked and
        !st.granted);
}
