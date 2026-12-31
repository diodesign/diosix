// Unit tests for two-column vcore/child CID lookup tables and cascade drain.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const atomic = @import("../../atomic.zig");
const guest_mod = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const quota_mod = @import("../quota.zig");
const scheduler = @import("../../scheduler.zig");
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

test "terminateSubtreeCascade drains branching overflow & cycles safely" {
    const t = std.testing;
    const Node = struct {
        state: guest_mod.GuestLifecycleState = .valid,
        exit_code: usize = 0,
        children_mask: u8 = 0,
        auto_reap: bool = true,
        ov_next: ?u8 = null,
        ov_queued: bool = false,
        release_seq: u8 = 0,
        release_count: u8 = 0,
        reap_count: u8 = 0,
        refs_acq: u8 = 0,
        refs_rel: u8 = 0,
    };
    const Harness = struct {
        var nodes: [6]Node = undefined;
        var seq: u8 = 0;
        const Ops = struct {
            pub const NodePtr = u8;
            pub fn beginTerminate(i: u8, code: usize) bool {
                return lineage.tryBeginTerminate(
                    &nodes[i].state,
                    &nodes[i].exit_code,
                    code,
                );
            }
            pub fn popNextChild(i: u8) ?u8 {
                if (nodes[i].children_mask == 0) return null;
                const c: u8 = @ctz(nodes[i].children_mask);
                nodes[i].children_mask &= ~(@as(u8, 1) << @intCast(c));
                nodes[c].refs_acq += 1;
                return c;
            }
            pub fn detachOverflowParent(_: u8, _: u8) void {}
            pub fn pushOverflow(head: *?u8, tail: *?u8, child: u8) void {
                nodes[child].ov_next = null;
                nodes[child].ov_queued = true;
                if (tail.*) |tl| {
                    nodes[tl].ov_next = child;
                } else {
                    head.* = child;
                }
                tail.* = child;
            }
            pub fn popOverflow(head: *?u8, tail: *?u8) ?u8 {
                const idx = head.* orelse return null;
                head.* = nodes[idx].ov_next;
                if (head.* == null) tail.* = null;
                nodes[idx].ov_next = null;
                nodes[idx].ov_queued = false;
                return idx;
            }
            pub fn isInOverflow(i: u8) bool {
                return nodes[i].ov_queued;
            }
            pub fn releaseChildRef(i: u8) void {
                nodes[i].refs_rel += 1;
            }
            pub fn maybeAutoReap(i: u8) void {
                if (nodes[i].auto_reap) nodes[i].reap_count += 1;
            }
            pub fn stopAndReleaseResources(i: u8, _: usize) void {
                std.debug.assert(nodes[i].reap_count == 0);
                seq += 1;
                nodes[i].release_seq = seq;
                nodes[i].release_count += 1;
            }
        };
    };

    // Branching overflow with grandchildren beyond stack_cap = 2:
    // 0 -> 1 -> 2, 2 -> {3, 4}, 4 -> 5.
    Harness.nodes = @splat(.{});
    Harness.seq = 0;
    Harness.nodes[0].children_mask = (1 << 1);
    Harness.nodes[1].children_mask = (1 << 2);
    Harness.nodes[2].children_mask = (1 << 3) | (1 << 4);
    Harness.nodes[4].children_mask = (1 << 5);
    lineage.terminateSubtreeCascade(Harness.Ops, 2, 0, 42);
    for (0..6) |i| {
        const n = Harness.nodes[i];
        try t.expectEqual(guest_mod.GuestLifecycleState.dying, n.state);
        try t.expectEqual(@as(usize, 42), n.exit_code);
        try t.expectEqual(@as(u8, 1), n.release_count);
        try t.expectEqual(n.refs_acq, n.refs_rel);
        try t.expect(!n.ov_queued);
        try t.expectEqual(@as(u8, if (i == 0) 0 else 1), n.reap_count);
    }
    for (1..6) |i| {
        const s_i = Harness.nodes[i].release_seq;
        try t.expect(s_i < Harness.nodes[0].release_seq);
    }

    // Cycle back to root, non-root active frame, and queued overflow node.
    Harness.nodes = @splat(.{});
    Harness.seq = 0;
    Harness.nodes[0].children_mask = (1 << 1);
    Harness.nodes[1].children_mask = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3);
    Harness.nodes[2].children_mask = (1 << 3);
    lineage.terminateSubtreeCascade(Harness.Ops, 2, 0, 7);
    try t.expectEqual(@as(u8, 0), Harness.nodes[0].reap_count);
    for (1..4) |i| {
        try t.expectEqual(@as(u8, 1), Harness.nodes[i].reap_count);
        try t.expectEqual(@as(u8, 1), Harness.nodes[i].release_count);
    }
}

test "R1-B1: real-Guest overflow cascade auto-reaps depth-4 tree safely" {
    const t = std.testing;
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    // Depth-4 branching tree: root -> c1 -> c2 -> {c3, c4}, c4 -> c5.
    const active_before = guest_mod.getActiveGuestCount();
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
    root.quotas.max_child_depth = 8;
    root.quotas.max_descendants = 16;

    const c1 = try root.createChild(false, .riscv64, 1);
    c1.auto_reap_on_cascade = true;
    try root.setQuota(.{ .target_cid = c1.local_cid, .pcpu_quota_pct = 90 });
    const c2 = try c1.createChild(false, .riscv64, 1);
    c2.auto_reap_on_cascade = true;
    try c1.setQuota(.{ .target_cid = c2.local_cid, .pcpu_quota_pct = 80 });
    const c3 = try c2.createChild(false, .riscv64, 1);
    c3.auto_reap_on_cascade = true;
    const c4 = try c2.createChild(false, .riscv64, 1);
    c4.auto_reap_on_cascade = true;
    const c5 = try c4.createChild(false, .riscv64, 1);
    c5.auto_reap_on_cascade = true;
    try t.expectEqual(active_before + 6, guest_mod.getActiveGuestCount());

    // Force overflow at stack_cap = 2 using real GuestTerminateOps!
    // Every descendant (c1..c5) must auto-reap & free cleanly without UAF or
    // leak under std.testing.allocator, while root stays alive for caller.
    lineage.testTerminateWithCap(root, 2, 0x2a);

    try t.expectEqual(guest_mod.GuestState.dying, root.loadState());
    try t.expectEqual(@as(usize, 0x2a), root.exit_code);
    try t.expect(root.children.start == null);
    try t.expectEqual(active_before, guest_mod.getActiveGuestCount());
}

test "lineage/tests submodule imports" {
    _ = @import("tests/pcpu.zig");
}
