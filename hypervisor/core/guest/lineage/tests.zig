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
