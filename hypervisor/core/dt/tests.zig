// Unit tests for structured DeviceTree manipulation, OOM rollback, and
// binary DTB serialization edge cases.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const dt_mod = @import("../dt.zig");
const serialize = @import("serialize.zig");

const DeviceTree = dt_mod.DeviceTree;
const DeviceTreeProperty = dt_mod.DeviceTreeProperty;
const DeviceTreeError = dt_mod.DeviceTreeError;

test "device tree manipulation, iteration, and getParent" {
    const allocator = std.testing.allocator;
    const dt = try DeviceTree.init(allocator);
    defer dt.deinit();

    const P = DeviceTreeProperty;
    const cells = dt.getAddressSizeCells("/");
    try std.testing.expectEqual(@as(usize, 2), cells.address);
    try std.testing.expectEqual(@as(usize, 1), cells.size);

    try dt.editProperty("/", "compatible", try P.fromText(allocator, "test"));
    try dt.editProperty("/cpus", "#address-cells", try P.fromU32(allocator, 1));
    try dt.editProperty("/cpus", "#size-cells", try P.fromU32(allocator, 0));
    try dt.editProperty("/cpus/cpu@0", "reg", try P.fromU32(allocator, 0));
    try dt.editProperty(
        "/cpus/cpu@0",
        "device_type",
        try P.fromText(allocator, "cpu"),
    );
    try dt.editProperty(
        "/cpus/cpu@0",
        "mmu-type",
        try P.fromText(allocator, "riscv,none"),
    );
    try dt.editProperty("/cpus/cpu@1", "reg", try P.fromU32(allocator, 1));
    try dt.editProperty(
        "/cpus/cpu@1",
        "device_type",
        try P.fromText(allocator, "cpu"),
    );
    try dt.editProperty(
        "/cpus/cpu@2",
        "device_type",
        try P.fromText(allocator, "cpu"),
    );
    try dt.editProperty(
        "/cpus/cpu@2",
        "status",
        try P.fromText(allocator, "disabled"),
    );
    try std.testing.expectEqual(@as(usize, 1), dt.countCpus());

    var it = dt.iter("/cpus/cpu", 2);
    var count: usize = 0;
    while (it.next()) |_| count += 1;
    try std.testing.expectEqual(@as(usize, 3), count);

    try dt.editProperty("/cpus", "#address-cells", try P.fromU32(allocator, 2));
    const updated = try dt.getProperty("/cpus", "#address-cells");
    try std.testing.expectEqual(@as(u32, 2), try updated.asU32());

    try std.testing.expect(dt.deleteProperty("/cpus", "#size-cells"));
    try std.testing.expectError(
        DeviceTreeError.NotFound,
        dt.getProperty("/cpus", "#size-cells"),
    );

    dt.deleteNode("/cpus");
    try std.testing.expect(!dt.nodeExists("/cpus"));

    const p1 = try dt_mod.getParent(allocator, "/cpus/cpu@0");
    defer allocator.free(p1);
    try std.testing.expectEqualStrings("/cpus", p1);
    const p2 = try dt_mod.getParent(allocator, "/cpus");
    defer allocator.free(p2);
    try std.testing.expectEqualStrings("/", p2);
}

test "DeviceTree editProperty OOM rollback preserves tree without double-free" {
    const t = std.testing;
    const base_alloc = t.allocator;
    const P = DeviceTreeProperty;

    // Exhaust every failing allocation index when inserting before an
    // existing sorted node ("/b" before "/z") to catch shift-before-alloc bugs.
    var fail_idx: usize = 0;
    while (fail_idx < 12) : (fail_idx += 1) {
        var fa = std.testing.FailingAllocator.init(base_alloc, .{
            .fail_index = fail_idx,
        });
        const alloc = fa.allocator();
        const tree = DeviceTree.initWithCaps(alloc, 2, 1) catch continue;
        defer tree.deinit();

        const v1 = P.fromU32(alloc, 1) catch continue;
        tree.editProperty("/z", "k", v1) catch continue;
        const v2 = P.fromU32(alloc, 2) catch continue;
        if (tree.editProperty("/b", "k", v2)) |_| {
            try t.expectEqual(@as(usize, 2), tree.node_count);
            try t.expect(tree.nodeExists("/b") and tree.nodeExists("/z"));
        } else |_| {
            // Tree must remain intact with exactly "/z" and no aliased nodes.
            try t.expectEqual(@as(usize, 1), tree.node_count);
            try t.expect(tree.nodeExists("/z") and !tree.nodeExists("/b"));
        }
    }
}

test "serializeToBlob rejects malformed paths and embedded NULs" {
    const t = std.testing;
    const alloc = t.allocator;
    const P = DeviceTreeProperty;

    // Non-leading-slash path must be rejected instead of emitting bad root.
    const t1 = try DeviceTree.init(alloc);
    defer t1.deinit();
    try t1.editProperty("relative", "k", try P.fromU32(alloc, 1));
    try t.expectError(DeviceTreeError.BadToken, serialize.serializeToBlob(t1));

    // Empty interior component ("/a//b") must be rejected.
    const t2 = try DeviceTree.init(alloc);
    defer t2.deinit();
    try t2.editProperty("/a//b", "k", try P.fromU32(alloc, 1));
    try t.expectError(DeviceTreeError.BadToken, serialize.serializeToBlob(t2));

    // Embedded NUL in property name must be rejected.
    const t3 = try DeviceTree.init(alloc);
    defer t3.deinit();
    try t3.editProperty("/a", "k\x00x", try P.fromU32(alloc, 1));
    try t.expectError(DeviceTreeError.BadToken, serialize.serializeToBlob(t3));
}
