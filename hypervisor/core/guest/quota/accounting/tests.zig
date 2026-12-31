// Unit tests for atomic hierarchical RAM, vCPU, & descendant quota accounting.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../../../physmem.zig");
const scheduler = @import("../../../scheduler.zig");
const guest_mod = @import("../../../guest.zig");
const quota_mod = @import("../../quota.zig");
const accounting = @import("../accounting.zig");

test "guest/quota/accounting: atomic RAM reservation prevents overshoot" {
    const t = std.testing;
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(t.allocator, 64);
    defer phys.deinit();

    const a = t.allocator;
    const p = try guest_mod.createGuest(a, true, true, null, 0, 0, 0, .riscv64);
    defer p.deinit();
    p.quotas.max_ram_pages = 8;
    const c = try p.createChild(false, .riscv64, 1);
    defer c.deinit();
    c.quotas.max_ram_pages = 6;

    try t.expect(accounting.tryReserveRamQuota(c, 5));
    try t.expect(!accounting.tryReserveRamQuota(c, 2));
    try t.expectEqual(@as(usize, 5), c.quotas.used_ram_pages);
    try t.expectEqual(@as(usize, 5), p.quotas.used_ram_pages);
    accounting.releaseQuota(c, 5, 0);
    try t.expectEqual(@as(usize, 0), c.quotas.used_ram_pages);

    // GAP-011: lowering a child's max_vcpus below its current vCPU count or
    // used_vcpus must be denied rather than leaking ancestor vCPU quota.
    try p.setQuota(.{ .target_cid = c.local_cid, .max_vcpus = 3 });
    try t.expectEqual(@as(usize, 3), c.getVcoreCount());
    try t.expectEqual(@as(usize, 3), p.quotas.used_vcpus);
    try t.expectError(
        error.AccessDenied,
        p.setQuota(.{ .target_cid = c.local_cid, .max_vcpus = 1 }),
    );
    try t.expectEqual(@as(usize, 3), c.quotas.used_vcpus);
    c.terminateWithCode(0);
    try t.expectEqual(@as(usize, 0), p.quotas.used_vcpus);

    // GAP-011: Partial addVcore OOM inside setQuota accounts attached vCPUs.
    var fail_alloc = std.testing.FailingAllocator.init(t.allocator, .{});
    const fa = fail_alloc.allocator();
    const root2 =
        try guest_mod.createGuest(fa, true, true, null, 0, 0, 0, .riscv64);
    defer root2.deinit();
    const c2 = try root2.createChild(false, .riscv64, 1);
    defer c2.deinit();
    fail_alloc.fail_index = fail_alloc.alloc_index + 2;
    try t.expectError(
        error.OutOfMemory,
        root2.setQuota(.{ .target_cid = c2.local_cid, .max_vcpus = 3 }),
    );
    try t.expectEqual(@as(usize, 2), c2.getVcoreCount());
    try t.expectEqual(
        @as(usize, 2),
        @atomicLoad(usize, &root2.quotas.used_vcpus, .acquire),
    );
}
