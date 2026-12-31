// Unit tests for Guest VM lifecycle, cascading termination, and reset.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest = @import("../guest.zig");
const physmem = @import("../physmem.zig");
const scheduler = @import("../scheduler.zig");
const vcore = @import("../vcore.zig");

test "guest lifecycle, cascading termination, and multicore reset" {
    const testing = std.testing;
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();

    var phys_test = try physmem.initForTest(testing.allocator, 256);
    defer phys_test.deinit();

    const parent = try guest.createGuest(
        testing.allocator,
        true,
        true,
        null,
        0,
        0,
        0x10000,
        .riscv64,
    );
    defer parent.deinit();

    const vc0 = try parent.addVcore(0, 0x80200000, 0x81000000, .normal, null);
    const vc1 = try parent.addVcore(1, 0x80200000, 0x81000000, .normal, null);
    vc0.setState(.running);
    vc1.setState(.running);
    parent.stop();
    try testing.expectEqual(vcore.VirtualCoreState.stopped, vc0.getState());
    try testing.expectEqual(vcore.VirtualCoreState.stopped, vc1.getState());

    parent.resetForRun(0x80400000, 0x82000000);
    try testing.expectEqual(vcore.VirtualCoreState.ready, vc0.getState());
    try testing.expectEqual(vcore.VirtualCoreState.stopped, vc1.getState());

    const initial_vcpus = parent.quotas.used_vcpus;
    const child1 = try parent.createChild(false, .riscv64, 1);
    defer child1.deinit();
    const child2 = try parent.createChild(false, .riscv64, 1);
    defer child2.deinit();
    try testing.expectEqual(@as(usize, 2), child1.local_cid);
    try testing.expectEqual(@as(usize, 3), child2.local_cid);
    try testing.expectEqual(@as(usize, 2), parent.children.count());

    child1.terminateWithCode(42);
    try testing.expectEqual(@as(usize, 42), child1.exit_code);
    try testing.expect(parent.getGuestByCid(2) == null);

    child2.terminateWithCode(0);
    try testing.expectEqual(initial_vcpus, parent.quotas.used_vcpus);
    try testing.expectEqual(@as(usize, 2), parent.events.count);

    parent.dropTrust();
    try testing.expect(!parent.loadTrusted() and !parent.space.is_trusted);
}
