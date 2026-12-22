// Unit tests for H-mode PMP shield and synchronous Stage-2 TLB shootdowns.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const pmp = @import("../../hardware/native/cpu/riscv64/pmp.zig");
const physmem = @import("../physmem.zig");
const pcore = @import("../pcore.zig");
const dispatch = @import("dispatch.zig");

test "DSX-002 & DSX-006: H-mode PMP shield and synchronous TLB shootdown" {
    const testing = std.testing;
    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();

    const saved_u = riscv.uart_base;
    const saved_c = riscv.clint_base;
    defer {
        riscv.uart_base = saved_u;
        riscv.clint_base = saved_c;
        physmem.phys_mem_state = .{};
    }

    physmem.phys_mem_state.hv_region =
        .{ .base = 0x8000_0000, .size = 0x41_0000 };
    physmem.phys_mem_state.meta_region =
        .{ .base = 0x8041_0000, .size = 0x4000 };
    physmem.phys_mem_state.mmode_carveout =
        .{ .base = 0x8000_0000, .size = 0x41_4000 };
    riscv.uart_base = 0x1000_0000;
    riscv.clint_base = 0x0200_0000;

    var shield: [pmp.MAX_REGIONS]pmp.Region = undefined;
    const cnt = dispatch.buildHModePmpShield(&shield);
    try testing.expectEqual(@as(usize, 4), cnt);
    try testing.expectEqual(@as(usize, 0x8000_0000), shield[0].base);
    try testing.expectEqual(@as(usize, 0x41_4000), shield[0].size);
    try testing.expectEqual(pmp.PMPAccess.none, shield[0].flags);
    try testing.expectEqual(@as(usize, 0x1000_0000), shield[1].base);
    try testing.expectEqual(pmp.PMPAccess.none, shield[1].flags);
    try testing.expectEqual(@as(usize, 0x0200_0000), shield[2].base);
    try testing.expectEqual(pmp.PMPAccess.none, shield[2].flags);

    // Multi-hart synchronous shootdown blocks until remote hart acknowledges.
    pcore.registerStaticCore(0, 0, riscv.getCPUContext());
    @memset(std.mem.asBytes(&pcore.static_contexts[1]), 0);
    pcore.registerStaticCore(1, 1, &pcore.static_contexts[1]);

    const Shared = struct {
        acked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        returned: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    };
    var shared = Shared{};
    const Worker = struct {
        fn run(st: *Shared) void {
            while (pcore.tlb_shootdown_gen.load(.acquire) == 0) {
                std.atomic.spinLoopHint();
            }
            std.debug.assert(!st.returned.load(.acquire));
            st.acked.store(true, .release);
            dispatch.acknowledgeCoreShootdown(&pcore.static_contexts[1]);
        }
    };
    const thr = try std.Thread.spawn(.{}, Worker.run, .{&shared});
    dispatch.invalidateRemoteStage2Tlbs();
    shared.returned.store(true, .release);
    thr.join();

    try testing.expect(shared.acked.load(.acquire));
    try testing.expectEqual(
        pcore.tlb_shootdown_gen.load(.acquire),
        pcore.getTlbAckGen(&pcore.static_contexts[1]).load(.acquire),
    );
}

test "GAP-008: drainPendingVseip preserves level IRQ for passthrough Root VM" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const guest = @import("../guest.zig");
    const vcore = @import("../vcore.zig");
    riscv.initMockHardware();
    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    // Host-passthrough Root VM keeps level-triggered pending_vseip latched.
    const root =
        try guest.createGuest(alloc, true, true, null, 0, 0, 0, .riscv64);
    defer root.deinit();
    var root_vc =
        try vcore.VirtualCore.initChecked(0, root, 0x8000_0000, 0, .normal);
    root_vc.pending_vseip.store(true, .release);
    root_vc.drainPendingVseip();
    try testing.expect(root_vc.pending_vseip.load(.acquire));
    try testing.expect(
        (root_vc.getNativeMachine().hvip & riscv.HVIP.VSEIP) != 0,
    );

    // Non-passthrough child VM consumes pending_vseip on drain.
    const child =
        try guest.createGuest(alloc, false, false, null, 0, 0, 0, .riscv64);
    defer child.deinit();
    var child_vc =
        try vcore.VirtualCore.initChecked(0, child, 0x8000_0000, 0, .normal);
    child_vc.pending_vseip.store(true, .release);
    child_vc.drainPendingVseip();
    try testing.expect(!child_vc.pending_vseip.load(.acquire));
    try testing.expect(
        (child_vc.getNativeMachine().hvip & riscv.HVIP.VSEIP) != 0,
    );
}
