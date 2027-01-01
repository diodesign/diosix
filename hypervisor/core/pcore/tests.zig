// Unit tests for physical core registry, H-mode PMP shield, and TLB shootdowns.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../hal.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const pmp = @import("../../hardware/native/cpu/riscv64/pmp.zig");
const physmem = @import("../physmem.zig");
const pcore = @import("../pcore.zig");
const dispatch = @import("dispatch.zig");

fn initStaticTestCore(id: usize, hart_id: usize) void {
    const ptr: [*]u8 = @ptrCast(&pcore.static_contexts[id]);
    @memset(ptr[0..@sizeOf(riscv.CpuContext)], 0);
    pcore.registerStaticCore(id, hart_id, &pcore.static_contexts[id]);
}

test "physical CPU: static cores 0..31 via Column 1 and online_core_count" {
    const testing = std.testing;
    pcore.resetForTest();
    defer pcore.resetForTest();

    try testing.expectEqual(@as(usize, 0), pcore.countOnline());
    for (0..pcore.TABLE_ROWS) |id| initStaticTestCore(id, id * 10);

    const core3 = pcore.fromId(3);
    try testing.expectEqual(@as(usize, 3), core3.?.cpu_core_id);
    try testing.expectEqual(@as(usize, 30), core3.?.hardware_hart_id);
    try testing.expectEqual(&pcore.static_contexts[3], core3.?);

    for (0..pcore.TABLE_ROWS) |id| {
        const ctx = pcore.fromId(id);
        try testing.expectEqual(id, ctx.?.cpu_core_id);
        try testing.expectEqual(id * 10, ctx.?.hardware_hart_id);
    }
    try testing.expect(pcore.fromId(32) == null);
    try testing.expectEqual(@as(usize, 32), pcore.countOnline());
}

test "physical CPU: dynamic core 38 allocates into bucket 6 and collisions" {
    const testing = std.testing;
    pcore.resetForTest();
    defer pcore.resetForTest();

    initStaticTestCore(3, 300);
    try testing.expect(!pcore.isDynamicHeapReady());
    try testing.expectError(
        error.HeapNotReady,
        pcore.registerDynamicCore(38, 380),
    );

    pcore.setDynamicHeapReady(testing.allocator);
    try testing.expect(pcore.isDynamicHeapReady());

    // Static IDs (< TABLE_ROWS) must be rejected by registerDynamicCore.
    try testing.expectError(
        error.InvalidCoreId,
        pcore.registerDynamicCore(5, 500),
    );

    const core38 = try pcore.registerDynamicCore(38, 380);
    try testing.expectEqual(@as(usize, 38), core38.cpu_core_id);
    try testing.expectEqual(@as(usize, 380), core38.hardware_hart_id);
    try testing.expectEqual(
        @as(usize, 38),
        pcore.core_table[6].dynamic_head.?.id,
    );

    const core70 = try pcore.registerDynamicCore(70, 700);
    try testing.expectEqual(core38, pcore.fromId(38).?);
    try testing.expectEqual(core70, pcore.fromId(70).?);
    try testing.expectEqual(core38, pcore.fromHartId(380).?);
    try testing.expectEqual(core70, pcore.fromHartId(700).?);
    try testing.expectEqual(@as(usize, 3), pcore.fromId(3).?.cpu_core_id);
    try testing.expect(
        pcore.fromHartId(300) != null and pcore.fromHartId(999) == null,
    );
    try testing.expectEqual(@as(usize, 3), pcore.countOnline());
}

test "physical CPU: scaling up to 4096 cores dynamically" {
    const testing = std.testing;
    pcore.resetForTest();
    defer pcore.resetForTest();

    pcore.setDynamicHeapReady(testing.allocator);
    for (0..pcore.TABLE_ROWS) |id| initStaticTestCore(id, id + 1000);

    const target_cores: usize = 512;
    for (pcore.TABLE_ROWS..target_cores) |id| {
        _ = try pcore.registerDynamicCore(id, id + 1000);
    }
    try testing.expectEqual(target_cores, pcore.countOnline());

    for (0..target_cores) |check_id| {
        const ctx = pcore.fromId(check_id);
        try testing.expectEqual(check_id, ctx.?.cpu_core_id);
        try testing.expectEqual(ctx.?, pcore.fromHartId(check_id + 1000).?);
    }
    try testing.expectError(
        error.ExceedsMaxCores,
        pcore.registerDynamicCore(pcore.MAX_SYSTEM_CORES, 9999),
    );
}

test "physical CPU: isHostTp, sendIpiToCpu, duplicates, and parkOtherCores" {
    const testing = std.testing;
    pcore.resetForTest();
    defer pcore.resetForTest();

    pcore.setDynamicHeapReady(testing.allocator);
    pcore.registerStaticCore(0, 100, riscv.getCPUContext());
    initStaticTestCore(1, 10);
    const dyn_ctx = try pcore.registerDynamicCore(40, 400);

    try testing.expect(pcore.isHostTp(@intFromPtr(riscv.getCPUContext())));
    try testing.expect(pcore.isHostTp(@intFromPtr(dyn_ctx)));
    try testing.expect(!pcore.isHostTp(0) and !pcore.isHostTp(0x1234));
    try testing.expect(
        !pcore.isHostTp(@intFromPtr(&pcore.static_contexts[1]) + 1),
    );

    pcore.sendIpiToCpu(0);
    pcore.sendIpiToCpu(40);
    pcore.sendIpiToCpu(999);

    const err_dup = error.AlreadyExists;
    try testing.expectError(err_dup, pcore.registerDynamicCore(40, 401));
    try testing.expectError(err_dup, pcore.registerDynamicCore(41, 400));

    pcore.static_contexts[1].is_parked = true;
    dyn_ctx.is_parked = true;
    pcore.parkOtherCores();
    try testing.expect(pcore.host_stopping.load(.acquire));
}

test "DSX-006: non-H shootdown advances tlb_ack_gen and rejects raw dirty" {
    const testing = std.testing;
    riscv.initMockHardware();
    pcore.resetForTest();
    defer {
        riscv.initMockHardware();
        pcore.resetForTest();
    }

    hal.mock.state.misa = riscv.csr.MISA_MXL_64 | riscv.IsaExtension.gc;
    try testing.expect(!riscv.hasHExtension());

    pcore.registerStaticCore(0, 0, riscv.getCPUContext());
    @memset(std.mem.asBytes(&pcore.static_contexts[1]), 0);
    pcore.registerStaticCore(1, 1, &pcore.static_contexts[1]);

    const Shared = struct {
        gen_before: u64,
        returned: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        sf_before: usize,
        acked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    };
    var shared = Shared{
        .gen_before = pcore.tlb_shootdown_gen.load(.acquire),
        .sf_before = hal.mock.state.sfence_vma_count.load(.acquire),
    };
    const Worker = struct {
        fn run(st: *Shared) void {
            while (pcore.tlb_shootdown_gen.load(.acquire) <= st.gen_before) {
                std.atomic.spinLoopHint();
            }
            // Clearing gstage_dirty prematurely must NOT release the barrier
            // before tlb_ack_gen is updated after the fence retires.
            _ = pcore.static_contexts[1].takeGstageDirty();
            for (0..500) |_| std.atomic.spinLoopHint();
            std.debug.assert(!st.returned.load(.acquire));
            pcore.acknowledgeCoreShootdown(&pcore.static_contexts[1]);
            st.acked.store(true, .release);
        }
    };
    const thr = try std.Thread.spawn(.{}, Worker.run, .{&shared});
    pcore.invalidateRemoteStage2Tlbs();
    shared.returned.store(true, .release);
    thr.join();

    try testing.expect(shared.acked.load(.acquire));
    try testing.expect(
        hal.mock.state.sfence_vma_count.load(.acquire) > shared.sf_before,
    );
    try testing.expectEqual(
        pcore.tlb_shootdown_gen.load(.acquire),
        pcore.getTlbAckGen(&pcore.static_contexts[1]).load(.acquire),
    );
}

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
