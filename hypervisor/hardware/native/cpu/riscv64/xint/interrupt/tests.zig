// Unit tests for RISC-V asynchronous interrupt handling and timers.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../../../../../core/hal.zig");
const physmem = @import("../../../../../../core/physmem.zig");
const guest_mod = @import("../../../../../../core/guest.zig");
const emu_core = @import("../../../../../../core/emulation.zig");
const pcore = @import("../../../../../../core/pcore.zig");
const vcore = @import("../../../../../../core/vcore.zig");
const scheduler = @import("../../../../../../core/scheduler.zig");
const riscv = @import("../../mod.zig");
const interrupt = @import("../interrupt.zig");
const state_mod = @import("../state.zig");

test "DSX-074 & DSX-006: MSIP services RFENCE with IPI and Stage-2 ack" {
    const testing = std.testing;

    riscv.initMockHardware();
    pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    defer {
        pcore.this().storeActiveVcore(null);
        riscv.initMockHardware();
        pcore.resetForTest();
    }

    var phys_test = try physmem.initForTest(testing.allocator, 256);
    defer phys_test.deinit();

    const g = try guest_mod.createGuest(
        testing.allocator,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g.deinit();

    var vc = vcore.VirtualCore.init(0, g, 0x8000_0000, 0x8000_1000, .normal);
    vc.setState(.running);
    @atomicStore(u64, &vc.last_dispatched_time, 100, .release);
    riscv.test_time = 100;
    const pcpu = pcore.this();
    pcore.registerStaticCore(0, 0, pcpu);
    pcpu.storeActiveVcore(&vc);
    pcpu.run_queue_count = 0;

    // Simultaneous pending_ipi + pending_vfence + pending_fence_i must
    // execute both fences even when got_guest_ipi short-circuits scheduling.
    vc.pending_ipi = true;
    vc.pending_vfence.store(true, .release);
    vc.pending_fence_i.store(true, .release);
    vcore.test_hfence_vvma_count = 0;
    vcore.test_fence_i_count = 0;
    hal.mock.state.hfence_gvma_all_count.store(0, .release);
    const next_gen = pcore.tlb_shootdown_gen.fetchAdd(1, .acq_rel) + 1;
    pcpu.markGstageDirty();

    interrupt.handleSoftwareInterrupt(pcpu);

    try testing.expect((vc.getNativeMachine().hvip & riscv.HVIP.VSSIP) != 0);
    try testing.expect(!vc.pending_vfence.load(.acquire));
    try testing.expect(!vc.pending_fence_i.load(.acquire));
    try testing.expectEqual(@as(usize, 1), vcore.test_hfence_vvma_count);
    try testing.expectEqual(@as(usize, 1), vcore.test_fence_i_count);
    try testing.expectEqual(
        @as(usize, 1),
        hal.mock.state.hfence_gvma_all_count.load(.acquire),
    );
    try testing.expectEqual(next_gen, pcore.getTlbAckGen(pcpu).load(.acquire));

    // Non-H-extension MSIP must also advance tlb_ack_gen and execute sfence.
    hal.mock.state.misa = riscv.csr.MISA_MXL_64 | riscv.IsaExtension.gc;
    const sf_before = hal.mock.state.sfence_vma_count.load(.acquire);
    const non_h_gen = pcore.tlb_shootdown_gen.fetchAdd(1, .acq_rel) + 1;
    pcpu.markGstageDirty();
    interrupt.handleSoftwareInterrupt(pcpu);
    try testing.expectEqual(non_h_gen, pcore.getTlbAckGen(pcpu).load(.acquire));
    try testing.expect(
        hal.mock.state.sfence_vma_count.load(.acquire) > sf_before,
    );
}

test "DSX-026: wakeExpiredBlockedVCores uses guest time & atomic STIP" {
    const testing = std.testing;

    riscv.initMockHardware();
    pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    const saved_emu_t = @import("emulation").vcpu.test_host_time;
    defer {
        @import("emulation").vcpu.test_host_time = saved_emu_t;
        pcore.this().storeActiveVcore(null);
        riscv.initMockHardware();
        pcore.resetForTest();
    }

    var phys_test = try physmem.initForTest(testing.allocator, 256);
    defer phys_test.deinit();

    const g = try guest_mod.createGuest(
        testing.allocator,
        false,
        false,
        null,
        0x8000_0000,
        0x8000_0000,
        0x10_000,
        .riscv32,
    );
    defer g.deinit();

    @import("emulation").vcpu.test_host_time = 10_000;
    const vc = try g.addVcore(0, 0x8000_0000, 0x8000_1000, .normal, null);
    try emu_core.init(vc);
    defer emu_core.deinit(vc);

    const v = vc.exec_path.emulated.vcpu.?;
    try testing.expectEqual(@as(u64, 10_000), v.loadTimeOffset());

    // Guest arms timer at guest tick 500 (= host tick 10_500).
    vc.timer_target = 500;
    vc.timer_scheduled = true;
    const pcpu = pcore.this();
    pcore.registerStaticCore(0, 0, pcpu);
    vc.setState(.blocked);
    vc.blocked_node.contents = vc;
    pcpu.blocked_queue.pushStart(&vc.blocked_node);
    vc.setBlockedCpu(pcpu.cpu_core_id);
    @atomicStore(bool, &vc.wfi_blocked, true, .seq_cst);

    // Host tick 10_200 > 500 (raw), but guest tick is 200 < 500: must NOT wake.
    riscv.test_time = 10_200;
    var next_t: u64 = riscv.TIMER_INFINITY;
    try testing.expect(!interrupt.wakeExpiredBlockedVCores(pcpu, &next_t));
    try testing.expectEqual(@as(u64, 10_500), next_t);
    try testing.expect(vc.timer_scheduled);
    try testing.expectEqual(
        @as(u32, 0),
        @atomicLoad(u32, &v.mip, .seq_cst) &
            @as(u32, @truncate(riscv.MIP.STIP)),
    );

    var idle_next: u64 = riscv.TIMER_INFINITY;
    try testing.expect(!state_mod.checkIdleVCoreWake(vc, 10_200, &idle_next));
    try testing.expectEqual(@as(u64, 10_500), idle_next);

    // At host tick 10_500 (guest tick 500): expires, wakes, sets STIP.
    riscv.test_time = 10_500;
    next_t = riscv.TIMER_INFINITY;
    try testing.expect(interrupt.wakeExpiredBlockedVCores(pcpu, &next_t));
    try testing.expect(!vc.timer_scheduled);
    try testing.expectEqual(vcore.VirtualCoreState.ready, vc.getState());
    try testing.expect(
        (@atomicLoad(u32, &v.mip, .seq_cst) &
            @as(u32, @truncate(riscv.MIP.STIP))) != 0,
    );
}

test "external: clearClaimedExternalIrq re-enables MIE" {
    const ext = interrupt.external;
    riscv.initMockHardware();
    riscv.writeMip(0);
    riscv.writeMie(0);
    const cleared = ext.clearClaimedExternalIrq(pcore.this());
    try std.testing.expect(cleared);
    try std.testing.expectEqual(riscv.MIE.ALL_PHYSICAL, riscv.readMie());
}

test "external: promoted standby preserves VSEIP and masks orphaned SEIE" {
    const testing = std.testing;
    const ext = interrupt.external;
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(testing.allocator, 2048);
    defer phys_test.deinit();

    const standby = try guest_mod.createGuest(
        testing.allocator,
        true,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer standby.deinit();
    const vc0 = try standby.addVcore(
        0,
        0x8020_0000,
        0x8100_0000,
        .normal,
        null,
    );

    guest_mod.storeGlobalRootVm(standby);
    defer guest_mod.storeGlobalRootVm(null);

    vc0.getNativeMachine().hvip = riscv.HVIP.VSEIP;
    riscv.writeMip(riscv.MIP.SEIP);
    riscv.writeMie(riscv.MIE.ALL_PHYSICAL);

    try testing.expect(ext.clearClaimedExternalIrq(pcore.this()));
    try testing.expectEqual(
        @as(usize, riscv.HVIP.VSEIP),
        vc0.getNativeMachine().hvip & riscv.HVIP.VSEIP,
    );
    const expected_mie = riscv.MIE.ALL_PHYSICAL & ~@as(usize, riscv.MIE.SEIE);
    try testing.expectEqual(expected_mie, riscv.readMie());

    vc0.getNativeMachine().hvip = 0;
    try testing.expect(!ext.deliverRootExternalIrq(pcore.this()));
    try testing.expectEqual(@as(usize, 0), vc0.getNativeMachine().hvip);
    try testing.expectEqual(expected_mie, riscv.readMie());
}

test "DSX-083: cross-hart external IRQ uses atomic pending_vseip" {
    const testing = std.testing;
    const ext = interrupt.external;
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(testing.allocator, 2048);
    defer phys_test.deinit();

    const root = try guest_mod.createGuest(
        testing.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const vc0 = try root.addVcore(0, 0x8020_0000, 0x8100_0000, .normal, null);
    guest_mod.storeGlobalRootVm(root);
    defer guest_mod.storeGlobalRootVm(null);

    vc0.setRunningCpu(1);
    vc0.getNativeMachine().hvip = riscv.HVIP.VSSIP;
    pcore.this().storeActiveVcore(null);
    pcore.this().hardware_hart_id = 0;
    pcore.dispatch.resetTestIpiCounters();

    _ = ext.deliverRootExternalIrq(pcore.this());
    try testing.expect(vc0.pending_vseip.load(.acquire));
    try testing.expectEqual(
        @as(u64, riscv.HVIP.VSSIP),
        vc0.getNativeMachine().hvip,
    );
    try testing.expect(pcore.dispatch.test_ipi_sent_count > 0);

    state_mod.syncGuestStateToHardware(vc0);
    try testing.expectEqual(
        @as(u64, riscv.HVIP.VSSIP | riscv.HVIP.VSEIP),
        vc0.getNativeMachine().hvip,
    );

    riscv.writeMip(0);
    try testing.expect(ext.clearClaimedExternalIrq(pcore.this()));
    try testing.expect(!vc0.pending_vseip.load(.acquire));
    state_mod.syncGuestStateToHardware(vc0);
    try testing.expectEqual(
        @as(u64, riscv.HVIP.VSSIP),
        vc0.getNativeMachine().hvip,
    );
}
