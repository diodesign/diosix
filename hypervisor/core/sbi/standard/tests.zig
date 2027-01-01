// Unit tests for standard RISC-V SBI handlers (IPI, RFENCE, DBCN, HSM).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../hal.zig");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../../vcore.zig");
const guest = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const scheduler = @import("../../scheduler.zig");
const pcore = @import("../../pcore.zig");
const dispatch = @import("../../pcore/dispatch.zig");
const sbi_core = @import("../../sbi.zig");
const standard = @import("../standard.zig");
const hsm = @import("hsm.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

test "DSX-074: legacy & native RFENCE scoped to caller harts + VS-stage" {
    const t = std.testing;
    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 128);
    defer phys.deinit();

    const root = try guest.createGuest(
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
    const rvc = try root.addVcore(0, 0x8000_0000, 0, .normal, null);
    rvc.setState(.running);
    rvc.setRunningCpu(3);

    // 1. Single-vCPU leaf calling LEGACY_REMOTE_SFENCE_VMA must send ZERO IPIs
    // to any physical hart and must NOT flush G-stage (hfence.gvma).
    const leaf = try root.createChild(false, .riscv64, 1);
    defer leaf.deinit();
    const lvc0 = leaf.findVcore(0).?;
    lvc0.setState(.running);
    lvc0.setRunningCpu(0);

    dispatch.resetTestIpiCounters();
    const g_all = &hal.mock.state.hfence_gvma_all_count;
    g_all.store(0, .release);
    vcore.test_hfence_vvma_count = 0;
    vcore.test_fence_i_count = 0;

    var ctx: riscv.ThreadContext = @splat(0);
    ctx[sbi_core.A7_REG] = interface.EXT.LEGACY_REMOTE_SFENCE_VMA;
    ctx[sbi_core.A0_REG] = 0; // null mask = all harts of caller guest
    sbi_core.handle(lvc0, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 0), dispatch.test_ipi_sent_count);
    try t.expectEqual(@as(u64, 0), dispatch.test_ipi_target_mask);
    try t.expectEqual(@as(usize, 0), g_all.load(.acquire));
    try t.expectEqual(@as(usize, 1), vcore.test_hfence_vvma_count);
    try t.expect(!rvc.pending_vfence.load(.acquire));

    // 2. Multi-vCPU guest: RFENCE targets ONLY sibling vCPU 1 on CPU 2 (never
    // Root VM on CPU 3) and sets remote pending_vfence / pending_fence_i flags.
    const lvc1 = try leaf.addVcore(1, 0x8000_0000, 0, .normal, null);
    lvc1.setState(.running);
    lvc1.setRunningCpu(2);

    dispatch.resetTestIpiCounters();
    ctx[sbi_core.A7_REG] = interface.EXT.RFENCE;
    ctx[sbi_core.A6_REG] = interface.RFENCE.REMOTE_SFENCE_VMA;
    ctx[sbi_core.A0_REG] = 0b10; // vCPU 1 only
    ctx[sbi_core.A1_REG] = 0;
    sbi_core.handle(lvc0, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 1), dispatch.test_ipi_sent_count);
    try t.expectEqual(@as(u64, 1 << 2), dispatch.test_ipi_target_mask);
    try t.expect(lvc1.pending_vfence.load(.acquire));
    try t.expect(!lvc1.pending_fence_i.load(.acquire));
    try t.expect(!rvc.pending_vfence.load(.acquire));

    // Servicing on remote hart clears flag and performs VS-stage hfence.vvma.
    const vvma_before = vcore.test_hfence_vvma_count;
    lvc1.servicePendingGuestFences();
    try t.expectEqual(vvma_before + 1, vcore.test_hfence_vvma_count);
    try t.expect(!lvc1.pending_vfence.load(.acquire));

    // REMOTE_FENCE_I sets pending_fence_i and triggers fence.i on service.
    dispatch.resetTestIpiCounters();
    ctx[sbi_core.A6_REG] = interface.RFENCE.REMOTE_FENCE_I;
    ctx[sbi_core.A0_REG] = 0b10;
    ctx[sbi_core.A1_REG] = 0;
    sbi_core.handle(lvc0, &ctx);
    try t.expect(lvc1.pending_fence_i.load(.acquire));
    const fi_before = vcore.test_fence_i_count;
    lvc1.servicePendingGuestFences();
    try t.expectEqual(fi_before + 1, vcore.test_fence_i_count);
    try t.expect(!lvc1.pending_fence_i.load(.acquire));

    // GAP-112: IPI and RFENCE reject unknown a6 FIDs with NOT_SUPPORTED.
    const not_sup: usize = @bitCast(sbi_core.SBI_ERR_NOT_SUPPORTED);
    dispatch.resetTestIpiCounters();
    ctx[sbi_core.A7_REG] = interface.EXT.IPI;
    ctx[sbi_core.A6_REG] = 1;
    ctx[sbi_core.A0_REG] = 0b10;
    ctx[sbi_core.A1_REG] = 0;
    sbi_core.handle(lvc0, &ctx);
    try t.expectEqual(not_sup, ctx[sbi_core.A0_REG]);
    try t.expectEqual(@as(usize, 0), dispatch.test_ipi_sent_count);

    ctx[sbi_core.A7_REG] = interface.EXT.RFENCE;
    for ([_]usize{
        interface.RFENCE.REMOTE_HFENCE_GVMA_VMID,
        interface.RFENCE.REMOTE_HFENCE_VVMA,
        99,
    }) |bad_fid| {
        ctx[sbi_core.A6_REG] = bad_fid;
        sbi_core.handle(lvc0, &ctx);
        try t.expectEqual(not_sup, ctx[sbi_core.A0_REG]);
        try t.expectEqual(@as(usize, 0), dispatch.test_ipi_sent_count);
    }

    // Native RV64 IPI with base = 0xffff_ffff must NOT broadcast!
    dispatch.resetTestIpiCounters();
    @atomicStore(bool, &lvc1.pending_ipi, false, .release);
    standard.handleIPI(
        lvc0,
        &ctx,
        interface.IPI.SEND_IPI,
        0,
        sbi_core.RV32_WORD_MASK,
    );
    try t.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try t.expect(!@atomicLoad(bool, &lvc1.pending_ipi, .acquire));
    try t.expectEqual(@as(usize, 0), dispatch.test_ipi_sent_count);

    // Native RV64 DBCN with non-zero base_addr_hi (a2) fails closed.
    const inv_addr: usize = @bitCast(sbi_core.SBI_ERR_INVALID_ADDRESS);
    standard.handleDebugConsole(
        lvc0,
        &ctx,
        interface.DBCN.CONSOLE_WRITE,
        4,
        0x8000_0000,
        1,
    );
    try t.expectEqual(inv_addr, ctx[sbi_core.A0_REG]);
}

test "SBI Standard HSM status query & DSX-029 concurrent HART_START" {
    const testing = std.testing;
    const alloc = testing.allocator;
    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    const g = try guest.createGuest(alloc, true, true, null, 0, 0, 0, .riscv64);
    defer g.deinit();
    const vc = try g.addVcore(0, 0x8000_0000, 0, .normal, null);
    var ctx: riscv.ThreadContext = @splat(0);

    hsm.handleHSM(vc, &ctx, interface.HSM.HART_GET_STATUS, 0, 0, 0);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(
        interface.HSM.STATUS_STOPPED,
        ctx[@backingInt(arch.Register.a1)],
    );

    vc.setState(.ready);
    hsm.handleHSM(vc, &ctx, interface.HSM.HART_GET_STATUS, 0, 0, 0);
    try testing.expectEqual(
        interface.HSM.STATUS_STARTED,
        ctx[@backingInt(arch.Register.a1)],
    );

    // DSX-029: Concurrent HSM.HART_START on same stopped vCore allows exactly
    // one caller to succeed; the second gets ERR_ALREADY_AVAILABLE.
    scheduler.init();
    scheduler.initCpu();
    const vc1 = try g.addVcore(1, 0, 0, .normal, null);
    vc1.setState(.stopped);
    const Race = struct {
        start: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        ok_count: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
        busy_count: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
        vc0: *vcore.VirtualCore,
    };
    var race = Race{ .vc0 = vc };
    const Worker = struct {
        fn run(r: *Race) void {
            while (!r.start.load(.acquire)) std.atomic.spinLoopHint();
            var lctx: riscv.ThreadContext = @splat(0);
            hsm.handleHSM(
                r.vc0,
                &lctx,
                interface.HSM.HART_START,
                1,
                0x8020_0000,
                0,
            );
            const rc: isize = @bitCast(lctx[@backingInt(arch.Register.a0)]);
            if (rc == interface.SUCCESS) {
                _ = r.ok_count.fetchAdd(1, .acq_rel);
            } else if (rc == interface.ERR_ALREADY_AVAILABLE) {
                _ = r.busy_count.fetchAdd(1, .acq_rel);
            }
        }
    };
    const t1 = try std.Thread.spawn(.{}, Worker.run, .{&race});
    const t2 = try std.Thread.spawn(.{}, Worker.run, .{&race});
    race.start.store(true, .release);
    t1.join();
    t2.join();
    try testing.expectEqual(@as(u32, 1), race.ok_count.load(.acquire));
    try testing.expectEqual(@as(u32, 1), race.busy_count.load(.acquire));
    scheduler.dequeue(vc1);

    // GAP-014: HART_SUSPEND(0) uses WFI sleep path, reports STATUS_SUSPENDED,
    // and wakes cleanly via tryWake(); unknown/non-retentive types rejected.
    const not_sup: usize = @bitCast(interface.ERR_NOT_SUPPORTED);
    const inv_param: usize = @bitCast(interface.ERR_INVALID_PARAM);
    hsm.handleHSM(vc, &ctx, interface.HSM.HART_SUSPEND, 0x8000_0000, 0, 0);
    try testing.expectEqual(not_sup, ctx[@backingInt(arch.Register.a0)]);
    hsm.handleHSM(vc, &ctx, interface.HSM.HART_SUSPEND, 1, 0, 0);
    try testing.expectEqual(inv_param, ctx[@backingInt(arch.Register.a0)]);

    pcore.registerStaticCore(0, 0, pcore.this());
    vc.setState(.running);
    pcore.this().storeActiveVcore(vc);
    defer pcore.this().storeActiveVcore(null);
    vc.setRunningCpu(pcore.this().cpu_core_id);
    hsm.handleHSM(vc, &ctx, interface.HSM.HART_SUSPEND, 0, 0, 0);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(vcore.VirtualCoreState.blocked, vc.getState());
    try testing.expect(@atomicLoad(bool, &vc.wfi_blocked, .acquire));
    try testing.expectEqual(@as(usize, 1), pcore.this().blocked_queue.count());

    hsm.handleHSM(vc, &ctx, interface.HSM.HART_GET_STATUS, 0, 0, 0);
    try testing.expectEqual(
        interface.HSM.STATUS_SUSPENDED,
        ctx[@backingInt(arch.Register.a1)],
    );
    try testing.expect(vc.tryWake());
    try testing.expectEqual(vcore.VirtualCoreState.ready, vc.getState());
    try testing.expectEqual(@as(usize, 0), pcore.this().blocked_queue.count());

    // GAP-014: Stopped vCore returns early from HART_SUSPEND without blocking.
    vc.setState(.stopped);
    hsm.handleHSM(vc, &ctx, interface.HSM.HART_SUSPEND, 0, 0, 0);
    try testing.expectEqual(vcore.VirtualCoreState.stopped, vc.getState());
    try testing.expect(!@atomicLoad(bool, &vc.wfi_blocked, .acquire));
    try testing.expectEqual(@as(usize, 0), pcore.this().blocked_queue.count());
}
