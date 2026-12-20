// Unit tests for RV32 emulation slot lifecycle, preemption, per-VM clocks,
// JIT/vCPU pool scrubbing, and per-VM reservation isolation (DSX-026, DSX-081).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const emu = @import("../emulation.zig");
const guest = @import("../guest.zig");
const vcore = @import("../vcore.zig");
const pcore = @import("../pcore.zig");
const physmem = @import("../physmem.zig");
const scheduler = @import("../scheduler.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const emulation_native = @import("emulation");

test "Emulated VCore dynamic slot allocation, isolation, and reclaim" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var phys_test = try physmem.initForTest(allocator, 4096);
    defer phys_test.deinit();

    const g1 = try guest.createGuest(
        allocator,
        false,
        false,
        null,
        0x80000000,
        0x80000000,
        0x100000,
        .riscv32,
    );
    defer g1.deinit();

    var vcs: [4]*vcore.VirtualCore = undefined;
    for (&vcs, 0..) |*slot, idx| {
        slot.* = try g1.addVcore(idx, 0x80000000, 0x80001000, .normal, null);
        try emu.init(slot.*);
    }
    const s0 = vcs[0].exec_path.emulated.slot_idx.?;
    const s1 = vcs[1].exec_path.emulated.slot_idx.?;
    const s2 = vcs[2].exec_path.emulated.slot_idx.?;
    const s3 = vcs[3].exec_path.emulated.slot_idx.?;
    try testing.expect(s0 != s1 and s0 != s2 and s0 != s3);
    try testing.expect(s1 != s2 and s1 != s3 and s2 != s3);
    try testing.expectEqual(&g1.uart, emu.testSlotBus(s0).uart);
    try testing.expectEqual(&g1.timer, emu.testSlotBus(s0).timer);
    try testing.expectEqual(&g1.pic, emu.testSlotBus(s0).pic);
    try testing.expectEqual(&g1.vsock, emu.testSlotBus(s0).vsock.?);

    const vc4 = try g1.addVcore(4, 0x80000000, 0x80001000, .normal, null);
    try testing.expectError(error.OutOfEmulatedVcoreSlots, emu.init(vc4));

    emu.deinit(vcs[1]);
    try testing.expect(vcs[1].exec_path.emulated.slot_idx == null);
    try emu.init(vc4);
    try testing.expectEqual(s1, vc4.exec_path.emulated.slot_idx.?);

    for ([_]*vcore.VirtualCore{ vcs[0], vcs[2], vcs[3], vc4 }) |vc| {
        emu.deinit(vc);
    }

    const g_arm = try guest.createGuest(
        allocator,
        false,
        false,
        null,
        0x40000000,
        0x40000000,
        0x100000,
        .aarch64,
    );
    defer g_arm.deinit();
    const vc_arm = try g_arm.addVcore(0, 0x40080000, 0x44000000, .normal, null);
    try testing.expectError(
        error.UnsupportedGuestArchitecture,
        emu.init(vc_arm),
    );
}

test "DSX-026: wall-clock preemption, host_stopping, and pCPU quota yield" {
    const testing = std.testing;
    const allocator = testing.allocator;

    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();

    var phys_test = try physmem.initForTest(allocator, 256);
    defer phys_test.deinit();

    const root = try guest.createGuest(
        allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const child = try root.createChild(false, .riscv32, 1);
    defer child.deinit();
    try root.setQuota(.{
        .target_cid = child.local_cid,
        .max_ram_pages = 64,
        .pcpu_quota_pct = 25,
    });
    const vc = child.findVcore(0).?;
    vc.setState(.running);
    @atomicStore(u64, &vc.last_dispatched_time, 1000, .release);

    // Within timeslice and quota: must not yield.
    try testing.expect(!emu.shouldYieldEmulatedSlice(vc, false, 1500));

    // At 1 timeslice boundary: must yield even without M-mode timer IRQ.
    const expired_now = 1000 + riscv.TIMESLICE_TICKS;
    try testing.expect(emu.shouldYieldEmulatedSlice(vc, false, expired_now));

    // Tight-loop run() call with expired timeslice yields immediately.
    const saved_time = riscv.test_time;
    defer riscv.test_time = saved_time;
    riscv.test_time = expired_now;
    try testing.expect(emu.run(vc));
    emu.deinit(vc);

    // host_stopping forces immediate yield.
    pcore.host_stopping.store(true, .release);
    try testing.expect(emu.shouldYieldEmulatedSlice(vc, false, 1500));
    pcore.host_stopping.store(false, .release);

    // Exhausted pCPU quota forces yield before timeslice expiry.
    pcore.online_core_count.store(1, .release);
    @atomicStore(u64, &child.quotas.window_id, 0, .release);
    @atomicStore(
        u64,
        &child.quotas.window_ticks_used,
        scheduler.PCPU_WINDOW_TICKS,
        .release,
    );
    try testing.expect(emu.shouldYieldEmulatedSlice(vc, false, 1500));
}

test "DSX-026 & DSX-081: per-VM clocks, pool scrubbing, and reservations" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const saved_emu_t = emulation_native.vcpu.test_host_time;
    defer emulation_native.vcpu.test_host_time = saved_emu_t;

    var phys_test = try physmem.initForTest(allocator, 512);
    defer phys_test.deinit();

    const g1 = try guest.createGuest(
        allocator,
        false,
        false,
        null,
        0x80000000,
        0x80000000,
        0x100000,
        .riscv32,
    );
    defer g1.deinit();
    const g2 = try guest.createGuest(
        allocator,
        false,
        false,
        null,
        0x80000000,
        0x80000000,
        0x100000,
        .riscv32,
    );
    defer g2.deinit();

    // Boot VM 1 at host tick 1000.
    emulation_native.vcpu.test_host_time = 1000;
    const vc1 = try g1.addVcore(0, 0x80000000, 0x80001000, .normal, null);
    try emu.init(vc1);
    const vcpu1 = vc1.exec_path.emulated.vcpu.?;
    const s1 = vc1.exec_path.emulated.slot_idx.?;

    // Advance host clock to 5000: VM 1 sees guest time 4000.
    emulation_native.vcpu.test_host_time = 5000;
    try testing.expectEqual(@as(u64, 4000), vcpu1.readGuestTime());
    try testing.expectEqual(@as(u64, 4000), g1.timer.readGuestTime());

    // Boot VM 2 at host tick 5000: must NOT regress VM 1's clock.
    const vc2 = try g2.addVcore(0, 0x80000000, 0x80001000, .normal, null);
    try emu.init(vc2);
    const vcpu2 = vc2.exec_path.emulated.vcpu.?;
    try testing.expectEqual(@as(u64, 4000), vcpu1.readGuestTime());
    try testing.expectEqual(@as(u64, 0), vcpu2.readGuestTime());

    // DSX-081: VM 1 and VM 2 have strictly separate LR/SC reservation tables.
    try testing.expect(vcpu1.res_table_ptr != 0);
    try testing.expect(vcpu2.res_table_ptr != 0);
    try testing.expect(vcpu1.res_table_ptr != vcpu2.res_table_ptr);
    try testing.expectEqual(@intFromPtr(&g1.reservations), vcpu1.res_table_ptr);
    try testing.expectEqual(@intFromPtr(&g2.reservations), vcpu2.res_table_ptr);

    // DSX-026: deinit scrubs active JIT bytes and vCPU pool registers.
    vcpu1.setReg(5, 0xdead_beef);
    const eng1 = vc1.exec_path.emulated.engine.?;
    const jit1 = emu.testSlotJitBuf(s1);
    @memset(jit1[0..128], 0xaa);
    eng1.cache.code_offset = 128;
    eng1.cache.max_written_offset = 128;
    emu.deinit(vc1);
    try testing.expect(
        std.mem.allEqual(u8, std.mem.asBytes(emu.testSlotVcpu(s1)), 0),
    );
    try testing.expect(std.mem.allEqual(u8, jit1[0..128], 0));

    emu.deinit(vc2);
}

test "DSX-034: self SBI RFENCE flushes JIT cache & VirtualCore.reset deinits" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const sbi = @import("../sbi.zig");
    const iface_sbi = @import("interface").sbi;

    riscv.initMockHardware();
    pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    const saved_emu_t = emulation_native.vcpu.test_host_time;
    defer {
        emulation_native.vcpu.test_host_time = saved_emu_t;
        pcore.resetForTest();
    }

    var phys_test = try physmem.initForTest(allocator, 256);
    defer phys_test.deinit();

    var guest_ram: [4096]u8 align(4096) = @splat(0);
    // 0x8000_0000: addi a0, a0, 1 (0x0015_0513).
    std.mem.writeInt(u32, guest_ram[0..4], 0x0015_0513, .little);

    const g = try guest.createGuest(
        allocator,
        false,
        false,
        null,
        0x8000_0000,
        @intFromPtr(&guest_ram),
        guest_ram.len,
        .riscv32,
    );
    defer g.deinit();

    emulation_native.vcpu.test_host_time = 1000;
    const vc = try g.addVcore(0, 0x8000_0000, 0x8000_0400, .normal, null);
    try emu.init(vc);
    defer emu.deinit(vc);

    const eng = vc.exec_path.emulated.engine.?;
    const vcpu = vc.exec_path.emulated.vcpu.?;
    const slot_idx = vc.exec_path.emulated.slot_idx.?;

    // 1. Self-targeted SBI REMOTE_SFENCE_VMA must flush eng.cache.
    const tb = try eng.translateBlock(0x8000_0000);
    const sk = tb.state_key;
    try testing.expect(
        eng.cache.lookup(0x8000_0000, vcpu.satp, vcpu.privilege_mode, sk) !=
            null,
    );
    var ctx: riscv.ThreadContext = @splat(0);
    ctx[sbi.A7_REG] = iface_sbi.EXT.RFENCE;
    ctx[sbi.A6_REG] = iface_sbi.RFENCE.REMOTE_SFENCE_VMA;
    ctx[sbi.A0_REG] = 0b1;
    ctx[sbi.A1_REG] = 0;
    sbi.handle(vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[sbi.A0_REG]);
    try testing.expect(
        eng.cache.lookup(0x8000_0000, vcpu.satp, vcpu.privilege_mode, sk) ==
            null,
    );
    try testing.expectEqual(@as(usize, 0), eng.cache.block_count);

    // Broadcast SBI REMOTE_FENCE_I (RV32 base = 0xffff_ffff) also flushes.
    _ = try eng.translateBlock(0x8000_0000);
    try testing.expectEqual(@as(usize, 1), eng.cache.block_count);
    ctx[sbi.A6_REG] = iface_sbi.RFENCE.REMOTE_FENCE_I;
    ctx[sbi.A0_REG] = 0;
    ctx[sbi.A1_REG] = 0xffff_ffff;
    sbi.handle(vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[sbi.A0_REG]);
    try testing.expectEqual(@as(usize, 0), eng.cache.block_count);

    // 2. VirtualCore.reset must deinit & scrub slot so restart starts clean.
    _ = try eng.translateBlock(0x8000_0000);
    vcpu.setReg(5, 0x1234_5678);
    vcpu.pc = 0x8000_0100;
    try testing.expectEqual(@as(u64, 1000), vcpu.time_offset);

    emulation_native.vcpu.test_host_time = 9000;
    vc.reset(0x8000_0200, 0x8000_0400);
    try testing.expect(vc.exec_path.emulated.vcpu == null);
    try testing.expect(vc.exec_path.emulated.engine == null);
    try testing.expect(vc.exec_path.emulated.slot_idx == null);
    try testing.expect(
        std.mem.allEqual(u8, std.mem.asBytes(emu.testSlotVcpu(slot_idx)), 0),
    );

    // Re-init on restart must install fresh PC, zero GPRs, fresh time_offset,
    // and empty JIT cache.
    try emu.init(vc);
    const vcpu2 = vc.exec_path.emulated.vcpu.?;
    const eng2 = vc.exec_path.emulated.engine.?;
    try testing.expectEqual(@as(u32, 0x8000_0200), vcpu2.pc);
    try testing.expectEqual(@as(u64, 0), vcpu2.getReg(5));
    try testing.expectEqual(@as(u64, 9000), vcpu2.time_offset);
    try testing.expectEqual(@as(usize, 0), eng2.cache.block_count);
}
