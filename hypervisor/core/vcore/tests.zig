// Unit tests for VirtualCore initialization, reset, wake, and cleanup.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const guest = @import("../guest.zig");
const physmem = @import("../physmem.zig");
const vcore = @import("../vcore.zig");

test "virtual core initialization and emulated state cleanup" {
    const t = std.testing;
    const alloc = t.allocator;
    const id: vcore.VirtualCoreID = 42;
    var phys_test = try physmem.initForTest(alloc, 2048);
    defer phys_test.deinit();
    const parent =
        try guest.createGuest(alloc, false, false, null, 0, 0, 0, .riscv64);
    defer parent.deinit();
    var vc =
        try vcore.VirtualCore.initChecked(id, parent, 0x8000, 0x9000, .normal);
    try t.expectEqual(id, vc.id);
    try t.expectEqual(parent.id, vc.guest_id);
    try t.expectEqual(@as(usize, 0x8000), vc.machine.mepc);
    const a1_i = @backingInt(riscv.Register.a1);
    const a0_i = @backingInt(riscv.Register.a0);
    try t.expectEqual(@as(usize, 0x9000), vc.context[a1_i]);
    try t.expectEqual(id, vc.context[a0_i]);
    try t.expectEqual(@as(u32, 1024), vc.weight);
    try t.expectEqual(@as(u64, 0), vc.vruntime);

    // configureNativeState scrubs stale GPRs before setting a0/a1.
    vc.context[5] = 0xdead_beef;
    vc.configureNativeState(0x9000, 0xa000);
    try t.expectEqual(@as(u64, 0), vc.context[5]);
    try t.expectEqual(@as(u64, id), vc.context[a0_i]);
    try t.expectEqual(@as(u64, 0xa000), vc.context[a1_i]);

    // tryWake never resurrects a .stopped vCore.
    vc.setState(.stopped);
    @atomicStore(bool, &vc.wfi_blocked, true, .seq_cst);
    try t.expect(!vc.tryWake());
    try t.expectEqual(vcore.VirtualCoreState.stopped, vc.getState());

    // reset scrubs native siselect and stale runqueue timestamps.
    vc.getNativeSiselect().* = 0x77;
    vc.runqueue_entered_at = 1234;
    vc.wait_ticks = 999;
    vc.reset(0x8100, 0x9100);
    try t.expectEqual(@as(usize, 0), vc.getNativeSiselect().*);
    try t.expectEqual(@as(u64, 0), vc.runqueue_entered_at);
    try t.expectEqual(@as(u64, 0), vc.wait_ticks);

    const base: usize = 0x80000000;
    const emu_guest = try guest.createGuest(
        alloc,
        false,
        false,
        null,
        base,
        base,
        0x1000,
        .riscv32,
    );
    defer emu_guest.deinit();
    const free_before = physmem.getFreeRamBytes();
    var emu_vc = try vcore.VirtualCore.initChecked(
        0,
        emu_guest,
        0x8000,
        0x9000,
        .normal,
    );
    try t.expectEqual(free_before, physmem.getFreeRamBytes());
    // DSX-073: VirtualCore.deinit() zeroes all register & FP/vec state.
    emu_vc.context[5] = 0xfeed_face_dead_beef;
    emu_vc.fp_state.fregs[0] = 0x1122_3344_5566_7788;
    @memset(&emu_vc.vec_state.vregs, 0xaa);
    emu_vc.guest_state.vsscratch = 0x9988_7766;
    emu_vc.deinit();
    try t.expectEqual(free_before, physmem.getFreeRamBytes());
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&emu_vc.context), 0));
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&emu_vc.fp_state), 0));
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&emu_vc.vec_state), 0));
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&emu_vc.guest_state), 0));
}
