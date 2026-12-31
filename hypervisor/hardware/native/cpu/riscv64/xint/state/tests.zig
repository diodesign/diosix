// Unit tests for RISC-V vCore hardware state sync, FP/V isolation, and TLB.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../../../../../core/hal.zig");
const physmem = @import("../../../../../../core/physmem.zig");
const guest_mod = @import("../../../../../../core/guest.zig");
const pcore = @import("../../../../../../core/pcore.zig");
const vcore = @import("../../../../../../core/vcore.zig");
const riscv = @import("../../mod.zig");
const state = @import("../state.zig");

test "state: save and restore hstatus, FP, and Vector registers per vCore" {
    const testing = std.testing;
    riscv.initMockHardware();
    var phys_test = try physmem.initForTest(testing.allocator, 2048);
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

    var vc0 = vcore.VirtualCore.init(0, g, 0x80000000, 0x80001000, .normal);
    var vc1 = vcore.VirtualCore.init(1, g, 0x80000000, 0x80001000, .normal);
    var ctx = std.mem.zeroes(riscv.ThreadContext);
    riscv.writeMstatus(riscv.MSTATUS.MPP_SUPERVISOR);
    riscv.writeHstatus(riscv.HSTATUS.SPV);

    const hw_fp = &riscv.mock.mock_hw_fp_state;
    const hw_vec = &riscv.mock.mock_hw_vec_state;
    hw_fp.fregs[0] = 0x3ff0000000000000;
    hw_fp.fregs[31] = 0x400921fb54442d18;
    hw_fp.fcsr = 0x1f;
    hw_vec.vregs[0] = 0xa5;
    hw_vec.vregs[1023] = 0x5a;
    hw_vec.vl = 64;
    hw_vec.vtype = 0xd3; // e32, m8, ta, ma (vill=0)
    hw_vec.vcsr = 0x3;
    hw_vec.vstart = 4;

    state.saveGuestStateFromHardware(&vc0, &ctx, 0x80002000);
    const exp_hstatus: u64 = riscv.HSTATUS.SPV | riscv.HSTATUS.SPVP;
    try testing.expectEqual(exp_hstatus, vc0.getNativeMachine().hstatus);

    state.syncGuestStateToHardware(&vc1);
    try testing.expectEqual(@as(u64, 0), hw_fp.fregs[0]);
    try testing.expectEqual(riscv.VTYPE_VILL_BIT, hw_vec.vtype);

    hw_fp.fregs[0] = 0xdeadbeefcafebabe;
    hw_vec.vl = 16;
    hw_vec.vtype = 0xc8;
    state.saveGuestStateFromHardware(&vc1, &ctx, 0x80003000);

    state.syncGuestStateToHardware(&vc0);
    try testing.expectEqual(@as(u64, 0x3ff0000000000000), hw_fp.fregs[0]);
    try testing.expectEqual(@as(u64, 0x400921fb54442d18), hw_fp.fregs[31]);
    try testing.expectEqual(@as(u64, 0x1f), hw_fp.fcsr);
    try testing.expectEqual(@as(u8, 0xa5), hw_vec.vregs[0]);
    try testing.expectEqual(@as(u8, 0x5a), hw_vec.vregs[1023]);
    try testing.expectEqual(@as(u64, 64), hw_vec.vl);
    try testing.expectEqual(@as(u64, 0xd3), hw_vec.vtype);
    try testing.expectEqual(@as(u64, 0x3), hw_vec.vcsr);
    try testing.expectEqual(@as(u64, 4), hw_vec.vstart);

    // Fresh emulated vCore receives wiped hardware FP/Vector state; preempted
    // emulated FP/Vector state is preserved across native switches.
    const emu_g = try guest_mod.createGuest(
        testing.allocator,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv32,
    );
    defer emu_g.deinit();
    var vc_emu = vcore.VirtualCore.init(0, emu_g, 0x80000000, 0, .normal);
    state.restoreFpAndVectorState(&vc_emu);
    try testing.expectEqual(@as(u64, 0), hw_fp.fregs[0]);
    try testing.expectEqual(riscv.VTYPE_VILL_BIT, hw_vec.vtype);

    hw_fp.fregs[0] = 0x1122334455667788;
    state.saveGuestStateFromHardware(&vc_emu, &ctx, 0x80004000);
    state.syncGuestStateToHardware(&vc0);
    try testing.expectEqual(@as(u64, 0x3ff0000000000000), hw_fp.fregs[0]);
    state.restoreFpAndVectorState(&vc_emu);
    try testing.expectEqual(@as(u64, 0x1122334455667788), hw_fp.fregs[0]);

    // Hardware VMID isolation avoids unscoped hfence.gvma on clean switches.
    const g2 = try guest_mod.createGuest(
        testing.allocator,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g2.deinit();
    var vc_g2 = vcore.VirtualCore.init(0, g2, 0x80000000, 0x80001000, .normal);
    const all_cnt = &hal.mock.state.hfence_gvma_all_count;
    all_cnt.store(0, .release);
    _ = pcore.this().takeGstageDirty();
    try testing.expect(g.vmid != 0 and g2.vmid != 0 and g.vmid != g2.vmid);
    state.syncGuestStateToHardware(&vc_g2);
    state.syncGuestStateToHardware(&vc0);
    try testing.expectEqual(@as(usize, 0), all_cnt.load(.acquire));

    pcore.this().markGstageDirty();
    state.syncGuestStateToHardware(&vc_g2);
    try testing.expectEqual(@as(usize, 1), all_cnt.load(.acquire));

    hal.setHgatpVmidMax(0);
    state.syncGuestStateToHardware(&vc0);
    try testing.expectEqual(@as(usize, 2), all_cnt.load(.acquire));

    // Non-H-extension syncGuestStateToHardware must advance tlb_ack_gen.
    hal.mock.state.misa = riscv.csr.MISA_MXL_64 | riscv.IsaExtension.gc;
    defer hal.mock.reset();
    const non_h_gen = pcore.tlb_shootdown_gen.fetchAdd(1, .acq_rel) + 1;
    state.syncGuestStateToHardware(&vc0);
    try testing.expectEqual(
        non_h_gen,
        pcore.getTlbAckGen(pcore.this()).load(.acquire),
    );

    // GAP-008: non-passthrough pending_vseip folds cleanly into hvip.
    hal.mock.reset();
    vc0.getNativeMachine().hvip = riscv.HVIP.VSSIP;
    vc0.pending_vseip.store(true, .release);
    state.syncGuestStateToHardware(&vc0);
    try testing.expectEqual(
        @as(u64, riscv.HVIP.VSSIP | riscv.HVIP.VSEIP),
        vc0.getNativeMachine().hvip,
    );
    try testing.expect(!vc0.pending_vseip.load(.acquire));
}
