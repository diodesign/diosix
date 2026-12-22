// Unit tests for RISC-V guest CSR emulation and Zkr entropy semantics.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../mod.zig");
const csr_emu = @import("../csr.zig");
const vcore = @import("../../../../../../core/vcore.zig");
const physmem = @import("../../../../../../core/physmem.zig");
const guest_mod = @import("../../../../../../core/guest.zig");
const entropy = @import("../../../../../../core/sbi/entropy.zig");

fn encodeCsrInsn(csr: usize, rs1: usize, funct3: usize, rd: usize) usize {
    return (csr << riscv.Instr.CSR_SHIFT) |
        (rs1 << riscv.Instr.RS1_SHIFT) |
        (funct3 << riscv.Instr.FUNCT3_SHIFT) |
        (rd << riscv.Instr.RD_SHIFT) |
        riscv.Instr.OPCODE_SYSTEM;
}

test "csr_emu: isEmulatedCsr, privilege gating, and vsenvcfg sanitization" {
    const t = std.testing;
    try t.expect(csr_emu.isEmulatedCsr(riscv.CSR.SEED));
    try t.expect(csr_emu.isEmulatedCsr(riscv.CSR.SISELECT));
    try t.expect(csr_emu.isEmulatedCsr(riscv.CSR.VSISELECT));
    try t.expect(csr_emu.isEmulatedCsr(riscv.CSR.SENVCFG));
    try t.expect(csr_emu.isEmulatedCsr(riscv.CSR.STIMECMP));
    try t.expect(!csr_emu.isEmulatedCsr(riscv.CSR.MSTATUS));

    riscv.initMockHardware();
    var phys_test = try physmem.initForTest(t.allocator, 2048);
    defer phys_test.deinit();
    const g = try guest_mod.createGuest(
        t.allocator,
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
    var ctx = std.mem.zeroes(riscv.ThreadContext);
    ctx[11] = 0x70;

    const csrrw_vsiselect = encodeCsrInsn(
        riscv.CSR.VSISELECT,
        11,
        riscv.Instr.FUNCT3_CSRRW,
        10,
    );
    try t.expectEqual(
        csr_emu.EmulationOutcome.not_handled,
        csr_emu.emulateInstruction(&vc, csrrw_vsiselect, &ctx, .user),
    );
    try t.expectEqual(
        csr_emu.EmulationOutcome.not_handled,
        csr_emu.emulateInstruction(&vc, riscv.Instr.WFI, &ctx, .user),
    );

    const outcome =
        csr_emu.emulateInstruction(&vc, csrrw_vsiselect, &ctx, .supervisor);
    try t.expectEqual(csr_emu.EmulationOutcome.handled, outcome);
    try t.expectEqual(@as(usize, 0x70), vc.getNativeSiselect().*);
    try t.expectEqual(@as(u64, 0x8000_0004), vc.getNativeMachine().mepc);

    // Invalid funct3 == 4 or 0 on emulated CSRs must trap.
    const bad_f3_4 = encodeCsrInsn(riscv.CSR.SENVCFG, 11, 4, 10);
    const bad_f3_0 = encodeCsrInsn(riscv.CSR.SENVCFG, 0, 0, 10);
    try t.expectEqual(
        csr_emu.EmulationOutcome.not_handled,
        csr_emu.emulateInstruction(&vc, bad_f3_4, &ctx, .supervisor),
    );
    try t.expectEqual(
        csr_emu.EmulationOutcome.not_handled,
        csr_emu.emulateInstruction(&vc, bad_f3_0, &ctx, .supervisor),
    );

    // vsenvcfg writes must mask to guest-safe bits and clear CBIE=0b10.
    ctx[11] = 0xffff_ffff_ffff_ffff;
    const csrrw_senvcfg = encodeCsrInsn(
        riscv.CSR.SENVCFG,
        11,
        riscv.Instr.FUNCT3_CSRRW,
        10,
    );
    try t.expectEqual(
        csr_emu.EmulationOutcome.handled,
        csr_emu.emulateInstruction(&vc, csrrw_senvcfg, &ctx, .supervisor),
    );
    try t.expectEqual(
        riscv.VSENVCFG_GUEST_SAFE_MASK,
        vc.getNativeGuestState().vsenvcfg,
    );
    ctx[11] = (@as(u64, 0b10) << riscv.ENVCFG.CBIE_SHIFT) | riscv.ENVCFG.FIOM;
    try t.expectEqual(
        csr_emu.EmulationOutcome.handled,
        csr_emu.emulateInstruction(&vc, csrrw_senvcfg, &ctx, .supervisor),
    );
    try t.expectEqual(
        @as(u64, riscv.ENVCFG.FIOM),
        vc.getNativeGuestState().vsenvcfg,
    );
}

test "DSX-031: Zkr seed CSR enforces write side-effect and fails closed" {
    const t = std.testing;
    riscv.initMockHardware();
    entropy.resetForTest();
    defer entropy.resetForTest();

    var phys_test = try physmem.initForTest(t.allocator, 2048);
    defer phys_test.deinit();
    const g = try guest_mod.createGuest(
        t.allocator,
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
    var ctx = std.mem.zeroes(riscv.ThreadContext);

    // Read-only CSRRS/CSRRC/CSRRSI/CSRRCI with rs1/uimm == 0 MUST trap!
    const ro_rs = encodeCsrInsn(
        riscv.CSR.SEED,
        0,
        riscv.Instr.FUNCT3_CSRRS,
        10,
    );
    const ro_rc = encodeCsrInsn(
        riscv.CSR.SEED,
        0,
        riscv.Instr.FUNCT3_CSRRC,
        10,
    );
    const ro_rsi = encodeCsrInsn(
        riscv.CSR.SEED,
        0,
        riscv.Instr.FUNCT3_CSRRSI,
        10,
    );
    const ro_rci = encodeCsrInsn(
        riscv.CSR.SEED,
        0,
        riscv.Instr.FUNCT3_CSRRCI,
        10,
    );
    for ([_]usize{ ro_rs, ro_rc, ro_rsi, ro_rci }) |bad_insn| {
        try t.expectEqual(
            csr_emu.EmulationOutcome.not_handled,
            csr_emu.emulateInstruction(&vc, bad_insn, &ctx, .supervisor),
        );
    }

    // Valid CSRRW a0, seed, x0 when unseeded MUST return DEAD, never ES16!
    riscv.test_time = 0x1234_5678;
    const rw_seed = encodeCsrInsn(
        riscv.CSR.SEED,
        0,
        riscv.Instr.FUNCT3_CSRRW,
        10,
    );
    try t.expectEqual(
        csr_emu.EmulationOutcome.handled,
        csr_emu.emulateInstruction(&vc, rw_seed, &ctx, .supervisor),
    );
    try t.expectEqual(csr_emu.SEED_OPST_DEAD, ctx[10]);

    // When genuinely hardware-seeded, CSRRW and CSRRS(rs1!=0) return ES16
    // conditioned DRBG output that does not echo rdtime.
    const hw_seed: [32]u8 = @splat(0xa3);
    try t.expect(entropy.seedFromHardwareBytes(&hw_seed));
    try t.expectEqual(
        csr_emu.EmulationOutcome.handled,
        csr_emu.emulateInstruction(&vc, rw_seed, &ctx, .supervisor),
    );
    const first = ctx[10];
    try t.expectEqual(
        csr_emu.SEED_OPST_ES16,
        first & ~csr_emu.SEED_ENTROPY_MASK,
    );

    const rs_nonzero = encodeCsrInsn(
        riscv.CSR.SEED,
        11,
        riscv.Instr.FUNCT3_CSRRS,
        10,
    );
    try t.expectEqual(
        csr_emu.EmulationOutcome.handled,
        csr_emu.emulateInstruction(&vc, rs_nonzero, &ctx, .supervisor),
    );
    const second = ctx[10];
    try t.expectEqual(
        csr_emu.SEED_OPST_ES16,
        second & ~csr_emu.SEED_ENTROPY_MASK,
    );
    try t.expect(first != second);
}

test "GAP-028: RO M-mode CSR write traps, CSRRSI uimm=0 reads, and FENCE.I" {
    const t = std.testing;
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(t.allocator, 2048);
    defer phys_test.deinit();
    const g = try guest_mod.createGuest(
        t.allocator,
        false,
        false,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer g.deinit();
    var vc = vcore.VirtualCore.init(3, g, 0x8000_0000, 0x8000_1000, .normal);
    var ctx = std.mem.zeroes(riscv.ThreadContext);

    // Writes to RO M-mode CSRs MUST return .not_handled (illegal instruction).
    const illegal_writes = [_]usize{
        encodeCsrInsn(riscv.CSR.MHARTID, 0, riscv.Instr.FUNCT3_CSRRW, 10),
        encodeCsrInsn(riscv.CSR.MHARTID, 0, riscv.Instr.FUNCT3_CSRRWI, 10),
        encodeCsrInsn(riscv.CSR.MVENDORID, 11, riscv.Instr.FUNCT3_CSRRS, 10),
        encodeCsrInsn(riscv.CSR.MARCHID, 11, riscv.Instr.FUNCT3_CSRRC, 10),
        encodeCsrInsn(riscv.CSR.MIMPID, 1, riscv.Instr.FUNCT3_CSRRSI, 10),
        encodeCsrInsn(riscv.CSR.MISA, 1, riscv.Instr.FUNCT3_CSRRCI, 10),
    };
    for (illegal_writes) |bad_insn| {
        try t.expectEqual(
            csr_emu.EmulationOutcome.not_handled,
            csr_emu.emulateInstruction(&vc, bad_insn, &ctx, .supervisor),
        );
    }

    // Valid read-only encodings (CSRRS/CSRRC/CSRRSI/CSRRCI with rs1/uimm=0).
    const valid_reads = [_]usize{
        encodeCsrInsn(riscv.CSR.MHARTID, 0, riscv.Instr.FUNCT3_CSRRS, 10),
        encodeCsrInsn(riscv.CSR.MHARTID, 0, riscv.Instr.FUNCT3_CSRRC, 10),
        encodeCsrInsn(riscv.CSR.MHARTID, 0, riscv.Instr.FUNCT3_CSRRSI, 10),
        encodeCsrInsn(riscv.CSR.MHARTID, 0, riscv.Instr.FUNCT3_CSRRCI, 10),
    };
    for (valid_reads) |ok_insn| {
        ctx[10] = 0xffff;
        try t.expectEqual(
            csr_emu.EmulationOutcome.handled,
            csr_emu.emulateInstruction(&vc, ok_insn, &ctx, .supervisor),
        );
        try t.expectEqual(@as(usize, 3), ctx[10]);
    }

    // FENCE.I must invoke riscv.flushIcache() and advance mepc.
    const before_fence = riscv.csr.test_fence_i_count;
    const mepc_before = vc.getNativeMachine().mepc;
    try t.expectEqual(
        csr_emu.EmulationOutcome.handled,
        csr_emu.emulateInstruction(&vc, riscv.Instr.FENCE_I, &ctx, .supervisor),
    );
    try t.expectEqual(before_fence + 1, riscv.csr.test_fence_i_count);
    try t.expectEqual(
        mepc_before + riscv.Instr.INSN_SIZE_BYTES,
        vc.getNativeMachine().mepc,
    );

    // GAP-008: WFI folds pending_vseip into hvip for non-passthrough guest.
    vc.getNativeMachine().hvip = 0;
    vc.pending_vseip.store(true, .release);
    try t.expectEqual(
        csr_emu.EmulationOutcome.handled,
        csr_emu.emulateInstruction(&vc, riscv.Instr.WFI, &ctx, .supervisor),
    );
    try t.expect((vc.getNativeMachine().hvip & riscv.HVIP.VSEIP) != 0);
    try t.expect(!vc.pending_vseip.load(.acquire));
}
