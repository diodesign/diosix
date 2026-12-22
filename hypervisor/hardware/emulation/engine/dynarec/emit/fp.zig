// RV64 Safe Floating-Point (RV32F/RV32D) JIT Emitter Helpers.
//
// Emits validated RV32F/RV32D computational and FMA instructions into host
// RV64 JIT buffers while guaranteeing host context pointer `s11` (`x27`) is
// never read or overwritten by guest integer-operand FP instructions and all
// 32-bit integer outputs are sign-extended to 64 bits.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const decoder_rv32 = @import("../../decoders/rv32.zig");
const rv64 = @import("../../emitters/rv64.zig");
const vcpu_mod = @import("../../../vcpu.zig");
const block_mod = @import("../block.zig");
const cache_mod = @import("../cache.zig");

const TranslationBlock = block_mod.TranslationBlock;
const T0 = block_mod.HOST_REG_T0;
const T1 = block_mod.HOST_REG_T1;
const S11 = block_mod.HOST_REG_S11;
const OFF_T0 = block_mod.VCPU_OFF_T0;
const OFF_T1 = block_mod.VCPU_OFF_T1;
const OFF_S11 = block_mod.VCPU_OFF_S11;

const FS_DIRTY_UIMM: i20 = @intCast(vcpu_mod.MSTATUS_FS_DIRTY_U32 >> 12);
comptime {
    std.debug.assert((vcpu_mod.MSTATUS_FS_DIRTY_U32 & 0xfff) == 0);
}

const RD_SHIFT: u5 = 7;
const RS1_SHIFT: u5 = 15;
const REG_FIELD_MASK: u32 = 0x1f;
const RD_FIELD_MASK: u32 = REG_FIELD_MASK << RD_SHIFT;
const RS1_FIELD_MASK: u32 = REG_FIELD_MASK << RS1_SHIFT;

inline fn emit(tb: *TranslationBlock, off: *usize, insn: u32) void {
    rv64.emit(tb.host_code, off, insn);
}

inline fn rewriteRd(raw: u32, new_rd: u5) u32 {
    return (raw & ~RD_FIELD_MASK) | (@as(u32, new_rd) << RD_SHIFT);
}

inline fn rewriteRs1(raw: u32, new_rs1: u5) u32 {
    return (raw & ~RS1_FIELD_MASK) | (@as(u32, new_rs1) << RS1_SHIFT);
}

/// Returns true if an RV32F/RV32D instruction writes FP registers or `fcsr`.
/// `fmv.x.w` and `fclass.*` (`op5 == 0x1c`) only read FP state.
pub fn fpOpWritesFpState(d: decoder_rv32.FpOpType) bool {
    if (d.reg_class != .int_rd) return true;
    const op5: u5 = @truncate((d.raw >> 27) & 0x1f);
    return op5 != 0x1c;
}

/// Emit runtime `vcpu.mstatus |= MSTATUS_FS_DIRTY_U32` so cached JIT blocks
/// transition `mstatus.FS` from `INITIAL`/`CLEAN` to `DIRTY` on execution.
pub fn emitMarkFsDirty(tb: *TranslationBlock, off: *usize) void {
    emit(tb, off, rv64.sd(S11, T0, OFF_T0));
    emit(tb, off, rv64.sd(S11, T1, OFF_T1));
    emit(tb, off, rv64.lwu(T0, S11, block_mod.VCPU_OFF_MSTATUS));
    emit(tb, off, rv64.lui(T1, FS_DIRTY_UIMM));
    emit(tb, off, rv64.or_(T0, T0, T1));
    emit(tb, off, rv64.sw(S11, T0, block_mod.VCPU_OFF_MSTATUS));
    emit(tb, off, rv64.ld(T1, S11, OFF_T1));
    emit(tb, off, rv64.ld(T0, S11, OFF_T0));
}

/// Emit a strictly decoded RV32F/RV32D `OP-FP` or `FMA` instruction safely.
pub fn emitFpOp(
    tb: *TranslationBlock,
    off: *usize,
    d: decoder_rv32.FpOpType,
) void {
    switch (d.reg_class) {
        .fp_only => {
            // Operands are exclusively f0..f31; integer GPRs are untouched.
            emit(tb, off, d.raw);
        },
        .int_rd => {
            if (d.rd == 0) {
                emit(tb, off, d.raw);
                return;
            }
            if (d.rd == S11) {
                emit(tb, off, rv64.sd(S11, T0, OFF_T0));
                emit(tb, off, rewriteRd(d.raw, T0));
                emit(tb, off, rv64.addiw(T0, T0, 0));
                emit(tb, off, rv64.sd(S11, T0, OFF_S11));
                emit(tb, off, rv64.ld(T0, S11, OFF_T0));
            } else {
                emit(tb, off, d.raw);
                emit(tb, off, rv64.addiw(d.rd, d.rd, 0));
            }
        },
        .int_rs1 => {
            if (d.rs1 == S11) {
                emit(tb, off, rv64.sd(S11, T0, OFF_T0));
                emit(tb, off, rv64.ld(T0, S11, OFF_S11));
                emit(tb, off, rewriteRs1(d.raw, T0));
                emit(tb, off, rv64.ld(T0, S11, OFF_T0));
            } else {
                emit(tb, off, d.raw);
            }
        },
    }
}

test "DSX-008: emitFpOp rewrites integer s11 operands and sign-extends rd" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const cache_inst = try t.allocator.create(cache_mod.Cache);
    defer t.allocator.destroy(cache_inst);
    var raw_pool: [512]u8 align(4096) = undefined;
    cache_inst.initOnPtr(&raw_pool);
    const tb = try cache_inst.allocateBlock(0x8000_0000, 0, false, 256);

    // 1. FMV.X.W s11 (x27), f1 -> must rewrite rd=27 to rd=T0(5) and spill.
    const fmv_x_w_s11: u32 = (0x70 << 25) | (0 << 20) | (1 << 15) |
        (0 << 12) | (@as(u32, S11) << 7) | 0x53;
    const dec_rd = decoder_rv32.decode(fmv_x_w_s11);
    try t.expect(dec_rd.insn == .fp_op);
    try t.expectEqual(
        decoder_rv32.FpRegClass.int_rd,
        dec_rd.insn.fp_op.reg_class,
    );

    var off: usize = 0;
    emitFpOp(tb, &off, dec_rd.insn.fp_op);
    try t.expectEqual(@as(usize, 20), off);
    const insn1 = std.mem.readInt(u32, tb.host_code[4..8], .little);
    try t.expectEqual(T0, @as(u5, @truncate((insn1 >> 7) & 0x1f)));
    try t.expectEqual(@as(u32, 0x53), insn1 & 0x7f);
    // Verify NO emitted OP-FP instruction writes rd == 27.
    var pos: usize = 0;
    while (pos < off) : (pos += 4) {
        const w = std.mem.readInt(u32, tb.host_code[pos..][0..4], .little);
        if ((w & 0x7f) == 0x53) {
            try t.expect(@as(u5, @truncate((w >> 7) & 0x1f)) != S11);
        }
    }

    // 2. FMV.W.X f1, s11 (x27) -> must rewrite rs1=27 to rs1=T0(5).
    const fmv_w_x_s11: u32 = (0x78 << 25) | (0 << 20) | (@as(u32, S11) << 15) |
        (0 << 12) | (1 << 7) | 0x53;
    const dec_rs1 = decoder_rv32.decode(fmv_w_x_s11);
    try t.expect(dec_rs1.insn == .fp_op);
    try t.expectEqual(
        decoder_rv32.FpRegClass.int_rs1,
        dec_rs1.insn.fp_op.reg_class,
    );

    const start_rs1 = off;
    emitFpOp(tb, &off, dec_rs1.insn.fp_op);
    try t.expectEqual(@as(usize, 16), off - start_rs1);
    const insn_mv =
        std.mem.readInt(u32, tb.host_code[start_rs1 + 8 ..][0..4], .little);
    try t.expectEqual(T0, @as(u5, @truncate((insn_mv >> 15) & 0x1f)));
}
