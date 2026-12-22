// Software IEEE-754 RV32F/RV32D Interpreter Helpers.
//
// Executes strictly decoded RV32F and RV32D `OP-FP` and `FMA` instructions in
// software so single-stepping, non-D/non-F hosts, and host unit tests produce
// exact architectural results and trap cleanly when FP is disabled.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const decoder_rv32 = @import("../../decoders/rv32.zig");
const enc = @import("../../decoders/rv32/encoding.zig");
const vcpu_mod = @import("../../../vcpu.zig");
const riscv = @import("interface").riscv;

const NAN_BOX_F32_PREFIX: u64 = 0xffff_ffff_0000_0000;
const CANONICAL_QNAN_F32: u32 = 0x7fc0_0000;
const CANONICAL_QNAN_F64: u64 = 0x7ff8_0000_0000_0000;
const F32_SIGN_BIT: u32 = 0x8000_0000;
const F64_SIGN_BIT: u64 = 0x8000_0000_0000_0000;
const CAUSE_ILLEGAL_INSN: u32 = @backingInt(riscv.Cause.illegal_instruction);

inline fn unboxF32Bits(raw: u64) u32 {
    if ((raw >> 32) != 0xffff_ffff) return CANONICAL_QNAN_F32;
    return @truncate(raw);
}

inline fn unboxF32(raw: u64) f32 {
    return @bitCast(unboxF32Bits(raw));
}

inline fn boxF32(val: f32) u64 {
    const bits: u32 = if (std.math.isNan(val))
        CANONICAL_QNAN_F32
    else
        @bitCast(val);
    return NAN_BOX_F32_PREFIX | @as(u64, bits);
}

inline fn normF64(val: f64) u64 {
    return if (std.math.isNan(val)) CANONICAL_QNAN_F64 else @bitCast(val);
}

fn fclassF32(bits: u32) u32 {
    const sign = (bits >> 31) != 0;
    const exp = (bits >> 23) & 0xff;
    const frac = bits & 0x7f_ffff;
    if (exp == 0xff) {
        if (frac == 0) return if (sign) (1 << 0) else (1 << 7);
        return if ((frac & 0x40_0000) == 0) (1 << 8) else (1 << 9);
    }
    if (exp == 0) {
        if (frac == 0) return if (sign) (1 << 3) else (1 << 4);
        return if (sign) (1 << 2) else (1 << 5);
    }
    return if (sign) (1 << 1) else (1 << 6);
}

fn fclassF64(bits: u64) u32 {
    const sign = (bits >> 63) != 0;
    const exp = (bits >> 52) & 0x7ff;
    const frac = bits & 0x000f_ffff_ffff_ffff;
    if (exp == 0x7ff) {
        if (frac == 0) return if (sign) (1 << 0) else (1 << 7);
        return if ((frac & 0x0008_0000_0000_0000) == 0) (1 << 8) else (1 << 9);
    }
    if (exp == 0) {
        if (frac == 0) return if (sign) (1 << 3) else (1 << 4);
        return if (sign) (1 << 2) else (1 << 5);
    }
    return if (sign) (1 << 1) else (1 << 6);
}

fn roundToNearestEven(comptime T: type, val: T) T {
    if (!std.math.isFinite(val)) return val;
    const floor_v = @floor(val);
    const diff = val - floor_v;
    if (diff < 0.5) return floor_v;
    if (diff > 0.5) return floor_v + 1.0;
    const half = floor_v * 0.5;
    return if (@floor(half) == half) floor_v else floor_v + 1.0;
}

fn roundFloat(comptime T: type, val: T, rm: u3, frm: u3) T {
    const eff: u3 = if (rm == 7) frm else rm;
    return switch (eff) {
        0 => roundToNearestEven(T, val), // RNE (ties to even).
        1 => @trunc(val), // RTZ.
        2 => @floor(val), // RDN.
        3 => @ceil(val), // RUP.
        4 => @round(val), // RMM (ties away from zero).
        else => roundToNearestEven(T, val),
    };
}

fn floatToI32(comptime T: type, val: T, rm: u3, frm: u3) u32 {
    if (std.math.isNan(val)) return 0x7fff_ffff;
    const r = roundFloat(T, val, rm, frm);
    if (r >= 2147483648.0) return 0x7fff_ffff;
    if (r <= -2147483648.0) return 0x8000_0000;
    return @bitCast(@as(i32, @intFromFloat(r)));
}

fn floatToU32(comptime T: type, val: T, rm: u3, frm: u3) u32 {
    if (std.math.isNan(val)) return 0xffff_ffff;
    const r = roundFloat(T, val, rm, frm);
    if (r >= 4294967296.0) return 0xffff_ffff;
    if (r <= 0.0) return 0;
    return @intFromFloat(r);
}

fn fminMaxF32(a: f32, b: f32, is_max: bool) f32 {
    const a_nan = std.math.isNan(a);
    const b_nan = std.math.isNan(b);
    if (a_nan and b_nan) return @bitCast(CANONICAL_QNAN_F32);
    if (a_nan) return b;
    if (b_nan) return a;
    if (a == 0.0 and b == 0.0) {
        const a_neg = (@as(u32, @bitCast(a)) & F32_SIGN_BIT) != 0;
        const b_neg = (@as(u32, @bitCast(b)) & F32_SIGN_BIT) != 0;
        if (is_max) return if (!a_neg) a else b;
        return if (a_neg or !b_neg) a else b;
    }
    return if (is_max) @max(a, b) else @min(a, b);
}

fn fminMaxF64(a: f64, b: f64, is_max: bool) f64 {
    const a_nan = std.math.isNan(a);
    const b_nan = std.math.isNan(b);
    if (a_nan and b_nan) return @bitCast(CANONICAL_QNAN_F64);
    if (a_nan) return b;
    if (b_nan) return a;
    if (a == 0.0 and b == 0.0) {
        const a_neg = (@as(u64, @bitCast(a)) & F64_SIGN_BIT) != 0;
        const b_neg = (@as(u64, @bitCast(b)) & F64_SIGN_BIT) != 0;
        if (is_max) return if (!a_neg) a else b;
        return if (a_neg or !b_neg) a else b;
    }
    return if (is_max) @max(a, b) else @min(a, b);
}

/// Emulate a validated RV32F/RV32D `OP-FP` or `FMA` instruction in software.
/// Returns `false` if an illegal-instruction trap was injected.
pub fn execFpOp(
    self: anytype,
    pc_before: u32,
    d: decoder_rv32.FpOpType,
) bool {
    const vcpu = self.vcpu;
    if ((vcpu.mstatus & vcpu_mod.MSTATUS_FS_MASK_U32) == 0) {
        self.trap(CAUSE_ILLEGAL_INSN, pc_before, d.raw);
        return false;
    }
    const req_ext: u32 = if (d.is_double)
        @truncate(riscv.IsaExtension.d)
    else
        @truncate(riscv.IsaExtension.f);
    if ((vcpu.misa & req_ext) == 0) {
        self.trap(CAUSE_ILLEGAL_INSN, pc_before, d.raw);
        return false;
    }

    const code = d.raw;
    const opcode = code & 0x7f;
    const rd: u5 = @truncate((code >> 7) & 0x1f);
    const f3: u3 = @truncate((code >> 12) & 0x7);
    const rs1: u5 = @truncate((code >> 15) & 0x1f);
    const rs2: u5 = @truncate((code >> 20) & 0x1f);
    const rs3: u5 = @truncate((code >> 27) & 0x1f);
    const funct7: u7 = @truncate((code >> 25) & 0x7f);
    const fmt: u2 = @truncate(funct7 & 0x3);
    const frm: u3 = @truncate((vcpu.fcsr >> vcpu_mod.FCSR_FRM_SHIFT) & 0x7);
    if (f3 == enc.FP_RM_DYN and !vcpu_mod.isFcsrFrmValid(vcpu.fcsr)) {
        self.trap(CAUSE_ILLEGAL_INSN, pc_before, code);
        return false;
    }

    if (opcode == enc.OPC_MADD or opcode == enc.OPC_MSUB or
        opcode == enc.OPC_NMSUB or opcode == enc.OPC_NMADD)
    {
        if (fmt == 0) {
            const a = unboxF32(vcpu.fpregs[rs1]);
            const b = unboxF32(vcpu.fpregs[rs2]);
            const c = unboxF32(vcpu.fpregs[rs3]);
            const res: f32 = switch (opcode) {
                enc.OPC_MADD => @mulAdd(f32, a, b, c),
                enc.OPC_MSUB => @mulAdd(f32, a, b, -c),
                enc.OPC_NMSUB => @mulAdd(f32, -a, b, c),
                else => @mulAdd(f32, -a, b, -c),
            };
            vcpu.fpregs[rd] = boxF32(res);
        } else {
            const a: f64 = @bitCast(vcpu.fpregs[rs1]);
            const b: f64 = @bitCast(vcpu.fpregs[rs2]);
            const c: f64 = @bitCast(vcpu.fpregs[rs3]);
            const res: f64 = switch (opcode) {
                enc.OPC_MADD => @mulAdd(f64, a, b, c),
                enc.OPC_MSUB => @mulAdd(f64, a, b, -c),
                enc.OPC_NMSUB => @mulAdd(f64, -a, b, c),
                else => @mulAdd(f64, -a, b, -c),
            };
            vcpu.fpregs[rd] = normF64(res);
        }
        vcpu.mstatus |= vcpu_mod.MSTATUS_FS_DIRTY_U32;
        return true;
    }

    const op5: u5 = @truncate(funct7 >> 2);
    if (fmt == 0) {
        execOpFpSingle(vcpu, op5, rd, f3, rs1, rs2, frm);
    } else {
        execOpFpDouble(vcpu, op5, rd, f3, rs1, rs2, frm);
    }
    if (d.reg_class != .int_rd) {
        vcpu.mstatus |= vcpu_mod.MSTATUS_FS_DIRTY_U32;
    }
    return true;
}

fn execOpFpSingle(
    vcpu: *vcpu_mod.VCpu,
    op5: u5,
    rd: u5,
    f3: u3,
    rs1: u5,
    rs2: u5,
    frm: u3,
) void {
    const a_bits = unboxF32Bits(vcpu.fpregs[rs1]);
    const b_bits = unboxF32Bits(vcpu.fpregs[rs2]);
    const a: f32 = @bitCast(a_bits);
    const b: f32 = @bitCast(b_bits);
    switch (op5) {
        0x00 => vcpu.fpregs[rd] = boxF32(a + b),
        0x01 => vcpu.fpregs[rd] = boxF32(a - b),
        0x02 => vcpu.fpregs[rd] = boxF32(a * b),
        0x03 => vcpu.fpregs[rd] = boxF32(a / b),
        0x0b => vcpu.fpregs[rd] = boxF32(@sqrt(a)),
        0x04 => {
            const sign: u32 = switch (f3) {
                0 => b_bits & F32_SIGN_BIT,
                1 => (~b_bits) & F32_SIGN_BIT,
                else => (a_bits ^ b_bits) & F32_SIGN_BIT,
            };
            vcpu.fpregs[rd] =
                NAN_BOX_F32_PREFIX | @as(u64, (a_bits & ~F32_SIGN_BIT) | sign);
        },
        0x05 => vcpu.fpregs[rd] = boxF32(fminMaxF32(a, b, f3 == 1)),
        0x08 => {
            const dval: f64 = @bitCast(vcpu.fpregs[rs1]);
            vcpu.fpregs[rd] = boxF32(@floatCast(dval));
        },
        0x14 => {
            const cond = switch (f3) {
                0 => a <= b,
                1 => a < b,
                else => a == b,
            };
            vcpu.setGpr(rd, if (cond) 1 else 0);
        },
        0x18 => {
            const res = if (rs2 == 0)
                floatToI32(f32, a, f3, frm)
            else
                floatToU32(f32, a, f3, frm);
            vcpu.setGpr(rd, res);
        },
        0x1c => {
            // FMV.X.W transfers raw low 32 bits (even if not NaN-boxed).
            const raw_low: u32 = @truncate(vcpu.fpregs[rs1]);
            vcpu.setGpr(rd, if (f3 == 0) raw_low else fclassF32(a_bits));
        },
        0x1a => {
            const raw_i: u32 = @truncate(vcpu.getGpr(rs1));
            const fv: f32 = if (rs2 == 0)
                @floatFromInt(@as(i32, @bitCast(raw_i)))
            else
                @floatFromInt(raw_i);
            vcpu.fpregs[rd] = boxF32(fv);
        },
        0x1e => {
            const raw_i: u32 = @truncate(vcpu.getGpr(rs1));
            vcpu.fpregs[rd] = NAN_BOX_F32_PREFIX | @as(u64, raw_i);
        },
        else => {},
    }
}

fn execOpFpDouble(
    vcpu: *vcpu_mod.VCpu,
    op5: u5,
    rd: u5,
    f3: u3,
    rs1: u5,
    rs2: u5,
    frm: u3,
) void {
    const a_bits = vcpu.fpregs[rs1];
    const b_bits = vcpu.fpregs[rs2];
    const a: f64 = @bitCast(a_bits);
    const b: f64 = @bitCast(b_bits);
    switch (op5) {
        0x00 => vcpu.fpregs[rd] = normF64(a + b),
        0x01 => vcpu.fpregs[rd] = normF64(a - b),
        0x02 => vcpu.fpregs[rd] = normF64(a * b),
        0x03 => vcpu.fpregs[rd] = normF64(a / b),
        0x0b => vcpu.fpregs[rd] = normF64(@sqrt(a)),
        0x04 => {
            const sign: u64 = switch (f3) {
                0 => b_bits & F64_SIGN_BIT,
                1 => (~b_bits) & F64_SIGN_BIT,
                else => (a_bits ^ b_bits) & F64_SIGN_BIT,
            };
            vcpu.fpregs[rd] = (a_bits & ~F64_SIGN_BIT) | sign;
        },
        0x05 => vcpu.fpregs[rd] = normF64(fminMaxF64(a, b, f3 == 1)),
        0x08 => {
            const sval = unboxF32(vcpu.fpregs[rs1]);
            vcpu.fpregs[rd] = normF64(@floatCast(sval));
        },
        0x14 => {
            const cond = switch (f3) {
                0 => a <= b,
                1 => a < b,
                else => a == b,
            };
            vcpu.setGpr(rd, if (cond) 1 else 0);
        },
        0x18 => {
            const res = if (rs2 == 0)
                floatToI32(f64, a, f3, frm)
            else
                floatToU32(f64, a, f3, frm);
            vcpu.setGpr(rd, res);
        },
        0x1c => vcpu.setGpr(rd, fclassF64(a_bits)),
        0x1a => {
            const raw_i: u32 = @truncate(vcpu.getGpr(rs1));
            const fv: f64 = if (rs2 == 0)
                @floatFromInt(@as(i32, @bitCast(raw_i)))
            else
                @floatFromInt(raw_i);
            vcpu.fpregs[rd] = normF64(fv);
        },
        else => {},
    }
}

test "DSX-008: interpreter software RV32F/RV32D emulation & FS/misa traps" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    var vcpu = vcpu_mod.VCpu{
        .id = 0,
        .pc = 0x8000_0000,
        .privilege_mode = vcpu_mod.PRIV_SUPERVISOR,
        .mstatus = vcpu_mod.MSTATUS_FS_DIRTY_U32,
        .medeleg = 0xffff,
        .stvec = 0x8000_9000,
    };
    const MockEnv = struct {
        vcpu: *vcpu_mod.VCpu,
        pub fn trap(self: *@This(), c: u32, pc: u32, val: u32) void {
            self.vcpu.injectException(c, pc, val);
        }
    };
    var env = MockEnv{ .vcpu = &vcpu };

    // FMV.W.X f1, x27 (0x3fc00000 = 1.5f), then FADD.S f2, f1, f1 (= 3.0f),
    // then FMV.X.W x27, f2 -> x27 == 0x40400000.
    vcpu.setGpr(27, 0x3fc0_0000);
    const fmv_w_x: u32 = (0x78 << 25) | (27 << 15) | (1 << 7) | 0x53;
    const dec_w_x = decoder_rv32.decode(fmv_w_x).insn.fp_op;
    try t.expect(execFpOp(&env, 0x8000_0000, dec_w_x));

    const fadd_s: u32 =
        (0x00 << 25) | (1 << 20) | (1 << 15) | (0 << 12) | (2 << 7) | 0x53;
    const dec_add_s = decoder_rv32.decode(fadd_s).insn.fp_op;
    try t.expect(execFpOp(&env, 0x8000_0004, dec_add_s));

    const fmv_x_w: u32 = (0x70 << 25) | (2 << 15) | (27 << 7) | 0x53;
    const dec_x_w = decoder_rv32.decode(fmv_x_w).insn.fp_op;
    try t.expect(execFpOp(&env, 0x8000_0008, dec_x_w));
    const got27: u32 = @truncate(vcpu.getGpr(27));
    try t.expectEqual(@as(u32, 0x4040_0000), got27);

    // Double-precision op when misa.D == 0 traps as CAUSE_ILLEGAL_INSN.
    vcpu.misa &= ~@as(u32, @truncate(riscv.IsaExtension.d));
    const fadd_d: u32 =
        (0x01 << 25) | (1 << 20) | (1 << 15) | (0 << 12) | (3 << 7) | 0x53;
    const dec_add_d = decoder_rv32.decode(fadd_d).insn.fp_op;
    try t.expect(!execFpOp(&env, 0x8000_000c, dec_add_d));
    try t.expectEqual(CAUSE_ILLEGAL_INSN, vcpu.scause);
}

test "FP interpreter IEEE-754 RNE tie-to-even vs RMM tie-away-from-zero" {
    const t = std.testing;
    // RNE (rm == 0): half-way ties round to nearest even integer.
    try t.expectEqual(@as(u32, 0), floatToI32(f32, 0.5, 0, 0));
    try t.expectEqual(@as(u32, 2), floatToI32(f32, 1.5, 0, 0));
    try t.expectEqual(@as(u32, 2), floatToI32(f32, 2.5, 0, 0));
    try t.expectEqual(@as(u32, 4), floatToI32(f32, 3.5, 0, 0));
    try t.expectEqual(@as(u32, 0), floatToI32(f32, -0.5, 0, 0));
    try t.expectEqual(
        @as(u32, @bitCast(@as(i32, -2))),
        floatToI32(f32, -1.5, 0, 0),
    );
    try t.expectEqual(
        @as(u32, @bitCast(@as(i32, -2))),
        floatToI32(f32, -2.5, 0, 0),
    );
    try t.expectEqual(@as(u32, 2), floatToU32(f64, 2.5, 0, 0));
    try t.expectEqual(@as(u32, 4), floatToU32(f64, 3.5, 0, 0));

    // RMM (rm == 4): half-way ties round away from zero.
    try t.expectEqual(@as(u32, 1), floatToI32(f32, 0.5, 4, 0));
    try t.expectEqual(@as(u32, 3), floatToI32(f32, 2.5, 4, 0));
    try t.expectEqual(
        @as(u32, @bitCast(@as(i32, -3))),
        floatToI32(f32, -2.5, 4, 0),
    );
}
