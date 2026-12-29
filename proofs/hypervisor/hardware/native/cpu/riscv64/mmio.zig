// Formal proofs for Stage-2 MMIO load/store decoder (INV-EMU-002).
//
// Proves `xint/mmio.zig` (`signExtend12`, `decodeCompressedMemOp`,
// `decodeMemInstruction`) for totality, register-index bounds, access-width
// validity, immediate range/alignment, and illegal-encoding rejection.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const riscv = hv.riscv;
const mmio = hv.xint_mmio;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_mmio_sign_extend12() void {
    const raw = ziguard.any(usize);
    const ext = mmio.signExtend12(raw);
    const low12 = raw & 0xfff;
    const sign_bit = (low12 >> 11) & 1;

    ziguard.assert(
        ext >= -2048 and ext <= 2047,
        "INV-EMU-002: signExtend12 output stays within [-2048, 2047]",
    );
    ziguard.assert(
        ext == mmio.signExtend12(low12),
        "INV-EMU-002: signExtend12 ignores bits above bit 11",
    );
    if (sign_bit == 1) {
        ziguard.assert(
            ext < 0 and (@as(usize, @bitCast(ext)) & ~@as(usize, 0xfff)) ==
                ~@as(usize, 0xfff),
            "INV-EMU-002: signExtend12 replicates sign bit 1 across high bits",
        );
    } else {
        ziguard.assert(
            ext >= 0 and @as(usize, @bitCast(ext)) == low12,
            "INV-EMU-002: signExtend12 zero-extends when sign bit is 0",
        );
    }

    ziguard.cover(ext == -2048);
    ziguard.cover(ext == 0);
    ziguard.cover(ext == 2047);
    ziguard.cover(raw > 0xfff and ext < 0);
}

pub export fn proof_mmio_decode_compressed() void {
    const c_raw = ziguard.any(u16);
    const c_insn: usize = c_raw;
    const decoded = mmio.decodeCompressedMemOp(c_insn);
    const quad = c_insn & mmio.RVC_QUAD_MASK;
    const funct3 = (c_insn >> mmio.RVC_FUNCT3_SHIFT) & mmio.RVC_FUNCT3_MASK;

    if (c_raw == 0x0000 or quad == 0x1 or quad == 0x3) {
        ziguard.assert(
            decoded == null,
            "INV-EMU-002: zero or non-Q0/Q2 RVC encoding returns null",
        );
    }

    if (decoded) |op| {
        ziguard.assert(
            op.insn_len == mmio.RVC_INSN_BYTES,
            "INV-EMU-002: compressed memory op always reports 2-byte length",
        );
        ziguard.assert(
            op.reg < 32 and op.rs1 < 32,
            "INV-EMU-002: decoded RVC registers fit within x0..x31",
        );
        ziguard.assert(
            op.width == 4 or op.width == 8,
            "INV-EMU-002: RVC MMIO decoder only yields 4- or 8-byte accesses",
        );
        ziguard.assert(
            op.imm >= 0,
            "INV-EMU-002: RVC memory immediate is always non-negative",
        );
        const align_mask: isize = @as(isize, op.width) - 1;
        ziguard.assert(
            (op.imm & align_mask) == 0,
            "INV-EMU-002: RVC immediate is aligned to access width",
        );
        if (op.kind == .load) {
            ziguard.assert(
                !op.unsigned,
                "INV-EMU-002: RVC loads are always signed (LW/LD)",
            );
        }
        if (quad == mmio.RVC_QUAD_0) {
            ziguard.assert(
                op.reg >= 8 and op.reg <= 15 and op.rs1 >= 8 and op.rs1 <= 15,
                "INV-EMU-002: Q0 RVC ops address prime registers x8..x15",
            );
            if (op.width == 4) {
                ziguard.assert(
                    op.imm <= 124,
                    "INV-EMU-002: C.LW/C.SW immediate <= 124",
                );
            } else {
                ziguard.assert(
                    op.imm <= 248,
                    "INV-EMU-002: C.LD/C.SD immediate <= 248",
                );
            }
        } else {
            const sp_reg = @backingInt(riscv.Register.sp);
            ziguard.assert(
                quad == mmio.RVC_QUAD_2 and op.rs1 == sp_reg,
                "INV-EMU-002: Q2 RVC ops use sp (x2) as base register",
            );
            if (op.kind == .load) {
                ziguard.assert(
                    op.reg != 0,
                    "INV-EMU-002: C.LWSP/C.LDSP rejects reserved rd == x0",
                );
            }
            if (op.width == 4) {
                ziguard.assert(
                    op.imm <= 252,
                    "INV-EMU-002: C.LWSP/C.SWSP immediate <= 252",
                );
            } else {
                ziguard.assert(
                    op.imm <= 504,
                    "INV-EMU-002: C.LDSP/C.SDSP immediate <= 504",
                );
            }
        }
    } else if (quad == mmio.RVC_QUAD_2 and
        (funct3 == mmio.RVC_FUNCT3_LW or funct3 == mmio.RVC_FUNCT3_LD))
    {
        const rd = (c_insn >> 7) & riscv.Instr.REG_MASK;
        ziguard.assert(
            rd == 0,
            "INV-EMU-002: Q2 C.LWSP/C.LDSP fails only when rd == x0",
        );
    }

    ziguard.cover(decoded != null and quad == mmio.RVC_QUAD_0 and
        funct3 == mmio.RVC_FUNCT3_LW);
    ziguard.cover(decoded != null and quad == mmio.RVC_QUAD_0 and
        funct3 == mmio.RVC_FUNCT3_SD);
    ziguard.cover(decoded != null and quad == mmio.RVC_QUAD_2 and
        funct3 == mmio.RVC_FUNCT3_LD);
    ziguard.cover(decoded != null and quad == mmio.RVC_QUAD_2 and
        funct3 == mmio.RVC_FUNCT3_SW);
    ziguard.cover(decoded == null and quad == mmio.RVC_QUAD_2 and
        funct3 == mmio.RVC_FUNCT3_LW);
    ziguard.cover(decoded == null and quad == 0x1);
}

pub export fn proof_mmio_decode_mem_instruction() void {
    const instr = ziguard.any(usize);
    const decoded = mmio.decodeMemInstruction(instr);
    const is_32bit =
        (instr & riscv.Instr.INSN_32BIT_MASK) == riscv.Instr.INSN_32BIT_MASK;

    if (!is_32bit) {
        const expected = mmio.decodeCompressedMemOp(instr & 0xffff);
        if (expected) |exp| {
            ziguard.assert(
                decoded != null,
                "INV-EMU-002: non-32-bit instr matches decodeCompressedMemOp",
            );
            const got = decoded.?;
            ziguard.assert(
                got.kind == exp.kind and got.reg == exp.reg and
                    got.rs1 == exp.rs1 and got.imm == exp.imm and
                    got.width == exp.width and got.insn_len == 2,
                "INV-EMU-002: compressed dispatch preserves all fields",
            );
        } else {
            ziguard.assert(
                decoded == null,
                "INV-EMU-002: invalid compressed instr returns null",
            );
        }
    } else {
        const opcode = instr & riscv.Instr.OPCODE_MASK;
        const funct3 = (instr >> riscv.Instr.FUNCT3_SHIFT) &
            riscv.Instr.FUNCT3_MASK;

        if (decoded) |op| {
            ziguard.assert(
                op.insn_len == riscv.Instr.INSN_SIZE_BYTES,
                "INV-EMU-002: 32-bit load/store reports 4-byte insn_len",
            );
            ziguard.assert(
                op.reg < 32 and op.rs1 < 32,
                "INV-EMU-002: 32-bit decoded registers fit within x0..x31",
            );
            ziguard.assert(
                op.imm >= -2048 and op.imm <= 2047,
                "INV-EMU-002: 32-bit load/store immediate in [-2048, 2047]",
            );
            ziguard.assert(
                op.width == 1 or op.width == 2 or op.width == 4 or
                    op.width == 8,
                "INV-EMU-002: 32-bit access width is 1, 2, 4, or 8 bytes",
            );
            if (op.kind == .load) {
                ziguard.assert(
                    opcode == mmio.OPCODE_LOAD and funct3 <= mmio.FUNCT3_LWU,
                    "INV-EMU-002: decoded 32-bit load has valid LOAD funct3",
                );
                const want_u = (funct3 == mmio.FUNCT3_LBU or
                    funct3 == mmio.FUNCT3_LHU or
                    funct3 == mmio.FUNCT3_LWU);
                ziguard.assert(
                    op.unsigned == want_u,
                    "INV-EMU-002: load signedness matches exact funct3",
                );
            } else {
                ziguard.assert(
                    opcode == mmio.OPCODE_STORE and funct3 <= mmio.FUNCT3_SD,
                    "INV-EMU-002: decoded 32-bit store has valid STORE funct3",
                );
            }
        } else {
            const valid_load =
                opcode == mmio.OPCODE_LOAD and funct3 <= mmio.FUNCT3_LWU;
            const valid_store =
                opcode == mmio.OPCODE_STORE and funct3 <= mmio.FUNCT3_SD;
            ziguard.assert(
                !valid_load and !valid_store,
                "INV-EMU-002: 32-bit decoder rejects only invalid ops",
            );
        }
    }

    ziguard.cover(is_32bit and decoded != null and decoded.?.kind == .load and
        decoded.?.unsigned and decoded.?.width == 1);
    ziguard.cover(is_32bit and decoded != null and decoded.?.kind == .load and
        !decoded.?.unsigned and decoded.?.width == 8);
    ziguard.cover(is_32bit and decoded != null and decoded.?.kind == .store and
        decoded.?.width == 4);
    ziguard.cover(is_32bit and decoded == null);
    ziguard.cover(!is_32bit and decoded != null);
    ziguard.cover(!is_32bit and decoded == null);
}
