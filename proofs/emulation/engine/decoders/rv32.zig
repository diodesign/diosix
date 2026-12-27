// Formal verification proofs for the RV32/RV32C instruction decoder.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const rv32 = @import("emulation").decoder_rv32;

pub const panic = ziguard.panic;

pub export fn proof_decompress_rvc_total() void {
    const code16 = ziguard.any(u16);
    const decomp = rv32.decompressRvc(code16);

    if (code16 == 0x0000) {
        ziguard.assert(
            decomp == null,
            "INV-EMU-001: 0x0000 compressed halfword is illegal",
        );
    }
    if ((code16 & 0x3) == 0x3) {
        ziguard.assert(
            decomp == null,
            "INV-EMU-001: 32-bit quadrant 0b11 returns null from RVC",
        );
    }
    if (decomp) |word| {
        ziguard.assert(
            (word & 0x3) == 0x3,
            "INV-EMU-001: decompressed instruction is 32-bit encoded",
        );
    }

    ziguard.cover(decomp != null);
    ziguard.cover(decomp == null and (code16 & 0x3) != 0x3);
    ziguard.cover(code16 == 0x0000);
}

pub export fn proof_decode_rv32_total() void {
    const raw = ziguard.any(u32);
    const dec = rv32.decode(raw);
    const is_rvc = (raw & 0x3) != 0x3;

    if (is_rvc) {
        ziguard.assert(dec.len == 2, "INV-EMU-001: RVC decodes with length 2");
    } else {
        ziguard.assert(dec.len == 4, "INV-EMU-001: RV32 decodes with length 4");
    }
    if ((raw & 0xffff) == 0x0000) {
        ziguard.assert(
            dec.insn == .unknown,
            "INV-EMU-001: zero halfword decodes to unknown",
        );
    }

    switch (dec.insn) {
        .addi => |x| ziguard.assert(
            x.imm >= -2048 and x.imm <= 2047,
            "INV-EMU-001: I-type immediate in 12-bit signed range",
        ),
        .sw => |x| ziguard.assert(
            x.offset >= -2048 and x.offset <= 2047,
            "INV-EMU-001: S-type immediate in 12-bit signed range",
        ),
        .beq => |x| ziguard.assert(
            x.offset >= -4096 and x.offset <= 4094 and (x.offset & 1) == 0,
            "INV-EMU-001: B-type immediate in aligned 13-bit signed range",
        ),
        .lui => |x| ziguard.assert(
            x.imm >= -524288 and x.imm <= 524287,
            "INV-EMU-001: U-type immediate in 20-bit signed range",
        ),
        .jal => |x| ziguard.assert(
            x.offset >= -1048576 and x.offset <= 1048574 and
                (x.offset & 1) == 0,
            "INV-EMU-001: J-type immediate in aligned 21-bit signed range",
        ),
        else => {},
    }

    ziguard.cover(is_rvc and dec.insn != .unknown);
    ziguard.cover(!is_rvc and dec.insn != .unknown);
    ziguard.cover(dec.insn == .unknown);
}

pub export fn proof_sign_extend_bounds() void {
    const bits = ziguard.anyRange(u6, 1, 31);
    const val = ziguard.any(u32);
    const b5: u5 = @intCast(bits);
    const low_mask: u32 = (@as(u32, 1) << b5) - 1;
    const masked = val & low_mask;

    const ext = rv32.signExtend(masked, bits);
    const sign_shift: u5 = @intCast(bits - 1);
    const sign_bit = (masked >> sign_shift) & 1;

    if (sign_bit == 1) {
        ziguard.assert(
            ext < 0,
            "INV-EMU-001: signExtend negative when sign bit set",
        );
    } else {
        ziguard.assert(
            ext >= 0,
            "INV-EMU-001: signExtend non-negative when sign bit clear",
        );
    }
    const expected_bits: u32 = if (sign_bit == 1)
        masked | ~low_mask
    else
        masked;
    ziguard.assert(
        @as(u32, @bitCast(ext)) == expected_bits,
        "INV-EMU-001: signExtend replicates sign bit across upper bits",
    );

    ziguard.cover(bits == 12 and sign_bit == 1);
    ziguard.cover(bits == 13 and sign_bit == 0);
    ziguard.cover(bits == 21 and sign_bit == 1);
}
