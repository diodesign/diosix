// Formal verification proofs for SBI containment and RISC-V cause decoding.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const iface = @import("interface");
const sbi = iface.sbi;
const riscv = iface.riscv;

pub const panic = ziguard.panic;

pub export fn proof_effective_mode_fail_closed() void {
    const raw = ziguard.any(u8);
    const args = sbi.ContainmentArgs{ .effective_mode = raw };
    const mode = args.effectiveMode();
    const known = std.enums.fromInt(sbi.ContainmentMode, raw);

    if (known) |expected| {
        ziguard.assert(
            mode == expected,
            "INV-ABI-002: known containment mode preserved",
        );
    } else {
        ziguard.assert(
            mode == .jail,
            "INV-ABI-002: unknown containment byte fails closed to jail",
        );
    }

    ziguard.cover(mode == .normal);
    ziguard.cover(mode == .restricted);
    ziguard.cover(known != null and mode == .jail);
    ziguard.cover(known == null and mode == .jail);
}

pub export fn proof_riscv_to_cause_total() void {
    const raw = ziguard.any(usize);
    const cause = riscv.toCause(raw);
    const known = std.enums.fromInt(riscv.Cause, raw);

    if (known) |expected| {
        ziguard.assert(
            cause == expected,
            "INV-ABI-002: declared RISC-V cause preserved",
        );
    } else {
        ziguard.assert(
            cause == .unknown,
            "INV-ABI-002: unknown trap cause maps to unknown without panic",
        );
    }

    ziguard.cover(cause == .illegal_instruction);
    ziguard.cover(cause == .machine_timer);
    ziguard.cover(known == null and cause == .unknown);
}
