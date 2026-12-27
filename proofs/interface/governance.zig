// Formal verification proofs for SBI governance argument packing (INV-ABI-001).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const gov = @import("interface").sbi.governance;

pub const panic = ziguard.panic;

pub export fn proof_ratify_arg_roundtrip() void {
    const target_cid = ziguard.any(u32);
    const op = ziguard.any(gov.CharterRatifyOp);
    const aux_cid = ziguard.any(u16);

    const raw = gov.packRatifyCharterArg(target_cid, op, aux_cid);
    const decoded = gov.unpackRatifyCharterArg(raw);

    ziguard.assert(
        decoded != null,
        "INV-ABI-001: packed ratify arg always unpacks",
    );
    const val = decoded.?;
    ziguard.assert(
        val.target_cid == target_cid,
        "INV-ABI-001: target_cid round-trips",
    );
    ziguard.assert(val.op == op, "INV-ABI-001: op round-trips");
    ziguard.assert(val.aux_cid == aux_cid, "INV-ABI-001: aux_cid round-trips");
    ziguard.assert(
        (raw >> 56) == 0,
        "INV-ABI-001: packed reserved top byte is zero",
    );

    ziguard.cover(op == .steward_default);
    ziguard.cover(op == .amend_charter);
    ziguard.cover(op == .host_shutdown);
}

pub export fn proof_ratify_arg_unpack_canonical() void {
    const raw = ziguard.any(u64);
    const hi_byte: u8 = @truncate(raw >> 56);
    const op_byte: u8 = @truncate(raw >> 32);
    const valid_op = std.enums.fromInt(gov.CharterRatifyOp, op_byte) != null;

    const decoded = gov.unpackRatifyCharterArg(raw);
    if (decoded) |val| {
        ziguard.assert(
            hi_byte == 0,
            "INV-ABI-001: accepted raw has zero reserved byte",
        );
        ziguard.assert(
            valid_op,
            "INV-ABI-001: accepted raw has valid op tag",
        );
        const repacked = gov.packRatifyCharterArg(
            val.target_cid,
            val.op,
            val.aux_cid,
        );
        ziguard.assert(
            repacked == raw,
            "INV-ABI-001: canonical unpack re-packs identically",
        );
    } else {
        ziguard.assert(
            hi_byte != 0 or !valid_op,
            "INV-ABI-001: rejected raw has nonzero top byte or bad op",
        );
    }

    ziguard.cover(decoded != null);
    ziguard.cover(decoded == null and hi_byte != 0);
    ziguard.cover(decoded == null and hi_byte == 0 and !valid_op);
}
