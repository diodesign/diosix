// Formal verification proofs for libdiosix C ABI handles, slicing, & gates.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const lib = @import("libdiosix");
const handle = lib.c_abi_handle;

pub const panic = ziguard.panic;

pub export fn proof_ctrl_and_handle_roundtrip() void {
    // 1. Control word bitfield bijection across all u32 values.
    const state = ziguard.any(u2);
    const in_flight = ziguard.any(u14);
    const gen = ziguard.any(u16);
    const packed_w = handle.packCtrl(state, in_flight, gen);

    ziguard.assert(
        handle.ctrlState(packed_w) == state,
        "INV-LIB-004: packCtrl/ctrlState round-trip is exact",
    );
    ziguard.assert(
        handle.ctrlInFlight(packed_w) == in_flight,
        "INV-LIB-004: packCtrl/ctrlInFlight round-trip is exact",
    );
    ziguard.assert(
        handle.ctrlGen(packed_w) == gen,
        "INV-LIB-004: packCtrl/ctrlGen round-trip is exact",
    );

    const raw_w = ziguard.any(u32);
    ziguard.assert(
        handle.packCtrl(
            handle.ctrlState(raw_w),
            handle.ctrlInFlight(raw_w),
            handle.ctrlGen(raw_w),
        ) == raw_w,
        "INV-LIB-004: ctrl bitfields partition all 32 bits without loss",
    );

    // 2. Generation counter never wraps to zero sentinel.
    const ng = handle.nextGen(gen);
    ziguard.assert(
        ng != 0,
        "INV-LIB-005: nextGen never produces reserved generation 0",
    );
    if (gen < handle.GEN_MAX) {
        ziguard.assert(
            ng == gen + 1,
            "INV-LIB-005: nextGen increments below GEN_MAX",
        );
    } else {
        ziguard.assert(
            ng == 1,
            "INV-LIB-005: nextGen wraps GEN_MAX to 1",
        );
    }

    // 3. Tagged opaque handle encode/decode bijection and forgery rejection.
    const idx = ziguard.anyRange(usize, 0, handle.MAX_CONTEXTS - 1);
    const hgen = ziguard.anyRange(u16, 1, handle.GEN_MAX);
    const h = handle.encodeHandle(idx, hgen);
    const dec = handle.decodeHandleBits(h);
    ziguard.assert(
        dec != null and dec.?.idx == idx and dec.?.gen == hgen,
        "INV-LIB-006: valid encoded handle decodes exact idx and gen",
    );

    // Null handle and zero-generation encoded handle must fail closed.
    ziguard.assert(
        handle.decodeHandleBits(null) == null,
        "INV-LIB-006: decodeHandleBits rejects null pointer",
    );
    ziguard.assert(
        handle.decodeHandleBits(handle.encodeHandle(idx, 0)) == null,
        "INV-LIB-006: decodeHandleBits rejects zero generation handle",
    );

    // Any bit flip in tag/alignment bits rejects the forged handle.
    const flip_pick = ziguard.anyRange(u8, 0, 2);
    const raw_bits = @intFromPtr(h);
    const forged_bits: usize = switch (flip_pick) {
        0 => raw_bits | 0x1,
        1 => raw_bits ^ (@as(usize, 1) << 25),
        else => raw_bits ^ (@as(usize, 1) << 32),
    };
    ziguard.assert(
        handle.decodeHandleBits(@ptrFromInt(forged_bits)) == null,
        "INV-LIB-006: decodeHandleBits rejects unaligned or mistagged handle",
    );

    ziguard.cover(gen == handle.GEN_MAX);
    ziguard.cover(gen == 0);
    ziguard.cover(idx == 0 and flip_pick == 0);
    ziguard.cover(idx == handle.MAX_CONTEXTS - 1 and flip_pick == 2);
}

pub export fn proof_slice_and_gates_fail_closed() void {
    // 1. sliceMut / sliceConst / sliceFromU64 / sliceTyped null & overflow.
    const len = ziguard.any(usize);
    const null_mut = handle.sliceMut(null, len);
    const null_const = handle.sliceConst(null, len);
    const null_typed = handle.sliceTyped(lib.ChildSummary, null, len);
    if (len == 0) {
        ziguard.assert(
            null_mut != null and null_mut.?.len == 0 and
                null_const != null and null_const.?.len == 0 and
                null_typed != null and null_typed.?.len == 0,
            "INV-LIB-007: zero-length slices succeed with empty slice",
        );
    } else {
        ziguard.assert(
            null_mut == null and null_const == null and null_typed == null,
            "INV-LIB-007: non-zero slice with null pointer fails closed",
        );
    }

    var local_buf: [8]u8 = @splat(0);
    const ok_len = ziguard.anyRange(usize, 0, local_buf.len);
    const ok_mut = handle.sliceMut(&local_buf, ok_len);
    ziguard.assert(
        ok_mut != null and ok_mut.?.len == ok_len,
        "INV-LIB-007: valid stack buffer slice succeeds with exact length",
    );

    // Typed element multiplication overflow must fail closed.
    var summaries: [2]lib.ChildSummary = @splat(.{});
    const huge_count = ziguard.anyRange(
        usize,
        (std.math.maxInt(usize) / @sizeOf(lib.ChildSummary)) + 1,
        std.math.maxInt(usize),
    );
    ziguard.assert(
        handle.sliceTyped(lib.ChildSummary, &summaries, huge_count) == null,
        "INV-LIB-007: sliceTyped rejects count * sizeof(T) overflow",
    );

    // Overflowing address + length must fail closed in sliceFromU64.
    const hi_ptr = ziguard.anyRange(
        u64,
        std.math.maxInt(u64) - 16,
        std.math.maxInt(u64),
    );
    const hi_len = ziguard.anyRange(u64, 32, 128);
    ziguard.assert(
        handle.sliceFromU64(hi_ptr, hi_len) == null,
        "INV-LIB-007: sliceFromU64 rejects wraparound ptr + len overflow",
    );
    ziguard.assert(
        handle.sliceFromU64(0, 0) != null,
        "INV-LIB-007: sliceFromU64 accepts zero-length empty slice",
    );

    // 2. validateRunPtrs pointer/size consistency gate.
    const ep = ziguard.any(u64);
    const es = ziguard.any(u64);
    const dp = ziguard.any(u64);
    const ds = ziguard.any(u64);
    const run_ok = handle.validateRunPtrs(ep, es, dp, ds);
    const exp_ok = ((es == 0 and ep == 0) or (es > 0 and ep != 0)) and
        (ds == 0 or dp != 0);
    ziguard.assert(
        run_ok == exp_ok,
        "INV-LIB-008: validateRunPtrs enforces exact ptr/len consistency",
    );

    // 3. mapErr and strerror totality.
    const err_pick = ziguard.anyRange(u8, 0, 10);
    const zerr: anyerror = switch (err_pick) {
        0 => error.DeviceNotFound,
        1 => error.PermissionDenied,
        2 => error.NotSupported,
        3 => error.WouldBlock,
        4 => error.InvalidArg,
        5 => error.OutOfMemory,
        6 => error.Busy,
        7 => error.Interrupted,
        8 => error.BadAddress,
        9 => error.AlreadyExists,
        else => error.HypercallFailed,
    };
    const code = handle.mapErr(zerr);
    ziguard.assert(
        code < 0 and code >= handle.ERR_ALREADY_EXISTS,
        "INV-LIB-009: mapErr maps all errors to negative C ABI status codes",
    );
    const sym_code = ziguard.any(c_int);
    const msg = handle.strerror(sym_code);
    ziguard.assert(
        msg[0] != 0,
        "INV-LIB-009: strerror always returns non-empty C string",
    );

    ziguard.cover(len == 0 and run_ok);
    ziguard.cover(len > 0 and !run_ok);
    ziguard.cover(err_pick == 10 and sym_code == handle.OK);
    ziguard.cover(sym_code == -999);
}
