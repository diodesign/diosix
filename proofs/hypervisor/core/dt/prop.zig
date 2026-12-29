// Formal verification proofs for DTB property encoding, alignment, and
// ByteWriter bounds (`mmode-fdt-discovery`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const dt_prop = @import("hv").dt_prop;

pub const panic = ziguard.panic;

pub export fn proof_dt_prop_alignment_and_bytes() void {
    // 1. alignUpU32 / alignToNextU32 / isAlignedU32 exact invariants.
    const addr = ziguard.anyRange(usize, 0, std.math.maxInt(usize) - 4);
    const up = dt_prop.alignUpU32(addr);
    const next = dt_prop.alignToNextU32(addr);

    ziguard.assert(
        dt_prop.isAlignedU32(up) and up >= addr and up - addr < 4,
        "INV-DTP-001: alignUpU32 yields smallest 4-byte aligned addr >= input",
    );
    ziguard.assert(
        dt_prop.isAlignedU32(next) and next > addr and next - addr <= 4,
        "INV-DTP-001: alignToNextU32 advances strictly to next 4-byte mark",
    );
    ziguard.assert(
        dt_prop.isAlignedU32(addr) == (up == addr),
        "INV-DTP-001: alignUpU32 is identity iff already 4-byte aligned",
    );

    // 2. ByteWriter big-endian writes, padToU32, and alterU32 bounds/overflow.
    var backing: [24]u8 = @splat(0);
    var empty_fba = std.heap.FixedBufferAllocator.init(&.{});
    var bw = dt_prop.ByteWriter{
        .buffer = &backing,
        .len = 0,
        .allocator = empty_fba.allocator(),
    };

    const w32 = ziguard.any(u32);
    const w64 = ziguard.any(u64);
    const b0 = ziguard.any(u8);
    bw.addU32(w32) catch unreachable;
    bw.addU64(w64) catch unreachable;
    bw.addU8(b0) catch unreachable;
    ziguard.assert(
        bw.len == 13 and dt_prop.readBeU32(bw.buffer[0..4]) == w32 and
            dt_prop.readBeU64(bw.buffer[4..12]) == w64 and bw.buffer[12] == b0,
        "INV-DTP-002: ByteWriter round-trips big-endian u32, u64, and u8",
    );

    bw.padToU32() catch unreachable;
    ziguard.assert(
        bw.len == 16 and dt_prop.isAlignedU32(bw.len) and
            bw.buffer[13] == 0 and bw.buffer[14] == 0 and bw.buffer[15] == 0,
        "INV-DTP-002: padToU32 zero-pads cleanly to 4-byte boundary",
    );

    const alt_off = ziguard.any(usize);
    const alt_val = ziguard.any(u32);
    const alt_end = std.math.add(usize, alt_off, 4) catch null;
    var alt_ok = false;
    var alt_oob = false;
    if (bw.alterU32(alt_off, alt_val)) |_| {
        alt_ok = true;
        ziguard.assert(
            alt_end != null and alt_end.? <= bw.len,
            "INV-DTP-003: alterU32 succeeds only within written byte range",
        );
        ziguard.assert(
            dt_prop.readBeU32(bw.buffer[alt_off..][0..4]) == alt_val,
            "INV-DTP-003: alterU32 updates exact target big-endian word",
        );
    } else |err| {
        alt_oob = true;
        ziguard.assert(
            err == dt_prop.DeviceTreeError.OutOfBoundsWrite and
                (alt_end == null or alt_end.? > bw.len),
            "INV-DTP-003: alterU32 fails closed on overflow or OOB offset",
        );
    }

    // 3. ensureCapacity rejects integer overflow without panicking.
    const cap_res = bw.ensureCapacity(std.math.maxInt(usize));
    ziguard.assert(
        cap_res == error.Overflow,
        "INV-DTP-003: ensureCapacity fails closed on length overflow",
    );

    ziguard.cover(dt_prop.isAlignedU32(addr));
    ziguard.cover(!dt_prop.isAlignedU32(addr));
    ziguard.cover(alt_ok);
    ziguard.cover(alt_oob and alt_end == null);
    ziguard.cover(alt_oob and alt_end != null);
}

pub export fn proof_dt_prop_encoding_roundtrip() void {
    var heap_mem: [128]u8 = @splat(0);
    var fba = std.heap.FixedBufferAllocator.init(&heap_mem);
    const alloc = fba.allocator();

    // 1. Empty property fails closed on all typed conversions.
    const empty = dt_prop.DeviceTreeProperty.empty;
    ziguard.assert(
        empty.size() == 0,
        "INV-DTP-004: empty DeviceTreeProperty has zero size",
    );
    const e_u32 = if (empty.asU32()) |_| false else |_| true;
    const e_txt = if (empty.asText()) |_| false else |_| true;
    ziguard.assert(
        e_u32 and e_txt,
        "INV-DTP-004: empty DeviceTreeProperty rejects typed conversions",
    );

    // 2. fromU32 / asU32 exact roundtrip.
    const v32 = ziguard.any(u32);
    var p32 = dt_prop.DeviceTreeProperty.fromU32(alloc, v32) catch unreachable;
    ziguard.assert(
        p32.size() == 4,
        "INV-DTP-005: fromU32 allocates exactly 4 big-endian bytes",
    );
    const got32 = p32.asU32() catch unreachable;
    ziguard.assert(
        got32 == v32,
        "INV-DTP-005: fromU32 -> asU32 roundtrip is exact",
    );

    // 3. fromMultiU32 / asMultiU32 and fromMultiU64 / asMultiU64 roundtrips.
    const m32_in = [_]u32{ ziguard.any(u32), ziguard.any(u32) };
    var pm32 = dt_prop.DeviceTreeProperty.fromMultiU32(
        alloc,
        &m32_in,
    ) catch unreachable;
    const m32_out = pm32.asMultiU32(alloc) catch unreachable;
    ziguard.assert(
        m32_out.len == 2 and m32_out[0] == m32_in[0] and
            m32_out[1] == m32_in[1],
        "INV-DTP-005: fromMultiU32 -> asMultiU32 preserves all elements",
    );

    const m64_in = [_]u64{ziguard.any(u64)};
    var pm64 = dt_prop.DeviceTreeProperty.fromMultiU64(
        alloc,
        &m64_in,
    ) catch unreachable;
    const m64_out = pm64.asMultiU64(alloc) catch unreachable;
    ziguard.assert(
        m64_out.len == 1 and m64_out[0] == m64_in[0],
        "INV-DTP-005: fromMultiU64 -> asMultiU64 preserves element",
    );

    // 4. asText stops at first NUL byte without OOB; short bytes reject asU32.
    var raw_txt: [4]u8 = undefined;
    for (0..4) |i| raw_txt[i] = ziguard.any(u8);
    const raw_len = ziguard.anyRange(usize, 0, 4);
    const prop_raw = dt_prop.DeviceTreeProperty{ .data = raw_txt[0..raw_len] };
    const txt = prop_raw.asText() catch unreachable;
    ziguard.assert(
        txt.len <= raw_len,
        "INV-DTP-006: asText never exceeds underlying byte slice",
    );
    for (0..txt.len) |i| {
        ziguard.assert(
            txt[i] != 0 and txt[i] == raw_txt[i],
            "INV-DTP-006: asText contains no NUL and matches prefix",
        );
    }
    if (txt.len < raw_len) {
        ziguard.assert(
            raw_txt[txt.len] == 0,
            "INV-DTP-006: asText stops at the first NUL terminator",
        );
    }
    if (raw_len < 4) {
        const short_err = if (prop_raw.asU32()) |_| false else |_| true;
        ziguard.assert(
            short_err,
            "INV-DTP-006: asU32 fails closed on buffers shorter than 4 bytes",
        );
    }

    const ch_cnt = dt_prop.countChar(raw_txt[0..raw_len], 0);
    ziguard.assert(
        ch_cnt <= raw_len and ((ch_cnt > 0) == (txt.len < raw_len)),
        "INV-DTP-006: countChar(NUL) agrees with asText truncation",
    );

    ziguard.cover(raw_len < 4);
    ziguard.cover(raw_len == 4 and txt.len == 4);
    ziguard.cover(txt.len < raw_len);
    ziguard.cover(v32 == 0);
    ziguard.cover(v32 != 0);
}
