// Formal verification proofs for DNS secret exfiltration Base32/hex DLP.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const exfil = ctl.dns.secret_exfil;

pub const panic = ziguard.panic;

fn isLowerBase32Char(ch: u8) bool {
    return (ch >= 'a' and ch <= 'z') or (ch >= '2' and ch <= '7');
}

pub export fn proof_encode_base32_lower_bounds_and_alphabet() void {
    // 5 bytes is one full 40-bit Base32 quantum (8 chars), exercising all
    // bit-alignment remainders (0, 1, 2, 3, 4, 5 bytes).
    var in_buf: [5]u8 = undefined;
    const in = ziguard.anySlice(&in_buf);
    var out_buf: [8]u8 = undefined;
    const cap = ziguard.anyRange(usize, 0, out_buf.len);

    const enc = exfil.encodeBase32Lower(in, out_buf[0..cap]);
    ziguard.assert(
        enc.len <= cap,
        "INV-DNS-005: Base32 output never exceeds destination capacity",
    );
    for (enc) |ch| {
        ziguard.assert(
            isLowerBase32Char(ch),
            "INV-DNS-005: Base32 output uses only lowercase RFC 4648 alphabet",
        );
    }
    const full_len: usize = (in.len * 8 + 4) / 5;
    const expected_len: usize = @min(full_len, cap);
    ziguard.assert(
        enc.len == expected_len,
        "INV-DNS-005: Base32 output length matches min(ceil(8n/5), cap)",
    );

    ziguard.cover(in.len == 5 and cap == 8 and enc.len == 8);
    ziguard.cover(in.len > 0 and cap < full_len);
    ziguard.cover(in.len == 0 and enc.len == 0);
}

pub export fn proof_normalize_alnum_lower_bounds() void {
    var in_buf: [12]u8 = undefined;
    const in = ziguard.anySlice(&in_buf);
    var out_buf: [8]u8 = undefined;
    const cap = ziguard.anyRange(usize, 0, out_buf.len);

    const norm = exfil.normalizeAlnumLower(in, out_buf[0..cap]);
    ziguard.assert(
        norm.len <= cap and norm.len <= in.len,
        "INV-DNS-005: normalized QNAME bounded by both input and output cap",
    );
    for (norm) |ch| {
        ziguard.assert(
            std.ascii.isLower(ch) or std.ascii.isDigit(ch),
            "INV-DNS-005: normalized QNAME holds only lowercase alphanumerics",
        );
    }

    ziguard.cover(norm.len > 0 and norm.len < in.len);
    ziguard.cover(norm.len == cap and cap > 0);
    ziguard.cover(norm.len == 0);
}

pub export fn proof_secret_exfil_detects_hex() void {
    // Symbolic 8-byte secret encoded as hex in a QNAME is always detected.
    var hex_sec: [8]u8 = .{ 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0 };
    hex_sec[0] = ziguard.any(u8);
    hex_sec[7] = ziguard.any(u8);
    var hex_enc: [16]u8 = undefined;
    _ = ctl.common.bytesToHex(&hex_sec, &hex_enc);

    var q_hex: [17]u8 = @splat('x');
    const pre_h = ziguard.anyRange(usize, 0, 1);
    inline for (0..16) |i| {
        q_hex[pre_h + i] = hex_enc[i];
    }
    ziguard.assert(
        exfil.hexContains(&q_hex, &hex_sec),
        "INV-DNS-005: hex-encoded 8-byte secret is always detected",
    );

    // Secrets shorter than 8 bytes never panic and return false.
    var short_buf: [7]u8 = undefined;
    const short_sec = ziguard.anySlice(&short_buf);
    ziguard.assert(
        !exfil.hexContains(&q_hex, short_sec),
        "INV-DNS-005: <8B secret safely returns false in hexContains",
    );

    ziguard.cover(pre_h == 0);
    ziguard.cover(pre_h == 1);
    ziguard.cover(short_sec.len == 0);
    ziguard.cover(short_sec.len == 7);
}

pub export fn proof_secret_exfil_detects_base32() void {
    // Symbolic 10-byte secret encoded as Base32 (split across DNS labels with
    // a dot and optional uppercase) is always detected after normalization.
    var b32_sec: [10]u8 = .{
        's', 'k', '-', 'd', 's', 'x', '-', 'm', 'a', 'i',
    };
    b32_sec[0] = ziguard.any(u8);
    var b32_enc: [16]u8 = undefined;
    const b32_slice = exfil.encodeBase32Lower(&b32_sec, &b32_enc);

    var raw_q: [17]u8 = undefined;
    inline for (0..8) |i| raw_q[i] = b32_slice[i];
    raw_q[8] = '.';
    inline for (0..8) |i| raw_q[9 + i] = b32_slice[8 + i];
    const upper = ziguard.any(bool);
    if (upper) raw_q[0] = std.ascii.toUpper(raw_q[0]);

    var norm_buf: [16]u8 = undefined;
    const norm_q = exfil.normalizeAlnumLower(&raw_q, &norm_buf);
    ziguard.assert(
        exfil.base32Contains(norm_q, &b32_sec),
        "INV-DNS-005: Base32-encoded 10-byte secret is always detected",
    );

    // Secrets shorter than 10 bytes never panic and return false.
    ziguard.assert(
        !exfil.base32Contains(norm_q, b32_sec[0..9]),
        "INV-DNS-005: <10B secret safely returns false in base32Contains",
    );

    ziguard.cover(upper);
    ziguard.cover(!upper);
    ziguard.cover(b32_sec[0] == 0);
    ziguard.cover(b32_sec[0] == 0xff);
}
