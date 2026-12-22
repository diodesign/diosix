// ECDSA P-256 / P-384 Wire Key Extraction, DER Parsing & Low-S Helpers.
//
// Shared by `passkey/verify.zig` (`GAP-053`: FIDO2 DER/high-S normalization
// and P-384 96-byte raw fallback).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const passkey = @import("../passkey.zig");

const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;

pub const P384_HALF_N = [48]u8{
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xe3, 0xb1, 0xa6, 0xc0, 0xfa, 0x1b, 0x96, 0xef,
    0xac, 0x0d, 0x06, 0xd9, 0x24, 0x58, 0x53, 0xbd,
    0x76, 0x76, 0x0c, 0xb5, 0x66, 0x62, 0x94, 0xb9,
};

pub const P256_HALF_N = [32]u8{
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42,
    0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
};

pub const P256_ORDER = [32]u8{
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
};

pub fn subtractOrder256(s: [32]u8) [32]u8 {
    var out: [32]u8 = undefined;
    var borrow: u16 = 0;
    var i: usize = 32;
    while (i > 0) {
        i -= 1;
        const top: u16 = P256_ORDER[i];
        const sub: u16 = @as(u16, s[i]) + borrow;
        if (top >= sub) {
            out[i] = @intCast(top - sub);
            borrow = 0;
        } else {
            out[i] = @intCast(top + 256 - sub);
            borrow = 1;
        }
    }
    return out;
}

pub fn isLowS(s: []const u8, half_n: []const u8) bool {
    if (s.len != half_n.len or std.mem.allEqual(u8, s, 0)) return false;
    return std.mem.order(u8, s, half_n) != .gt;
}

pub fn isStrictDerSequence(dec: []const u8) bool {
    if (dec.len < 8 or dec[0] != 0x30) return false;
    var off: usize = 1;
    var seq_len: usize = 0;
    if (dec[off] & 0x80 == 0) {
        seq_len = dec[off];
        off += 1;
    } else if (dec[off] == 0x81 and off + 1 < dec.len and
        dec[off + 1] >= 128)
    {
        seq_len = dec[off + 1];
        off += 2;
    } else return false;
    return off + seq_len == dec.len and off < dec.len and dec[off] == 0x02;
}

pub fn extractEcdsaP256FromWireBlob(
    wire_blob: []const u8,
    expected_kt: []const u8,
    has_sk_app: bool,
    out_app: ?[]u8,
    out_app_len: ?*usize,
) ?[passkey.ECDSA_P256_SEC1_LEN]u8 {
    var off: usize = 0;
    const kt = passkey.readWireField(wire_blob, &off) orelse return null;
    if (!std.mem.eql(u8, kt, expected_kt)) return null;
    const curve = passkey.readWireField(wire_blob, &off) orelse return null;
    if (!std.mem.eql(u8, curve, "nistp256")) return null;
    const sec1 = passkey.readWireField(wire_blob, &off) orelse return null;
    if (sec1.len != passkey.ECDSA_P256_SEC1_LEN) return null;
    _ = EcdsaP256.PublicKey.fromSec1(sec1) catch return null;
    if (has_sk_app) {
        const app = passkey.readWireField(wire_blob, &off) orelse return null;
        if (app.len == 0 or app.len > 256) return null;
        if (out_app) |dst| {
            if (app.len > dst.len) return null;
            @memcpy(dst[0..app.len], app);
            if (out_app_len) |l| l.* = app.len;
        }
    }
    if (off != wire_blob.len) return null;
    return sec1[0..passkey.ECDSA_P256_SEC1_LEN].*;
}

/// Parses a CNSA 1.0 ECDSA P-384 signature (DER with 96-byte raw fallback).
pub fn parseEcdsaP384Sig(dec: []const u8) ?EcdsaP384.Signature {
    if (isStrictDerSequence(dec)) {
        if (EcdsaP384.Signature.fromDer(dec)) |der_sig| {
            return der_sig;
        } else |_| if (dec.len == passkey.ECDSA_P384_SIG_LEN) {
            return EcdsaP384.Signature.fromBytes(
                dec[0..passkey.ECDSA_P384_SIG_LEN].*,
            );
        } else return null;
    }
    if (dec.len == passkey.ECDSA_P384_SIG_LEN) {
        return EcdsaP384.Signature.fromBytes(
            dec[0..passkey.ECDSA_P384_SIG_LEN].*,
        );
    }
    return null;
}

/// Parses a FIDO2 ECDSA P-256 signature (DER or raw 64B) and normalizes high-S.
pub fn parseFido2EcdsaSig(sig_part: []const u8) ?EcdsaP256.Signature {
    var sig = blk: {
        if (isStrictDerSequence(sig_part)) {
            if (EcdsaP256.Signature.fromDer(sig_part)) |der_sig| {
                break :blk der_sig;
            } else |_| if (sig_part.len == 64) {
                break :blk EcdsaP256.Signature.fromBytes(sig_part[0..64].*);
            } else return null;
        }
        if (sig_part.len == 64) {
            break :blk EcdsaP256.Signature.fromBytes(sig_part[0..64].*);
        }
        return null;
    };
    if (std.mem.allEqual(u8, &sig.s, 0) or
        std.mem.order(u8, &sig.s, &P256_ORDER) != .lt) return null;
    if (!isLowS(&sig.s, &P256_HALF_N)) sig.s = subtractOrder256(sig.s);
    return sig;
}

test "passkey/ecdsa: GAP-053 DER/high-S FIDO2 & P-384 96B raw fallback" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const p256_kp = try EcdsaP256.KeyPair.generateDeterministic(@splat(0x7c));
    var p256_sig = try p256_kp.sign("test-fido2", null);
    if (isLowS(&p256_sig.s, &P256_HALF_N)) {
        p256_sig.s = subtractOrder256(p256_sig.s);
    }
    const raw64 = p256_sig.toBytes();
    const norm_raw = parseFido2EcdsaSig(&raw64).?;
    try t.expect(isLowS(&norm_raw.s, &P256_HALF_N));
    var der_buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
    const der = p256_sig.toDer(&der_buf);
    const norm_der = parseFido2EcdsaSig(der).?;
    try t.expect(isLowS(&norm_der.s, &P256_HALF_N));

    // P-384 raw 96B starting with 0x30 0x5e 0x02 falls back to raw bytes.
    var tricky: [passkey.ECDSA_P384_SIG_LEN]u8 = @splat(0x11);
    tricky[0] = 0x30;
    tricky[1] = 0x5e;
    tricky[2] = 0x02;
    try t.expect(parseEcdsaP384Sig(&tricky) != null);
}
