// Cryptographic Context, KDF & Signing Preimage for Failover v2 (DSX-007).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

const MLKem1024 = std.crypto.kem.ml_kem.MLKem1024;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const Sha384 = std.crypto.hash.sha2.Sha384;
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(
    std.crypto.auth.hmac.sha2.HmacSha384,
);

pub const FAILOVER_ENVELOPE_VERSION: u32 = 2;
const BUNDLE_AAD_PREFIX = "diosix-failover-aad-v2:";
const BUNDLE_SIGN_DOMAIN = "diosix-failover-bundle-v2:";
const BUNDLE_HKDF_SALT = "diosix-failover-hkdf-v2";
const BUNDLE_HKDF_PREFIX = "diosix-failover-kdf-v2:";

pub const FailoverCryptoCtx = struct {
    hkdf_info: [48]u8,
    aad: [48]u8,
};

pub fn computeFailoverContext(
    ts_be: *const [8]u8,
    epoch_be: *const [8]u8,
    rec_kem_pk: *const [MLKem1024.PublicKey.encoded_length]u8,
    kem_ct: *const [MLKem1024.ciphertext_length]u8,
    nonce: *const [Aes256Gcm.nonce_length]u8,
) FailoverCryptoCtx {
    var kh = Sha384.init(.{});
    kh.update(BUNDLE_HKDF_PREFIX);
    kh.update(ts_be);
    kh.update(epoch_be);
    kh.update(rec_kem_pk);
    kh.update(kem_ct);
    kh.update(nonce);

    var ah = Sha384.init(.{});
    ah.update(BUNDLE_AAD_PREFIX);
    ah.update(ts_be);
    ah.update(epoch_be);
    ah.update(rec_kem_pk);
    ah.update(kem_ct);

    var out: FailoverCryptoCtx = undefined;
    kh.final(&out.hkdf_info);
    ah.final(&out.aad);
    return out;
}

pub fn deriveBundleAesKey(
    shared: *const [MLKem1024.shared_length]u8,
    hkdf_info: *const [48]u8,
) [Aes256Gcm.key_length]u8 {
    var prk = HkdfSha384.extract(BUNDLE_HKDF_SALT, shared);
    defer std.crypto.secureZero(u8, &prk);
    var out: [Aes256Gcm.key_length]u8 = undefined;
    HkdfSha384.expand(&out, hkdf_info, prk);
    return out;
}

pub fn buildSigMsgAlloc(
    allocator: std.mem.Allocator,
    ts_be: *const [8]u8,
    epoch_be: *const [8]u8,
    rec_kem_pk: *const [MLKem1024.PublicKey.encoded_length]u8,
    kem_ct: []const u8,
    nonce: []const u8,
    ct_tag: []const u8,
) ![]u8 {
    const total = BUNDLE_SIGN_DOMAIN.len + 8 + 8 + rec_kem_pk.len +
        kem_ct.len + nonce.len + ct_tag.len;
    const out = try allocator.alloc(u8, total);
    var pos: usize = 0;
    const parts = [_][]const u8{
        BUNDLE_SIGN_DOMAIN,
        ts_be,
        epoch_be,
        rec_kem_pk,
        kem_ct,
        nonce,
        ct_tag,
    };
    for (parts) |p| {
        @memcpy(out[pos..][0..p.len], p);
        pos += p.len;
    }
    return out;
}

test "swarm/failover/crypto: binds epoch & timestamp into context" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const ts1: [8]u8 = @splat(1);
    const ep1: [8]u8 = @splat(1);
    const ep2: [8]u8 = @splat(2);
    const pk: [MLKem1024.PublicKey.encoded_length]u8 = @splat(0xaa);
    const ct: [MLKem1024.ciphertext_length]u8 = @splat(0xbb);
    const n: [Aes256Gcm.nonce_length]u8 = @splat(0xcc);
    const c1 = computeFailoverContext(&ts1, &ep1, &pk, &ct, &n);
    const c2 = computeFailoverContext(&ts1, &ep2, &pk, &ct, &n);
    try t.expect(!std.mem.eql(u8, &c1.hkdf_info, &c2.hkdf_info));
    try t.expect(!std.mem.eql(u8, &c1.aad, &c2.aad));
}
