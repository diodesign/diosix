// CNSA 2.0 Swarm Signcryption v3 (ML-DSA-87 + ML-KEM-1024 + AES-256-GCM).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const passkey = @import("../passkey.zig");
const sysconfig = @import("../sysconfig.zig");
pub const keys = @import("envelope/keys.zig");
pub const open_mod = @import("envelope/open.zig");
pub const replay = @import("envelope/replay.zig");

pub const MLDSA87 = keys.MLDSA87;
pub const MLKem1024 = keys.MLKem1024;
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(
    std.crypto.auth.hmac.sha2.HmacSha384,
);
const Sha384 = std.crypto.hash.sha2.Sha384;
pub const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;

pub const SIGN_SEED_BYTES = keys.SIGN_SEED_BYTES;
pub const SIGN_SEED_HEX_LEN = keys.SIGN_SEED_HEX_LEN;
pub const KEM_SEED_BYTES = keys.KEM_SEED_BYTES;
pub const KEM_SEED_HEX_LEN = keys.KEM_SEED_HEX_LEN;
pub const KEM_PUBKEY_LEN = keys.KEM_PUBKEY_LEN;
pub const KEM_PUBKEY_HEX_LEN = keys.KEM_PUBKEY_HEX_LEN;
pub const KEM_CT_LEN = keys.KEM_CT_LEN;
pub const KEM_CT_HEX_LEN = keys.KEM_CT_HEX_LEN;
pub const NONCE_LEN: usize = Aes256Gcm.nonce_length;
pub const TAG_LEN: usize = Aes256Gcm.tag_length;
pub const AES_KEY_LEN: usize = Aes256Gcm.key_length;
pub const MAX_PLAINTEXT_BYTES: usize = 128 * 1024;
pub const ENVELOPE_VERSION: u32 = 3;
pub const ENVELOPE_FRESH_WINDOW_SEC: i64 = 60;

pub const NodeIdentity = keys.NodeIdentity;
pub const KemIdentity = keys.KemIdentity;
pub const decodeFixedHex = keys.decodeFixedHex;
pub const loadSeedHexFile = keys.loadSeedHexFile;
pub const ensureNodeIdentityAtPaths = keys.ensureNodeIdentityAtPaths;
pub const ensureNodeIdentity = keys.ensureNodeIdentity;
pub const ensureKemIdentityAtPaths = keys.ensureKemIdentityAtPaths;
pub const ensureKemIdentity = keys.ensureKemIdentity;
pub const signWithSeed = keys.signWithSeed;
pub const signWithNodeKey = keys.signWithNodeKey;
pub const verifyMlDsa87Hex = keys.verifyMlDsa87Hex;

pub const openProposalChecked = open_mod.openProposalChecked;
pub const openProposalWithSeed = open_mod.openProposalWithSeed;
pub const openProposal = open_mod.openProposal;

const SIG_DOMAIN = "diosix-swarm-propose-v3:";
const HKDF_SALT = "diosix-swarm-mlkem1024-v3";
const KDF_CTX_PREFIX = "diosix-swarm-kdf-v3:";
const AAD_CTX_PREFIX = "diosix-swarm-aad-v3:";

pub const ProposeEnvelope = struct {
    version: u32 = 0,
    timestamp_sec: i64 = 0,
    sender_pubkey: []const u8 = "",
    recipient_kem_pubkey: []const u8 = "",
    kem_ct_hex: []const u8 = "",
    nonce_hex: []const u8 = "",
    tag_hex: []const u8 = "",
    ciphertext_hex: []const u8 = "",
    signature_hex: []const u8 = "",
};

const EnvelopeContext = struct {
    hkdf_info: [48]u8,
    aad: [48]u8,
};

pub fn computeEnvelopeContext(
    ts_be: *const [8]u8,
    sender_pk: *const [api.MISSION_PUBKEY_LEN]u8,
    rec_kem_pk: *const [KEM_PUBKEY_LEN]u8,
    kem_ct: *const [KEM_CT_LEN]u8,
) EnvelopeContext {
    var kh = Sha384.init(.{});
    kh.update(KDF_CTX_PREFIX);
    kh.update(ts_be);
    kh.update(sender_pk);
    kh.update(rec_kem_pk);
    kh.update(kem_ct);
    var ah = Sha384.init(.{});
    ah.update(AAD_CTX_PREFIX);
    ah.update(ts_be);
    ah.update(sender_pk);
    ah.update(rec_kem_pk);
    ah.update(kem_ct);
    var out: EnvelopeContext = undefined;
    kh.final(&out.hkdf_info);
    ah.final(&out.aad);
    return out;
}

pub fn deriveAesKey(
    shared_secret: *const [MLKem1024.shared_length]u8,
    hkdf_info: *const [48]u8,
) [AES_KEY_LEN]u8 {
    var prk = HkdfSha384.extract(HKDF_SALT, shared_secret);
    defer std.crypto.secureZero(u8, &prk);
    var out_key: [AES_KEY_LEN]u8 = undefined;
    HkdfSha384.expand(&out_key, hkdf_info, prk);
    return out_key;
}

pub fn buildSignatureInput(
    allocator: std.mem.Allocator,
    ts_be: *const [8]u8,
    sender_pk: *const [api.MISSION_PUBKEY_LEN]u8,
    rec_kem_pk: *const [KEM_PUBKEY_LEN]u8,
    kem_ct: *const [KEM_CT_LEN]u8,
    nonce: *const [NONCE_LEN]u8,
    tag: *const [TAG_LEN]u8,
    ct: []const u8,
) ![]u8 {
    const total = SIG_DOMAIN.len + 8 + api.MISSION_PUBKEY_LEN +
        KEM_PUBKEY_LEN + KEM_CT_LEN + NONCE_LEN + TAG_LEN + ct.len;
    const msg = try allocator.alloc(u8, total);
    var off: usize = 0;
    const parts = [_][]const u8{
        SIG_DOMAIN,
        ts_be,
        sender_pk,
        rec_kem_pk,
        kem_ct,
        nonce,
        tag,
        ct,
    };
    for (parts) |p| {
        @memcpy(msg[off..][0..p.len], p);
        off += p.len;
    }
    return msg;
}

pub fn sealProposalWithSeedAtTime(
    allocator: std.mem.Allocator,
    sender_seed: *const [SIGN_SEED_BYTES]u8,
    recipient_kem_pk_hex: []const u8,
    plaintext: []const u8,
    timestamp_sec: i64,
) ![]u8 {
    if (plaintext.len == 0 or plaintext.len > MAX_PLAINTEXT_BYTES) {
        return error.InvalidPlaintextSize;
    }
    var rec_pk_bytes: [KEM_PUBKEY_LEN]u8 = undefined;
    if (!decodeFixedHex(recipient_kem_pk_hex, &rec_pk_bytes)) {
        return error.InvalidRecipientKemKey;
    }
    const rec_pk = try MLKem1024.PublicKey.fromBytes(&rec_pk_bytes);

    var encaps_seed: [MLKem1024.encaps_seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &encaps_seed);
    try common.generateEntropyBytes(&encaps_seed);
    var enc = rec_pk.encapsDeterministic(&encaps_seed);
    defer std.crypto.secureZero(u8, &enc.shared_secret);

    var nonce: [NONCE_LEN]u8 = undefined;
    try common.generateEntropyBytes(&nonce);

    const kp = try allocator.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        allocator.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(sender_seed.*);
    const sender_pk = kp.public_key.toBytes();

    const ts_be: [8]u8 = @bitCast(std.mem.nativeToBig(i64, timestamp_sec));
    const ctx = computeEnvelopeContext(
        &ts_be,
        &sender_pk,
        &rec_pk_bytes,
        &enc.ciphertext,
    );
    var aes_key = deriveAesKey(&enc.shared_secret, &ctx.hkdf_info);
    defer std.crypto.secureZero(u8, &aes_key);

    const ct = try allocator.alloc(u8, plaintext.len);
    defer allocator.free(ct);
    var tag: [TAG_LEN]u8 = undefined;
    Aes256Gcm.encrypt(ct, &tag, plaintext, &ctx.aad, nonce, aes_key);

    const sig_msg = try buildSignatureInput(
        allocator,
        &ts_be,
        &sender_pk,
        &rec_pk_bytes,
        &enc.ciphertext,
        &nonce,
        &tag,
        ct,
    );
    defer allocator.free(sig_msg);
    const sig = try kp.sign(sig_msg, null);
    const sig_bytes = sig.toBytes();

    const sender_pk_hex = try allocator.alloc(u8, api.MISSION_PUBKEY_LEN * 2);
    defer allocator.free(sender_pk_hex);
    const rec_kem_hex = try allocator.alloc(u8, KEM_PUBKEY_HEX_LEN);
    defer allocator.free(rec_kem_hex);
    const ct_hex = try allocator.alloc(u8, ct.len * 2);
    defer allocator.free(ct_hex);
    const kem_ct_hex = try allocator.alloc(u8, KEM_CT_HEX_LEN);
    defer allocator.free(kem_ct_hex);
    const sig_hex = try allocator.alloc(u8, api.MISSION_SIG_LEN * 2);
    defer allocator.free(sig_hex);
    var nonce_hex: [NONCE_LEN * 2]u8 = undefined;
    var tag_hex: [TAG_LEN * 2]u8 = undefined;

    _ = common.bytesToHex(&sender_pk, sender_pk_hex);
    _ = common.bytesToHex(&rec_pk_bytes, rec_kem_hex);
    _ = common.bytesToHex(&enc.ciphertext, kem_ct_hex);
    _ = common.bytesToHex(&nonce, &nonce_hex);
    _ = common.bytesToHex(&tag, &tag_hex);
    _ = common.bytesToHex(ct, ct_hex);
    _ = common.bytesToHex(&sig_bytes, sig_hex);

    return std.fmt.allocPrint(
        allocator,
        "{{\"version\":3,\"timestamp_sec\":{d},\"sender_pubkey\":\"{s}\"," ++
            "\"recipient_kem_pubkey\":\"{s}\",\"kem_ct_hex\":\"{s}\"," ++
            "\"nonce_hex\":\"{s}\",\"tag_hex\":\"{s}\"," ++
            "\"ciphertext_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}",
        .{
            timestamp_sec,
            sender_pk_hex,
            rec_kem_hex,
            kem_ct_hex,
            &nonce_hex,
            &tag_hex,
            ct_hex,
            sig_hex,
        },
    );
}

pub fn sealProposalWithSeed(
    allocator: std.mem.Allocator,
    sender_seed: *const [SIGN_SEED_BYTES]u8,
    recipient_kem_pk_hex: []const u8,
    plaintext: []const u8,
) ![]u8 {
    return sealProposalWithSeedAtTime(
        allocator,
        sender_seed,
        recipient_kem_pk_hex,
        plaintext,
        common.nowUnixSec(),
    );
}

pub fn sealProposal(
    allocator: std.mem.Allocator,
    recipient_kem_pk_hex: []const u8,
    plaintext: []const u8,
) ![]u8 {
    _ = try ensureNodeIdentity();
    var seed: [SIGN_SEED_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try loadSeedHexFile(sysconfig.NODE_PRIVKEY_PATH, &seed);
    return sealProposalWithSeed(
        allocator,
        &seed,
        recipient_kem_pk_hex,
        plaintext,
    );
}

test "swarm/envelope: v3 signcryption, peer auth, stale & replay checks" {
    std.testing.refAllDecls(@This());
    _ = keys;
    _ = open_mod;
    _ = replay;
    const t = std.testing;
    const alloc = t.allocator;
    const sender_seed: [SIGN_SEED_BYTES]u8 = @splat(0x11);
    const rec_seed: [KEM_SEED_BYTES]u8 = @splat(0x22);
    const wrong_seed: [KEM_SEED_BYTES]u8 = @splat(0x33);

    const rec_kp = try alloc.create(MLKem1024.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&rec_kp.secret_key));
        alloc.destroy(rec_kp);
    }
    rec_kp.* = try MLKem1024.KeyPair.generateDeterministic(rec_seed);
    const rec_pk = rec_kp.public_key.toBytes();
    const rec_pk_hex = try alloc.alloc(u8, KEM_PUBKEY_HEX_LEN);
    defer alloc.free(rec_pk_hex);
    _ = common.bytesToHex(&rec_pk, rec_pk_hex);

    const body = "[charter]\nid = \"pqc-test\"\nversion = 2\n";
    const now_ts: i64 = 1_750_000_000;
    const sealed = try sealProposalWithSeedAtTime(
        alloc,
        &sender_seed,
        rec_pk_hex,
        body,
        now_ts,
    );
    defer alloc.free(sealed);

    const opened = try openProposalChecked(
        alloc,
        &rec_seed,
        sealed,
        now_ts,
        null,
        null,
        null,
    );
    defer alloc.free(opened);
    try t.expectEqualStrings(body, opened);

    try t.expectError(
        error.PqcEnvelopeRequired,
        openProposalChecked(
            alloc,
            &rec_seed,
            "{\"toml\":\"p\"}",
            now_ts,
            null,
            null,
            null,
        ),
    );
    try t.expectError(
        error.StaleEnvelopeTimestamp,
        openProposalChecked(
            alloc,
            &rec_seed,
            sealed,
            now_ts + 120,
            null,
            null,
            null,
        ),
    );
    try t.expectError(
        error.InvalidRecipientKemKey,
        openProposalChecked(
            alloc,
            &wrong_seed,
            sealed,
            now_ts,
            null,
            null,
            null,
        ),
    );

    const tampered = try alloc.dupe(u8, sealed);
    defer alloc.free(tampered);
    const idx = std.mem.indexOf(u8, tampered, "\"ciphertext_hex\":\"").? + 20;
    tampered[idx] = if (tampered[idx] == 'a') 'b' else 'a';
    try t.expectError(
        error.InvalidEnvelopeSignature,
        openProposalChecked(
            alloc,
            &rec_seed,
            tampered,
            now_ts,
            null,
            null,
            null,
        ),
    );

    const rp = ".zig-cache/test-env-replay.cache";
    const rlp = ".zig-cache/test-env-replay.lock";
    _ = std.os.linux.unlink(rp);
    _ = std.os.linux.unlink(rlp);
    defer _ = std.os.linux.unlink(rp);
    defer _ = std.os.linux.unlink(rlp);
    const o2 = try openProposalChecked(
        alloc,
        &rec_seed,
        sealed,
        now_ts,
        null,
        rp,
        rlp,
    );
    defer alloc.free(o2);
    try t.expectError(
        error.ReplayedEnvelope,
        openProposalChecked(
            alloc,
            &rec_seed,
            sealed,
            now_ts + 1,
            null,
            rp,
            rlp,
        ),
    );
}
