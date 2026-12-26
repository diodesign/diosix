// Authenticated Standby Root State Replication & Failover Promotion (DSX-007).
//
// Seals essential Root state (`authorized_passkeys`, `id_management`, Charter
// bundle, Swarm PQC identities, `tripwire.secret`, `llm.secret`, `diosix.toml`)
// using ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM + ML-DSA-87 so a promoted
// Standby Root retains human operator SSH access, Charter authority, and
// peer CID authentication after `REQUEST_ROOT_FAILOVER`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const envelope = @import("envelope.zig");
const keys = @import("envelope/keys.zig");
pub const cmd = @import("failover/cmd.zig");
const fo_crypto = @import("failover/crypto.zig");
pub const pack = @import("failover/pack.zig");
pub const reg = @import("failover/registry.zig");

pub const DEFAULT_FAILOVER_BUNDLE_PATH = cmd.DEFAULT_FAILOVER_BUNDLE_PATH;
pub const DEFAULT_FAILOVER_SIGNER_PUB_PATH =
    cmd.DEFAULT_FAILOVER_SIGNER_PUB_PATH;
pub const cmdFailoverSync = cmd.cmdFailoverSync;
pub const cmdFailoverPromote = cmd.cmdFailoverPromote;

const MLKem1024 = std.crypto.kem.ml_kem.MLKem1024;
const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;

const FAILOVER_ENVELOPE_VERSION = fo_crypto.FAILOVER_ENVELOPE_VERSION;
const computeFailoverContext = fo_crypto.computeFailoverContext;
const deriveBundleAesKey = fo_crypto.deriveBundleAesKey;
const buildSigMsgAlloc = fo_crypto.buildSigMsgAlloc;

pub const RestoredFailover = struct {
    restored_files: usize,
    failover_epoch: u64,
    timestamp_sec: i64,
};

const FailoverEnvelopeJson = struct {
    version: u32 = 0,
    timestamp_sec: i64 = 0,
    failover_epoch: u64 = 0,
    recipient_kem_pubkey: []const u8 = "",
    kem_ct_hex: []const u8 = "",
    nonce_hex: []const u8 = "",
    ciphertext_hex: []const u8 = "",
    signature_hex: []const u8 = "",
};

/// Seals essential Root state from `state_dir` into a v2 ML-KEM-1024 +
/// ML-DSA-87 signcrypted JSON failover bundle binding timestamp, epoch, and
/// recipient KEM public key (DSX-007).
pub fn sealFailoverStateBundleAtAlloc(
    allocator: std.mem.Allocator,
    state_dir: []const u8,
    standby_kem_pk_bytes: *const [MLKem1024.PublicKey.encoded_length]u8,
    root_sign_seed: *const [MLDSA87.seed_length]u8,
    failover_epoch: u64,
    timestamp_sec: i64,
) ![]u8 {
    if (timestamp_sec <= 0) return error.InvalidFailoverTimestamp;
    const plain = try pack.packStateDirAlloc(allocator, state_dir);
    defer {
        std.crypto.secureZero(u8, plain);
        allocator.free(plain);
    }
    const Scratch = struct {
        kem_pk: MLKem1024.PublicKey,
        dsa_kp: MLDSA87.KeyPair,
        enc: MLKem1024.EncapsulatedSecret,
    };
    const sc = try allocator.create(Scratch);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(sc));
        allocator.destroy(sc);
    }
    sc.kem_pk = try MLKem1024.PublicKey.fromBytes(standby_kem_pk_bytes);
    var kem_rnd: [MLKem1024.encaps_seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &kem_rnd);
    try common.generateEntropyBytes(&kem_rnd);
    sc.enc = sc.kem_pk.encapsDeterministic(&kem_rnd);

    var nonce: [Aes256Gcm.nonce_length]u8 = undefined;
    try common.generateEntropyBytes(&nonce);
    const ts_be: [8]u8 = @bitCast(std.mem.nativeToBig(i64, timestamp_sec));
    const epoch_be: [8]u8 = @bitCast(std.mem.nativeToBig(u64, failover_epoch));
    const ctx = computeFailoverContext(
        &ts_be,
        &epoch_be,
        standby_kem_pk_bytes,
        &sc.enc.ciphertext,
        &nonce,
    );
    var aes_key = deriveBundleAesKey(&sc.enc.shared_secret, &ctx.hkdf_info);
    defer std.crypto.secureZero(u8, &aes_key);

    const ct_tag = try allocator.alloc(u8, plain.len + Aes256Gcm.tag_length);
    defer allocator.free(ct_tag);
    Aes256Gcm.encrypt(
        ct_tag[0..plain.len],
        ct_tag[plain.len..][0..Aes256Gcm.tag_length],
        plain,
        &ctx.aad,
        nonce,
        aes_key,
    );

    const sig_msg = try buildSigMsgAlloc(
        allocator,
        &ts_be,
        &epoch_be,
        standby_kem_pk_bytes,
        &sc.enc.ciphertext,
        &nonce,
        ct_tag,
    );
    defer allocator.free(sig_msg);
    sc.dsa_kp = try MLDSA87.KeyPair.generateDeterministic(root_sign_seed.*);
    var noise: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &noise);
    try common.generateEntropyBytes(&noise);
    const sig = try sc.dsa_kp.sign(sig_msg, noise);
    const sig_bytes = sig.toBytes();

    const rec_kem_hex = try allocator.alloc(u8, standby_kem_pk_bytes.len * 2);
    defer allocator.free(rec_kem_hex);
    _ = common.bytesToHex(standby_kem_pk_bytes, rec_kem_hex);
    const kem_hex = try allocator.alloc(u8, sc.enc.ciphertext.len * 2);
    defer allocator.free(kem_hex);
    _ = common.bytesToHex(&sc.enc.ciphertext, kem_hex);
    var nonce_hex: [Aes256Gcm.nonce_length * 2]u8 = undefined;
    _ = common.bytesToHex(&nonce, &nonce_hex);
    const ct_hex = try allocator.alloc(u8, ct_tag.len * 2);
    defer allocator.free(ct_hex);
    _ = common.bytesToHex(ct_tag, ct_hex);
    const sig_hex = try allocator.alloc(u8, sig_bytes.len * 2);
    defer allocator.free(sig_hex);
    _ = common.bytesToHex(&sig_bytes, sig_hex);

    return allocator.print(
        "{{\"version\":{d},\"timestamp_sec\":{d},\"failover_epoch\":{d}," ++
            "\"recipient_kem_pubkey\":\"{s}\",\"kem_ct_hex\":\"{s}\"," ++
            "\"nonce_hex\":\"{s}\",\"ciphertext_hex\":\"{s}\"," ++
            "\"signature_hex\":\"{s}\"}}\n",
        .{
            FAILOVER_ENVELOPE_VERSION,
            timestamp_sec,
            failover_epoch,
            rec_kem_hex,
            kem_hex,
            &nonce_hex,
            ct_hex,
            sig_hex,
        },
    );
}

pub fn sealFailoverStateBundleAlloc(
    allocator: std.mem.Allocator,
    state_dir: []const u8,
    standby_kem_pk_bytes: *const [MLKem1024.PublicKey.encoded_length]u8,
    root_sign_seed: *const [MLDSA87.seed_length]u8,
    failover_epoch: u64,
) ![]u8 {
    return sealFailoverStateBundleAtAlloc(
        allocator,
        state_dir,
        standby_kem_pk_bytes,
        root_sign_seed,
        failover_epoch,
        common.nowUnixSec(),
    );
}

/// Verifies v2 envelope epoch, recipient KEM pubkey, and ML-DSA-87 signature
/// against `expected_root_pk`, decrypts the payload, and restores allowlisted
/// Root state files into `target_state_dir` (DSX-007).
pub fn openAndRestoreFailoverBundle(
    allocator: std.mem.Allocator,
    bundle_json: []const u8,
    standby_kem_seed: *const [envelope.KEM_SEED_BYTES]u8,
    expected_root_pk: *const [api.MISSION_PUBKEY_LEN]u8,
    min_failover_epoch: u64,
    target_state_dir: []const u8,
) !RestoredFailover {
    const parsed = std.json.parseFromSlice(
        FailoverEnvelopeJson,
        allocator,
        bundle_json,
        .{ .ignore_unknown_fields = true },
    ) catch return error.InvalidFailoverBundle;
    defer parsed.deinit();
    const env = parsed.value;
    if (env.version != FAILOVER_ENVELOPE_VERSION or env.timestamp_sec <= 0) {
        return error.InvalidFailoverBundle;
    }
    if (env.failover_epoch < min_failover_epoch) {
        return error.StaleFailoverEpoch;
    }
    if (env.ciphertext_hex.len < Aes256Gcm.tag_length * 2 or
        (env.ciphertext_hex.len & 1) != 0) return error.InvalidFailoverBundle;

    const Scratch = struct {
        rec_kem_chk: [MLKem1024.PublicKey.encoded_length]u8,
        rec_kem_actual: [MLKem1024.PublicKey.encoded_length]u8,
        kem_ct: [MLKem1024.ciphertext_length]u8,
        nonce: [Aes256Gcm.nonce_length]u8,
        sig_bytes: [MLDSA87.Signature.encoded_length]u8,
        dsa_pk: MLDSA87.PublicKey,
        sig: MLDSA87.Signature,
        kem_kp: MLKem1024.KeyPair,
        shared: [MLKem1024.shared_length]u8,
    };
    const sc = try allocator.create(Scratch);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(sc));
        allocator.destroy(sc);
    }
    if (!keys.decodeFixedHex(env.recipient_kem_pubkey, &sc.rec_kem_chk) or
        !keys.decodeFixedHex(env.kem_ct_hex, &sc.kem_ct) or
        !keys.decodeFixedHex(env.nonce_hex, &sc.nonce) or
        !keys.decodeFixedHex(env.signature_hex, &sc.sig_bytes))
    {
        return error.InvalidFailoverBundle;
    }

    sc.kem_kp = try MLKem1024.KeyPair.generateDeterministic(standby_kem_seed.*);
    sc.rec_kem_actual = sc.kem_kp.public_key.toBytes();
    if (!std.mem.eql(u8, &sc.rec_kem_chk, &sc.rec_kem_actual)) {
        return error.InvalidRecipientKemKey;
    }

    const ct_tag = try allocator.alloc(u8, env.ciphertext_hex.len / 2);
    defer allocator.free(ct_tag);
    if (!keys.decodeFixedHex(env.ciphertext_hex, ct_tag)) {
        return error.InvalidFailoverBundle;
    }

    const ts_be: [8]u8 = @bitCast(std.mem.nativeToBig(i64, env.timestamp_sec));
    const epoch_be: [8]u8 = @bitCast(
        std.mem.nativeToBig(u64, env.failover_epoch),
    );
    // Verify ML-DSA-87 signature BEFORE decapsulation or writing any files.
    sc.dsa_pk = MLDSA87.PublicKey.fromBytes(expected_root_pk.*) catch
        return error.InvalidFailoverSignature;
    sc.sig = MLDSA87.Signature.fromBytes(sc.sig_bytes) catch
        return error.InvalidFailoverSignature;
    const sig_msg = try buildSigMsgAlloc(
        allocator,
        &ts_be,
        &epoch_be,
        &sc.rec_kem_actual,
        &sc.kem_ct,
        &sc.nonce,
        ct_tag,
    );
    defer allocator.free(sig_msg);
    sc.sig.verify(sig_msg, sc.dsa_pk) catch
        return error.InvalidFailoverSignature;

    sc.shared = sc.kem_kp.secret_key.decaps(&sc.kem_ct) catch
        return error.DecryptionFailed;
    const ctx = computeFailoverContext(
        &ts_be,
        &epoch_be,
        &sc.rec_kem_actual,
        &sc.kem_ct,
        &sc.nonce,
    );
    var aes_key = deriveBundleAesKey(&sc.shared, &ctx.hkdf_info);
    defer std.crypto.secureZero(u8, &aes_key);

    const plain_len = ct_tag.len - Aes256Gcm.tag_length;
    const plain = try allocator.alloc(u8, plain_len);
    defer {
        std.crypto.secureZero(u8, plain);
        allocator.free(plain);
    }
    Aes256Gcm.decrypt(
        plain,
        ct_tag[0..plain_len],
        ct_tag[plain_len..][0..Aes256Gcm.tag_length].*,
        &ctx.aad,
        sc.nonce,
        aes_key,
    ) catch return error.DecryptionFailed;

    const restored = try pack.restorePackedState(
        allocator,
        plain,
        target_state_dir,
    );
    return .{
        .restored_files = restored,
        .failover_epoch = env.failover_epoch,
        .timestamp_sec = env.timestamp_sec,
    };
}

test "swarm/failover: DSX-007 v2 signcrypted bundle, epoch & recipient check" {
    _ = cmd;
    _ = fo_crypto;
    _ = pack;
    _ = reg;
    const t = std.testing;
    const alloc = t.allocator;
    const unlinkTree = @import("../charter/bundle/unlink.zig").unlinkTree;
    const src = ".zig-cache/test-dsx007-src";
    const dst = ".zig-cache/test-dsx007-dst";
    unlinkTree(src);
    unlinkTree(dst);
    defer {
        unlinkTree(src);
        unlinkTree(dst);
    }
    common.ensurePrivateDir(src ++ "/keys");
    common.ensurePrivateDir(src ++ "/charter/bundle/prompts/stewards");
    common.ensurePrivateDir(src ++ "/charter/bundle/prompts/units");
    common.ensurePrivateDir(src ++ "/charter/bundle/skills/db-ops/references");
    common.ensurePrivateDir(src ++ "/charter/bundle/startup/stewards");
    common.ensurePrivateDir(src ++ "/charter/bundle/startup/units");
    common.ensurePrivateDir(dst);

    try common.writePrivateFile(
        src ++ "/keys/authorized_passkeys",
        "ssh-mldsa87@diosix.org TESTKEY op@diosix\n",
    );
    try common.writePrivateFile(src ++ "/keys/id_management", "PRIV-MGT-KEY\n");
    try common.writePrivateFile(src ++ "/keys/tripwire.secret", "TW-SECRET\n");
    try common.writeFile(
        src ++ "/charter/active.toml",
        "[charter]\nversion=1\n",
    );
    try common.writeFile(
        src ++ "/charter/bundle/charter.toml",
        "[charter]\nid=\"c\"\n",
    );
    try common.writeFile(
        src ++ "/charter/bundle/swarm.toml",
        "[swarm]\nname=\"s\"\n",
    );
    try common.writeFile(src ++ "/charter/bundle/INSTRUCTIONS.md", "# Do\n");
    try common.writeFile(src ++ "/charter/bundle/RULES.md", "# Rules\n");
    try common.writeFile(
        src ++ "/charter/bundle/prompts/stewards/ops-steward.md",
        "Steward prompt\n",
    );
    try common.writeFile(
        src ++ "/charter/bundle/prompts/units/edge-http.md",
        "Unit prompt\n",
    );
    try common.writeFile(
        src ++ "/charter/bundle/skills/db-ops/SKILL.md",
        "---\nname: db-ops\n---\nOps\n",
    );
    try common.writeFile(
        src ++ "/charter/bundle/skills/db-ops/references/runbook.md",
        "# Runbook\n",
    );
    try common.writeFile(
        src ++ "/charter/bundle/startup/root.sh",
        "#!/bin/sh\necho root\n",
    );
    try common.writeFile(
        src ++ "/charter/bundle/startup/stewards/ops-steward.sh",
        "#!/bin/sh\necho steward\n",
    );
    try common.writeFile(
        src ++ "/charter/bundle/startup/units/edge-http.sh",
        "#!/bin/sh\necho unit\n",
    );
    try common.writeFile(src ++ "/charter/bundle/charter.sig", "BOGUS\n");

    const kem_seed: [envelope.KEM_SEED_BYTES]u8 = @splat(0x44);
    const wrong_kem_seed: [envelope.KEM_SEED_BYTES]u8 = @splat(0x55);
    const kem_kp = try alloc.create(MLKem1024.KeyPair);
    defer alloc.destroy(kem_kp);
    kem_kp.* = try MLKem1024.KeyPair.generateDeterministic(kem_seed);
    const kem_pk = kem_kp.public_key.toBytes();

    const root_seed: [MLDSA87.seed_length]u8 = @splat(0x77);
    const root_kp = try alloc.create(MLDSA87.KeyPair);
    defer alloc.destroy(root_kp);
    root_kp.* = try MLDSA87.KeyPair.generateDeterministic(root_seed);
    const root_pk = root_kp.public_key.toBytes();

    const bundle = try sealFailoverStateBundleAtAlloc(
        alloc,
        src,
        &kem_pk,
        &root_seed,
        3,
        1_760_000_000,
    );
    defer alloc.free(bundle);

    // Wrong signer MUST fail closed.
    const wrong_pk: [api.MISSION_PUBKEY_LEN]u8 = @splat(0x11);
    try t.expectError(
        error.InvalidFailoverSignature,
        openAndRestoreFailoverBundle(
            alloc,
            bundle,
            &kem_seed,
            &wrong_pk,
            0,
            dst,
        ),
    );
    // Stale/rollback epoch MUST fail closed.
    try t.expectError(
        error.StaleFailoverEpoch,
        openAndRestoreFailoverBundle(
            alloc,
            bundle,
            &kem_seed,
            &root_pk,
            4,
            dst,
        ),
    );
    // Wrong recipient KEM key MUST fail closed before decapsulation.
    try t.expectError(
        error.InvalidRecipientKemKey,
        openAndRestoreFailoverBundle(
            alloc,
            bundle,
            &wrong_kem_seed,
            &root_pk,
            3,
            dst,
        ),
    );

    // Valid Standby Root promotion restores passkeys, secrets & full bundle.
    const res = try openAndRestoreFailoverBundle(
        alloc,
        bundle,
        &kem_seed,
        &root_pk,
        3,
        dst,
    );
    try t.expectEqual(@as(usize, 15), res.restored_files);
    try t.expectEqual(@as(u64, 3), res.failover_epoch);
    const got_pk = try common.readBinaryFile(
        dst ++ "/keys/authorized_passkeys",
        256,
    );
    defer common.unmapBinaryFile(got_pk);
    try t.expectEqualStrings(
        "ssh-mldsa87@diosix.org TESTKEY op@diosix\n",
        got_pk,
    );
    const got_stew = try common.readBinaryFile(
        dst ++ "/charter/bundle/prompts/stewards/ops-steward.md",
        256,
    );
    defer common.unmapBinaryFile(got_stew);
    try t.expectEqualStrings("Steward prompt\n", got_stew);
    const got_skill = try common.readBinaryFile(
        dst ++ "/charter/bundle/skills/db-ops/references/runbook.md",
        256,
    );
    defer common.unmapBinaryFile(got_skill);
    try t.expectEqualStrings("# Runbook\n", got_skill);
    const got_unit_sh = try common.readBinaryFile(
        dst ++ "/charter/bundle/startup/units/edge-http.sh",
        256,
    );
    defer common.unmapBinaryFile(got_unit_sh);
    try t.expectEqualStrings("#!/bin/sh\necho unit\n", got_unit_sh);
    try t.expectError(
        error.FileNotFound,
        common.readBinaryFile(dst ++ "/charter/bundle/charter.sig", 64),
    );
}
