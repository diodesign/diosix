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
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const envelope = @import("envelope.zig");
const keys = @import("envelope/keys.zig");
const skills = @import("../agent/skills.zig");
pub const cmd = @import("failover/cmd.zig");
pub const reg = @import("failover/registry.zig");

pub const DEFAULT_FAILOVER_BUNDLE_PATH = cmd.DEFAULT_FAILOVER_BUNDLE_PATH;
pub const DEFAULT_FAILOVER_SIGNER_PUB_PATH =
    cmd.DEFAULT_FAILOVER_SIGNER_PUB_PATH;
pub const cmdFailoverSync = cmd.cmdFailoverSync;
pub const cmdFailoverPromote = cmd.cmdFailoverPromote;

const MLKem1024 = std.crypto.kem.ml_kem.MLKem1024;
const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(
    std.crypto.auth.hmac.sha2.HmacSha384,
);

const BUNDLE_MAGIC = "DSXFO01";
const BUNDLE_AAD = "diosix-failover-state-v1";
const BUNDLE_SIGN_DOMAIN = "diosix-failover-bundle-v1:";
const BUNDLE_HKDF_SALT = "diosix-failover-hkdf-v1";
const BUNDLE_HKDF_INFO = "diosix-failover-aes256gcm";
const MAX_SINGLE_ITEM_BYTES: usize = 256 * 1024;

const ReplicatedFileSpec = struct {
    rel_path: []const u8,
    mode: usize,
};

const REPLICATED_SPECS = [_]ReplicatedFileSpec{
    .{ .rel_path = "keys/authorized_passkeys", .mode = 0o600 },
    .{ .rel_path = "keys/id_management", .mode = 0o600 },
    .{ .rel_path = "keys/id_management.pub", .mode = 0o644 },
    .{ .rel_path = "keys/passkey_mldsa87", .mode = 0o600 },
    .{ .rel_path = "keys/.passkey_seal.key", .mode = 0o600 },
    .{ .rel_path = "keys/swarm_mldsa87", .mode = 0o600 },
    .{ .rel_path = "keys/swarm_mldsa87.pub", .mode = 0o644 },
    .{ .rel_path = "keys/swarm_mlkem1024", .mode = 0o600 },
    .{ .rel_path = "keys/swarm_mlkem1024.pub", .mode = 0o644 },
    .{ .rel_path = "keys/tripwire.secret", .mode = 0o600 },
    .{ .rel_path = "keys/tripwire-webhook.secret", .mode = 0o600 },
    .{ .rel_path = "keys/llm.secret", .mode = 0o600 },
    .{ .rel_path = "charter/active.toml", .mode = 0o644 },
    .{ .rel_path = "charter/bundle/charter.toml", .mode = 0o644 },
    .{ .rel_path = "charter/bundle/swarm.toml", .mode = 0o644 },
    .{ .rel_path = "charter/bundle/INSTRUCTIONS.md", .mode = 0o644 },
    .{ .rel_path = "charter/bundle/RULES.md", .mode = 0o644 },
    .{ .rel_path = "charter/bundle/prompts/root.md", .mode = 0o644 },
    .{ .rel_path = "diosix.toml", .mode = 0o644 },
};

fn findAllowedSpec(rel_path: []const u8) ?ReplicatedFileSpec {
    for (REPLICATED_SPECS) |sp| {
        if (std.mem.eql(u8, sp.rel_path, rel_path)) return sp;
    }
    return null;
}

const FailoverEnvelopeJson = struct {
    version: u32 = 0,
    kem_ct_hex: []const u8 = "",
    nonce_hex: []const u8 = "",
    ciphertext_hex: []const u8 = "",
    signature_hex: []const u8 = "",
};

fn deriveBundleAesKey(
    shared: *const [MLKem1024.shared_length]u8,
    nonce: *const [Aes256Gcm.nonce_length]u8,
) [Aes256Gcm.key_length]u8 {
    var prk = HkdfSha384.extract(BUNDLE_HKDF_SALT, shared);
    defer std.crypto.secureZero(u8, &prk);
    var info_buf: [BUNDLE_HKDF_INFO.len + Aes256Gcm.nonce_length]u8 = undefined;
    @memcpy(info_buf[0..BUNDLE_HKDF_INFO.len], BUNDLE_HKDF_INFO);
    @memcpy(info_buf[BUNDLE_HKDF_INFO.len..], nonce);
    var out: [Aes256Gcm.key_length]u8 = undefined;
    HkdfSha384.expand(&out, &info_buf, prk);
    return out;
}

fn buildSigMsgAlloc(
    allocator: std.mem.Allocator,
    kem_ct: []const u8,
    nonce: []const u8,
    ct_tag: []const u8,
) ![]u8 {
    const out = try allocator.alloc(
        u8,
        BUNDLE_SIGN_DOMAIN.len + kem_ct.len + nonce.len + ct_tag.len,
    );
    var pos: usize = 0;
    @memcpy(out[pos .. pos + BUNDLE_SIGN_DOMAIN.len], BUNDLE_SIGN_DOMAIN);
    pos += BUNDLE_SIGN_DOMAIN.len;
    @memcpy(out[pos .. pos + kem_ct.len], kem_ct);
    pos += kem_ct.len;
    @memcpy(out[pos .. pos + nonce.len], nonce);
    pos += nonce.len;
    @memcpy(out[pos .. pos + ct_tag.len], ct_tag);
    return out;
}

fn packStateDirAlloc(
    allocator: std.mem.Allocator,
    state_dir: []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer {
        std.crypto.secureZero(u8, out.items);
        out.deinit(allocator);
    }
    try out.appendSlice(allocator, BUNDLE_MAGIC);
    try out.appendSlice(allocator, &[_]u8{ 0, 0, 0, 0 });
    var count: u32 = 0;

    for (REPLICATED_SPECS) |sp| {
        const full = try allocator.print(
            "{s}/{s}",
            .{ state_dir, sp.rel_path },
        );
        defer allocator.free(full);
        const data = skills.readRegularFileNoFollow(
            allocator,
            linux.AT.FDCWD,
            full,
            MAX_SINGLE_ITEM_BYTES,
        ) catch continue;
        defer {
            std.crypto.secureZero(u8, data);
            allocator.free(data);
        }
        var hdr: [6]u8 = undefined;
        std.mem.writeInt(u16, hdr[0..2], @intCast(sp.rel_path.len), .little);
        std.mem.writeInt(u32, hdr[2..6], @intCast(data.len), .little);
        try out.appendSlice(allocator, &hdr);
        try out.appendSlice(allocator, sp.rel_path);
        try out.appendSlice(allocator, data);
        count += 1;
    }
    std.mem.writeInt(u32, out.items[BUNDLE_MAGIC.len..][0..4], count, .little);
    return out.toOwnedSlice(allocator);
}

/// Seals essential Root state from `state_dir` into an ML-KEM-1024 encrypted,
/// ML-DSA-87 signed JSON failover bundle for a Standby Root VM (DSX-007).
pub fn sealFailoverStateBundleAlloc(
    allocator: std.mem.Allocator,
    state_dir: []const u8,
    standby_kem_pk_bytes: *const [MLKem1024.PublicKey.encoded_length]u8,
    root_sign_seed: *const [MLDSA87.seed_length]u8,
) ![]u8 {
    const plain = try packStateDirAlloc(allocator, state_dir);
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
    var aes_key = deriveBundleAesKey(&sc.enc.shared_secret, &nonce);
    defer std.crypto.secureZero(u8, &aes_key);

    const ct_tag = try allocator.alloc(u8, plain.len + Aes256Gcm.tag_length);
    defer allocator.free(ct_tag);
    Aes256Gcm.encrypt(
        ct_tag[0..plain.len],
        ct_tag[plain.len..][0..Aes256Gcm.tag_length],
        plain,
        BUNDLE_AAD,
        nonce,
        aes_key,
    );

    const sig_msg = try buildSigMsgAlloc(
        allocator,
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
        "{{\"version\":1,\"kem_ct_hex\":\"{s}\",\"nonce_hex\":\"{s}\"," ++
            "\"ciphertext_hex\":\"{s}\",\"signature_hex\":\"{s}\"}}\n",
        .{ kem_hex, &nonce_hex, ct_hex, sig_hex },
    );
}

/// Verifies ML-DSA-87 signature against `expected_root_pk`, decrypts the
/// ML-KEM-1024 + AES-256-GCM payload, and restores allowlisted Root state
/// files into `target_state_dir` with `0o600` private permissions (DSX-007).
pub fn openAndRestoreFailoverBundle(
    allocator: std.mem.Allocator,
    bundle_json: []const u8,
    standby_kem_seed: *const [envelope.KEM_SEED_BYTES]u8,
    expected_root_pk: *const [api.MISSION_PUBKEY_LEN]u8,
    target_state_dir: []const u8,
) !usize {
    const parsed = std.json.parseFromSlice(
        FailoverEnvelopeJson,
        allocator,
        bundle_json,
        .{ .ignore_unknown_fields = true },
    ) catch return error.InvalidFailoverBundle;
    defer parsed.deinit();
    const env = parsed.value;
    if (env.version != 1) return error.InvalidFailoverBundle;
    if (env.ciphertext_hex.len < Aes256Gcm.tag_length * 2 or
        (env.ciphertext_hex.len & 1) != 0) return error.InvalidFailoverBundle;

    const Scratch = struct {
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
    if (!keys.decodeFixedHex(env.kem_ct_hex, &sc.kem_ct) or
        !keys.decodeFixedHex(env.nonce_hex, &sc.nonce) or
        !keys.decodeFixedHex(env.signature_hex, &sc.sig_bytes))
    {
        return error.InvalidFailoverBundle;
    }

    const ct_tag = try allocator.alloc(u8, env.ciphertext_hex.len / 2);
    defer allocator.free(ct_tag);
    if (!keys.decodeFixedHex(env.ciphertext_hex, ct_tag)) {
        return error.InvalidFailoverBundle;
    }

    // Verify ML-DSA-87 signature BEFORE decapsulation or writing any files.
    sc.dsa_pk = MLDSA87.PublicKey.fromBytes(expected_root_pk.*) catch
        return error.InvalidFailoverSignature;
    sc.sig = MLDSA87.Signature.fromBytes(sc.sig_bytes) catch
        return error.InvalidFailoverSignature;
    const sig_msg = try buildSigMsgAlloc(
        allocator,
        &sc.kem_ct,
        &sc.nonce,
        ct_tag,
    );
    defer allocator.free(sig_msg);
    sc.sig.verify(sig_msg, sc.dsa_pk) catch
        return error.InvalidFailoverSignature;

    sc.kem_kp = try MLKem1024.KeyPair.generateDeterministic(standby_kem_seed.*);
    sc.shared = sc.kem_kp.secret_key.decaps(&sc.kem_ct) catch
        return error.DecryptionFailed;
    var aes_key = deriveBundleAesKey(&sc.shared, &sc.nonce);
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
        BUNDLE_AAD,
        sc.nonce,
        aes_key,
    ) catch return error.DecryptionFailed;

    if (plain.len < BUNDLE_MAGIC.len + 4 or
        !std.mem.eql(u8, plain[0..BUNDLE_MAGIC.len], BUNDLE_MAGIC))
    {
        return error.InvalidFailoverBundle;
    }
    const count = std.mem.readInt(
        u32,
        plain[BUNDLE_MAGIC.len..][0..4],
        .little,
    );
    var pos: usize = BUNDLE_MAGIC.len + 4;
    var restored: usize = 0;

    for (0..count) |_| {
        if (pos + 6 > plain.len) return error.InvalidFailoverBundle;
        const rlen: usize = std.mem.readInt(u16, plain[pos..][0..2], .little);
        const dlen: usize = std.mem.readInt(
            u32,
            plain[pos + 2 ..][0..4],
            .little,
        );
        pos += 6;
        const p_end = std.math.add(usize, pos, rlen) catch
            return error.InvalidFailoverBundle;
        const d_end = std.math.add(usize, p_end, dlen) catch
            return error.InvalidFailoverBundle;
        if (d_end > plain.len) return error.InvalidFailoverBundle;
        const rel = plain[pos..p_end];
        const data = plain[p_end..d_end];
        pos = d_end;

        const sp = findAllowedSpec(rel) orelse continue;
        const dst = try allocator.print(
            "{s}/{s}",
            .{ target_state_dir, sp.rel_path },
        );
        defer allocator.free(dst);
        if (sp.mode == 0o600) {
            common.ensurePrivateParentDir(dst);
            try common.writePrivateFile(dst, data);
        } else {
            common.ensureParentDir(dst);
            try common.writeFileWithMode(dst, data, sp.mode);
        }
        restored += 1;
    }
    return restored;
}

test "swarm/failover: DSX-007 signcrypted Standby Root bundle & tamper reject" {
    _ = cmd;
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
    common.ensurePrivateDir(src ++ "/charter/bundle");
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
    try common.writeFile(src ++ "/charter/bundle/charter.sig", "BOGUS\n");

    const kem_seed: [envelope.KEM_SEED_BYTES]u8 = @splat(0x44);
    const kem_kp = try alloc.create(MLKem1024.KeyPair);
    defer alloc.destroy(kem_kp);
    kem_kp.* = try MLKem1024.KeyPair.generateDeterministic(kem_seed);
    const kem_pk = kem_kp.public_key.toBytes();

    const root_seed: [MLDSA87.seed_length]u8 = @splat(0x77);
    const root_kp = try alloc.create(MLDSA87.KeyPair);
    defer alloc.destroy(root_kp);
    root_kp.* = try MLDSA87.KeyPair.generateDeterministic(root_seed);
    const root_pk = root_kp.public_key.toBytes();

    const bundle = try sealFailoverStateBundleAlloc(
        alloc,
        src,
        &kem_pk,
        &root_seed,
    );
    defer alloc.free(bundle);

    // Wrong signer MUST fail closed.
    const wrong_pk: [api.MISSION_PUBKEY_LEN]u8 = @splat(0x11);
    try t.expectError(
        error.InvalidFailoverSignature,
        openAndRestoreFailoverBundle(alloc, bundle, &kem_seed, &wrong_pk, dst),
    );

    // Valid Standby Root promotion restores passkeys, secrets & charter bundle.
    const n = try openAndRestoreFailoverBundle(
        alloc,
        bundle,
        &kem_seed,
        &root_pk,
        dst,
    );
    try t.expectEqual(@as(usize, 8), n);
    const got_pk = try common.readBinaryFile(
        dst ++ "/keys/authorized_passkeys",
        256,
    );
    defer common.unmapBinaryFile(got_pk);
    try t.expectEqualStrings(
        "ssh-mldsa87@diosix.org TESTKEY op@diosix\n",
        got_pk,
    );
    const got_sw = try common.readBinaryFile(
        dst ++ "/charter/bundle/swarm.toml",
        256,
    );
    defer common.unmapBinaryFile(got_sw);
    try t.expectEqualStrings("[swarm]\nname=\"s\"\n", got_sw);
    const got_rules = try common.readBinaryFile(
        dst ++ "/charter/bundle/RULES.md",
        256,
    );
    defer common.unmapBinaryFile(got_rules);
    try t.expectEqualStrings("# Rules\n", got_rules);
    try t.expectError(
        error.FileNotFound,
        common.readBinaryFile(dst ++ "/charter/bundle/charter.sig", 64),
    );
}
