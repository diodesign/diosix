// Encrypted-at-Rest ML-DSA-87 Passkey Seed Sealing (DSX-037).
//
// Seals 32-byte ML-DSA-87 private seeds on disk using one of:
//   1. `DSXKEY1:argon2id:<t>:<m>:<salt_hex>:<nonce_hex>:<ct_tag_hex>\n`
//      when an operator passphrase is supplied (`--passphrase` or
//      `DIOSIX_PASSKEY_PASSPHRASE`), deriving the AES-256-GCM wrapping key
//      via Argon2id (OWASP t=2, m=19 MiB, p=1).
//   2. `DSXTPM1:<priv_hex>:<pub_hex>\n` when `/dev/tpmrm0` is available.
//   3. `DSXKEY1:hkdf:<salt_hex>:<nonce_hex>:<ct_tag_hex>\n` derived via
//      HKDF-SHA384 from a `0o600` sibling seal key (`.passkey_seal.key`)
//      when neither a passphrase nor TPM 2.0 is available (headless setup).
// Raw plaintext seed files are never written and are rejected on load.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const common = @import("../../common.zig");
const hardware = @import("../hardware.zig");

const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(
    std.crypto.auth.hmac.sha2.HmacSha384,
);
const argon2 = std.crypto.pwhash.argon2;

pub const SEED_BYTES: usize = 32;
pub const SEALED_KEY_PREFIX = "DSXKEY1:";
pub const SEAL_KEY_FILENAME = ".passkey_seal.key";
pub const PASSPHRASE_ENV_NAME = "DIOSIX_PASSKEY_PASSPHRASE";

const SEAL_AAD = "diosix-passkey-mldsa87-v1";
const HKDF_INFO = "diosix-passkey-seed-wrap-aes256gcm-v1";
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = Aes256Gcm.nonce_length;
const TAG_BYTES: usize = Aes256Gcm.tag_length;
const CT_TAG_BYTES: usize = SEED_BYTES + TAG_BYTES;
const MAX_ENVIRON_BYTES: usize = 64 * 1024;
const MAX_SEAL_KEY_FILE_BYTES: usize = 256;
const MAX_ARGON2_MEM_KIB: u32 = 128 * 1024;
const MAX_ARGON2_TIME: u32 = 16;

fn lowerNibble(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => null,
    };
}

fn decodeFixedLowerHex(comptime N: usize, hex: []const u8) ?[N]u8 {
    if (hex.len != N * 2) return null;
    var out: [N]u8 = undefined;
    var i: usize = 0;
    while (i < N) : (i += 1) {
        const hi = lowerNibble(hex[i * 2]) orelse return null;
        const lo = lowerNibble(hex[i * 2 + 1]) orelse return null;
        out[i] = (hi << 4) | lo;
    }
    return out;
}

/// Reads an environment variable from `/proc/self/environ` (no libc required).
/// Caller owns and must zeroize/free the returned slice.
pub fn readEnvVarAlloc(
    allocator: std.mem.Allocator,
    name: []const u8,
) ?[]u8 {
    if (builtin.is_test) return null;
    const raw = common.readBinaryFile(
        "/proc/self/environ",
        MAX_ENVIRON_BYTES,
    ) catch return null;
    defer common.zeroAndUnmapBinaryFile(raw);
    var it = std.mem.splitScalar(u8, raw, 0);
    while (it.next()) |entry| {
        if (entry.len <= name.len + 1) continue;
        if (!std.mem.startsWith(u8, entry, name)) continue;
        if (entry[name.len] != '=') continue;
        const val = entry[name.len + 1 ..];
        if (val.len == 0) return null;
        return allocator.dupe(u8, val) catch return null;
    }
    return null;
}

fn sealKeyPathForSeed(
    allocator: std.mem.Allocator,
    key_path: []const u8,
) ![]u8 {
    const slash = std.mem.lastIndexOfScalar(u8, key_path, '/');
    if (slash) |idx| {
        if (idx == 0) return allocator.print("/{s}", .{SEAL_KEY_FILENAME});
        return allocator.print(
            "{s}/{s}",
            .{ key_path[0..idx], SEAL_KEY_FILENAME },
        );
    }
    return allocator.dupe(u8, SEAL_KEY_FILENAME);
}

fn loadOrCreateHostSealKey(
    allocator: std.mem.Allocator,
    key_path: []const u8,
    create_if_missing: bool,
    out_key: *[32]u8,
) !void {
    const sk_path = try sealKeyPathForSeed(allocator, key_path);
    defer allocator.free(sk_path);

    const lock_path = try allocator.print("{s}.lock", .{sk_path});
    defer allocator.free(lock_path);
    common.ensurePrivateParentDir(sk_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    if (common.readBinaryFile(sk_path, MAX_SEAL_KEY_FILE_BYTES)) |raw| {
        defer common.zeroAndUnmapBinaryFile(raw);
        const trimmed = common.trimWhitespace(raw);
        out_key.* = decodeFixedLowerHex(32, trimmed) orelse
            return error.InvalidSealedKey;
        return;
    } else |err| {
        if (err != error.FileNotFound or !create_if_missing) {
            return error.MissingSealKey;
        }
    }

    try common.generateEntropyBytes(out_key);
    var hex_buf: [65]u8 = undefined;
    defer std.crypto.secureZero(u8, &hex_buf);
    _ = common.bytesToHex(out_key, hex_buf[0..64]);
    hex_buf[64] = '\n';
    try common.writePrivateFile(sk_path, &hex_buf);
}

fn deriveArgon2Key(
    allocator: std.mem.Allocator,
    passphrase: []const u8,
    salt: *const [SALT_BYTES]u8,
    t_cost: u32,
    m_kib: u32,
    out_key: *[Aes256Gcm.key_length]u8,
) !void {
    if (t_cost == 0 or t_cost > MAX_ARGON2_TIME or
        m_kib < 8 or m_kib > MAX_ARGON2_MEM_KIB)
    {
        return error.InvalidSealedKey;
    }
    var io_thr = std.Io.Threaded.init_single_threaded;
    const params = argon2.Params{ .t = t_cost, .m = m_kib, .p = 1 };
    try argon2.kdf(
        allocator,
        out_key,
        passphrase,
        salt,
        params,
        .argon2id,
        io_thr.io(),
    );
}

fn deriveHkdfWrapKey(
    seal_key: *const [32]u8,
    salt: *const [SALT_BYTES]u8,
    out_key: *[Aes256Gcm.key_length]u8,
) void {
    var prk = HkdfSha384.extract(salt, seal_key);
    defer std.crypto.secureZero(u8, &prk);
    HkdfSha384.expand(out_key, HKDF_INFO, prk);
}

/// Seals a 32-byte ML-DSA-87 seed to `key_out_path` (`0o600`, `O_NOFOLLOW`).
/// Never writes raw plaintext seed hex to disk.
pub fn sealSeedToFile(
    allocator: std.mem.Allocator,
    key_out_path: []const u8,
    seed: *const [SEED_BYTES]u8,
    passphrase_opt: ?[]const u8,
) !void {
    var env_pass: ?[]u8 = null;
    defer if (env_pass) |ep| {
        std.crypto.secureZero(u8, ep);
        allocator.free(ep);
    };
    const effective_pass: ?[]const u8 = if (passphrase_opt) |p|
        if (p.len > 0) p else null
    else blk: {
        env_pass = readEnvVarAlloc(allocator, PASSPHRASE_ENV_NAME);
        break :blk env_pass;
    };

    if (effective_pass == null and !builtin.is_test) {
        if (hardware.sealSeedToTpm2File(allocator, key_out_path, seed)) {
            return;
        } else |_| {}
    }

    var salt: [SALT_BYTES]u8 = undefined;
    var nonce: [NONCE_BYTES]u8 = undefined;
    try common.generateEntropyBytes(&salt);
    try common.generateEntropyBytes(&nonce);

    var wrap_key: [Aes256Gcm.key_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &wrap_key);

    var header_buf: [64]u8 = undefined;
    var header: []const u8 = undefined;
    if (effective_pass) |pass| {
        const t_cost: u32 = if (builtin.is_test) 1 else 2;
        const m_kib: u32 = if (builtin.is_test) 64 else 19 * 1024;
        try deriveArgon2Key(allocator, pass, &salt, t_cost, m_kib, &wrap_key);
        header = try std.fmt.bufPrint(
            &header_buf,
            "{s}argon2id:{d}:{d}:",
            .{ SEALED_KEY_PREFIX, t_cost, m_kib },
        );
    } else {
        var host_key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &host_key);
        try loadOrCreateHostSealKey(allocator, key_out_path, true, &host_key);
        deriveHkdfWrapKey(&host_key, &salt, &wrap_key);
        header = try std.fmt.bufPrint(
            &header_buf,
            "{s}hkdf:",
            .{SEALED_KEY_PREFIX},
        );
    }

    var ct_tag: [CT_TAG_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &ct_tag);
    Aes256Gcm.encrypt(
        ct_tag[0..SEED_BYTES],
        ct_tag[SEED_BYTES..][0..TAG_BYTES],
        seed,
        SEAL_AAD,
        nonce,
        wrap_key,
    );

    var salt_hex: [SALT_BYTES * 2]u8 = undefined;
    var nonce_hex: [NONCE_BYTES * 2]u8 = undefined;
    var ct_hex: [CT_TAG_BYTES * 2]u8 = undefined;
    defer std.crypto.secureZero(u8, &ct_hex);
    _ = common.bytesToHex(&salt, &salt_hex);
    _ = common.bytesToHex(&nonce, &nonce_hex);
    _ = common.bytesToHex(&ct_tag, &ct_hex);

    const out = try allocator.print(
        "{s}{s}:{s}:{s}\n",
        .{ header, &salt_hex, &nonce_hex, &ct_hex },
    );
    defer {
        std.crypto.secureZero(u8, out);
        allocator.free(out);
    }
    common.ensurePrivateParentDir(key_out_path);
    try common.writePrivateFile(key_out_path, out);
}

/// Loads and unseals a 32-byte ML-DSA-87 seed from `key_path`.
/// Supports `DSXTPM1:` and `DSXKEY1:` (`argon2id` / `hkdf`). Fails closed on
/// raw unsealed plaintext seed files, tampered tags, or wrong passphrases.
pub fn loadSeedFromFile(
    allocator: std.mem.Allocator,
    key_path: []const u8,
    passphrase_opt: ?[]const u8,
    out_seed: *[SEED_BYTES]u8,
) !void {
    const raw = try common.readBinaryFile(key_path, 4096);
    defer common.zeroAndUnmapBinaryFile(raw);
    const trimmed = common.trimWhitespace(raw);

    if (hardware.isTpmSealedBlob(trimmed)) {
        return hardware.unsealSeedFromTpm2Blob(allocator, trimmed, out_seed);
    }
    if (!std.mem.startsWith(u8, trimmed, SEALED_KEY_PREFIX)) {
        return error.UnsealedKeyRejected;
    }

    const body = trimmed[SEALED_KEY_PREFIX.len..];
    var it = std.mem.splitScalar(u8, body, ':');
    const kdf_name = it.next() orelse return error.InvalidSealedKey;

    var wrap_key: [Aes256Gcm.key_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &wrap_key);

    var salt_hex: []const u8 = undefined;
    if (std.mem.eql(u8, kdf_name, "argon2id")) {
        const t_s = it.next() orelse return error.InvalidSealedKey;
        const m_s = it.next() orelse return error.InvalidSealedKey;
        salt_hex = it.next() orelse return error.InvalidSealedKey;
        const t_cost = std.fmt.parseInt(u32, t_s, 10) catch
            return error.InvalidSealedKey;
        const m_kib = std.fmt.parseInt(u32, m_s, 10) catch
            return error.InvalidSealedKey;
        const salt = decodeFixedLowerHex(SALT_BYTES, salt_hex) orelse
            return error.InvalidSealedKey;

        var env_pass: ?[]u8 = null;
        defer if (env_pass) |ep| {
            std.crypto.secureZero(u8, ep);
            allocator.free(ep);
        };
        const pass: []const u8 = if (passphrase_opt) |p|
            if (p.len > 0) p else return error.PassphraseRequired
        else blk: {
            env_pass = readEnvVarAlloc(allocator, PASSPHRASE_ENV_NAME);
            break :blk env_pass orelse return error.PassphraseRequired;
        };
        try deriveArgon2Key(allocator, pass, &salt, t_cost, m_kib, &wrap_key);
    } else if (std.mem.eql(u8, kdf_name, "hkdf")) {
        salt_hex = it.next() orelse return error.InvalidSealedKey;
        const salt = decodeFixedLowerHex(SALT_BYTES, salt_hex) orelse
            return error.InvalidSealedKey;
        var host_key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &host_key);
        try loadOrCreateHostSealKey(allocator, key_path, false, &host_key);
        deriveHkdfWrapKey(&host_key, &salt, &wrap_key);
    } else {
        return error.InvalidSealedKey;
    }

    const nonce_hex = it.next() orelse return error.InvalidSealedKey;
    const ct_hex = it.next() orelse return error.InvalidSealedKey;
    if (it.next() != null) return error.InvalidSealedKey;

    const nonce = decodeFixedLowerHex(NONCE_BYTES, nonce_hex) orelse
        return error.InvalidSealedKey;
    const ct_tag = decodeFixedLowerHex(CT_TAG_BYTES, ct_hex) orelse
        return error.InvalidSealedKey;

    Aes256Gcm.decrypt(
        out_seed,
        ct_tag[0..SEED_BYTES],
        ct_tag[SEED_BYTES..][0..TAG_BYTES].*,
        SEAL_AAD,
        nonce,
        wrap_key,
    ) catch {
        std.crypto.secureZero(u8, out_seed);
        return error.DecryptionFailed;
    };
}

test "auth/pqc/seal: DSX-037 seals ML-DSA-87 seeds at rest without plaintext" {
    const t = std.testing;
    const alloc = t.allocator;
    const dir = ".zig-cache/test-dsx037-seal";
    const key_p = dir ++ "/passkey_mldsa87";
    const seal_p = dir ++ "/" ++ SEAL_KEY_FILENAME;
    const lock_p = seal_p ++ ".lock";
    common.ensurePrivateDir(dir);
    var z1: [common.MAX_PATH_LEN]u8 = undefined;
    var z2: [common.MAX_PATH_LEN]u8 = undefined;
    var z3: [common.MAX_PATH_LEN]u8 = undefined;
    defer {
        _ = std.os.linux.unlink(common.toPathZ(key_p, &z1).?.ptr);
        _ = std.os.linux.unlink(common.toPathZ(seal_p, &z2).?.ptr);
        _ = std.os.linux.unlink(common.toPathZ(lock_p, &z3).?.ptr);
    }

    const seed: [SEED_BYTES]u8 = @splat(0x5b);
    var raw_hex: [SEED_BYTES * 2]u8 = undefined;
    _ = common.bytesToHex(&seed, &raw_hex);

    // 1. Argon2id passphrase sealing.
    try sealSeedToFile(alloc, key_p, &seed, "hunter2-cnsa-pass");
    const on_disk = try common.readBinaryFile(key_p, 4096);
    defer common.unmapBinaryFile(on_disk);
    try t.expect(std.mem.startsWith(u8, on_disk, "DSXKEY1:argon2id:"));
    try t.expect(std.mem.indexOf(u8, on_disk, &raw_hex) == null);

    var dec: [SEED_BYTES]u8 = @splat(0);
    try loadSeedFromFile(alloc, key_p, "hunter2-cnsa-pass", &dec);
    try t.expectEqualSlices(u8, &seed, &dec);
    try t.expectError(
        error.PassphraseRequired,
        loadSeedFromFile(alloc, key_p, null, &dec),
    );
    try t.expectError(
        error.DecryptionFailed,
        loadSeedFromFile(alloc, key_p, "wrong-pass", &dec),
    );

    // 2. Headless HKDF-SHA384 wrapping (still never raw plaintext hex).
    try sealSeedToFile(alloc, key_p, &seed, null);
    const on_disk2 = try common.readBinaryFile(key_p, 4096);
    defer common.unmapBinaryFile(on_disk2);
    try t.expect(std.mem.startsWith(u8, on_disk2, "DSXKEY1:hkdf:"));
    try t.expect(std.mem.indexOf(u8, on_disk2, &raw_hex) == null);
    try loadSeedFromFile(alloc, key_p, null, &dec);
    try t.expectEqualSlices(u8, &seed, &dec);

    // 3. Raw plaintext hex file is rejected on load.
    try common.writePrivateFile(key_p, &raw_hex);
    try t.expectError(
        error.UnsealedKeyRejected,
        loadSeedFromFile(alloc, key_p, null, &dec),
    );
}
