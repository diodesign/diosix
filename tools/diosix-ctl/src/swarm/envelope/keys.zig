// PQC Swarm Node Identity Keypairs (ML-DSA-87 & ML-KEM-1024).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const charter_crypto = @import("../../charter/crypto.zig");
const common = @import("../../common.zig");
const passkey = @import("../../passkey.zig");
const sysconfig = @import("../../sysconfig.zig");

pub const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
pub const MLKem1024 = std.crypto.kem.ml_kem.MLKem1024;

pub const SIGN_SEED_BYTES: usize = charter_crypto.PRIV_SEED_BYTES;
pub const SIGN_SEED_HEX_LEN: usize = SIGN_SEED_BYTES * 2;
pub const KEM_SEED_BYTES: usize = MLKem1024.seed_length;
pub const KEM_SEED_HEX_LEN: usize = KEM_SEED_BYTES * 2;
pub const KEM_PUBKEY_LEN: usize = MLKem1024.PublicKey.encoded_length;
pub const KEM_PUBKEY_HEX_LEN: usize = KEM_PUBKEY_LEN * 2;
pub const KEM_CT_LEN: usize = MLKem1024.ciphertext_length;
pub const KEM_CT_HEX_LEN: usize = KEM_CT_LEN * 2;

pub const NodeIdentity = struct {
    pubkey: [api.MISSION_PUBKEY_LEN]u8,
    pubkey_hex: [api.MISSION_PUBKEY_LEN * 2]u8,
};

pub const KemIdentity = struct {
    pubkey: [KEM_PUBKEY_LEN]u8,
    pubkey_hex: [KEM_PUBKEY_HEX_LEN]u8,
};

/// Validates and decodes strict canonical lowercase hexadecimal with no
/// leading/trailing whitespace, rejecting uppercase `A-F` and non-hex chars.
pub fn decodeFixedHex(hex_raw: []const u8, out: []u8) bool {
    if (hex_raw.len != out.len * 2) return false;
    var i: usize = 0;
    while (i < hex_raw.len) : (i += 2) {
        const hi = lowerHexNibble(hex_raw[i]) orelse return false;
        const lo = lowerHexNibble(hex_raw[i + 1]) orelse return false;
        out[i / 2] = (hi << 4) | lo;
    }
    return true;
}

fn lowerHexNibble(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        else => null,
    };
}

pub fn loadSeedHexFile(path: []const u8, out_seed: []u8) !void {
    const priv_raw = try common.readBinaryFile(path, 4096);
    defer common.zeroAndUnmapBinaryFile(priv_raw);
    const trimmed = common.trimWhitespace(priv_raw);
    if (!decodeFixedHex(trimmed, out_seed)) return error.InvalidKeySeed;
}

fn writeHexFile(path: []const u8, bytes: []const u8, private: bool) !void {
    const allocator = std.heap.page_allocator;
    const buf = try allocator.alloc(u8, bytes.len * 2 + 1);
    defer {
        if (private) std.crypto.secureZero(u8, buf);
        allocator.free(buf);
    }
    _ = common.bytesToHex(bytes, buf[0 .. bytes.len * 2]);
    buf[bytes.len * 2] = '\n';
    common.ensureParentDir(path);
    if (private) {
        try common.writePrivateFile(path, buf);
    } else {
        try common.writeFile(path, buf);
    }
}

pub fn ensurePqcKeypairLocked(
    comptime KpType: type,
    comptime seed_len: usize,
    comptime pk_len: usize,
    priv_path: []const u8,
    pub_path: []const u8,
    lock_path: []const u8,
) !struct { pubkey: [pk_len]u8, pubkey_hex: [pk_len * 2]u8 } {
    common.ensureParentDir(lock_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    const alloc = std.heap.page_allocator;
    const kp = try alloc.create(KpType);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        alloc.destroy(kp);
    }
    var seed: [seed_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);

    var existed = false;
    if (common.readBinaryFile(priv_path, 4096)) |raw| {
        defer common.zeroAndUnmapBinaryFile(raw);
        const trimmed = common.trimWhitespace(raw);
        if (!decodeFixedHex(trimmed, &seed)) return error.InvalidKeySeed;
        existed = true;
    } else |err| switch (err) {
        error.FileNotFound => try common.generateEntropyBytes(&seed),
        else => return err,
    }

    kp.* = try KpType.generateDeterministic(seed);
    const pk = kp.public_key.toBytes();
    var pk_hex: [pk_len * 2]u8 = undefined;
    _ = common.bytesToHex(&pk, &pk_hex);
    if (!existed) {
        try writeHexFile(priv_path, &seed, true);
        try writeHexFile(pub_path, &pk, false);
    }
    return .{ .pubkey = pk, .pubkey_hex = pk_hex };
}

pub fn ensureNodeIdentityAtPaths(
    priv_path: []const u8,
    pub_path: []const u8,
) !NodeIdentity {
    const res = try ensurePqcKeypairLocked(
        MLDSA87.KeyPair,
        SIGN_SEED_BYTES,
        api.MISSION_PUBKEY_LEN,
        priv_path,
        pub_path,
        sysconfig.SWARM_LOCK_PATH,
    );
    return .{ .pubkey = res.pubkey, .pubkey_hex = res.pubkey_hex };
}

pub fn ensureNodeIdentity() !NodeIdentity {
    return ensureNodeIdentityAtPaths(
        sysconfig.NODE_PRIVKEY_PATH,
        sysconfig.NODE_PUBKEY_PATH,
    );
}

pub fn ensureKemIdentityAtPaths(
    priv_path: []const u8,
    pub_path: []const u8,
) !KemIdentity {
    const res = try ensurePqcKeypairLocked(
        MLKem1024.KeyPair,
        KEM_SEED_BYTES,
        KEM_PUBKEY_LEN,
        priv_path,
        pub_path,
        sysconfig.SWARM_LOCK_PATH,
    );
    return .{ .pubkey = res.pubkey, .pubkey_hex = res.pubkey_hex };
}

pub fn ensureKemIdentity() !KemIdentity {
    return ensureKemIdentityAtPaths(
        sysconfig.SWARM_KEM_PRIVKEY_PATH,
        sysconfig.SWARM_KEM_PUBKEY_PATH,
    );
}

pub fn signWithSeed(
    seed: *const [SIGN_SEED_BYTES]u8,
    msg: []const u8,
) ![api.MISSION_SIG_LEN * 2]u8 {
    const alloc = std.heap.page_allocator;
    const kp = try alloc.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        alloc.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(seed.*);
    const sig = try kp.sign(msg, null);
    const sig_bytes = sig.toBytes();
    var out_hex: [api.MISSION_SIG_LEN * 2]u8 = undefined;
    _ = common.bytesToHex(&sig_bytes, &out_hex);
    return out_hex;
}

pub fn signWithNodeKey(msg: []const u8) ![api.MISSION_SIG_LEN * 2]u8 {
    _ = try ensureNodeIdentity();
    var seed: [SIGN_SEED_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try loadSeedHexFile(sysconfig.NODE_PRIVKEY_PATH, &seed);
    return signWithSeed(&seed, msg);
}

pub fn verifyMlDsa87Hex(
    pk_hex: []const u8,
    msg: []const u8,
    sig_hex: []const u8,
) bool {
    const alloc = std.heap.page_allocator;
    const Scratch = struct {
        pk_bytes: [api.MISSION_PUBKEY_LEN]u8,
        sig_bytes: [api.MISSION_SIG_LEN]u8,
        pk: MLDSA87.PublicKey,
        sig: MLDSA87.Signature,
    };
    const sc = alloc.create(Scratch) catch return false;
    defer alloc.destroy(sc);
    if (!decodeFixedHex(pk_hex, &sc.pk_bytes)) return false;
    if (!decodeFixedHex(sig_hex, &sc.sig_bytes)) return false;
    sc.pk = MLDSA87.PublicKey.fromBytes(sc.pk_bytes) catch return false;
    sc.sig = MLDSA87.Signature.fromBytes(sc.sig_bytes) catch return false;
    sc.sig.verify(msg, sc.pk) catch return false;
    return true;
}

test "swarm/envelope/keys: fails closed on invalid seed without overwriting" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const priv_p = ".zig-cache/test-swarm-key.priv";
    const pub_p = ".zig-cache/test-swarm-key.pub";
    const lock_p = ".zig-cache/test-swarm-key.lock";
    _ = linux.unlink(priv_p);
    _ = linux.unlink(pub_p);
    _ = linux.unlink(lock_p);
    defer _ = linux.unlink(priv_p);
    defer _ = linux.unlink(pub_p);
    defer _ = linux.unlink(lock_p);

    try common.writePrivateFile(priv_p, "corrupt-seed\n");
    try t.expectError(
        error.InvalidKeySeed,
        ensurePqcKeypairLocked(
            MLDSA87.KeyPair,
            SIGN_SEED_BYTES,
            api.MISSION_PUBKEY_LEN,
            priv_p,
            pub_p,
            lock_p,
        ),
    );
    const preserved = try common.readBinaryFile(priv_p, 256);
    defer common.unmapBinaryFile(preserved);
    try t.expectEqualStrings("corrupt-seed\n", preserved);

    // DSX-012 / DSX-039: decodeFixedHex rejects uppercase and whitespace.
    var out2: [2]u8 = undefined;
    try t.expect(decodeFixedHex("0a1f", &out2));
    try t.expectEqual(@as(u8, 0x0a), out2[0]);
    try t.expectEqual(@as(u8, 0x1f), out2[1]);
    try t.expect(!decodeFixedHex("0A1f", &out2));
    try t.expect(!decodeFixedHex(" 0a1f", &out2));
    try t.expect(!decodeFixedHex("0a1f\n", &out2));
    try t.expect(!decodeFixedHex("0a1", &out2));
}
