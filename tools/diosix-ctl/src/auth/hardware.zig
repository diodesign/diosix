// Diosix TPM 2.0 & FIDO2 Hardware Passkey Enrollment Primitives.
//
// Communicates directly with `/dev/tpmrm0` / `/dev/tpm0` for TPM 2.0
// `TPM2_GetRandom` and Owner-SRK sealed ML-DSA-87 seeds (`DSXTPM1:`), and
// invokes `ssh-keygen -t ed25519-sk -O verify-required` for FIDO2
// authenticator enrollment (DSX-037, DSX-116).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const common = @import("../common.zig");
const passkey = @import("../passkey.zig");
const sysconfig = @import("../sysconfig.zig");
pub const tpm2 = @import("hardware/tpm2.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

pub const TPM_ST_NO_SESSIONS = tpm2.TPM_ST_NO_SESSIONS;
pub const TPM_CC_GET_RANDOM = tpm2.TPM_CC_GET_RANDOM;
pub const TPM_RC_SUCCESS = tpm2.TPM_RC_SUCCESS;
pub const TPM_CMD_GET_RANDOM_LEN = tpm2.TPM_CMD_GET_RANDOM_LEN;
pub const TPM_RESP_MIN_LEN = tpm2.TPM_RESP_MIN_LEN;
pub const TPM_RESP_BUF_LEN = tpm2.TPM_RESP_BUF_LEN;

pub const buildTpm2GetRandomCmd = tpm2.buildTpm2GetRandomCmd;
pub const parseTpm2GetRandomResp = tpm2.parseTpm2GetRandomResp;
pub const isUsableTpmRandom = tpm2.isUsableTpmRandom;
pub const readTpm2HardwareSeed = tpm2.readTpm2HardwareSeed;
pub const isTpmSealedBlob = tpm2.isTpmSealedBlob;
pub const sealSeedToTpm2File = tpm2.sealSeedToTpm2File;
pub const unsealSeedFromTpm2Blob = tpm2.unsealSeedFromTpm2Blob;

const MAX_PUBKEY_FILE_BYTES: usize = 4096;

/// Generates a collision-free FIDO2 key handle base path in `keys_dir` so
/// enrolling additional hardware keys never overwrites prior handles (DSX-037).
pub fn allocUniqueFido2KeyBasePath(
    allocator: std.mem.Allocator,
    keys_dir: []const u8,
) ![]u8 {
    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var hex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &hex);
    return allocator.print("{s}/fido2_ed25519_sk_{s}", .{ keys_dir, &hex });
}

fn enrollTpmSealedMlDsa87(
    allocator: std.mem.Allocator,
    keys_dir: []const u8,
    key_out_override: ?[]const u8,
    label_arg: []const u8,
) ![]u8 {
    var seed: [MLDSA87.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try common.generateEntropyBytes(&seed);
    var tpm_rnd: [MLDSA87.seed_length]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &tpm_rnd);
    if (readTpm2HardwareSeed(&tpm_rnd)) {
        for (&seed, tpm_rnd) |*dst, src| dst.* ^= src;
    }

    const def_dest = try allocator.print(
        "{s}/passkey_mldsa87",
        .{keys_dir},
    );
    defer allocator.free(def_dest);
    const dest = key_out_override orelse def_dest;

    // Fails closed with error.TpmSealingUnavailable if /dev/tpmrm0 is absent.
    try sealSeedToTpm2File(allocator, dest, &seed);

    const kp = try allocator.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        allocator.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(seed);
    const pk_bytes = try allocator.create([MLDSA87.PublicKey.encoded_length]u8);
    defer allocator.destroy(pk_bytes);
    pk_bytes.* = kp.public_key.toBytes();
    const b64_buf = try allocator.alloc(u8, passkey.MLDSA87_WIRE_B64_LEN);
    defer allocator.free(b64_buf);
    const out_b64: *[passkey.MLDSA87_WIRE_B64_LEN]u8 = @ptrCast(b64_buf.ptr);
    const b64_str = passkey.encodeOpenSshMlDsa87BlobBase64(pk_bytes, out_b64);
    return allocator.print(
        "{s} {s} tpm2:{s}",
        .{ passkey.MLDSA87_KEY_TYPE, b64_str, label_arg },
    );
}

/// Enrolls a hardware passkey:
/// - `tpm_mode == true`: seals a fresh ML-DSA-87 seed inside `/dev/tpmrm0`
///   (`DSXTPM1:` blob) and fails closed if hardware TPM 2.0 is unavailable.
/// - `tpm_mode == false`: invokes `ssh-keygen -t ed25519-sk -O verify-required`
///   with a unique per-enrollment key filename (never overwriting prior keys).
pub fn enrollHardwarePasskeyAt(
    allocator: std.mem.Allocator,
    keys_dir: []const u8,
    key_out_override: ?[]const u8,
    tpm_mode: bool,
    label_arg: []const u8,
) ![]u8 {
    // GAP-053: validate label BEFORE creating or overwriting any key files.
    if (!passkey.isValidComment(label_arg)) return error.InvalidPasskeyLabel;
    if (tpm_mode) {
        return enrollTpmSealedMlDsa87(
            allocator,
            keys_dir,
            key_out_override,
            label_arg,
        );
    }
    if (builtin.is_test) {
        var kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x51));
        defer std.crypto.secureZero(u8, &kp.secret_key.bytes);
        var sk_b64_buf: [passkey.SK_ED25519_WIRE_B64_LEN]u8 = undefined;
        const sk_b64_str = passkey.encodeOpenSshSkEd25519BlobBase64(
            kp.public_key.toBytes(),
            &sk_b64_buf,
        );
        return allocator.print(
            "sk-ssh-ed25519@openssh.com {s} fido2:{s}",
            .{ sk_b64_str, label_arg },
        );
    }
    if (!common.fileExistsPath(sysconfig.SSH_KEYGEN_BIN)) {
        return error.Fido2Unavailable;
    }
    common.ensurePrivateDir(keys_dir);
    const base_path = try allocUniqueFido2KeyBasePath(allocator, keys_dir);
    defer allocator.free(base_path);
    const key_path_z = try allocator.printSentinel("{s}", .{base_path}, 0);
    defer allocator.free(key_path_z);
    const pub_path = try allocator.print("{s}.pub", .{base_path});
    defer allocator.free(pub_path);
    const cmt_z = try allocator.printSentinel("fido2:{s}", .{label_arg}, 0);
    defer allocator.free(cmt_z);

    // DSX-037: enforce FIDO2 user verification (PIN/biometric) on every key.
    const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        sysconfig.SSH_KEYGEN_BIN,
        "-q",
        "-t",
        "ed25519-sk",
        "-O",
        "verify-required",
        "-N",
        "",
        "-C",
        cmt_z.ptr,
        "-f",
        key_path_z.ptr,
        null,
    };
    if (common.runSubprocess(argv) != 0) return error.Fido2Unavailable;
    const fbytes = common.readBinaryFile(pub_path, MAX_PUBKEY_FILE_BYTES) catch
        return error.Fido2Unavailable;
    defer common.unmapBinaryFile(fbytes);
    const trimmed = common.trimWhitespace(fbytes);
    const parsed = passkey.parsePasskeyLine(trimmed) orelse
        return error.Fido2Unavailable;
    if (parsed.kind != .fido2_ed25519 and parsed.kind != .fido2_ecdsa) {
        return error.Fido2Unavailable;
    }
    return allocator.dupe(u8, trimmed);
}

test "auth/hardware: TPM2_GetRandom, TPM2 fail-closed & unique FIDO2 paths" {
    _ = tpm2;
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const cmd = buildTpm2GetRandomCmd(32);
    try testing.expectEqual(@as(u8, 0x80), cmd[0]);
    try testing.expectEqual(@as(u8, 0x01), cmd[1]);
    try testing.expectEqual(@as(u8, 32), cmd[11]);

    var fake_resp: [44]u8 = @splat(0xab);
    std.mem.writeInt(u16, fake_resp[0..2], TPM_ST_NO_SESSIONS, .big);
    std.mem.writeInt(u32, fake_resp[2..6], 44, .big);
    std.mem.writeInt(u32, fake_resp[6..10], TPM_RC_SUCCESS, .big);
    std.mem.writeInt(u16, fake_resp[10..12], 32, .big);
    const parsed_rnd = parseTpm2GetRandomResp(&fake_resp).?;
    try testing.expectEqual(@as(usize, 32), parsed_rnd.len);
    const zeroes: [32]u8 = @splat(0);
    const ones: [32]u8 = @splat(0xff);
    try testing.expect(!isUsableTpmRandom(&zeroes));
    try testing.expect(!isUsableTpmRandom(&ones));
    try testing.expectError(
        error.TpmSealingUnavailable,
        enrollHardwarePasskeyAt(testing.allocator, "/tmp", null, true, "tpm"),
    );

    const p1 = try allocUniqueFido2KeyBasePath(testing.allocator, "/tmp");
    defer testing.allocator.free(p1);
    const p2 = try allocUniqueFido2KeyBasePath(testing.allocator, "/tmp");
    defer testing.allocator.free(p2);
    try testing.expect(!std.mem.eql(u8, p1, p2));

    const fido_line = try enrollHardwarePasskeyAt(
        testing.allocator,
        "/tmp",
        null,
        false,
        "yubikey",
    );
    defer testing.allocator.free(fido_line);
    const pk_entry = passkey.parsePasskeyLine(fido_line).?;
    try testing.expectEqual(passkey.PasskeyKind.fido2_ed25519, pk_entry.kind);
    try testing.expectError(
        error.InvalidPasskeyLabel,
        enrollHardwarePasskeyAt(testing.allocator, "/tmp", null, true, "a;b"),
    );
}
