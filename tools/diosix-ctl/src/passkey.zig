// Diosix Zero-Password Passkey Authentication & Enrollment Engine.
//
// Implements CNSA 2.0 ML-DSA-87 (`ssh-mldsa87@diosix.org`), CNSA 1.0 ECDSA
// P-384 (`ecdsa-sha2-nistp384`), FIDO2/WebAuthn (`sk-ssh-ed25519@openssh.com`,
// `sk-ecdsa-sha2-nistp256@openssh.com`), and TPM 2.0 platform passkey parsing
// and challenge-response verification.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sysconfig = @import("sysconfig.zig");

pub const AUTHORIZED_PASSKEYS_PATH = sysconfig.AUTHORIZED_PASSKEYS_PATH;
pub const DEV_AUTHORIZED_KEYS_PATH = sysconfig.DEV_AUTHORIZED_KEYS_PATH;
pub const ROOT_AUTHORIZED_KEYS_PATH = sysconfig.ROOT_AUTHORIZED_KEYS_PATH;
pub const CHALLENGE_STATE_PATH = sysconfig.CHALLENGE_STATE_PATH;

pub const MAX_PASSKEYS: usize = 64;
pub const CHALLENGE_BYTES: usize = 32;
pub const CHALLENGE_HEX_LEN: usize = CHALLENGE_BYTES * 2;
pub const ED25519_PUBKEY_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const ED25519_SIG_HEX_LEN: usize = ED25519_SIG_LEN * 2;
pub const SK_TRAILER_LEN: usize = 5;

pub const MLDSA87_KEY_TYPE = "ssh-mldsa87@diosix.org";
pub const MLDSA87_PUBKEY_LEN: usize = 2592;
pub const MLDSA87_SIG_LEN: usize = 4627;
pub const MLDSA87_SIG_HEX_LEN: usize = MLDSA87_SIG_LEN * 2;
pub const MLDSA87_WIRE_BLOB_LEN: usize =
    4 + MLDSA87_KEY_TYPE.len + 4 + MLDSA87_PUBKEY_LEN;
pub const MLDSA87_WIRE_B64_LEN: usize =
    std.base64.standard.Encoder.calcSize(MLDSA87_WIRE_BLOB_LEN);

pub const ECDSA_P384_SEC1_LEN: usize = 97;
pub const ECDSA_P384_SIG_LEN: usize = 96;
pub const ECDSA_P384_SIG_HEX_LEN: usize = ECDSA_P384_SIG_LEN * 2;
pub const ECDSA_P256_SEC1_LEN: usize = 65;

/// Hex characters in the short passkey fingerprint: the first 8 bytes of the
/// SHA-256 digest of the wire blob.
pub const FINGERPRINT_HEX_LEN: usize = 16;

/// OpenSSH wire blob for an Ed25519 key: u32 length + "ssh-ed25519" (11
/// bytes) + u32 length + 32-byte public key.
pub const ED25519_WIRE_BLOB_LEN: usize = 4 + 11 + 4 + ED25519_PUBKEY_LEN;

/// Base64 length of `ED25519_WIRE_BLOB_LEN` bytes: ceil(51 / 3) * 4.
pub const ED25519_WIRE_B64_LEN: usize = 68;

/// OpenSSH wire blob for an `sk-ssh-ed25519@openssh.com` key:
/// u32(26) + "sk-ssh-ed25519@openssh.com" + u32(32) + pubkey + u32(4) + "ssh:".
pub const SK_ED25519_WIRE_BLOB_LEN: usize =
    4 + 26 + 4 + ED25519_PUBKEY_LEN + 4 + 4;
pub const SK_ED25519_WIRE_B64_LEN: usize =
    std.base64.standard.Encoder.calcSize(SK_ED25519_WIRE_BLOB_LEN);

pub const MAX_WIRE_BLOB_LEN: usize = 4096;

const Ed25519 = std.crypto.sign.Ed25519;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const Sha256 = std.crypto.hash.sha2.Sha256;
const verify = @import("passkey/verify.zig");
pub const ecdsa = @import("passkey/ecdsa.zig");

pub const VerifyPolicy = verify.VerifyPolicy;
pub const verifyChallengeSignature = verify.verifyChallengeSignature;
pub const verifyChallengeSignatureWithPolicy =
    verify.verifyChallengeSignatureWithPolicy;

pub const PasskeyKind = enum {
    pqc_mldsa87,
    ssh_ecdsa_p384,
    fido2_ed25519,
    fido2_ecdsa,
    ssh_ed25519,
    ssh_ecdsa,

    pub fn label(self: PasskeyKind) []const u8 {
        return switch (self) {
            .pqc_mldsa87 => "pqc-mldsa87",
            .ssh_ecdsa_p384 => "ssh-ecdsa-p384",
            .fido2_ed25519 => "fido2-ed25519",
            .fido2_ecdsa => "fido2-ecdsa",
            .ssh_ed25519 => "ssh-ed25519",
            .ssh_ecdsa => "ssh-ecdsa",
        };
    }
};

pub const PasskeyEntry = struct {
    kind: PasskeyKind,
    key_type: []const u8,
    base64_blob: []const u8,
    comment: []const u8,
    ed25519_pubkey: ?[ED25519_PUBKEY_LEN]u8,
    ecdsa_p384_pubkey: ?[ECDSA_P384_SEC1_LEN]u8 = null,
    fingerprint_hex: [FINGERPRINT_HEX_LEN]u8,

    pub fn isCnsaCompliant(self: PasskeyEntry) bool {
        return std.mem.eql(u8, self.key_type, MLDSA87_KEY_TYPE) or
            std.mem.eql(u8, self.key_type, "ecdsa-sha2-nistp384");
    }
};

fn trimAscii(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

const WireKeyType = enum {
    @"ssh-mldsa87@diosix.org",
    @"ecdsa-sha2-nistp384",
    @"sk-ssh-ed25519@openssh.com",
    @"sk-ecdsa-sha2-nistp256@openssh.com",
    @"ssh-ed25519",
    @"ecdsa-sha2-nistp256",
};

/// Classifies an OpenSSH / FIDO2 / PQC key type strictly from wire type.
pub fn classifyKeyType(key_type: []const u8) ?PasskeyKind {
    const parsed = std.meta.stringToEnum(WireKeyType, key_type) orelse
        return null;
    return switch (parsed) {
        .@"ssh-mldsa87@diosix.org" => .pqc_mldsa87,
        .@"ecdsa-sha2-nistp384" => .ssh_ecdsa_p384,
        .@"sk-ssh-ed25519@openssh.com" => .fido2_ed25519,
        .@"sk-ecdsa-sha2-nistp256@openssh.com" => .fido2_ecdsa,
        .@"ssh-ed25519" => .ssh_ed25519,
        .@"ecdsa-sha2-nistp256" => .ssh_ecdsa,
    };
}

pub fn readWireField(blob: []const u8, off: *usize) ?[]const u8 {
    if (off.* > blob.len or blob.len - off.* < 4) return null;
    const len_u32 = std.mem.readInt(u32, blob[off.*..][0..4], .big);
    if (len_u32 > blob.len - off.* - 4) return null;
    const start = off.* + 4;
    const end = start + @as(usize, @intCast(len_u32));
    off.* = end;
    return blob[start..end];
}

pub fn extractEd25519PubkeyFromWireBlob(
    wire_blob: []const u8,
) ?[ED25519_PUBKEY_LEN]u8 {
    var off: usize = 0;
    const key_type = readWireField(wire_blob, &off) orelse return null;
    const parsed = std.meta.stringToEnum(WireKeyType, key_type) orelse
        return null;
    if (parsed != .@"ssh-ed25519" and
        parsed != .@"sk-ssh-ed25519@openssh.com") return null;
    const pk = readWireField(wire_blob, &off) orelse return null;
    if (pk.len != ED25519_PUBKEY_LEN) return null;
    if (parsed == .@"sk-ssh-ed25519@openssh.com") {
        const app = readWireField(wire_blob, &off) orelse return null;
        if (app.len == 0 or app.len > 256) return null;
    }
    if (off != wire_blob.len) return null;
    return pk[0..ED25519_PUBKEY_LEN].*;
}

pub fn extractEcdsaP384Sec1FromWireBlob(
    wire_blob: []const u8,
) ?[ECDSA_P384_SEC1_LEN]u8 {
    var off: usize = 0;
    const key_type = readWireField(wire_blob, &off) orelse return null;
    if (!std.mem.eql(u8, key_type, "ecdsa-sha2-nistp384")) return null;
    const curve = readWireField(wire_blob, &off) orelse return null;
    if (!std.mem.eql(u8, curve, "nistp384")) return null;
    const sec1 = readWireField(wire_blob, &off) orelse return null;
    if (sec1.len != ECDSA_P384_SEC1_LEN or off != wire_blob.len) return null;
    _ = EcdsaP384.PublicKey.fromSec1(sec1) catch return null;
    return sec1[0..ECDSA_P384_SEC1_LEN].*;
}

pub fn extractMlDsa87PubkeyFromWireBlob(
    wire_blob: []const u8,
    out_pk: *[MLDSA87_PUBKEY_LEN]u8,
) bool {
    var off: usize = 0;
    const key_type = readWireField(wire_blob, &off) orelse return false;
    if (!std.mem.eql(u8, key_type, MLDSA87_KEY_TYPE)) return false;
    const pk = readWireField(wire_blob, &off) orelse return false;
    if (pk.len != MLDSA87_PUBKEY_LEN or off != wire_blob.len) return false;
    @memcpy(out_pk, pk);
    return verify.isValidMlDsa87Pubkey(out_pk);
}

pub fn extractMlDsa87PubkeyFromB64(
    b64_blob: []const u8,
    out_pk: *[MLDSA87_PUBKEY_LEN]u8,
) bool {
    const allocator = std.heap.page_allocator;
    const dlen = std.base64.standard.Decoder.calcSizeForSlice(b64_blob) catch
        return false;
    if (dlen > MAX_WIRE_BLOB_LEN) return false;
    const buf = allocator.alloc(u8, dlen) catch return false;
    defer allocator.free(buf);
    std.base64.standard.Decoder.decode(buf, b64_blob) catch return false;
    return extractMlDsa87PubkeyFromWireBlob(buf, out_pk);
}

pub fn encodeOpenSshMlDsa87BlobBase64(
    pubkey: *const [MLDSA87_PUBKEY_LEN]u8,
    out_b64: *[MLDSA87_WIRE_B64_LEN]u8,
) []const u8 {
    var wire: [MLDSA87_WIRE_BLOB_LEN]u8 = undefined;
    const kt_len = MLDSA87_KEY_TYPE.len;
    std.mem.writeInt(u32, wire[0..4], kt_len, .big);
    @memcpy(wire[4 .. 4 + kt_len], MLDSA87_KEY_TYPE);
    const pk_len_off = 4 + kt_len;
    std.mem.writeInt(
        u32,
        wire[pk_len_off..][0..4],
        MLDSA87_PUBKEY_LEN,
        .big,
    );
    @memcpy(wire[pk_len_off + 4 ..][0..MLDSA87_PUBKEY_LEN], pubkey);
    return std.base64.standard.Encoder.encode(out_b64, &wire);
}

/// Encodes a raw 32-byte Ed25519 public key into a standard OpenSSH
/// wire-format blob (`string "ssh-ed25519" || string <32-byte-pubkey>`,
/// 51 bytes total) and Base64-encodes it.
pub fn encodeOpenSshEd25519BlobBase64(
    pubkey: [ED25519_PUBKEY_LEN]u8,
    out_b64: *[ED25519_WIRE_B64_LEN]u8,
) []const u8 {
    var wire: [ED25519_WIRE_BLOB_LEN]u8 = undefined;
    std.mem.writeInt(u32, wire[0..4], 11, .big);
    @memcpy(wire[4..15], "ssh-ed25519");
    std.mem.writeInt(u32, wire[15..19], 32, .big);
    @memcpy(wire[19..51], &pubkey);
    return std.base64.standard.Encoder.encode(out_b64, &wire);
}

/// Encodes a raw 32-byte Ed25519 public key into a standard OpenSSH FIDO2
/// `sk-ssh-ed25519@openssh.com` wire-format blob (74 bytes total) and
/// Base64-encodes it.
pub fn encodeOpenSshSkEd25519BlobBase64(
    pubkey: [ED25519_PUBKEY_LEN]u8,
    out_b64: *[SK_ED25519_WIRE_B64_LEN]u8,
) []const u8 {
    var wire: [SK_ED25519_WIRE_BLOB_LEN]u8 = undefined;
    std.mem.writeInt(u32, wire[0..4], 26, .big);
    @memcpy(wire[4..30], "sk-ssh-ed25519@openssh.com");
    std.mem.writeInt(u32, wire[30..34], 32, .big);
    @memcpy(wire[34..66], &pubkey);
    std.mem.writeInt(u32, wire[66..70], 4, .big);
    @memcpy(wire[70..74], "ssh:");
    return std.base64.standard.Encoder.encode(out_b64, &wire);
}

/// Validates a passkey comment/label before key generation or file writes.
pub fn isValidComment(comment: []const u8) bool {
    for (comment) |ch| {
        if ((ch < 0x20 and ch != '\t') or ch >= 0x7f) return false;
        switch (ch) {
            ';', '|', '&', '`', '$', '<', '>', '\\', '"' => return false,
            else => {},
        }
    }
    return true;
}

/// Parses and validates a single OpenSSH / FIDO2 authorized_passkeys line.
pub fn parsePasskeyLine(raw_line: []const u8) ?PasskeyEntry {
    const line = trimAscii(raw_line);
    if (line.len == 0 or line[0] == '#') return null;

    // Reject control characters (allowing tab delimiters) or shell meta chars.
    if (!isValidComment(line)) return null;

    var it = std.mem.tokenizeAny(u8, line, " \t");
    const key_type = it.next() orelse return null;
    const b64_blob = it.next() orelse return null;
    const rest_start =
        (@intFromPtr(b64_blob.ptr) - @intFromPtr(line.ptr)) + b64_blob.len;
    const comment = if (rest_start < line.len)
        trimAscii(line[rest_start..])
    else
        "";

    const kind = classifyKeyType(key_type) orelse return null;

    var decoded_buf: [MAX_WIRE_BLOB_LEN]u8 = undefined;
    const decoded_len =
        std.base64.standard.Decoder.calcSizeForSlice(b64_blob) catch
            return null;
    if (decoded_len < 16 or decoded_len > decoded_buf.len) return null;
    std.base64.standard.Decoder.decode(
        decoded_buf[0..decoded_len],
        b64_blob,
    ) catch return null;
    const wire_blob = decoded_buf[0..decoded_len];

    var hd_off: usize = 0;
    const wire_type = readWireField(wire_blob, &hd_off) orelse return null;
    if (!std.mem.eql(u8, wire_type, key_type)) return null;

    var digest: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(wire_blob, &digest, .{});
    var fp_hex: [FINGERPRINT_HEX_LEN]u8 = undefined;
    _ = bytesToHex(digest[0 .. FINGERPRINT_HEX_LEN / 2], &fp_hex);

    var ed_pk: ?[ED25519_PUBKEY_LEN]u8 = null;
    var p384_pk: ?[ECDSA_P384_SEC1_LEN]u8 = null;
    switch (kind) {
        .pqc_mldsa87 => {
            const allocator = std.heap.page_allocator;
            const pk_tmp = allocator.create([MLDSA87_PUBKEY_LEN]u8) catch
                return null;
            defer allocator.destroy(pk_tmp);
            if (!extractMlDsa87PubkeyFromWireBlob(wire_blob, pk_tmp)) {
                return null;
            }
        },
        .ssh_ecdsa_p384 => {
            p384_pk = extractEcdsaP384Sec1FromWireBlob(wire_blob) orelse
                return null;
        },
        .ssh_ed25519, .fido2_ed25519 => {
            ed_pk = extractEd25519PubkeyFromWireBlob(wire_blob) orelse
                return null;
        },
        .ssh_ecdsa, .fido2_ecdsa => {
            if (verify.extractEcdsaP256FromWireBlob(
                wire_blob,
                key_type,
                kind == .fido2_ecdsa,
                null,
                null,
            ) == null) return null;
        },
    }

    return PasskeyEntry{
        .kind = kind,
        .key_type = key_type,
        .base64_blob = b64_blob,
        .comment = comment,
        .ed25519_pubkey = ed_pk,
        .ecdsa_p384_pubkey = p384_pk,
        .fingerprint_hex = fp_hex,
    };
}

/// Parses an entire `authorized_passkeys` buffer into `out_entries`.
pub fn parseAuthorizedPasskeys(
    content: []const u8,
    out_entries: []PasskeyEntry,
) usize {
    var count: usize = 0;
    var line_it = std.mem.splitScalar(u8, content, '\n');
    while (line_it.next()) |raw_line| {
        if (count >= out_entries.len) break;
        if (parsePasskeyLine(raw_line)) |entry| {
            out_entries[count] = entry;
            count += 1;
        }
    }
    return count;
}

/// Encodes a byte slice as lowercase hexadecimal.
pub const bytesToHex = @import("common.zig").bytesToHex;

/// Decodes a hexadecimal string into `out_bytes`.
pub fn hexToBytes(hex: []const u8, out_bytes: []u8) ?[]const u8 {
    if (hex.len % 2 != 0 or hex.len / 2 > out_bytes.len) return null;
    var i: usize = 0;
    while (i < hex.len) : (i += 2) {
        const hi = std.fmt.charToDigit(hex[i], 16) catch return null;
        const lo = std.fmt.charToDigit(hex[i + 1], 16) catch return null;
        out_bytes[i / 2] = (hi << 4) | lo;
    }
    return out_bytes[0 .. hex.len / 2];
}

/// Generates a deterministic WebAuthn / FIDO2 hybrid QR enrollment URI for
/// smartphone/tablet pairing. The caller frees the result with `allocator`.
pub fn formatEnrollmentQrUri(
    allocator: std.mem.Allocator,
    challenge_hex: []const u8,
    seat_profile: []const u8,
) ![]u8 {
    return allocator.print(
        "diosix://passkey-enroll?rp=diosix.local&seat={s}&challenge={s}",
        .{ seat_profile, challenge_hex },
    );
}

// -----------------------------------------------------------------------------
// Unit Tests
// -----------------------------------------------------------------------------
const testing = std.testing;

test "formatEnrollmentQrUri never truncates long seat profiles" {
    const seat: [400]u8 = @splat('s');
    const uri = try formatEnrollmentQrUri(testing.allocator, "abcd", &seat);
    defer testing.allocator.free(uri);
    const expected = try testing.allocator.print(
        "diosix://passkey-enroll?rp=diosix.local&seat={s}&challenge=abcd",
        .{&seat},
    );
    defer testing.allocator.free(expected);
    try testing.expectEqualStrings(expected, uri);
}

test "parsePasskeyLine validates FIDO2 sk-ssh-ed25519 and ssh-ed25519 keys" {
    testing.refAllDecls(@This());
    _ = verify;
    const seed: [Ed25519.KeyPair.seed_length]u8 = @splat(0x42);
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    var b64_buf: [ED25519_WIRE_B64_LEN]u8 = undefined;
    const b64_str = encodeOpenSshEd25519BlobBase64(
        kp.public_key.toBytes(),
        &b64_buf,
    );

    const line = try testing.allocator.print(
        "ssh-ed25519 {s} tpm2:platform-passkey",
        .{b64_str},
    );
    defer testing.allocator.free(line);

    const parsed = parsePasskeyLine(line).?;
    try testing.expectEqual(PasskeyKind.ssh_ed25519, parsed.kind);
    try testing.expectEqualStrings("ssh-ed25519", parsed.key_type);
    try testing.expectEqualStrings("tpm2:platform-passkey", parsed.comment);
    try testing.expectEqualSlices(
        u8,
        &kp.public_key.toBytes(),
        &parsed.ed25519_pubkey.?,
    );

    var sk_b64_buf: [SK_ED25519_WIRE_B64_LEN]u8 = undefined;
    const sk_b64 = encodeOpenSshSkEd25519BlobBase64(
        kp.public_key.toBytes(),
        &sk_b64_buf,
    );
    const sk_line = try testing.allocator.print(
        "sk-ssh-ed25519@openssh.com {s} yubikey-5-nfc",
        .{sk_b64},
    );
    defer testing.allocator.free(sk_line);
    const sk_parsed = parsePasskeyLine(sk_line).?;
    try testing.expectEqual(PasskeyKind.fido2_ed25519, sk_parsed.kind);
    try testing.expectEqualSlices(
        u8,
        &kp.public_key.toBytes(),
        &sk_parsed.ed25519_pubkey.?,
    );

    try testing.expect(
        parsePasskeyLine("ssh-ed25519 AAAAB3NzaC1yc2E= bad;rm -rf /") == null,
    );
    try testing.expect(parsePasskeyLine("unknown-type AAAA comment") == null);
    try testing.expect(
        parsePasskeyLine(
            "ssh-ed25519 /////wAAAAAAAAAAAAAAAAAAAA== overflow",
        ) == null,
    );
    const garbled = try testing.allocator.print(
        "ssh-ed25519 {s}AAAA trailing",
        .{b64_str},
    );
    defer testing.allocator.free(garbled);
    try testing.expect(parsePasskeyLine(garbled) == null);

    // GAP-053: tab-delimited passkey lines are accepted; unsafe comments fail.
    const tab_line = try testing.allocator.print(
        "ssh-ed25519\t{s}\ttab@host",
        .{b64_str},
    );
    defer testing.allocator.free(tab_line);
    try testing.expectEqualStrings(
        "tab@host",
        parsePasskeyLine(tab_line).?.comment,
    );
    try testing.expect(!isValidComment("bad;comment"));
    try testing.expect(isValidComment("good-label@diosix"));
}
