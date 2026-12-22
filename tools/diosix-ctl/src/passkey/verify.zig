// Cryptographic Passkey Challenge Verification (CNSA 2.0 / 1.0 / FIDO2).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const common = @import("../common.zig");
const passkey = @import("../passkey.zig");
const counters = @import("counters.zig");
const ecdsa = @import("ecdsa.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const extractEcdsaP256FromWireBlob = ecdsa.extractEcdsaP256FromWireBlob;

pub const VerifyPolicy = enum {
    pqc_only,
    cnsa_transition,
    any_enrolled,
};

pub fn isValidMlDsa87Pubkey(
    pk_bytes: *const [passkey.MLDSA87_PUBKEY_LEN]u8,
) bool {
    const alloc = std.heap.page_allocator;
    const pk_box = alloc.create(MLDSA87.PublicKey) catch return false;
    defer alloc.destroy(pk_box);
    pk_box.* = MLDSA87.PublicKey.fromBytes(pk_bytes.*) catch return false;
    return true;
}

fn extractSkEd25519AppFromB64(b64: []const u8, out_app: []u8) ?[]const u8 {
    const wire = decodeWireAlloc(b64) orelse return null;
    defer std.heap.page_allocator.free(wire);
    var off: usize = 0;
    const kt = passkey.readWireField(wire, &off) orelse return null;
    if (!std.mem.eql(u8, kt, "sk-ssh-ed25519@openssh.com")) return null;
    const pk = passkey.readWireField(wire, &off) orelse return null;
    if (pk.len != passkey.ED25519_PUBKEY_LEN) return null;
    const app = passkey.readWireField(wire, &off) orelse return null;
    if (off != wire.len or app.len == 0 or app.len > out_app.len) return null;
    @memcpy(out_app[0..app.len], app);
    return out_app[0..app.len];
}

fn decodeWireAlloc(b64_blob: []const u8) ?[]u8 {
    const alloc = std.heap.page_allocator;
    const dlen = std.base64.standard.Decoder.calcSizeForSlice(b64_blob) catch
        return null;
    if (dlen == 0 or dlen > passkey.MAX_WIRE_BLOB_LEN) return null;
    const buf = alloc.alloc(u8, dlen) catch return null;
    std.base64.standard.Decoder.decode(buf, b64_blob) catch {
        alloc.free(buf);
        return null;
    };
    return buf;
}

pub fn buildSkSignedData(
    app: []const u8,
    flags: u8,
    counter: *const [4]u8,
    challenge_msg: []const u8,
) [69]u8 {
    var msg: [69]u8 = undefined;
    Sha256.hash(app, msg[0..32], .{});
    msg[32] = flags;
    @memcpy(msg[33..37], counter);
    Sha256.hash(challenge_msg, msg[37..69], .{});
    return msg;
}

fn verifyMlDsa87Challenge(
    entries: []const passkey.PasskeyEntry,
    challenge_msg: []const u8,
    signature_hex: []const u8,
) ?usize {
    const allocator = std.heap.page_allocator;
    const Scratch = struct {
        sig_bytes: [passkey.MLDSA87_SIG_LEN]u8,
        pk_bytes: [passkey.MLDSA87_PUBKEY_LEN]u8,
        pk: MLDSA87.PublicKey,
        sig: MLDSA87.Signature,
    };
    const sc = allocator.create(Scratch) catch return null;
    defer allocator.destroy(sc);
    const dec_sig = passkey.hexToBytes(signature_hex, &sc.sig_bytes) orelse
        return null;
    if (dec_sig.len != passkey.MLDSA87_SIG_LEN) return null;
    sc.sig = MLDSA87.Signature.fromBytes(sc.sig_bytes) catch return null;
    for (entries, 0..) |entry, idx| {
        if (entry.kind != .pqc_mldsa87) continue;
        if (!passkey.extractMlDsa87PubkeyFromB64(
            entry.base64_blob,
            &sc.pk_bytes,
        )) continue;
        sc.pk = MLDSA87.PublicKey.fromBytes(sc.pk_bytes) catch continue;
        if (sc.sig.verify(challenge_msg, sc.pk)) |_| return idx else |_| {}
    }
    return null;
}

fn verifyEcdsaP384Challenge(
    entries: []const passkey.PasskeyEntry,
    challenge_msg: []const u8,
    signature_hex: []const u8,
) ?usize {
    var sig_buf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
    const dec = passkey.hexToBytes(signature_hex, &sig_buf) orelse
        return null;
    const sig = ecdsa.parseEcdsaP384Sig(dec) orelse return null;
    if (!ecdsa.isLowS(&sig.s, &ecdsa.P384_HALF_N)) return null;
    for (entries, 0..) |entry, idx| {
        if (entry.kind != .ssh_ecdsa_p384) continue;
        if (entry.ecdsa_p384_pubkey) |sec1| {
            const pk = EcdsaP384.PublicKey.fromSec1(&sec1) catch continue;
            if (sig.verify(challenge_msg, pk)) |_| return idx else |_| {}
        }
    }
    return null;
}

const FIDO2_FLAG_UP: u8 = 0x01;
const FIDO2_FLAG_UV: u8 = 0x04;
const FIDO2_REQUIRED_FLAGS: u8 = FIDO2_FLAG_UP | FIDO2_FLAG_UV;

fn verifySkChallenge(
    entries: []const passkey.PasskeyEntry,
    challenge_msg: []const u8,
    dec: []const u8,
    counter_store_path: ?[]const u8,
) ?usize {
    if (dec.len < 8 + passkey.SK_TRAILER_LEN) return null;
    const sig_part = dec[0 .. dec.len - passkey.SK_TRAILER_LEN];
    const flags = dec[sig_part.len];
    // DSX-037: require both User Presence (UP=0x01) and User Verification
    // (UV=0x04) so physical touch alone without PIN/biometric cannot auth.
    if ((flags & FIDO2_REQUIRED_FLAGS) != FIDO2_REQUIRED_FLAGS) return null;
    const counter = dec[sig_part.len + 1 .. sig_part.len + 5][0..4];
    const counter_val = std.mem.readInt(u32, counter, .big);
    if (counter_val == 0) return null;
    for (entries, 0..) |entry, idx| {
        var app_buf: [256]u8 = undefined;
        var matched = false;
        if (entry.kind == .fido2_ed25519) {
            if (sig_part.len != 64) continue;
            const pk_bytes = entry.ed25519_pubkey orelse continue;
            const app = extractSkEd25519AppFromB64(
                entry.base64_blob,
                &app_buf,
            ) orelse continue;
            const sk_msg = buildSkSignedData(
                app,
                flags,
                counter,
                challenge_msg,
            );
            const sig = Ed25519.Signature.fromBytes(sig_part[0..64].*);
            const pk = Ed25519.PublicKey.fromBytes(pk_bytes) catch continue;
            if (sig.verify(&sk_msg, pk)) |_| matched = true else |_| {}
        } else if (entry.kind == .fido2_ecdsa) {
            const wire = decodeWireAlloc(entry.base64_blob) orelse continue;
            defer std.heap.page_allocator.free(wire);
            var app_len: usize = 0;
            const sec1 = extractEcdsaP256FromWireBlob(
                wire,
                "sk-ecdsa-sha2-nistp256@openssh.com",
                true,
                &app_buf,
                &app_len,
            ) orelse continue;
            const sk_msg = buildSkSignedData(
                app_buf[0..app_len],
                flags,
                counter,
                challenge_msg,
            );
            const sig = ecdsa.parseFido2EcdsaSig(sig_part) orelse continue;
            const pk = EcdsaP256.PublicKey.fromSec1(&sec1) catch continue;
            if (sig.verify(&sk_msg, pk)) |_| matched = true else |_| {}
        }
        if (matched) {
            // DSX-037 / GAP-053: enforce monotonic counter using keysDir().
            var owned_store: ?[]u8 = null;
            defer if (owned_store) |os| std.heap.page_allocator.free(os);
            const store: ?[]const u8 = if (counter_store_path) |sp|
                sp
            else if (builtin.is_test)
                null
            else blk: {
                const sys_cfg = common.loadRuntimeSystemConfig();
                const p = counters.countersPathAlloc(
                    std.heap.page_allocator,
                    sys_cfg.keysDir(),
                ) catch return null;
                owned_store = p;
                break :blk p;
            };
            if (store) |sp| {
                if (!counters.checkAndAdvanceCounterAtPath(
                    std.heap.page_allocator,
                    sp,
                    &entry.fingerprint_hex,
                    counter_val,
                )) return null;
            }
            return idx;
        }
    }
    return null;
}

pub fn verifyChallengeSignatureWithPolicyAndCounters(
    entries: []const passkey.PasskeyEntry,
    challenge_msg: []const u8,
    signature_hex: []const u8,
    policy: VerifyPolicy,
    counter_store_path: ?[]const u8,
) ?usize {
    if (signature_hex.len == passkey.MLDSA87_SIG_HEX_LEN) {
        return verifyMlDsa87Challenge(entries, challenge_msg, signature_hex);
    }
    if (policy == .pqc_only) return null;

    if (signature_hex.len == passkey.ECDSA_P384_SIG_HEX_LEN or
        (signature_hex.len >= 160 and signature_hex.len <= 208))
    {
        return verifyEcdsaP384Challenge(entries, challenge_msg, signature_hex);
    }
    if (policy == .cnsa_transition) return null;

    var raw_buf: [
        EcdsaP256.Signature.der_encoded_length_max + passkey.SK_TRAILER_LEN
    ]u8 = undefined;
    const dec = passkey.hexToBytes(signature_hex, &raw_buf) orelse
        return null;
    if (dec.len != passkey.ED25519_SIG_LEN) {
        return verifySkChallenge(
            entries,
            challenge_msg,
            dec,
            counter_store_path,
        );
    }
    if (dec.len != passkey.ED25519_SIG_LEN) return null;
    const sig = Ed25519.Signature.fromBytes(dec[0..passkey.ED25519_SIG_LEN].*);
    for (entries, 0..) |entry, idx| {
        if (entry.kind != .ssh_ed25519) continue;
        if (entry.ed25519_pubkey) |pk_bytes| {
            const pk = Ed25519.PublicKey.fromBytes(pk_bytes) catch continue;
            if (sig.verify(challenge_msg, pk)) |_| return idx else |_| {}
        }
    }
    return null;
}

pub fn verifyChallengeSignatureWithPolicy(
    entries: []const passkey.PasskeyEntry,
    challenge_msg: []const u8,
    signature_hex: []const u8,
    policy: VerifyPolicy,
) ?usize {
    return verifyChallengeSignatureWithPolicyAndCounters(
        entries,
        challenge_msg,
        signature_hex,
        policy,
        null,
    );
}

pub fn verifyChallengeSignature(
    entries: []const passkey.PasskeyEntry,
    challenge_msg: []const u8,
    signature_hex: []const u8,
) ?usize {
    return verifyChallengeSignatureWithPolicy(
        entries,
        challenge_msg,
        signature_hex,
        .pqc_only,
    );
}

const testing = std.testing;

fn subtractOrder384(s: [48]u8) [48]u8 {
    const n = [48]u8{
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
        0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a,
        0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
    };
    var out: [48]u8 = undefined;
    var borrow: u16 = 0;
    var i: usize = 48;
    while (i > 0) {
        i -= 1;
        const top: u16 = n[i];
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

test "passkey/verify: CNSA 1.0 ECDSA P-384, low-S, policy & FIDO2 sk envelope" {
    _ = counters;
    _ = ecdsa;
    testing.refAllDecls(@This());
    const kp = try EcdsaP384.KeyPair.generateDeterministic(@splat(0x3a));
    const sec1 = kp.public_key.toUncompressedSec1();
    const kt = "ecdsa-sha2-nistp384";
    const cv = "nistp384";
    var wire: [4 + kt.len + 4 + cv.len + 4 + sec1.len]u8 = undefined;
    std.mem.writeInt(u32, wire[0..4], kt.len, .big);
    @memcpy(wire[4 .. 4 + kt.len], kt);
    const cv_off = 4 + kt.len;
    std.mem.writeInt(u32, wire[cv_off..][0..4], cv.len, .big);
    @memcpy(wire[cv_off + 4 ..][0..cv.len], cv);
    const s_off = cv_off + 4 + cv.len;
    std.mem.writeInt(u32, wire[s_off..][0..4], sec1.len, .big);
    @memcpy(wire[s_off + 4 ..], &sec1);

    const B64 = std.base64.standard.Encoder;
    var b64_buf: [B64.calcSize(wire.len)]u8 = undefined;
    const b64 = B64.encode(&b64_buf, &wire);
    const line = try testing.allocator.print(
        "{s} {s} cnsa1@hsm\n",
        .{ kt, b64 },
    );
    defer testing.allocator.free(line);

    var entries: [2]passkey.PasskeyEntry = undefined;
    const n = passkey.parseAuthorizedPasskeys(line, &entries);
    try testing.expectEqual(@as(usize, 1), n);
    try testing.expectEqual(
        passkey.PasskeyKind.ssh_ecdsa_p384,
        entries[0].kind,
    );
    try testing.expect(entries[0].isCnsaCompliant());

    const chal = "diosix-challenge:p384-test";
    const raw_sig = try kp.sign(chal, null);
    var low_sig = raw_sig;
    var high_sig = raw_sig;
    if (!ecdsa.isLowS(&low_sig.s, &ecdsa.P384_HALF_N)) {
        low_sig.s = subtractOrder384(raw_sig.s);
    } else {
        high_sig.s = subtractOrder384(raw_sig.s);
    }
    var low_hex: [passkey.ECDSA_P384_SIG_HEX_LEN]u8 = undefined;
    _ = passkey.bytesToHex(&low_sig.toBytes(), &low_hex);
    var high_hex: [passkey.ECDSA_P384_SIG_HEX_LEN]u8 = undefined;
    _ = passkey.bytesToHex(&high_sig.toBytes(), &high_hex);

    // Default pqc_only rejects ECDSA-P384; cnsa_transition accepts low-S only.
    try testing.expect(
        verifyChallengeSignature(entries[0..n], chal, &low_hex) == null,
    );
    try testing.expectEqual(
        @as(?usize, 0),
        verifyChallengeSignatureWithPolicy(
            entries[0..n],
            chal,
            &low_hex,
            .cnsa_transition,
        ),
    );
    try testing.expect(
        verifyChallengeSignatureWithPolicy(
            entries[0..n],
            chal,
            &high_hex,
            .cnsa_transition,
        ) == null,
    );
    try testing.expect(
        verifyChallengeSignatureWithPolicy(
            entries[0..n],
            "wrong",
            &low_hex,
            .cnsa_transition,
        ) == null,
    );

    // Legacy ssh-ed25519 requires .any_enrolled (rejected under .pqc_only).
    const ed_kp = try Ed25519.KeyPair.generateDeterministic(@splat(0x41));
    var ed_b64: [passkey.ED25519_WIRE_B64_LEN]u8 = undefined;
    const ed_b64_s = passkey.encodeOpenSshEd25519BlobBase64(
        ed_kp.public_key.toBytes(),
        &ed_b64,
    );
    const ed_line = try testing.allocator.print(
        "ssh-ed25519 {s} ed@host\n",
        .{ed_b64_s},
    );
    defer testing.allocator.free(ed_line);
    _ = passkey.parseAuthorizedPasskeys(ed_line, &entries);
    const ed_sig = try ed_kp.sign(chal, null);
    var ed_hex: [passkey.ED25519_SIG_HEX_LEN]u8 = undefined;
    _ = passkey.bytesToHex(&ed_sig.toBytes(), &ed_hex);
    try testing.expect(
        verifyChallengeSignature(entries[0..1], chal, &ed_hex) == null,
    );
    try testing.expectEqual(
        @as(?usize, 0),
        verifyChallengeSignatureWithPolicy(
            entries[0..1],
            chal,
            &ed_hex,
            .any_enrolled,
        ),
    );
}
