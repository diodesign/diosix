// APK Key Loading and Cryptographic Signature Verification Primitives.
//
// Implements symlink-safe pinned key loading (`O_NOFOLLOW` + `S_ISREG`) plus
// bounds-checked RSA PKCS#1 v1.5 (SHA-256 / SHA-1) and ML-DSA-87 verification
// for `pkg/verify.zig` (DSX-019).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const passkey = @import("../../passkey.zig");
const index = @import("../index.zig");

const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
const Rsa = std.crypto.Certificate.rsa;
const Der = std.crypto.Certificate.der;

pub const DEFAULT_APK_KEY_DIRS = [_][]const u8{
    "/etc/diosix/apk-keys",
    "/etc/apk/keys",
};
const MAX_KEY_FILE_BYTES: usize = 16 * 1024;

fn readRegularKeyNoFollow(
    allocator: std.mem.Allocator,
    dir_path: []const u8,
    key_name: []const u8,
) ![]u8 {
    if (!index.isSafeRepoSegment(key_name)) return error.UntrustedSigningKey;
    const p_str = try allocator.print("{s}/{s}", .{ dir_path, key_name });
    defer allocator.free(p_str);
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(p_str, &pbuf) orelse
        return error.UntrustedSigningKey;
    const fl: linux.O = .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const fd_s: isize = @bitCast(linux.open(pz.ptr, fl, 0));
    if (fd_s < 0) return error.UntrustedSigningKey;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const mask: linux.STATX = .{ .TYPE = true, .SIZE = true };
    const sx: isize = @bitCast(
        linux.statx(fd, "", linux.AT.EMPTY_PATH, mask, &st),
    );
    if (sx < 0 or !st.mask.TYPE or !st.mask.SIZE or
        !linux.S.ISREG(@as(linux.mode_t, st.mode)) or
        st.size == 0 or st.size > MAX_KEY_FILE_BYTES)
        return error.UntrustedSigningKey;
    const buf = try allocator.alloc(u8, @intCast(st.size));
    errdefer allocator.free(buf);
    var off: usize = 0;
    while (off < buf.len) {
        const rc = linux.read(fd, buf[off..].ptr, buf.len - off);
        const rr: isize = @bitCast(rc);
        if (rr < 0 and linux.errno(rc) == .INTR) continue;
        if (rr <= 0) return error.UntrustedSigningKey;
        off += @intCast(rr);
    }
    return buf;
}

pub fn loadTrustedKey(
    allocator: std.mem.Allocator,
    key_dirs: []const []const u8,
    key_name: []const u8,
) ![]u8 {
    if (!index.isSafeRepoSegment(key_name)) return error.UntrustedSigningKey;
    for (key_dirs) |dir| {
        if (readRegularKeyNoFollow(allocator, dir, key_name)) |k| {
            return k;
        } else |_| {}
    }
    return error.UntrustedSigningKey;
}

const RSA_ENCRYPTION_OID = [_]u8{
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
};

fn decodePemSpkiRsaKey(
    allocator: std.mem.Allocator,
    pem: []const u8,
) !struct { pk: Rsa.PublicKey, mod_len: usize } {
    const b_idx = std.mem.indexOf(u8, pem, "-----BEGIN PUBLIC KEY-----") orelse
        return error.UntrustedSigningKey;
    const after = pem[b_idx + "-----BEGIN PUBLIC KEY-----".len ..];
    const e_idx = std.mem.indexOf(u8, after, "-----END PUBLIC KEY-----") orelse
        return error.UntrustedSigningKey;
    var b64: std.ArrayList(u8) = .empty;
    defer b64.deinit(allocator);
    for (after[0..e_idx]) |c| {
        if (c == '\r' or c == '\n' or c == ' ' or c == '\t') continue;
        try b64.append(allocator, c);
    }
    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(
        b64.items,
    ) catch return error.UntrustedSigningKey;
    if (dec_len < 4) return error.UntrustedSigningKey;
    const der = try allocator.alloc(u8, dec_len);
    defer allocator.free(der);
    std.base64.standard.Decoder.decode(der, b64.items) catch
        return error.UntrustedSigningKey;

    const seq = Der.Element.parse(der, 0) catch
        return error.UntrustedSigningKey;
    if (seq.identifier.tag != .sequence or seq.slice.end > der.len or
        seq.slice.start >= seq.slice.end) return error.UntrustedSigningKey;
    const alg = Der.Element.parse(der, seq.slice.start) catch
        return error.UntrustedSigningKey;
    if (alg.identifier.tag != .sequence or alg.slice.end > seq.slice.end or
        alg.slice.start >= alg.slice.end or
        seq.slice.end - alg.slice.end < 2) return error.UntrustedSigningKey;
    // GAP-086: require SubjectPublicKeyInfo algorithm OID == rsaEncryption.
    const oid = Der.Element.parse(der, alg.slice.start) catch
        return error.UntrustedSigningKey;
    if (oid.identifier.tag != .object_identifier or
        oid.slice.end > alg.slice.end or
        !std.mem.eql(
            u8,
            der[oid.slice.start..oid.slice.end],
            &RSA_ENCRYPTION_OID,
        ))
    {
        return error.UntrustedSigningKey;
    }
    const bitstr = Der.Element.parse(der, alg.slice.end) catch
        return error.UntrustedSigningKey;
    if (bitstr.identifier.tag != .bitstring or
        bitstr.slice.end > seq.slice.end or
        bitstr.slice.start >= bitstr.slice.end)
        return error.UntrustedSigningKey;
    const bs = der[bitstr.slice.start..bitstr.slice.end];
    if (bs.len < 2 or bs[0] != 0) return error.UntrustedSigningKey;
    const parts = Rsa.PublicKey.parseDer(bs[1..]) catch
        return error.UntrustedSigningKey;
    const pk = Rsa.PublicKey.fromBytes(parts.exponent, parts.modulus) catch
        return error.UntrustedSigningKey;
    return .{ .pk = pk, .mod_len = parts.modulus.len };
}

fn verifyRsaPkcs1(
    comptime Hash: type,
    sig: []const u8,
    msg: []const u8,
    pk: Rsa.PublicKey,
    mod_len: usize,
) !void {
    if (sig.len != mod_len) return error.InvalidApkSignature;
    const V = Rsa.PKCS1v1_5Signature.verify;
    const ok = switch (mod_len) {
        256 => V(256, sig[0..256], msg, pk, Hash),
        384 => V(384, sig[0..384], msg, pk, Hash),
        512 => V(512, sig[0..512], msg, pk, Hash),
        else => return error.UntrustedSigningKey,
    };
    ok catch return error.InvalidApkSignature;
}

pub fn verifyRsaWithKeyDir(
    comptime Hash: type,
    allocator: std.mem.Allocator,
    key_dirs: []const []const u8,
    key_name: []const u8,
    sig: []const u8,
    msg: []const u8,
) !void {
    const pem = try loadTrustedKey(allocator, key_dirs, key_name);
    defer allocator.free(pem);
    const rsa_k = try decodePemSpkiRsaKey(allocator, pem);
    return verifyRsaPkcs1(Hash, sig, msg, rsa_k.pk, rsa_k.mod_len);
}

pub fn verifyMldsa87Sig(
    allocator: std.mem.Allocator,
    key_raw: []const u8,
    sig_bytes: []const u8,
    msg: []const u8,
) !void {
    const pk_len = MLDSA87.PublicKey.encoded_length;
    const sig_len = MLDSA87.Signature.encoded_length;
    if (sig_bytes.len != sig_len) return error.InvalidApkSignature;

    const pk_buf = try allocator.create([pk_len]u8);
    defer allocator.destroy(pk_buf);
    const trimmed = common.trimWhitespace(key_raw);
    if (key_raw.len == pk_len) {
        @memcpy(pk_buf, key_raw);
    } else if (trimmed.len == pk_len * 2) {
        const dec = passkey.hexToBytes(trimmed, pk_buf) orelse
            return error.UntrustedSigningKey;
        if (dec.len != pk_len) return error.UntrustedSigningKey;
    } else {
        return error.UntrustedSigningKey;
    }

    const pk = MLDSA87.PublicKey.fromBytes(pk_buf.*) catch
        return error.UntrustedSigningKey;
    const sig_arr: *const [sig_len]u8 = @ptrCast(sig_bytes.ptr);
    const sig = MLDSA87.Signature.fromBytes(sig_arr.*) catch
        return error.InvalidApkSignature;
    sig.verify(msg, pk) catch return error.InvalidApkSignature;
}

test "pkg/verify/crypto: malformed SPKI DER & symlink key rejected" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    const bad_pem =
        "-----BEGIN PUBLIC KEY-----\n" ++
        "MA==\n" ++
        "-----END PUBLIC KEY-----\n";
    try t.expectError(
        error.UntrustedSigningKey,
        decodePemSpkiRsaKey(alloc, bad_pem),
    );
    const trunc_seq =
        "-----BEGIN PUBLIC KEY-----\n" ++
        "MIICAA==\n" ++
        "-----END PUBLIC KEY-----\n";
    try t.expectError(
        error.UntrustedSigningKey,
        decodePemSpkiRsaKey(alloc, trunc_seq),
    );

    const kdir = ".zig-cache/test-dsx019-crypto";
    common.ensureDirRecursive(kdir);
    defer @import("../../charter/bundle/reader.zig").unlinkTree(kdir);
    try common.writeFile(kdir ++ "/real.pub", "abcd");
    const link_z = kdir ++ "/sym.pub";
    _ = linux.unlink(link_z);
    try t.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.symlink("real.pub", link_z))),
    );
    const dirs = [_][]const u8{kdir};
    try t.expectError(
        error.UntrustedSigningKey,
        loadTrustedKey(alloc, &dirs, "sym.pub"),
    );
    try t.expectError(
        error.UntrustedSigningKey,
        loadTrustedKey(alloc, &dirs, "../real.pub"),
    );

    // GAP-086: valid RSA-2048 SHA-256 signature passes, tampered sig/msg fails,
    // and non-rsaEncryption OID SPKI is rejected.
    const rsa_pem =
        "-----BEGIN PUBLIC KEY-----\n" ++
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA4AFobS4MpsHEjpR4Py5T\n" ++
        "WV7c57zVscCWnc+Ih+GCJf0mjhKXNZTBhLuETNY8Gno7BQl0ASVC1KjYdazbk+TQ\n" ++
        "FrGO0sa6S4FrAOSL5Xb4Fz6B7cprV/z8R5kK8jCrc4nMNszbivEv8uDKiSyHdSK/\n" ++
        "eHoN0jfwt2Mxq2j8sEMCnD1wsv2a51aD4zg5svCq4NXw275nZcDap/E9FKGpprjc\n" ++
        "cMACDzAbcJ93nffFaF6TRKoxxzPirJtb5gY9krbYna0gGpYN9bQ4a1bv2kLpKUkz\n" ++
        "oqHO8kErbHkfSXfImVQCzPm/HhnYQ6kBFEX0emKuhW556RRNgFPlBsp7pft/a6PE\n" ++
        "gQIDAQAB\n" ++
        "-----END PUBLIC KEY-----\n";
    const sig_hex =
        "d351f0f1af9dc7752f39e927fbd7409e955a84bd0eb27fc9103285c7a3cc76e3" ++
        "924cd07ab5ec9a1b710c695ba106dff13c1505f4ce972d723fbb2a9e6af463e7" ++
        "3dfa7c41fbeabc7e27c8c68bf082029bf2b05717c88390c5ec1bd8df81cf2f54" ++
        "2fe30b691dc71ed975ff4d94de5be1fa75e85018d51aee689df4ec8f6dd6c45f" ++
        "f948744dc3385540256ecf3b40b9604786bae253c04fbe95347e3ddd10b55def" ++
        "5d47a9ed3c41a4661ed7b13d7fdf27992c14a83c58b994483819e98e5f2d42b1" ++
        "14be1dd35b77449b76dbd449c276f57faa79d08261b817e9e975ef9a68c216c3" ++
        "887aff9d3c0fee0444427600ba79e2b9d0e35bb7a8e3a935510f9c938d484526";
    var sig: [256]u8 = undefined;
    _ = try std.fmt.hexToBytes(&sig, sig_hex);
    try common.writeFile(kdir ++ "/test.rsa.pub", rsa_pem);
    const Sha256 = std.crypto.hash.sha2.Sha256;
    try verifyRsaWithKeyDir(
        Sha256,
        alloc,
        &dirs,
        "test.rsa.pub",
        &sig,
        "diosix-rsa-test-msg",
    );
    try t.expectError(
        error.InvalidApkSignature,
        verifyRsaWithKeyDir(
            Sha256,
            alloc,
            &dirs,
            "test.rsa.pub",
            &sig,
            "diosix-rsa-tampered",
        ),
    );
    var bad_sig = sig;
    bad_sig[0] ^= 0x01;
    try t.expectError(
        error.InvalidApkSignature,
        verifyRsaWithKeyDir(
            Sha256,
            alloc,
            &dirs,
            "test.rsa.pub",
            &bad_sig,
            "diosix-rsa-test-msg",
        ),
    );
    // Mutate rsaEncryption OID last byte (01 -> 02: BAQEF -> BAQIF).
    const bad_oid_pem = try std.mem.replaceOwned(
        u8,
        alloc,
        rsa_pem,
        "BgkqhkiG9w0BAQEF",
        "BgkqhkiG9w0BAQIF",
    );
    defer alloc.free(bad_oid_pem);
    try t.expectError(
        error.UntrustedSigningKey,
        decodePemSpkiRsaKey(alloc, bad_oid_pem),
    );
}
