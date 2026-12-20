// Alpine APKINDEX & Package Cryptographic Signature + Digest Verification.
//
// Enforces fail-closed verification of `.SIGN.MLDSA87.*`, `.SIGN.RSA256.*`,
// and `.SIGN.RSA.*` signatures, `C:` control-stream digests (SHA-384, SHA-256,
// and signed Alpine v2 SHA-1), and Stream 3 `.PKGINFO` `datahash` SHA-256
// verification with zero unverified trailing bytes (DSX-019).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const catalog = @import("../catalog.zig");
const common = @import("../common.zig");
const index = @import("index.zig");
const crypto = @import("verify/crypto.zig");

const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

pub const DEFAULT_APK_KEY_DIRS = crypto.DEFAULT_APK_KEY_DIRS;
const MAX_SIG_TAR_BYTES: usize = 64 * 1024;
const MAX_APK_CTRL_BYTES: usize = 4 * 1024 * 1024;
const MAX_APK_DATA_BYTES: usize = 256 * 1024 * 1024;

pub const SignedStreams = struct {
    sig_name: []u8,
    sig_bytes: []u8,
    payload_tar: []u8,
    signed_slice: []const u8,
    trailing_slice: []const u8,

    pub fn deinit(self: *SignedStreams, allocator: std.mem.Allocator) void {
        allocator.free(self.sig_name);
        allocator.free(self.sig_bytes);
        allocator.free(self.payload_tar);
    }
};

/// Parses a signed two-stream (`APKINDEX.tar.gz`) or three-stream (`.apk`)
/// gzip archive with strict decompression bounds, extracting `.SIGN.*`, the
/// signed Stream 2 control tar, and any trailing Stream 3 slice.
pub fn parseSignedGzipStreams(
    allocator: std.mem.Allocator,
    compressed: []const u8,
    max_payload_bytes: usize,
) !SignedStreams {
    if (compressed.len < 36) return error.UnsignedArtifact;
    const win_buf = try allocator.alloc(u8, std.compress.flate.max_window_len);
    defer allocator.free(win_buf);

    var in_reader: std.Io.Reader = .fixed(compressed);
    const sig_tar = try index.decompressGzipMemberBounded(
        allocator,
        &in_reader,
        win_buf,
        MAX_SIG_TAR_BYTES,
    );
    defer allocator.free(sig_tar);

    const sig_ent = index.findTarEntryMatch(sig_tar, null, ".SIGN.") orelse
        return error.UnsignedArtifact;
    const payload_start = in_reader.seek;
    if (payload_start + 18 > compressed.len) return error.InvalidGzipStream;

    const payload_tar = try index.decompressGzipMemberBounded(
        allocator,
        &in_reader,
        win_buf,
        max_payload_bytes,
    );
    errdefer allocator.free(payload_tar);
    const payload_end = in_reader.seek;
    if (payload_end <= payload_start or payload_end > compressed.len) {
        return error.InvalidGzipStream;
    }

    const sig_name = try allocator.dupe(u8, sig_ent.name);
    errdefer allocator.free(sig_name);
    const sig_bytes = try allocator.dupe(u8, sig_ent.data);
    errdefer allocator.free(sig_bytes);
    return .{
        .sig_name = sig_name,
        .sig_bytes = sig_bytes,
        .payload_tar = payload_tar,
        .signed_slice = compressed[payload_start..payload_end],
        .trailing_slice = compressed[payload_end..],
    };
}

/// Verifies `.SIGN.MLDSA87.*`, `.SIGN.RSA256.*`, or `.SIGN.RSA.*` against
/// pinned keys in `key_dirs`, failing closed on any error (DSX-019).
pub fn verifyStreamSignature(
    allocator: std.mem.Allocator,
    streams: *const SignedStreams,
    key_dirs: []const []const u8,
) !void {
    const Sha256 = std.crypto.hash.sha2.Sha256;
    const Sha1 = std.crypto.hash.Sha1;
    const s = streams.sig_name;
    if (std.mem.startsWith(u8, s, ".SIGN.MLDSA87.")) {
        const kraw = try crypto.loadTrustedKey(allocator, key_dirs, s[14..]);
        defer allocator.free(kraw);
        return crypto.verifyMldsa87Sig(
            allocator,
            kraw,
            streams.sig_bytes,
            streams.signed_slice,
        );
    }
    if (std.mem.startsWith(u8, s, ".SIGN.RSA256.")) {
        return crypto.verifyRsaWithKeyDir(
            Sha256,
            allocator,
            key_dirs,
            s[13..],
            streams.sig_bytes,
            streams.signed_slice,
        );
    }
    if (std.mem.startsWith(u8, s, ".SIGN.RSA.")) {
        return crypto.verifyRsaWithKeyDir(
            Sha1,
            allocator,
            key_dirs,
            s[10..],
            streams.sig_bytes,
            streams.signed_slice,
        );
    }
    return error.UnsupportedSignatureAlgorithm;
}

/// Verifies an `APKINDEX.tar.gz` signature, rejects any trailing unverified
/// bytes after Stream 2, and returns the verified `APKINDEX` text.
pub fn verifySignedApkIndex(
    allocator: std.mem.Allocator,
    compressed: []const u8,
    key_dirs: []const []const u8,
) ![]u8 {
    var streams = try parseSignedGzipStreams(
        allocator,
        compressed,
        index.MAX_APKINDEX_BYTES,
    );
    defer streams.deinit(allocator);
    try verifyStreamSignature(allocator, &streams, key_dirs);
    if (streams.trailing_slice.len != 0) return error.TrailingUnverifiedData;
    const entry = index.findTarEntryMatch(
        streams.payload_tar,
        "APKINDEX",
        null,
    ) orelse return error.ApkIndexNotFound;
    return allocator.dupe(u8, entry.data);
}

fn verifyQDigest(
    comptime Hash: type,
    b64: []const u8,
    ctrl_stream: []const u8,
) !void {
    const N = Hash.digest_length;
    const dec_len = std.base64.standard.Decoder.calcSizeForSlice(b64) catch
        return error.MissingApkDigest;
    if (dec_len != N) return error.MissingApkDigest;
    var exp: [N]u8 = undefined;
    std.base64.standard.Decoder.decode(&exp, b64) catch
        return error.MissingApkDigest;
    var got: [N]u8 = undefined;
    Hash.hash(ctrl_stream, &got, .{});
    if (!std.crypto.timing_safe.eql([N]u8, got, exp)) {
        return error.ApkDigestMismatch;
    }
}

/// Verifies an `.apk` control-stream digest (`C:` from verified `APKINDEX`)
/// in constant time. Supports `Q3` (SHA-384), `Q2` (SHA-256), `Q1` (SHA-1),
/// and hex `sha384:` / `sha256:` formats.
pub fn verifyApkChecksum(
    expected_c: []const u8,
    ctrl_stream: []const u8,
    full_apk: []const u8,
) !void {
    if (expected_c.len < 4) return error.MissingApkDigest;
    const Sha384 = std.crypto.hash.sha2.Sha384;
    const Sha256 = std.crypto.hash.sha2.Sha256;
    const Sha1 = std.crypto.hash.Sha1;
    if (std.mem.startsWith(u8, expected_c, "Q3"))
        return verifyQDigest(Sha384, expected_c[2..], ctrl_stream);
    if (std.mem.startsWith(u8, expected_c, "Q2"))
        return verifyQDigest(Sha256, expected_c[2..], ctrl_stream);
    if (std.mem.startsWith(u8, expected_c, "Q1"))
        return verifyQDigest(Sha1, expected_c[2..], ctrl_stream);
    if (std.mem.startsWith(u8, expected_c, "sha384:")) {
        const hex = expected_c["sha384:".len..];
        if (!catalog.verifySha384Hex(full_apk, hex) and
            !catalog.verifySha384Hex(ctrl_stream, hex))
            return error.ApkDigestMismatch;
        return;
    }
    if (std.mem.startsWith(u8, expected_c, "sha256:")) {
        const hex = expected_c["sha256:".len..];
        if (!catalog.verifySha256Hex(full_apk, hex) and
            !catalog.verifySha256Hex(ctrl_stream, hex))
            return error.ApkDigestMismatch;
        return;
    }
    return error.MissingApkDigest;
}

/// Extracts and validates the unique `datahash = <64-hex-sha256>` field from
/// `.PKGINFO` inside verified Stream 2, failing closed if missing or malformed.
pub fn extractPkgInfoDataHash(payload_tar: []const u8) ![]const u8 {
    const entry = index.findTarEntryMatch(payload_tar, ".PKGINFO", null) orelse
        return error.MissingApkDigest;
    var found: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, entry.data, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = std.mem.trim(u8, line[0..eq], " \t\r");
        if (!std.mem.eql(u8, key, "datahash")) continue;
        if (found != null) return error.MissingApkDigest;
        const val = std.mem.trim(u8, line[eq + 1 ..], " \t\r");
        if (!catalog.isValidSha256Hex(val)) return error.MissingApkDigest;
        found = val;
    }
    return found orelse error.MissingApkDigest;
}

/// Verifies cryptographic signature, `APKINDEX` `C:` control digest, `.PKGINFO`
/// `datahash` against raw Stream 3 in constant time, and single-member gzip
/// framing of Stream 3 (no unverified trailing bytes) (DSX-019).
pub fn verifySignedApkPackage(
    allocator: std.mem.Allocator,
    apk_bytes: []const u8,
    expected_c_opt: ?[]const u8,
    key_dirs: []const []const u8,
) !void {
    const expected_c = expected_c_opt orelse return error.MissingApkDigest;
    var streams = try parseSignedGzipStreams(
        allocator,
        apk_bytes,
        MAX_APK_CTRL_BYTES,
    );
    defer streams.deinit(allocator);
    try verifyStreamSignature(allocator, &streams, key_dirs);
    try verifyApkChecksum(expected_c, streams.signed_slice, apk_bytes);
    const datahash = try extractPkgInfoDataHash(streams.payload_tar);
    if (streams.trailing_slice.len < 18) return error.InvalidGzipStream;
    if (!catalog.verifySha256Hex(streams.trailing_slice, datahash)) {
        return error.ApkDigestMismatch;
    }
    try index.validateSingleGzipMemberBounded(
        allocator,
        streams.trailing_slice,
        MAX_APK_DATA_BYTES,
    );
}

fn buildSignedTestArchive(
    alloc: std.mem.Allocator,
    kp: *const MLDSA87.KeyPair,
    sig_entry_name: []const u8,
    payload_name: []const u8,
    payload_data: []const u8,
) !struct { archive: []u8, payload_gz: []u8 } {
    var ptar: std.ArrayList(u8) = .empty;
    defer ptar.deinit(alloc);
    try index.writeTarEntryForTest(&ptar, alloc, payload_name, payload_data);
    const pgz = try index.gzipBytesForTest(alloc, ptar.items);
    errdefer alloc.free(pgz);

    const sig_bytes = (try kp.sign(pgz, null)).toBytes();
    var star: std.ArrayList(u8) = .empty;
    defer star.deinit(alloc);
    try index.writeTarEntryForTest(&star, alloc, sig_entry_name, &sig_bytes);
    const sgz = try index.gzipBytesForTest(alloc, star.items);
    defer alloc.free(sgz);
    return .{
        .archive = try std.mem.concat(alloc, u8, &.{ sgz, pgz }),
        .payload_gz = pgz,
    };
}

fn encodeQ3ForTest(ctrl_gz: []const u8, out: *[66]u8) []const u8 {
    var d384: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(ctrl_gz, &d384, .{});
    out[0] = 'Q';
    out[1] = '3';
    _ = std.base64.standard.Encoder.encode(out[2..], &d384);
    return out;
}

fn buildTestApk(
    alloc: std.mem.Allocator,
    kp: *const MLDSA87.KeyPair,
    sig_name: []const u8,
    pkginfo: []const u8,
    stream3: []const u8,
    q3_buf: *[66]u8,
) !struct { apk: []u8, ctrl_gz: []u8, q3: []const u8 } {
    const s = try buildSignedTestArchive(
        alloc,
        kp,
        sig_name,
        ".PKGINFO",
        pkginfo,
    );
    defer alloc.free(s.archive);
    errdefer alloc.free(s.payload_gz);
    const apk = try std.mem.concat(alloc, u8, &.{ s.archive, stream3 });
    return .{
        .apk = apk,
        .ctrl_gz = s.payload_gz,
        .q3 = encodeQ3ForTest(s.payload_gz, q3_buf),
    };
}

test "pkg/verify: DSX-019 Stream-3 datahash, trailing bytes & short base64" {
    std.testing.refAllDecls(@This());
    _ = crypto;
    const t = std.testing;
    const alloc = t.allocator;

    const kdir = ".zig-cache/test-dsx019-keys";
    common.ensureDirRecursive(kdir);
    defer @import("../charter/bundle/reader.zig").unlinkTree(kdir);
    const dirs = [_][]const u8{kdir};

    const seed: [MLDSA87.seed_length]u8 = @splat(0x42);
    const kp = try alloc.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        alloc.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(seed);
    const pk_bytes = kp.public_key.toBytes();
    try common.writeFile(kdir ++ "/diosix.mldsa87.pub", &pk_bytes);

    const kname = ".SIGN.MLDSA87.diosix.mldsa87.pub";
    const idx_txt = "C:Q3test\nP:doas\nV:6.8.2-r8\n\n";
    const s_idx = try buildSignedTestArchive(
        alloc,
        kp,
        kname,
        "APKINDEX",
        idx_txt,
    );
    defer alloc.free(s_idx.archive);
    defer alloc.free(s_idx.payload_gz);
    const got_idx = try verifySignedApkIndex(alloc, s_idx.archive, &dirs);
    defer alloc.free(got_idx);
    try t.expectEqualStrings(idx_txt, got_idx);
    try t.expectError(
        error.UnsignedArtifact,
        verifySignedApkIndex(alloc, s_idx.payload_gz, &dirs),
    );
    const bad_idx = try alloc.dupe(u8, s_idx.archive);
    defer alloc.free(bad_idx);
    bad_idx[bad_idx.len - 1] ^= 0x01;
    try t.expectError(
        error.InvalidApkSignature,
        verifySignedApkIndex(alloc, bad_idx, &dirs),
    );
    const idx_trail = try std.mem.concat(
        alloc,
        u8,
        &.{ s_idx.archive, s_idx.payload_gz },
    );
    defer alloc.free(idx_trail);
    try t.expectError(
        error.TrailingUnverifiedData,
        verifySignedApkIndex(alloc, idx_trail, &dirs),
    );

    // Build real 3-stream APK: Stream 1 sig, Stream 2 .PKGINFO, Stream 3 data.
    var dtar: std.ArrayList(u8) = .empty;
    defer dtar.deinit(alloc);
    try index.writeTarEntryForTest(&dtar, alloc, "usr/bin/doas", "ELF-GOOD");
    const s3_good = try index.gzipBytesForTest(alloc, dtar.items);
    defer alloc.free(s3_good);
    var dhash: [catalog.SHA256_HEX_LEN]u8 = undefined;
    _ = catalog.computeSha256Hex(s3_good, &dhash);
    const pkginfo = try alloc.print(
        "pkgname = doas\npkgver = 6.8.2-r8\ndatahash = {s}\n",
        .{&dhash},
    );
    defer alloc.free(pkginfo);

    var q3_buf: [66]u8 = undefined;
    const good = try buildTestApk(alloc, kp, kname, pkginfo, s3_good, &q3_buf);
    defer alloc.free(good.apk);
    defer alloc.free(good.ctrl_gz);

    try verifySignedApkPackage(alloc, good.apk, good.q3, &dirs);
    for ([_]?[]const u8{ null, "Q3AAAA", "Q2AAAA", "Q1AAAA" }) |bad_c| {
        try t.expectError(
            error.MissingApkDigest,
            verifySignedApkPackage(alloc, good.apk, bad_c, &dirs),
        );
    }

    // Swapping Stream 3 with trojanized bytes while keeping valid Streams 1&2.
    var ttar: std.ArrayList(u8) = .empty;
    defer ttar.deinit(alloc);
    try index.writeTarEntryForTest(&ttar, alloc, "usr/bin/doas", "ELF-EVIL");
    const s3_evil = try index.gzipBytesForTest(alloc, ttar.items);
    defer alloc.free(s3_evil);
    const ctrl_prefix = good.apk[0 .. good.apk.len - s3_good.len];
    const trojan = try std.mem.concat(alloc, u8, &.{ ctrl_prefix, s3_evil });
    defer alloc.free(trojan);
    try t.expectError(
        error.ApkDigestMismatch,
        verifySignedApkPackage(alloc, trojan, good.q3, &dirs),
    );

    // Extra trailing 4th stream after Stream 3 rejected even if hashed.
    const dbl_s3 = try std.mem.concat(alloc, u8, &.{ s3_good, s3_evil });
    defer alloc.free(dbl_s3);
    var dh2: [catalog.SHA256_HEX_LEN]u8 = undefined;
    _ = catalog.computeSha256Hex(dbl_s3, &dh2);
    const pi2 = try alloc.print("pkgname = doas\ndatahash = {s}\n", .{&dh2});
    defer alloc.free(pi2);
    var q3_2: [66]u8 = undefined;
    const tr = try buildTestApk(alloc, kp, kname, pi2, dbl_s3, &q3_2);
    defer alloc.free(tr.apk);
    defer alloc.free(tr.ctrl_gz);
    try t.expectError(
        error.TrailingUnverifiedData,
        verifySignedApkPackage(alloc, tr.apk, tr.q3, &dirs),
    );

    // Missing & malformed datahash, wrong C:, unsigned, & untrusted key.
    for ([_][]const u8{
        "pkgname = doas\n",
        "pkgname = doas\ndatahash = not-valid-hex\n",
    }) |bad_pi| {
        var qb: [66]u8 = undefined;
        const m = try buildTestApk(alloc, kp, kname, bad_pi, s3_good, &qb);
        defer alloc.free(m.apk);
        defer alloc.free(m.ctrl_gz);
        try t.expectError(
            error.MissingApkDigest,
            verifySignedApkPackage(alloc, m.apk, m.q3, &dirs),
        );
    }
    var bad_q3 = q3_buf;
    bad_q3[2] = if (bad_q3[2] == 'A') 'B' else 'A';
    try t.expectError(
        error.ApkDigestMismatch,
        verifySignedApkPackage(alloc, good.apk, &bad_q3, &dirs),
    );
    try t.expectError(
        error.UnsignedArtifact,
        verifySignedApkPackage(alloc, good.ctrl_gz, good.q3, &dirs),
    );
    var q3_u: [66]u8 = undefined;
    const badk = try buildTestApk(
        alloc,
        kp,
        ".SIGN.MLDSA87.unknown.pub",
        pkginfo,
        s3_good,
        &q3_u,
    );
    defer alloc.free(badk.apk);
    defer alloc.free(badk.ctrl_gz);
    try t.expectError(
        error.UntrustedSigningKey,
        verifySignedApkPackage(alloc, badk.apk, badk.q3, &dirs),
    );
}
