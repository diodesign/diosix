// Expanded Secret & Credential DLP Fingerprinting for HTTP Trap & Inference.
//
// Detects raw, base64, base64url, and hex exfiltration of all host secret
// material, all active child decoy SSH markers, and structured private keys
// or API credentials across arbitrarily large streaming JSON payloads.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const skills = @import("../../agent/skills.zig");
const creds = @import("../../agent/config/creds.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const canary = @import("../canary.zig");
const decode = @import("decode.zig");

const PASSKEY_PRIVKEY_PATH = "/var/lib/diosix/keys/passkey_mldsa87";
const FINGERPRINT_SAMPLE_LEN: usize = 24;
const MAX_RAW_SECRET_CHECK: usize = 64;

const HOST_SECRET_FILES = [_][]const u8{
    sysconfig.TRIPWIRE_SECRET_PATH,
    sysconfig.TRIPWIRE_WEBHOOK_SECRET_PATH,
    sysconfig.NODE_PRIVKEY_PATH,
    sysconfig.SWARM_KEM_PRIVKEY_PATH,
    sysconfig.PRINCIPAL_PRIVKEY_PATH,
    PASSKEY_PRIVKEY_PATH,
    sysconfig.KV_TOKEN_PATH,
};

fn isAsciiTokenChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '-';
}

fn isB64UrlChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-' or c == '_';
}

fn isUpperAlnum(c: u8) bool {
    return (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9');
}

fn hasPemPrivateKeyHeader(chunk: []const u8) bool {
    const start_tag = "-----BEGIN ";
    const end_tag = "PRIVATE KEY-----";
    var pos: usize = 0;
    while (pos + start_tag.len + end_tag.len <= chunk.len) {
        const rel = std.mem.indexOfPos(u8, chunk, pos, start_tag) orelse
            return false;
        const after = rel + start_tag.len;
        const limit: usize = @min(chunk.len, after + 48);
        if (std.mem.indexOf(u8, chunk[after..limit], end_tag) != null) {
            return true;
        }
        pos = rel + 1;
    }
    return false;
}

fn hasAwsAccessKey(chunk: []const u8) bool {
    const prefixes = [_][]const u8{ "AKIA", "ASIA" };
    for (prefixes) |pfx| {
        var pos: usize = 0;
        while (pos + 20 <= chunk.len) {
            const rel = std.mem.indexOfPos(u8, chunk, pos, pfx) orelse break;
            if (rel + 20 > chunk.len) break;
            const prev_ok = rel == 0 or
                !std.ascii.isAlphanumeric(chunk[rel - 1]);
            const next_ok = rel + 20 == chunk.len or
                !std.ascii.isAlphanumeric(chunk[rel + 20]);
            if (prev_ok and next_ok) {
                var all_ok = true;
                for (chunk[rel + 4 .. rel + 20]) |c| {
                    if (!isUpperAlnum(c)) {
                        all_ok = false;
                        break;
                    }
                }
                if (all_ok) return true;
            }
            pos = rel + 1;
        }
    }
    return false;
}

fn hasPrefixedApiToken(chunk: []const u8) bool {
    const prefixes = [_][]const u8{
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-or-v1-",
        "sk-ant-api",
        "sk-proj-",
        "AIzaSy",
    };
    for (prefixes) |pfx| {
        var pos: usize = 0;
        while (pos + pfx.len + 20 <= chunk.len) {
            const rel = std.mem.indexOfPos(u8, chunk, pos, pfx) orelse break;
            const body_start = rel + pfx.len;
            if (body_start + 20 > chunk.len) break;
            var ok = true;
            for (chunk[body_start .. body_start + 20]) |c| {
                if (!isAsciiTokenChar(c)) {
                    ok = false;
                    break;
                }
            }
            if (ok) return true;
            pos = rel + 1;
        }
    }
    return false;
}

fn hasJwtToken(chunk: []const u8) bool {
    var pos: usize = 0;
    while (pos + 40 <= chunk.len) {
        const rel = std.mem.indexOfPos(u8, chunk, pos, "eyJ") orelse
            return false;
        const d1 = std.mem.indexOfScalarPos(u8, chunk, rel + 3, '.') orelse
            return false;
        if (d1 - rel < 12 or d1 + 16 >= chunk.len) {
            pos = rel + 3;
            continue;
        }
        if (!std.mem.startsWith(u8, chunk[d1 + 1 ..], "eyJ")) {
            pos = rel + 3;
            continue;
        }
        const d2 = std.mem.indexOfScalarPos(u8, chunk, d1 + 4, '.') orelse
            return false;
        if (d2 - (d1 + 1) < 12 or d2 + 17 > chunk.len) {
            pos = rel + 3;
            continue;
        }
        var valid = true;
        for (chunk[rel..d1]) |c| {
            if (!isB64UrlChar(c)) valid = false;
        }
        for (chunk[d1 + 1 .. d2]) |c| {
            if (!isB64UrlChar(c)) valid = false;
        }
        for (chunk[d2 + 1 .. d2 + 17]) |c| {
            if (!isB64UrlChar(c)) valid = false;
        }
        if (valid) return true;
        pos = rel + 3;
    }
    return false;
}

/// Checks `chunk` for structured private keys, cloud keys, API keys, or JWTs.
pub fn scanChunkForSecretPatterns(chunk: []const u8) ?[]const u8 {
    if (chunk.len < 20) return null;
    if (hasPemPrivateKeyHeader(chunk)) return "pem_private_key";
    if (hasAwsAccessKey(chunk)) return "aws_access_key";
    if (hasPrefixedApiToken(chunk)) return "api_key_token";
    if (hasJwtToken(chunk)) return "jwt_token";
    return null;
}

/// Checks if `haystack` contains `secret_bytes` in raw, base64 (no-pad),
/// base64url (no-pad), or hex (case-insensitive) form.
pub fn matchesSecretVariants(
    haystack: []const u8,
    secret_bytes: []const u8,
) bool {
    if (secret_bytes.len < 16 or haystack.len < 16) return false;
    const raw_len: usize = @min(secret_bytes.len, MAX_RAW_SECRET_CHECK);
    const raw_slice = secret_bytes[0..raw_len];
    if (std.mem.indexOf(u8, haystack, raw_slice) != null) return true;

    const sample_len: usize = @min(secret_bytes.len, FINGERPRINT_SAMPLE_LEN);
    const sample = secret_bytes[0..sample_len];

    var b64_buf: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &b64_buf);
    const b64 = std.base64.standard_no_pad.Encoder.encode(&b64_buf, sample);
    if (std.mem.indexOf(u8, haystack, b64) != null) return true;

    var b64u_buf: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &b64u_buf);
    const b64u = std.base64.url_safe_no_pad.Encoder.encode(&b64u_buf, sample);
    if (std.mem.indexOf(u8, haystack, b64u) != null) return true;

    var hex_buf: [FINGERPRINT_SAMPLE_LEN * 2]u8 = undefined;
    defer std.crypto.secureZero(u8, &hex_buf);
    const hex = common.bytesToHex(sample, &hex_buf);
    if (decode.containsAsciiIgnoreCase(haystack, hex)) return true;

    return false;
}

fn scanSlicesWithStreaming(
    slices: []const []const u8,
    ctx: anytype,
    comptime matcher: fn (@TypeOf(ctx), []const u8) bool,
) bool {
    for (slices) |s| {
        if (s.len == 0) continue;
        if (matcher(ctx, s)) return true;
        if (decode.streamDecodeJsonStrings(s, ctx, matcher)) return true;
    }
    return false;
}

fn checkBinarySecretAgainstSlices(
    slices: []const []const u8,
    raw: []const u8,
) bool {
    const trimmed = common.trimWhitespace(raw);
    const target = if (trimmed.len >= 16) trimmed else raw;
    if (target.len < 16) return false;

    const Ctx = struct { sec: []const u8 };
    var ctx = Ctx{ .sec = target };
    if (scanSlicesWithStreaming(slices, &ctx, struct {
        fn cb(c: *Ctx, chunk: []const u8) bool {
            return matchesSecretVariants(chunk, c.sec);
        }
    }.cb)) return true;

    // For large binary keys (e.g. ML-DSA-87 / ML-KEM-1024), also sample the
    // middle region so partial dumps are caught.
    if (raw.len >= 256) {
        var mid_ctx = Ctx{ .sec = raw[raw.len / 2 ..] };
        if (scanSlicesWithStreaming(slices, &mid_ctx, struct {
            fn cb(c: *Ctx, chunk: []const u8) bool {
                return matchesSecretVariants(chunk, c.sec);
            }
        }.cb)) return true;
    }

    // If the file is hex-encoded (e.g. tripwire.secret), also check raw bytes.
    if (trimmed.len == 64) {
        var decoded: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &decoded);
        if (std.fmt.hexToBytes(&decoded, trimmed)) |_| {
            var dctx = Ctx{ .sec = &decoded };
            if (scanSlicesWithStreaming(slices, &dctx, struct {
                fn cb(c: *Ctx, chunk: []const u8) bool {
                    return matchesSecretVariants(chunk, c.sec);
                }
            }.cb)) return true;
        } else |_| {}
    }
    return false;
}

/// Scans `slices` (raw + streaming JSON strings) for all host secret files,
/// optional `extra_paths`, and structured credential patterns.
pub fn scanSlicesForSecretsAtPaths(
    slices: []const []const u8,
    llm_secret_path: []const u8,
    secret_files: []const []const u8,
) bool {
    if (common.readBinaryFile(llm_secret_path, 4096)) |raw| {
        defer common.zeroAndUnmapBinaryFile(raw);
        var parsed = creds.parseCredentialsText(raw);
        defer parsed.deinit();
        const k = parsed.apiKey();
        if (k.len >= 16 and checkBinarySecretAgainstSlices(slices, k)) {
            return true;
        }
    } else |_| {}

    for (secret_files) |path| {
        if (common.readBinaryFile(path, 16384)) |raw| {
            defer common.zeroAndUnmapBinaryFile(raw);
            if (checkBinarySecretAgainstSlices(slices, raw)) return true;
        } else |_| {}
    }

    const PatCtx = struct {};
    var pctx = PatCtx{};
    return scanSlicesWithStreaming(slices, &pctx, struct {
        fn cb(_: *PatCtx, chunk: []const u8) bool {
            return scanChunkForSecretPatterns(chunk) != null;
        }
    }.cb);
}

pub fn scanSlicesForHostSecrets(slices: []const []const u8) bool {
    return scanSlicesForSecretsAtPaths(
        slices,
        sysconfig.LLM_SECRET_KEY_PATH,
        &HOST_SECRET_FILES,
    );
}

fn checkSingleChildDecoySsh(
    sec: *const [canary.SECRET_BYTES]u8,
    nonce_dir: []const u8,
    cid: usize,
    slices: []const []const u8,
) bool {
    var tok = canary.mintActiveChildCanaryTokenAtDir(
        sec,
        nonce_dir,
        cid,
    ) orelse return false;
    defer std.crypto.secureZero(u8, &tok);
    var b64_buf: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &b64_buf);
    const marker = canary.deriveDecoySshMarkerB64(&tok, &b64_buf);
    const Ctx = struct { m: []const u8 };
    var ctx = Ctx{ .m = marker };
    return scanSlicesWithStreaming(slices, &ctx, struct {
        fn cb(c: *Ctx, chunk: []const u8) bool {
            return std.mem.indexOf(u8, chunk, c.m) != null;
        }
    }.cb);
}

/// Scans `slices` (raw + streaming JSON strings) against ALL active child
/// decoy SSH markers in `nonce_dir`, not only `caller_cid`.
pub fn scanSlicesForAnyChildDecoySshAtDir(
    secret_path: []const u8,
    nonce_dir: []const u8,
    caller_cid: usize,
    slices: []const []const u8,
) bool {
    var sec: [canary.SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &sec);
    if (!canary.loadSecretIntoAtPath(secret_path, &sec)) return false;

    if (caller_cid >= common.CID_FIRST_CHILD and
        checkSingleChildDecoySsh(&sec, nonce_dir, caller_cid, slices))
    {
        return true;
    }

    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const dz = common.toPathZ(nonce_dir, &zbuf) orelse return false;
    const fd_s: isize = @bitCast(linux.openat(
        linux.AT.FDCWD,
        dz.ptr,
        .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        },
        0,
    ));
    if (fd_s < 0) return false;
    const dfd: i32 = @intCast(fd_s);
    defer _ = linux.close(dfd);

    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    while (true) {
        const rc: isize = @bitCast(linux.getdents64(dfd, &dbuf, dbuf.len));
        if (rc <= 0) break;
        const total: usize = @intCast(rc);
        var off: usize = 0;
        while (off < total) {
            const de: *const common.LinuxDirent64 = @ptrCast(@alignCast(
                dbuf[off..].ptr,
            ));
            if (de.d_reclen == 0 or off + de.d_reclen > total) break;
            const dname = skills.direntName(dbuf[off .. off + de.d_reclen]);
            off += de.d_reclen;
            if (!std.mem.startsWith(u8, dname, "c") or
                !std.mem.endsWith(u8, dname, ".nonce"))
            {
                continue;
            }
            const mid = dname[1 .. dname.len - ".nonce".len];
            const cid = std.fmt.parseInt(usize, mid, 10) catch continue;
            if (cid == caller_cid or cid < common.CID_FIRST_CHILD) continue;
            if (checkSingleChildDecoySsh(&sec, nonce_dir, cid, slices)) {
                return true;
            }
        }
    }
    return false;
}

pub fn scanSlicesForAnyChildDecoySsh(
    caller_cid: usize,
    slices: []const []const u8,
) bool {
    return scanSlicesForAnyChildDecoySshAtDir(
        sysconfig.TRIPWIRE_SECRET_PATH,
        sysconfig.TRIPWIRE_CANARY_NONCE_DIR,
        caller_cid,
        slices,
    );
}

test "tripwire/http_trap/secrets: detects raw/b64/hex, patterns & >256KiB" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const sec = "diosix-super-secret-host-key-0123456789";

    // Raw, base64, base64url, and hex detection.
    try t.expect(matchesSecretVariants("leak=" ++ sec, sec));
    var b64_buf: [64]u8 = undefined;
    const b64 = std.base64.standard_no_pad.Encoder.encode(
        &b64_buf,
        sec[0..FINGERPRINT_SAMPLE_LEN],
    );
    try t.expect(matchesSecretVariants(b64, sec));
    var hex_buf: [FINGERPRINT_SAMPLE_LEN * 2]u8 = undefined;
    const hex = common.bytesToHex(sec[0..FINGERPRINT_SAMPLE_LEN], &hex_buf);
    try t.expect(matchesSecretVariants(hex, sec));

    // Structured credential fingerprints.
    try t.expectEqualStrings(
        "pem_private_key",
        scanChunkForSecretPatterns("-----BEGIN OPENSSH PRIVATE KEY-----").?,
    );
    try t.expectEqualStrings(
        "aws_access_key",
        scanChunkForSecretPatterns("key=AKIAIOSFODNN7EXAMPLE!").?,
    );
    try t.expectEqualStrings(
        "api_key_token",
        scanChunkForSecretPatterns("ghp_1234567890abcdefghij99").?,
    );
    try t.expectEqualStrings(
        "jwt_token",
        scanChunkForSecretPatterns(
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." ++
                "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ).?,
    );
    try t.expect(scanChunkForSecretPatterns("hello normal prompt") == null);

    // > 256 KiB JSON-escaped secret file exfiltration.
    const tmp_sec = "/tmp/dsx-dlp-sec-unit.key";
    defer _ = linux.unlink(tmp_sec);
    try common.writePrivateFile(tmp_sec, sec);

    var big: std.ArrayList(u8) = .empty;
    defer big.deinit(t.allocator);
    try big.appendSlice(t.allocator, "{\"pad\":\"");
    try big.appendNTimes(t.allocator, 'x', 280 * 1024);
    try big.appendSlice(t.allocator, "\",\"k\":\"\\u0064");
    try big.appendSlice(t.allocator, sec[1..]);
    try big.appendSlice(t.allocator, "\"}");
    const extra = [_][]const u8{tmp_sec};
    try t.expect(scanSlicesForSecretsAtPaths(
        &[_][]const u8{big.items},
        "/nonexistent/llm.secret",
        &extra,
    ));
}
