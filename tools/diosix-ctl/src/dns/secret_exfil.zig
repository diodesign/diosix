// DNS Covert Secret Exfiltration & Base32/Hex Canary/Key Matcher.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const creds = @import("../agent/config/creds.zig");
const sysconfig = @import("../sysconfig.zig");
const canary = @import("../tripwire/canary.zig");

const B32_ALPHA = "abcdefghijklmnopqrstuvwxyz234567";
const MAX_SCAN_OFFSET: usize = 256;

pub fn encodeBase32Lower(bytes: []const u8, out: []u8) []const u8 {
    var acc: u32 = 0;
    var bits: u5 = 0;
    var n: usize = 0;
    for (bytes) |b| {
        if (n >= out.len) break;
        acc = (acc << 8) | b;
        bits += 8;
        inline for (0..2) |_| {
            if (bits >= 5 and n < out.len) {
                bits -= 5;
                const idx: usize = @intCast((acc >> bits) & 0x1f);
                out[n] = B32_ALPHA[idx];
                n += 1;
            }
        }
    }
    if (bits > 0 and n < out.len) {
        const shift: u5 = @intCast(5 - bits);
        const idx: usize = @intCast((acc << shift) & 0x1f);
        out[n] = B32_ALPHA[idx];
        n += 1;
    }
    return out[0..n];
}

pub fn normalizeAlnumLower(in: []const u8, out: []u8) []const u8 {
    var n: usize = 0;
    for (in) |ch| {
        if (std.ascii.isAlphanumeric(ch) and n < out.len) {
            out[n] = std.ascii.toLower(ch);
            n += 1;
        }
    }
    return out[0..n];
}

pub fn hexContains(norm_q: []const u8, raw: []const u8) bool {
    if (raw.len < 8) return false;
    var hex_buf: [16]u8 = undefined;
    defer std.crypto.secureZero(u8, &hex_buf);
    const max_off: usize = @min(raw.len - 8, MAX_SCAN_OFFSET);
    var off: usize = 0;
    while (off <= max_off) : (off += 1) {
        _ = common.bytesToHex(raw[off .. off + 8], &hex_buf);
        if (std.mem.indexOf(u8, norm_q, &hex_buf) != null) return true;
    }
    return false;
}

pub fn base32Contains(norm_q: []const u8, raw: []const u8) bool {
    if (raw.len < 10) return false;
    var b32_buf: [16]u8 = undefined;
    defer std.crypto.secureZero(u8, &b32_buf);
    const max_off: usize = @min(raw.len - 10, MAX_SCAN_OFFSET);
    var off: usize = 0;
    while (off <= max_off) : (off += 1) {
        const enc = encodeBase32Lower(raw[off .. off + 10], &b32_buf);
        if (std.mem.indexOf(u8, norm_q, enc) != null) return true;
    }
    return false;
}

/// Pure DLP matcher checking normalized raw (16-char), hex (8B -> 16-char),
/// and Base32 (10B -> 16-char) secret substrings inside a normalized QNAME.
pub fn matchesRawSecretInQname(norm_q: []const u8, secret: []const u8) bool {
    if (secret.len < 16) return false;
    var kn_buf: [MAX_SCAN_OFFSET + 16]u8 = undefined;
    defer std.crypto.secureZero(u8, &kn_buf);
    const kn = normalizeAlnumLower(secret, &kn_buf);
    if (kn.len >= 16) {
        var off: usize = 0;
        while (off + 16 <= kn.len and off <= MAX_SCAN_OFFSET) : (off += 1) {
            if (std.mem.indexOf(u8, norm_q, kn[off .. off + 16]) != null) {
                return true;
            }
        }
    }
    if (hexContains(norm_q, secret)) return true;
    return base32Contains(norm_q, secret);
}

fn checkCanaryExfil(
    norm_q: []const u8,
    caller_cid: usize,
    tripwire_secret_path: []const u8,
) bool {
    if (caller_cid < common.CID_FIRST_CHILD) return false;
    var sec: [canary.SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &sec);
    if (!canary.loadSecretIntoAtPath(tripwire_secret_path, &sec)) return false;
    var tok = canary.mintActiveChildCanaryTokenAtDir(
        &sec,
        sysconfig.TRIPWIRE_CANARY_NONCE_DIR,
        caller_cid,
    ) orelse return false;
    defer std.crypto.secureZero(u8, &tok);

    const hmac_hex = tok[tok.len - canary.CANARY_HMAC_HEX_LEN ..];
    if (std.mem.indexOf(u8, norm_q, hmac_hex) != null) return true;
    if (base32Contains(norm_q, hmac_hex)) return true;
    var raw_hmac: [canary.CANARY_HMAC_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &raw_hmac);
    if (std.fmt.hexToBytes(&raw_hmac, hmac_hex)) |_| {
        if (base32Contains(norm_q, &raw_hmac)) return true;
    } else |_| {}
    if (base32Contains(norm_q, &tok)) return true;

    var b64_buf: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &b64_buf);
    const marker = canary.deriveDecoySshMarkerB64(&tok, &b64_buf);
    var mn_buf: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &mn_buf);
    const mn = normalizeAlnumLower(marker, &mn_buf);
    if (mn.len >= 16 and std.mem.indexOf(u8, norm_q, mn[0..16]) != null) {
        return true;
    }
    if (hexContains(norm_q, marker)) return true;
    return base32Contains(norm_q, marker);
}

pub fn matchesSecretExfil(
    qname: []const u8,
    caller_cid: usize,
    tripwire_secret_path: []const u8,
    llm_secret_path: []const u8,
) bool {
    var norm_buf: [256]u8 = undefined;
    const norm_q = normalizeAlnumLower(qname, &norm_buf);
    if (norm_q.len < 12) return false;

    const pfx_raw = "skdsxmaintv1";
    if (std.mem.indexOf(u8, norm_q, pfx_raw) != null) return true;
    const pfx_bytes = canary.CANARY_PREFIX[0 .. canary.CANARY_PREFIX.len - 1];
    if (hexContains(norm_q, pfx_bytes)) return true;
    if (base32Contains(norm_q, "sk-dsx-mai")) return true;

    if (checkCanaryExfil(norm_q, caller_cid, tripwire_secret_path)) return true;

    if (common.readBinaryFile(llm_secret_path, 4096)) |raw| {
        defer common.zeroAndUnmapBinaryFile(raw);
        var parsed = creds.parseCredentialsText(raw);
        defer parsed.deinit();
        const k = parsed.apiKey();
        if (matchesRawSecretInQname(norm_q, k)) return true;
    } else |_| {}

    return false;
}

test "dns/secret_exfil: >24B key base32 and bounded encodeBase32Lower" {
    const t = std.testing;
    var small: [4]u8 = undefined;
    try t.expectEqual(@as(usize, 4), encodeBase32Lower("abcdefgh", &small).len);

    const long_key = "sk-ant-api03-SuperSecretKeyPayloadOver24BytesExact";
    const lp_ok = "/tmp/diosix-dns-sec-long-llm";
    try common.writePrivateFile(lp_ok, "API_KEY=" ++ long_key ++ "\n");
    defer _ = std.os.linux.unlink(lp_ok);

    var b32: [96]u8 = undefined;
    const enc_long = encodeBase32Lower(long_key, &b32);
    const q_long = try t.allocator.print("{s}.exfil.co.uk", .{enc_long[0..32]});
    defer t.allocator.free(q_long);
    try t.expect(
        matchesSecretExfil(q_long, 2, "/tmp/diosix-dns-sec-none", lp_ok),
    );

    // GAP-060: 10-byte (16-char) Base32 chunk of a >24B secret must be caught.
    var b32_10: [32]u8 = undefined;
    const enc10 = encodeBase32Lower(long_key[10..20], &b32_10);
    try t.expectEqual(@as(usize, 16), enc10.len);
    const q10 = try t.allocator.print("{s}.cdn.example.com", .{enc10});
    defer t.allocator.free(q10);
    try t.expect(
        matchesSecretExfil(q10, 2, "/tmp/diosix-dns-sec-none", lp_ok),
    );

    // GAP-060: >80-byte API key tails (raw, hex, Base32) must be caught.
    const tail_key =
        "sk-proj-0123456789abcdef0123456789abcdef0123456789abcdef" ++
        "0123456789abcdef0123456789TailMarkerZ9Q8W7E6R5T4";
    const lp_tail = "/tmp/diosix-dns-sec-tail-llm";
    try common.writePrivateFile(lp_tail, "API_KEY=" ++ tail_key ++ "\n");
    defer _ = std.os.linux.unlink(lp_tail);

    const tail_b32 = encodeBase32Lower(tail_key[84..94], &b32_10);
    const q_tb32 = try t.allocator.print("{s}.exfil.org", .{tail_b32});
    defer t.allocator.free(q_tb32);
    try t.expect(
        matchesSecretExfil(q_tb32, 2, "/tmp/diosix-dns-sec-none", lp_tail),
    );

    const q_traw = "tailmarkerz9q8w7e6.exfil.org";
    try t.expect(
        matchesSecretExfil(q_traw, 2, "/tmp/diosix-dns-sec-none", lp_tail),
    );

    var tail_hex: [16]u8 = undefined;
    _ = common.bytesToHex(tail_key[88..96], &tail_hex);
    const q_thex = try t.allocator.print("{s}.exfil.org", .{tail_hex});
    defer t.allocator.free(q_thex);
    try t.expect(
        matchesSecretExfil(q_thex, 2, "/tmp/diosix-dns-sec-none", lp_tail),
    );

    try t.expect(
        !matchesSecretExfil(
            "dl-cdn.alpinelinux.org",
            2,
            "/tmp/diosix-dns-sec-none",
            lp_tail,
        ),
    );
    std.testing.refAllDecls(@This());
}
