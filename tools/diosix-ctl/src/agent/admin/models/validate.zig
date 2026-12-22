// Endpoint Scheme & SSRF Validation for `dsx agent set-key` (DSX-062).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const cfg_mod = @import("../../config.zig");
const common = @import("../../../common.zig");
const ssh = @import("../../../ssh.zig");

fn isBlockedIpv4(ip: [4]u8, allow_private: bool) bool {
    // Always block unspecified (0.0.0.0/8) and link-local/IMDS (169.254/16).
    if (ip[0] == 0) return true;
    if (ip[0] == 169 and ip[1] == 254) return true;
    // Multicast/reserved (224.0.0.0/4..255.255.255.255).
    if (ip[0] >= 224) return true;
    if (allow_private) return false;
    // Loopback (127.0.0.0/8), RFC1918, and CGNAT (100.64.0.0/10).
    if (ip[0] == 127) return true;
    if (ip[0] == 10) return true;
    if (ip[0] == 172 and ip[1] >= 16 and ip[1] <= 31) return true;
    if (ip[0] == 192 and ip[1] == 168) return true;
    if (ip[0] == 100 and (ip[1] & 0xc0) == 64) return true;
    return false;
}

fn isObscureNumericIpv4(host: []const u8) bool {
    if (host.len == 0) return false;
    // Pure integer (e.g. 2130706433) or hex literal (0x7f000001).
    if (std.mem.startsWith(u8, host, "0x") or
        std.mem.startsWith(u8, host, "0X")) return true;
    var all_digits = true;
    for (host) |c| {
        if (!std.ascii.isDigit(c)) {
            all_digits = false;
            break;
        }
    }
    if (all_digits) return true;
    // Dotted form with hex/octal/non-4-part numeric labels (e.g. 0177.0.0.1).
    var parts: usize = 0;
    var all_num_like = true;
    var has_oct_or_hex = false;
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |seg| {
        parts += 1;
        if (seg.len == 0) {
            all_num_like = false;
            break;
        }
        if (seg.len > 1 and seg[0] == '0') has_oct_or_hex = true;
        if (std.mem.startsWith(u8, seg, "0x") or
            std.mem.startsWith(u8, seg, "0X"))
        {
            has_oct_or_hex = true;
            continue;
        }
        for (seg) |c| {
            if (!std.ascii.isDigit(c)) {
                all_num_like = false;
                break;
            }
        }
    }
    return all_num_like and (parts != 4 or has_oct_or_hex);
}

fn parseIpv6Half(
    half: []const u8,
    allow_ipv4_tail: bool,
    out_words: *[8]u16,
) ?usize {
    if (half.len == 0) return 0;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, half, ':');
    while (it.next()) |tok| {
        if (tok.len == 0) return null;
        if (std.mem.indexOfScalar(u8, tok, '.') != null) {
            if (!allow_ipv4_tail or it.peek() != null) return null;
            if (count + 2 > 8) return null;
            const v4 = ssh.parseIpv4(tok) orelse return null;
            const oct: [4]u8 = @bitCast(v4);
            out_words[count] = (@as(u16, oct[0]) << 8) | oct[1];
            out_words[count + 1] = (@as(u16, oct[2]) << 8) | oct[3];
            count += 2;
            continue;
        }
        if (tok.len > 4 or count >= 8) return null;
        for (tok) |c| {
            if (!std.ascii.isHex(c)) return null;
        }
        out_words[count] = std.fmt.parseInt(u16, tok, 16) catch return null;
        count += 1;
    }
    return count;
}

/// Strictly parses an RFC 4291 IPv6 literal into its canonical 16-byte network
/// representation, rejecting zone IDs (`%`), malformed colons, and junk bytes.
pub fn parseIpv6Bytes(raw: []const u8) ?[16]u8 {
    if (raw.len < 2 or raw.len > 45) return null;
    for (raw) |c| {
        if (c == '%' or c <= 0x20 or c >= 0x7f) return null;
    }
    var words: [8]u16 = @splat(0);
    if (std.mem.indexOf(u8, raw, "::")) |dc_idx| {
        const left = raw[0..dc_idx];
        const right = raw[dc_idx + 2 ..];
        if (std.mem.indexOf(u8, right, "::") != null) return null;
        if (left.len > 0 and (left[0] == ':' or left[left.len - 1] == ':')) {
            return null;
        }
        if (right.len > 0 and
            (right[0] == ':' or right[right.len - 1] == ':'))
        {
            return null;
        }
        var lw: [8]u16 = @splat(0);
        var rw: [8]u16 = @splat(0);
        const ln = parseIpv6Half(left, false, &lw) orelse return null;
        const rn = parseIpv6Half(right, true, &rw) orelse return null;
        if (ln + rn >= 8) return null;
        @memcpy(words[0..ln], lw[0..ln]);
        @memcpy(words[8 - rn .. 8], rw[0..rn]);
    } else {
        const n = parseIpv6Half(raw, true, &words) orelse return null;
        if (n != 8) return null;
    }
    var out: [16]u8 = undefined;
    for (words, 0..) |w, idx| {
        out[idx * 2] = @intCast((w >> 8) & 0xff);
        out[idx * 2 + 1] = @intCast(w & 0xff);
    }
    return out;
}

fn isBlockedIpv6(host: []const u8, allow_private: bool) bool {
    const b = parseIpv6Bytes(host) orelse return true;
    const zero10 = std.mem.allEqual(u8, b[0..10], 0);
    // IPv4-mapped (::ffff:0:0/96) -> delegate to IPv4 SSRF check.
    if (zero10 and b[10] == 0xff and b[11] == 0xff) {
        return isBlockedIpv4(b[12..16].*, allow_private);
    }
    // IPv4-translated (::ffff:0:0:0/96) -> delegate to IPv4 SSRF check.
    if (std.mem.allEqual(u8, b[0..8], 0) and b[8] == 0xff and b[9] == 0xff and
        b[10] == 0 and b[11] == 0)
    {
        return isBlockedIpv4(b[12..16].*, allow_private);
    }
    // Unspecified (::), loopback (::1), and deprecated IPv4-compatible (::/96).
    if (zero10 and b[10] == 0 and b[11] == 0) return true;
    // NAT64 well-known (64:ff9b::/96) -> delegate embedded IPv4 check.
    if (b[0] == 0x00 and b[1] == 0x64 and b[2] == 0xff and b[3] == 0x9b) {
        if (std.mem.allEqual(u8, b[4..12], 0)) {
            return isBlockedIpv4(b[12..16].*, allow_private);
        }
        // Local-use NAT64 (64:ff9b:1::/48) always blocked.
        if (b[4] == 0x00 and b[5] == 0x01) return true;
    }
    // 6to4 (2002::/16) embeds IPv4 in bytes 2..6.
    if (b[0] == 0x20 and b[1] == 0x02) {
        if (isBlockedIpv4(b[2..6].*, allow_private)) return true;
    }
    // Link-local (fe80::/10) and deprecated site-local (fec0::/10).
    if (b[0] == 0xfe and (b[1] & 0x80) != 0) return true;
    // Multicast (ff00::/8).
    if (b[0] == 0xff) return true;
    // Discard-only (100::/64).
    if (b[0] == 0x01 and b[1] == 0x00 and std.mem.allEqual(u8, b[2..8], 0)) {
        return true;
    }
    // Documentation (2001:db8::/32), Teredo (2001::/32), Benchmarking.
    if (b[0] == 0x20 and b[1] == 0x01) {
        if (b[2] == 0x0d and b[3] == 0xb8) return true;
        if (b[2] == 0x00 and b[3] == 0x00) return true;
        if (b[2] == 0x00 and b[3] == 0x02 and b[4] == 0x00 and b[5] == 0x00) {
            return true;
        }
    }
    // Unique local (fc00::/7).
    if (!allow_private and (b[0] & 0xfe) == 0xfc) return true;
    return false;
}

fn isValidHostnameChars(host: []const u8) bool {
    if (host.len == 0 or host.len > 253) return false;
    if (host[0] == '.' or host[host.len - 1] == '.') return false;
    for (host) |c| {
        const ok = std.ascii.isAlphanumeric(c) or c == '.' or c == '-';
        if (!ok) return false;
    }
    return true;
}

/// Validates an upstream LLM endpoint URL against scheme and SSRF rules:
/// - Cloud providers (`.openrouter`, `.opencode`) require `https://` and
///   forbid loopback, link-local/IMDS, RFC1918, CGNAT, and ULA hosts.
/// - `.local` allows `http://`/`https://`, always blocks IMDS (`169.254/16`,
///   `fe80::/10`, `metadata.google.internal`) and `0.0.0.0/8`, and requires
///   `allow_local_endpoint == true` for loopback/RFC1918 targets (DSX-062).
pub fn validateEndpointUrl(
    provider: cfg_mod.AgentProvider,
    raw_url: []const u8,
    allow_local_endpoint: bool,
) !void {
    if (raw_url.len == 0 or raw_url.len > 255) return error.InvalidEndpointUrl;
    if (!common.isSafeTomlBasicStr(raw_url)) return error.InvalidEndpointUrl;
    for (raw_url) |c| {
        if (c <= 0x20 or c >= 0x7f) return error.InvalidEndpointUrl;
    }
    const rest = if (std.mem.startsWith(u8, raw_url, "https://"))
        raw_url["https://".len..]
    else if (std.mem.startsWith(u8, raw_url, "http://")) blk: {
        if (provider != .local) return error.InsecureEndpointScheme;
        break :blk raw_url["http://".len..];
    } else return error.InsecureEndpointScheme;

    const auth_end = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    const authority = rest[0..auth_end];
    if (authority.len == 0) return error.InvalidEndpointUrl;
    // Reject embedded userinfo (`user@host`) to prevent authority confusion.
    if (std.mem.indexOfScalar(u8, authority, '@') != null) {
        return error.InvalidEndpointUrl;
    }

    const allow_private = provider == .local and allow_local_endpoint;
    var host: []const u8 = authority;
    var is_v6 = false;
    if (authority[0] == '[') {
        const rb = std.mem.indexOfScalar(u8, authority, ']') orelse
            return error.InvalidEndpointUrl;
        host = authority[1..rb];
        is_v6 = true;
        if (rb + 1 < authority.len) {
            if (authority[rb + 1] != ':') return error.InvalidEndpointUrl;
            const p = std.fmt.parseInt(u16, authority[rb + 2 ..], 10) catch
                return error.InvalidEndpointUrl;
            if (p == 0) return error.InvalidEndpointUrl;
        }
    } else if (std.mem.indexOfScalar(u8, authority, ':')) |colon| {
        host = authority[0..colon];
        const p = std.fmt.parseInt(u16, authority[colon + 1 ..], 10) catch
            return error.InvalidEndpointUrl;
        if (p == 0) return error.InvalidEndpointUrl;
    }
    if (host.len == 0) return error.InvalidEndpointUrl;

    if (is_v6) {
        if (isBlockedIpv6(host, allow_private)) {
            return error.BlockedEndpointHost;
        }
        return;
    }
    if (!isValidHostnameChars(host)) return error.InvalidEndpointUrl;
    if (ssh.parseIpv4(host)) |v4| {
        const octets: [4]u8 = @bitCast(v4);
        if (isBlockedIpv4(octets, allow_private)) {
            return error.BlockedEndpointHost;
        }
        return;
    }
    if (isObscureNumericIpv4(host)) return error.BlockedEndpointHost;

    if (std.ascii.eqlIgnoreCase(host, "metadata.google.internal") or
        std.ascii.eqlIgnoreCase(host, "metadata") or
        std.ascii.eqlIgnoreCase(host, "instance-data"))
    {
        return error.BlockedEndpointHost;
    }
    if (!allow_private) {
        if (std.ascii.eqlIgnoreCase(host, "localhost") or
            std.ascii.endsWithIgnoreCase(host, ".localhost") or
            std.ascii.eqlIgnoreCase(host, "diosix-parent"))
        {
            return error.BlockedEndpointHost;
        }
    }
}

test "agent/admin/models/validate: rejects HTTP cloud & SSRF endpoints" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    // Valid cloud HTTPS endpoint passes.
    try validateEndpointUrl(
        .openrouter,
        "https://openrouter.ai/api/v1/chat/completions",
        false,
    );
    // DSX-062: HTTP scheme rejected for cloud providers.
    try t.expectError(
        error.InsecureEndpointScheme,
        validateEndpointUrl(.openrouter, "http://openrouter.ai/api/v1", false),
    );
    try t.expectError(
        error.InsecureEndpointScheme,
        validateEndpointUrl(.opencode, "http://api.opencode.ai/v1", false),
    );
    // DSX-062: IMDS, loopback, RFC1918, IPv6, and numeric obfuscation blocked.
    const bad_cloud = [_][]const u8{
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1:8485/v1",
        "https://localhost/v1",
        "https://10.0.2.2:11434/v1",
        "https://192.168.1.10/v1",
        "https://172.16.0.1/v1",
        "https://0.0.0.0/v1",
        "https://[::1]/v1",
        "https://[0::1]/v1",
        "https://[0:0:0:0:0:0:0:1]/v1",
        "https://[0::]/v1",
        "https://[::1%lo]/v1",
        "https://[fe80::1]/v1",
        "https://[fc00::1]/v1",
        "https://[fd12:3456::1]/v1",
        "https://[ff02::1]/v1",
        "https://[2001:db8::1]/v1",
        "https://[::ffff:169.254.169.254]/v1",
        "https://[0::ffff:169.254.169.254]/v1",
        "https://[0:0:0:0:0:ffff:169.254.169.254]/v1",
        "https://[0::ffff:a9fe:a9fe]/v1",
        "https://[0::ffff:127.0.0.1]/v1",
        "https://[64:ff9b::169.254.169.254]/v1",
        "https://2130706433/v1",
        "https://0x7f000001/v1",
        "https://metadata.google.internal/v1",
        "https://user@openrouter.ai/v1",
    };
    for (bad_cloud) |u| {
        try t.expectError(
            if (std.mem.indexOfScalar(u8, u, '@') != null)
                error.InvalidEndpointUrl
            else
                error.BlockedEndpointHost,
            validateEndpointUrl(.openrouter, u, true),
        );
    }
    // Public global IPv6 literal passes cleanly.
    try validateEndpointUrl(
        .openrouter,
        "https://[2606:4700:4700::1111]/v1",
        false,
    );
    // Local provider blocks private hosts unless explicitly opted in,
    // and ALWAYS blocks IMDS, loopback IPv6, and zone IDs even when opted in.
    try t.expectError(
        error.BlockedEndpointHost,
        validateEndpointUrl(.local, "http://127.0.0.1:11434/v1", false),
    );
    try validateEndpointUrl(.local, "http://127.0.0.1:11434/v1", true);
    const always_blocked_local = [_][]const u8{
        "http://169.254.169.254/latest",
        "https://[0::1]/v1",
        "https://[0:0:0:0:0:0:0:1]/v1",
        "https://[0::ffff:169.254.169.254]/v1",
        "https://[0:0:0:0:0:ffff:169.254.169.254]/v1",
        "https://[0::ffff:a9fe:a9fe]/v1",
        "https://[::1%lo]/v1",
    };
    for (always_blocked_local) |u| {
        try t.expectError(
            error.BlockedEndpointHost,
            validateEndpointUrl(.local, u, true),
        );
    }
}
