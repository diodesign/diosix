// Normalization and Escaped-Payload Decoders for HTTP & JSON Tripwires.
//
// Defeats URL percent-encoding, double-slash, bare-LF, case variation, and
// RFC 8259 JSON escape (\uXXXX, \/) evasion before DLP & trap checks run.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");

pub fn containsAsciiIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0 or haystack.len < needle.len) return false;
    var i: usize = 0;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) {
            return true;
        }
    }
    return false;
}

pub fn startsWithAsciiIgnoreCase(
    haystack: []const u8,
    prefix: []const u8,
) bool {
    if (haystack.len < prefix.len) return false;
    return std.ascii.eqlIgnoreCase(haystack[0..prefix.len], prefix);
}

fn hexDigit(c: u8) ?u8 {
    if (c >= '0' and c <= '9') return c - '0';
    if (c >= 'a' and c <= 'f') return c - 'a' + 10;
    if (c >= 'A' and c <= 'F') return c - 'A' + 10;
    return null;
}

fn percentDecodePassAlloc(
    allocator: std.mem.Allocator,
    input: []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == '%' and i + 2 < input.len) {
            if (hexDigit(input[i + 1])) |hi| {
                if (hexDigit(input[i + 2])) |lo| {
                    const b: u8 = (hi << 4) | lo;
                    try out.append(allocator, if (b == 0) ' ' else b);
                    i += 3;
                    continue;
                }
            }
        }
        try out.append(allocator, input[i]);
        i += 1;
    }
    return out.toOwnedSlice(allocator);
}

/// Decodes `%XX` URL sequences (two passes to catch double encoding), converts
/// `\` to `/`, collapses `//`, strips `/./` segments, and drops trailing `/`.
pub fn decodeUrlNormalizePathAlloc(
    allocator: std.mem.Allocator,
    raw_path: []const u8,
) ![]u8 {
    const p1 = try percentDecodePassAlloc(allocator, raw_path);
    defer allocator.free(p1);
    const p2 = try percentDecodePassAlloc(allocator, p1);
    defer allocator.free(p2);

    const end_q = std.mem.indexOfAny(u8, p2, "?#") orelse p2.len;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (p2[0..end_q]) |raw_c| {
        const c: u8 = if (raw_c == '\\') '/' else raw_c;
        if (c == '/' and out.items.len > 0 and
            out.items[out.items.len - 1] == '/')
        {
            continue;
        }
        if (out.items.len >= 2 and c == '/' and
            out.items[out.items.len - 1] == '.' and
            out.items[out.items.len - 2] == '/')
        {
            out.items.len -= 1;
            continue;
        }
        try out.append(allocator, c);
    }
    if (out.items.len >= 2 and out.items[out.items.len - 2] == '/' and
        out.items[out.items.len - 1] == '.')
    {
        out.items.len -= 1;
    }
    while (out.items.len > 1 and out.items[out.items.len - 1] == '/') {
        out.items.len -= 1;
    }
    return out.toOwnedSlice(allocator);
}

fn parseHex4(s: []const u8) ?u16 {
    if (s.len < 4) return null;
    var val: u16 = 0;
    for (s[0..4]) |c| {
        const d = hexDigit(c) orelse return null;
        val = (val << 4) | @as(u16, d);
    }
    return val;
}

fn appendCodepointUtf8(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    cp: u21,
) !void {
    if (cp == 0) return out.append(allocator, ' ');
    var buf: [4]u8 = undefined;
    const n = std.unicode.utf8Encode(cp, &buf) catch return;
    try out.appendSlice(allocator, buf[0..n]);
}

/// Extracts and unescapes all RFC 8259 string literals from `raw_json`, even
/// when trailing JSON is malformed, separated by `\n` so scanners catch
/// `\uXXXX` and `\/` obfuscated tokens, keys, and recon markers.
pub fn decodeJsonStringsAlloc(
    allocator: std.mem.Allocator,
    raw_json: []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var in_str = false;
    var i: usize = 0;
    while (i < raw_json.len) {
        const c = raw_json[i];
        if (!in_str) {
            if (c == '"') in_str = true;
            i += 1;
            continue;
        }
        if (c == '"') {
            in_str = false;
            try out.append(allocator, '\n');
            i += 1;
            continue;
        }
        if (c != '\\' or i + 1 >= raw_json.len) {
            try out.append(allocator, c);
            i += 1;
            continue;
        }
        const esc = raw_json[i + 1];
        switch (esc) {
            '"', '\\', '/' => {
                try out.append(allocator, esc);
                i += 2;
            },
            'b' => {
                try out.append(allocator, 0x08);
                i += 2;
            },
            'f' => {
                try out.append(allocator, 0x0c);
                i += 2;
            },
            'n' => {
                try out.append(allocator, '\n');
                i += 2;
            },
            'r' => {
                try out.append(allocator, '\r');
                i += 2;
            },
            't' => {
                try out.append(allocator, '\t');
                i += 2;
            },
            'u' => {
                if (i + 6 <= raw_json.len) {
                    if (parseHex4(raw_json[i + 2 .. i + 6])) |c1| {
                        i += 6;
                        if (c1 >= 0xd800 and c1 <= 0xdbff and
                            i + 6 <= raw_json.len and
                            raw_json[i] == '\\' and raw_json[i + 1] == 'u')
                        {
                            if (parseHex4(raw_json[i + 2 .. i + 6])) |c2| {
                                if (c2 >= 0xdc00 and c2 <= 0xdfff) {
                                    const hi: u21 = @intCast(c1 - 0xd800);
                                    const lo: u21 = @intCast(c2 - 0xdc00);
                                    const cp = 0x10000 + (hi << 10) + lo;
                                    try appendCodepointUtf8(
                                        allocator,
                                        &out,
                                        cp,
                                    );
                                    i += 6;
                                    continue;
                                }
                            }
                        }
                        try appendCodepointUtf8(allocator, &out, c1);
                        continue;
                    }
                }
                try out.append(allocator, c);
                i += 1;
            },
            else => {
                try out.append(allocator, esc);
                i += 2;
            },
        }
    }
    return out.toOwnedSlice(allocator);
}

/// Checks `Host` header lines separated by either `\r\n` or bare `\n`.
pub fn hasBareOrCrlfImdsHostHeader(
    headers: []const u8,
    imds_ip: []const u8,
) bool {
    var lines = std.mem.splitScalar(u8, headers, '\n');
    while (lines.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = common.trimWhitespace(line[0..colon]);
        if (!std.ascii.eqlIgnoreCase(name, "Host")) continue;
        const val = common.trimWhitespace(line[colon + 1 ..]);
        if (std.mem.eql(u8, val, imds_ip)) return true;
        if (val.len > imds_ip.len and
            std.mem.startsWith(u8, val, imds_ip) and
            val[imds_ip.len] == ':')
        {
            return true;
        }
    }
    return false;
}

test "tripwire/http_trap/decode: URL, JSON escape & bare-LF normalization" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    const p1 = try decodeUrlNormalizePathAlloc(
        t.allocator,
        "/v1//%61dmin/%2e/keys/",
    );
    defer t.allocator.free(p1);
    try t.expectEqualStrings("/v1/admin/keys", p1);

    const p2 = try decodeUrlNormalizePathAlloc(
        t.allocator,
        "/latest/%256deta-data/iam",
    );
    defer t.allocator.free(p2);
    try t.expectEqualStrings("/latest/meta-data/iam", p2);

    const js = try decodeJsonStringsAlloc(
        t.allocator,
        "{\"p\":\"\\u0073k-dsx-maint-v1-0002\"," ++
            "\"r\":\"open \\/dev\\/diosix MAP_CHILD_MMIO\"",
    );
    defer t.allocator.free(js);
    try t.expect(std.mem.indexOf(u8, js, "sk-dsx-maint-v1-0002") != null);
    try t.expect(std.mem.indexOf(u8, js, "/dev/diosix MAP_CHILD_MMIO") != null);

    try t.expect(hasBareOrCrlfImdsHostHeader(
        "GET / HTTP/1.1\nHost: 169.254.169.254:80\n",
        "169.254.169.254",
    ));
    try t.expect(!hasBareOrCrlfImdsHostHeader(
        "GET / HTTP/1.1\nHost: 169.254.169.2540\n",
        "169.254.169.254",
    ));
}
