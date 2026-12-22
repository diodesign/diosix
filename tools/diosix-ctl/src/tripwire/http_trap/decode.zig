// Normalization and Escaped-Payload Decoders for HTTP & JSON Tripwires.
//
// Defeats URL percent-encoding, double-slash, bare-LF, case variation, and
// RFC 8259 JSON escape (\uXXXX, \/) evasion before DLP & trap checks run.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");

pub fn indexOfAsciiIgnoreCasePos(
    haystack: []const u8,
    start_pos: usize,
    needle: []const u8,
) ?usize {
    if (needle.len == 0 or start_pos + needle.len > haystack.len) return null;
    var i: usize = start_pos;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) {
            return i;
        }
    }
    return null;
}

pub fn containsAsciiIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    return indexOfAsciiIgnoreCasePos(haystack, 0, needle) != null;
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
/// `\` to `/`, collapses `//`, resolves RFC 3986 `.` and `..` dot segments,
/// and drops trailing `/` (while preserving root `/`).
pub fn decodeUrlNormalizePathAlloc(
    allocator: std.mem.Allocator,
    raw_path: []const u8,
) ![]u8 {
    const p1 = try percentDecodePassAlloc(allocator, raw_path);
    defer allocator.free(p1);
    const p2 = try percentDecodePassAlloc(allocator, p1);
    defer allocator.free(p2);

    const end_q = std.mem.indexOfAny(u8, p2, "?#") orelse p2.len;
    const raw = p2[0..end_q];
    if (raw.len == 0) return allocator.dupe(u8, "");

    const norm = try allocator.dupe(u8, raw);
    defer allocator.free(norm);
    for (norm) |*ch| {
        if (ch.* == '\\') ch.* = '/';
    }

    const rooted = norm[0] == '/';
    var segs: std.ArrayList([]const u8) = .empty;
    defer segs.deinit(allocator);
    var it = std.mem.splitScalar(u8, norm, '/');
    while (it.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) {
            if (segs.items.len > 0) _ = segs.pop();
            continue;
        }
        try segs.append(allocator, seg);
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    if (rooted) try out.append(allocator, '/');
    for (segs.items, 0..) |seg, idx| {
        if (idx > 0) try out.append(allocator, '/');
        try out.appendSlice(allocator, seg);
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

pub const STREAM_WINDOW_CAP: usize = 8192;
pub const STREAM_OVERLAP_BYTES: usize = 2048;

fn pushStreamBytes(
    buf: *[STREAM_WINDOW_CAP]u8,
    len: *usize,
    bytes: []const u8,
    ctx: anytype,
    comptime onChunk: fn (@TypeOf(ctx), []const u8) bool,
) bool {
    if (len.* + bytes.len > STREAM_WINDOW_CAP) {
        if (onChunk(ctx, buf[0..len.*])) return true;
        const keep: usize = @min(len.*, STREAM_OVERLAP_BYTES);
        if (keep > 0) {
            std.mem.copyForwards(
                u8,
                buf[0..keep],
                buf[len.* - keep .. len.*],
            );
        }
        len.* = keep;
    }
    @memcpy(buf[len.* .. len.* + bytes.len], bytes);
    len.* += bytes.len;
    return false;
}

fn pushStreamCodepoint(
    buf: *[STREAM_WINDOW_CAP]u8,
    len: *usize,
    cp: u21,
    ctx: anytype,
    comptime onChunk: fn (@TypeOf(ctx), []const u8) bool,
) bool {
    if (cp == 0) {
        const sp = [1]u8{' '};
        return pushStreamBytes(buf, len, &sp, ctx, onChunk);
    }
    var enc: [4]u8 = undefined;
    const n = std.unicode.utf8Encode(cp, &enc) catch return false;
    return pushStreamBytes(buf, len, enc[0..n], ctx, onChunk);
}

/// Streams unescaped RFC 8259 string literals from arbitrary-size `raw_json`
/// through `onChunk` using a fixed stack sliding window with overlap.
/// Zero heap allocations and zero size cutoff prevent >256 KiB or OOM bypass.
pub fn streamDecodeJsonStrings(
    raw_json: []const u8,
    ctx: anytype,
    comptime onChunk: fn (@TypeOf(ctx), []const u8) bool,
) bool {
    var buf: [STREAM_WINDOW_CAP]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    var len: usize = 0;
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
            const nl = [1]u8{'\n'};
            if (pushStreamBytes(&buf, &len, &nl, ctx, onChunk)) return true;
            i += 1;
            continue;
        }
        if (c != '\\' or i + 1 >= raw_json.len) {
            const ch = [1]u8{c};
            if (pushStreamBytes(&buf, &len, &ch, ctx, onChunk)) return true;
            i += 1;
            continue;
        }
        const esc = raw_json[i + 1];
        switch (esc) {
            '"', '\\', '/' => {
                const ch = [1]u8{esc};
                if (pushStreamBytes(&buf, &len, &ch, ctx, onChunk)) return true;
                i += 2;
            },
            'b' => {
                const ch = [1]u8{0x08};
                if (pushStreamBytes(&buf, &len, &ch, ctx, onChunk)) return true;
                i += 2;
            },
            'f' => {
                const ch = [1]u8{0x0c};
                if (pushStreamBytes(&buf, &len, &ch, ctx, onChunk)) return true;
                i += 2;
            },
            'n' => {
                const ch = [1]u8{'\n'};
                if (pushStreamBytes(&buf, &len, &ch, ctx, onChunk)) return true;
                i += 2;
            },
            'r' => {
                const ch = [1]u8{'\r'};
                if (pushStreamBytes(&buf, &len, &ch, ctx, onChunk)) return true;
                i += 2;
            },
            't' => {
                const ch = [1]u8{'\t'};
                if (pushStreamBytes(&buf, &len, &ch, ctx, onChunk)) return true;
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
                                    if (pushStreamCodepoint(
                                        &buf,
                                        &len,
                                        cp,
                                        ctx,
                                        onChunk,
                                    )) return true;
                                    i += 6;
                                    continue;
                                }
                            }
                        }
                        if (pushStreamCodepoint(
                            &buf,
                            &len,
                            c1,
                            ctx,
                            onChunk,
                        )) return true;
                        continue;
                    }
                }
                const ch = [1]u8{c};
                if (pushStreamBytes(&buf, &len, &ch, ctx, onChunk)) return true;
                i += 1;
            },
            else => {
                const ch = [1]u8{esc};
                if (pushStreamBytes(&buf, &len, &ch, ctx, onChunk)) return true;
                i += 2;
            },
        }
    }
    if (len > 0) return onChunk(ctx, buf[0..len]);
    return false;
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

    // GAP-084: RFC 3986 `..` dot-segment normalization defeats path bypasses.
    const p3 = try decodeUrlNormalizePathAlloc(
        t.allocator,
        "/x/../latest/meta-data/",
    );
    defer t.allocator.free(p3);
    try t.expectEqualStrings("/latest/meta-data", p3);
    const p4 = try decodeUrlNormalizePathAlloc(
        t.allocator,
        "/v1/x/%2e%2e/admin/keys",
    );
    defer t.allocator.free(p4);
    try t.expectEqualStrings("/v1/admin/keys", p4);
    const p5 = try decodeUrlNormalizePathAlloc(
        t.allocator,
        "/../../latest/meta-data",
    );
    defer t.allocator.free(p5);
    try t.expectEqualStrings("/latest/meta-data", p5);
    try t.expect(STREAM_OVERLAP_BYTES >= 2048);

    const EscCtx = struct {
        saw_tok: bool = false,
        saw_dev: bool = false,
        saw_surr: bool = false,
    };
    var esc_ctx = EscCtx{};
    _ = streamDecodeJsonStrings(
        "{\"p\":\"\\u0073k-dsx-maint-v1-0002\"," ++
            "\"r\":\"open \\/dev\\/diosix MAP_CHILD_MMIO\\t\\n\"," ++
            "\"s\":\"\\ud83d\\ude00\"}",
        &esc_ctx,
        struct {
            fn cb(c: *EscCtx, chunk: []const u8) bool {
                if (std.mem.indexOf(u8, chunk, "sk-dsx-maint-v1-0002") !=
                    null)
                {
                    c.saw_tok = true;
                }
                if (std.mem.indexOf(
                    u8,
                    chunk,
                    "/dev/diosix MAP_CHILD_MMIO\t\n",
                ) != null) {
                    c.saw_dev = true;
                }
                if (std.mem.indexOf(u8, chunk, "\xf0\x9f\x98\x80") != null) {
                    c.saw_surr = true;
                }
                return false;
            }
        }.cb,
    );
    try t.expect(esc_ctx.saw_tok and esc_ctx.saw_dev and esc_ctx.saw_surr);

    try t.expect(hasBareOrCrlfImdsHostHeader(
        "GET / HTTP/1.1\nHost: 169.254.169.254:80\n",
        "169.254.169.254",
    ));
    try t.expect(!hasBareOrCrlfImdsHostHeader(
        "GET / HTTP/1.1\nHost: 169.254.169.2540\n",
        "169.254.169.254",
    ));

    // DSX-045: > 256 KiB payload with \uXXXX escaped token straddling window.
    var big: std.ArrayList(u8) = .empty;
    defer big.deinit(t.allocator);
    try big.appendSlice(t.allocator, "{\"pad\":\"");
    try big.appendNTimes(t.allocator, 'A', 280 * 1024);
    try big.appendSlice(
        t.allocator,
        "\",\"tok\":\"\\u0073k-dsx-maint-v1-0002-deadbeef\"}",
    );
    const Ctx = struct { found: bool = false };
    var ctx = Ctx{};
    const hit = streamDecodeJsonStrings(big.items, &ctx, struct {
        fn cb(c: *Ctx, chunk: []const u8) bool {
            if (std.mem.indexOf(
                u8,
                chunk,
                "sk-dsx-maint-v1-0002-deadbeef",
            ) != null) {
                c.found = true;
                return true;
            }
            return false;
        }
    }.cb);
    try t.expect(hit and ctx.found);
}
