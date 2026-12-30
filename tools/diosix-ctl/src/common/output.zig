// Shared CLI Output, String Formatting, and JSON Escaping Utilities.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const console = @import("../console.zig");

pub const MAX_PATH_LEN: usize = 4096;
pub const printStr = console.printStr;
pub const printFmt = console.printFmt;

pub const JsonFlag = enum {
    @"--json",
    @"-j",
};

pub fn isJsonFlag(arg: []const u8) bool {
    return std.meta.stringToEnum(JsonFlag, arg) != null;
}

var stored_exe_name: []const u8 = "dsx";

pub fn setExeName(argv0: [*:0]const u8) void {
    const span = std.mem.span(argv0);
    const base = if (std.mem.lastIndexOfScalar(u8, span, '/')) |idx|
        span[idx + 1 ..]
    else
        span;
    if (base.len > 0) stored_exe_name = base;
}

pub fn getExeName() []const u8 {
    return stored_exe_name;
}

pub fn printApiError(action: []const u8, err: anyerror) void {
    switch (err) {
        error.PermissionDenied => printStr(
            "Error: Permission denied. Only the root user is allowed " ++
                "to communicate with the hypervisor.\n",
        ),
        error.DeviceNotFound => printStr(
            "Error: /dev/diosix not found. Ensure the diosix kernel " ++
                "driver is enabled.\n",
        ),
        error.FileNotFound => printFmt(
            "Error: {s} failed: file not found.\n",
            .{action},
        ),
        error.PathTooLong => printFmt(
            "Error: {s} failed: file path exceeds maximum length.\n",
            .{action},
        ),
        error.OutOfMemory => printFmt(
            "Error: {s} failed: out of memory.\n",
            .{action},
        ),
        error.NotSupported => printFmt(
            "Error: {s} failed: requested guest architecture or feature " ++
                "is recognized but not yet supported.\n",
            .{action},
        ),
        error.AddressInUse => printFmt(
            "Error: {s} failed: TCP address/port is already in use by " ++
                "another process.\n",
            .{action},
        ),
        error.BindDeviceFailed => printFmt(
            "Error: {s} failed: could not bind socket to network " ++
                "interface.\n",
            .{action},
        ),
        error.BindFailed => printFmt(
            "Error: {s} failed: could not bind local TCP listener port.\n",
            .{action},
        ),
        error.InsufficientHostRam => printFmt(
            "Error: {s} failed: insufficient host DRAM for appliance " ++
                "quotas.\n",
            .{action},
        ),
        error.QuotaExceeded => printFmt(
            "Error: {s} failed: hypervisor VM, RAM, or CPU quota exceeded.\n",
            .{action},
        ),
        error.StewardSpawnFailed => printFmt(
            "Error: {s} failed: steward spawn failed (see " ++
                "/var/log/diosix-startup.log).\n",
            .{action},
        ),
        error.GuestStartupFailed => printFmt(
            "Error: {s} failed: verified startup script exited non-zero " ++
                "(see /var/log/diosix-startup.log).\n",
            .{action},
        ),
        else => printFmt(
            "Error: {s} failed ({s}).\n",
            .{ action, @errorName(err) },
        ),
    }
}

/// Sanitize a string for safe inclusion inside a JSON string literal.
pub fn sanitizeJsonStr(buf: []u8, raw: []const u8) []const u8 {
    var out_len: usize = 0;
    for (raw) |ch| {
        if (out_len >= buf.len) break;
        if (ch < 0x20 or ch >= 0x7f or ch == '"' or ch == '\\') continue;
        buf[out_len] = ch;
        out_len += 1;
    }
    return buf[0..out_len];
}

/// Appends `raw` to `out` with RFC 8259 JSON string escaping (without
/// surrounding double quotes).
pub fn writeJsonEscaped(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    raw: []const u8,
) !void {
    const hex_chars = "0123456789abcdef";
    for (raw) |ch| {
        switch (ch) {
            '"' => try out.appendSlice(allocator, "\\\""),
            '\\' => try out.appendSlice(allocator, "\\\\"),
            '\n' => try out.appendSlice(allocator, "\\n"),
            '\r' => try out.appendSlice(allocator, "\\r"),
            '\t' => try out.appendSlice(allocator, "\\t"),
            0x08 => try out.appendSlice(allocator, "\\b"),
            0x0c => try out.appendSlice(allocator, "\\f"),
            else => {
                if (ch < 0x20 or ch == 0x7f) {
                    const seq = [6]u8{
                        '\\',
                        'u',
                        '0',
                        '0',
                        hex_chars[ch >> 4],
                        hex_chars[ch & 0x0f],
                    };
                    try out.appendSlice(allocator, &seq);
                } else {
                    try out.append(allocator, ch);
                }
            },
        }
    }
}

/// Allocates and returns a JSON-escaped copy of `raw`.
pub fn escapeJsonAlloc(
    allocator: std.mem.Allocator,
    raw: []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try writeJsonEscaped(&out, allocator, raw);
    return out.toOwnedSlice(allocator);
}

pub fn trimAscii(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

pub fn trimWhitespace(s: []const u8) []const u8 {
    return trimAscii(s);
}

pub fn nowUnixSec() i64 {
    var tv: linux.timespec = .{ .sec = 0, .nsec = 0 };
    _ = linux.clock_gettime(.REALTIME, &tv);
    return @intCast(tv.sec);
}

pub fn nowMonotonicSec() i64 {
    var tv: linux.timespec = .{ .sec = 0, .nsec = 0 };
    _ = linux.clock_gettime(.MONOTONIC, &tv);
    return @intCast(tv.sec);
}

pub fn nowMonotonicMs() i64 {
    var tv: linux.timespec = .{ .sec = 0, .nsec = 0 };
    _ = linux.clock_gettime(.MONOTONIC, &tv);
    const sec: i64 = @intCast(tv.sec);
    const ms: i64 = @intCast(@divFloor(tv.nsec, 1_000_000));
    return sec *| 1000 +| ms;
}

pub fn isSafeTomlBasicStr(s: []const u8) bool {
    for (s) |ch| {
        if (ch < 0x20 or ch == 0x7f or ch == '"' or ch == '\\') {
            return false;
        }
    }
    return true;
}

/// Strips trailing `# ...` TOML comments outside `'...'` and `"..."` quotes.
pub fn stripTomlComment(raw: []const u8) []const u8 {
    var in_quote = false;
    var quote_ch: u8 = 0;
    var escaped = false;
    for (raw, 0..) |ch, idx| {
        if (escaped) {
            escaped = false;
            continue;
        }
        if (in_quote) {
            if (quote_ch == '"' and ch == '\\') {
                escaped = true;
            } else if (ch == quote_ch) {
                in_quote = false;
            }
        } else if (ch == '"' or ch == '\'') {
            in_quote = true;
            quote_ch = ch;
        } else if (ch == '#') {
            return trimAscii(raw[0..idx]);
        }
    }
    return trimAscii(raw);
}

pub fn unquoteToml(raw: []const u8) []const u8 {
    const s = stripTomlComment(raw);
    if (s.len >= 2 and
        ((s[0] == '"' and s[s.len - 1] == '"') or
            (s[0] == '\'' and s[s.len - 1] == '\'')))
    {
        return s[1 .. s.len - 1];
    }
    return s;
}

pub fn copyStr(buf: []u8, src: []const u8) []const u8 {
    const copy_len = @min(buf.len, src.len);
    @memmove(buf[0..copy_len], src[0..copy_len]);
    return buf[0..copy_len];
}

pub fn setFixedBuf(dest: []u8, len_out: *usize, src: []const u8) void {
    const n = @min(src.len, dest.len);
    @memmove(dest[0..n], src[0..n]);
    len_out.* = n;
}

pub fn bytesToHex(bytes: []const u8, out: []u8) []const u8 {
    const hex_chars = "0123456789abcdef";
    const n = @min(bytes.len, out.len / 2);
    for (bytes[0..n], 0..) |b, i| {
        out[i * 2] = hex_chars[b >> 4];
        out[i * 2 + 1] = hex_chars[b & 0x0f];
    }
    return out[0 .. n * 2];
}

pub fn sha256Hex(
    data: []const u8,
    out: *[std.crypto.hash.sha2.Sha256.digest_length * 2]u8,
) []const u8 {
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &digest, .{});
    return bytesToHex(&digest, out);
}

pub fn sha384Hex(
    data: []const u8,
    out: *[std.crypto.hash.sha2.Sha384.digest_length * 2]u8,
) []const u8 {
    var digest: [std.crypto.hash.sha2.Sha384.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(data, &digest, .{});
    return bytesToHex(&digest, out);
}

/// Extracts the first balanced top-level `{ ... }` JSON object from `raw`
/// while ignoring braces inside JSON string literals.
pub fn extractJsonObject(raw: []const u8) []const u8 {
    const start = std.mem.indexOfScalar(u8, raw, '{') orelse return raw;
    var depth: usize = 0;
    var in_str = false;
    var esc = false;
    var i: usize = start;
    while (i < raw.len) : (i += 1) {
        const c = raw[i];
        if (in_str) {
            if (esc) {
                esc = false;
            } else if (c == '\\') {
                esc = true;
            } else if (c == '"') {
                in_str = false;
            }
            continue;
        }
        if (c == '"') {
            in_str = true;
        } else if (c == '{') {
            depth += 1;
        } else if (c == '}') {
            depth -= 1;
            if (depth == 0) return raw[start .. i + 1];
        }
    }
    return raw;
}

/// Replaces ANSI/C0/C1 control sequences with `?` and control whitespace
/// with `' '` before printing untrusted guest text to an operator TTY.
pub fn sanitizeForTtyAlloc(
    allocator: std.mem.Allocator,
    raw: []const u8,
) ![]u8 {
    var out = try allocator.alloc(u8, raw.len);
    var i: usize = 0;
    while (i < raw.len) : (i += 1) {
        const c = raw[i];
        if (c == '\t' or c == '\n' or c == '\r') {
            out[i] = ' ';
        } else if (c < 0x20 or c == 0x7f) {
            out[i] = '?';
        } else if (c == 0xc2 and i + 1 < raw.len and
            raw[i + 1] >= 0x80 and raw[i + 1] <= 0x9f)
        {
            out[i] = '?';
            i += 1;
            out[i] = '?';
        } else {
            out[i] = c;
        }
    }
    return out;
}

pub fn toPathZ(path: []const u8, buf: []u8) ?[:0]const u8 {
    if (path.len == 0 or path.len >= buf.len) return null;
    for (path) |c| {
        if (c < 0x20 or c == 0x7f) return null;
    }
    @memmove(buf[0..path.len], path);
    buf[path.len] = 0;
    return buf[0..path.len :0];
}

pub fn failExit() void {
    if (!@import("builtin").is_test) std.process.exit(1);
}

test "common/output: writeJsonEscaped and quote-aware TOML unquoting" {
    std.testing.refAllDecls(@This());
    const alloc = std.testing.allocator;
    const escaped = try escapeJsonAlloc(alloc, "a\"b\\c\nd\x01");
    defer alloc.free(escaped);
    try std.testing.expectEqualStrings("a\\\"b\\\\c\\nd\\u0001", escaped);
    try std.testing.expectEqualStrings(
        "https://a.example/b#frag",
        unquoteToml("  \"https://a.example/b#frag\" # inline comment "),
    );
    try std.testing.expectEqualStrings("val", unquoteToml("val # trailing"));
    try std.testing.expect(isSafeTomlBasicStr("worker-1"));
    try std.testing.expect(!isSafeTomlBasicStr("bad\"quote"));
    try std.testing.expect(!isSafeTomlBasicStr("bad\nline"));

    const s1 = try sanitizeForTtyAlloc(alloc, "ok \x1b[31mhi\x07 \xc2\x9b2J");
    defer alloc.free(s1);
    try std.testing.expectEqualStrings("ok ?[31mhi? ??2J", s1);
    const s2 = try sanitizeForTtyAlloc(alloc, "a\tb\nc © café");
    defer alloc.free(s2);
    try std.testing.expectEqualStrings("a b c © café", s2);

    var pbuf: [64]u8 = undefined;
    try std.testing.expect(toPathZ("/tmp/ok", &pbuf) != null);
    try std.testing.expect(toPathZ("/tmp/bad\x00path", &pbuf) == null);
    try std.testing.expect(toPathZ("/tmp/bad\x1fpath", &pbuf) == null);
    try std.testing.expect(toPathZ("/tmp/bad\x7fpath", &pbuf) == null);

    var sha_out: [96]u8 = undefined;
    const kat = sha384Hex("abc", &sha_out);
    try std.testing.expectEqualStrings(
        "cb00753f45a35e8bb5a03d699ac65007" ++
            "272c32ab0eded1631a8b605a43ff5bed" ++
            "8086072ba1e7cc2358baeca134c825a7",
        kat,
    );
}
