// Diosix Catalog Table/JSON Formatting & SHA-256 Digest Helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const catalog = @import("../catalog.zig");
const common = @import("../common.zig");
const CatalogEntry = catalog.CatalogEntry;

const HASH_CHUNK_BYTES: usize = 64 * 1024;

/// Longest decimal rendering of a usize (2^64 - 1 has 20 digits).
const MAX_USIZE_DIGITS: usize = 20;

/// Room for the "<vcpus>c/<ram>M/<disk>G" spec: three numbers of at most
/// `MAX_USIZE_DIGITS` digits plus the "c/", "M/" and "G" separators.
pub const SPEC_BYTES: usize = 3 * MAX_USIZE_DIGITS + 5;

const TABLE_HEADER =
    "Catalog ID         Tier      OS family  Format   " ++
    "Default spec        Description\n" ++
    "---------------------------------------------------" ++
    "-----------------------------------------------------------\n";

/// Computes the lowercase 64-character SHA-256 hex digest of `data`.
pub fn computeSha256Hex(
    data: []const u8,
    out_hex: *[catalog.SHA256_HEX_LEN]u8,
) []const u8 {
    return common.sha256Hex(data, out_hex);
}

/// Computes the lowercase 96-character SHA-384 hex digest of `data`.
pub fn computeSha384Hex(
    data: []const u8,
    out_hex: *[catalog.SHA384_HEX_LEN]u8,
) []const u8 {
    return common.sha384Hex(data, out_hex);
}

fn isHexOfLen(hex: []const u8, want_len: usize) bool {
    if (hex.len != want_len) return false;
    for (hex) |ch| {
        if (!std.ascii.isHex(ch)) return false;
    }
    return true;
}

pub fn isValidSha256Hex(hex: []const u8) bool {
    return isHexOfLen(hex, catalog.SHA256_HEX_LEN);
}

pub fn isValidSha384Hex(hex: []const u8) bool {
    return isHexOfLen(hex, catalog.SHA384_HEX_LEN);
}

pub fn isValidDigestHex(hex: []const u8) bool {
    return isValidSha256Hex(hex) or isValidSha384Hex(hex);
}

fn isNonZeroHex(hex: []const u8) bool {
    for (hex) |ch| {
        if (ch != '0') return true;
    }
    return false;
}

pub fn hasNonZeroSha256(hex: []const u8) bool {
    return isValidSha256Hex(hex) and isNonZeroHex(hex);
}

pub fn hasNonZeroSha384(hex: []const u8) bool {
    return isValidSha384Hex(hex) and isNonZeroHex(hex);
}

/// Constant-time verification of `data` against a 64-hex SHA-256 digest.
pub fn verifySha256Hex(data: []const u8, expected_hex: []const u8) bool {
    if (!isValidSha256Hex(expected_hex)) return false;
    var computed: [catalog.SHA256_HEX_LEN]u8 = undefined;
    _ = computeSha256Hex(data, &computed);
    var exp_low: [catalog.SHA256_HEX_LEN]u8 = undefined;
    for (expected_hex, 0..) |c, i| exp_low[i] = std.ascii.toLower(c);
    return std.crypto.timing_safe.eql(
        [catalog.SHA256_HEX_LEN]u8,
        computed,
        exp_low,
    );
}

/// Constant-time verification of `data` against a 96-hex SHA-384 digest.
pub fn verifySha384Hex(data: []const u8, expected_hex: []const u8) bool {
    if (!isValidSha384Hex(expected_hex)) return false;
    var computed: [catalog.SHA384_HEX_LEN]u8 = undefined;
    _ = computeSha384Hex(data, &computed);
    var exp_low: [catalog.SHA384_HEX_LEN]u8 = undefined;
    for (expected_hex, 0..) |c, i| exp_low[i] = std.ascii.toLower(c);
    return std.crypto.timing_safe.eql(
        [catalog.SHA384_HEX_LEN]u8,
        computed,
        exp_low,
    );
}

/// Constant-time verification supporting SHA-256 (64-hex) and SHA-384 (96-hex).
pub fn verifyDigestHex(data: []const u8, expected_hex: []const u8) bool {
    if (expected_hex.len == catalog.SHA384_HEX_LEN) {
        return verifySha384Hex(data, expected_hex);
    }
    if (expected_hex.len == catalog.SHA256_HEX_LEN) {
        return verifySha256Hex(data, expected_hex);
    }
    return false;
}

/// Opens a local file with `O_NOFOLLOW` and requires a regular file (`S_ISREG`)
/// within `max_size` bytes so cached ISOs/images never follow symlinks.
pub fn openRegularFileNoFollow(path: []const u8, max_size: usize) !i32 {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &pbuf) orelse return error.PathTooLong;
    const fl: linux.O = .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const rc = linux.open(pz.ptr, fl, 0);
    const fd_s: isize = @bitCast(rc);
    if (fd_s < 0) {
        return switch (linux.errno(rc)) {
            .LOOP => error.SymlinkNotAllowed,
            .NOENT => error.FileNotFound,
            else => error.OpenFailed,
        };
    }
    const fd: i32 = @intCast(fd_s);
    errdefer _ = linux.close(fd);
    var st: linux.Statx = undefined;
    const mask: linux.STATX = .{ .TYPE = true, .SIZE = true };
    const sx: isize = @bitCast(
        linux.statx(fd, "", linux.AT.EMPTY_PATH, mask, &st),
    );
    if (sx < 0 or !st.mask.TYPE or !st.mask.SIZE) return error.StatFailed;
    if (!linux.S.ISREG(@as(linux.mode_t, st.mode))) return error.NotRegularFile;
    if (st.size > max_size) return error.FileTooLarge;
    return fd;
}

fn streamVerifyFdHash(
    comptime Hash: type,
    fd: i32,
    expected_hex: []const u8,
) !void {
    const H = Hash.digest_length * 2;
    var hasher = Hash.init(.{});
    var buf: [HASH_CHUNK_BYTES]u8 = undefined;
    const e_intr: isize = -@as(isize, @backingInt(linux.E.INTR));
    while (true) {
        const rr: isize = @bitCast(linux.read(fd, &buf, buf.len));
        if (rr == e_intr) continue;
        if (rr < 0) return error.ReadFailed;
        if (rr == 0) break;
        hasher.update(buf[0..@intCast(rr)]);
    }
    var dig: [Hash.digest_length]u8 = undefined;
    hasher.final(&dig);
    var got: [H]u8 = undefined;
    _ = common.bytesToHex(&dig, &got);
    var exp: [H]u8 = undefined;
    for (expected_hex, 0..) |c, i| exp[i] = std.ascii.toLower(c);
    if (!std.crypto.timing_safe.eql([H]u8, got, exp)) {
        return error.ChecksumMismatch;
    }
}

/// Streams an already-open regular file descriptor and verifies its SHA-256 or
/// SHA-384 hex digest in constant time (DSX-106).
pub fn verifyFdDigestHex(fd: i32, expected_hex: []const u8) !void {
    if (!isValidDigestHex(expected_hex)) return error.InvalidChecksum;
    if (expected_hex.len == catalog.SHA384_HEX_LEN) {
        return streamVerifyFdHash(
            std.crypto.hash.sha2.Sha384,
            fd,
            expected_hex,
        );
    }
    return streamVerifyFdHash(std.crypto.hash.sha2.Sha256, fd, expected_hex);
}

/// Renders the default "<vcpus>c/<ram>M/<disk>G" spec column for `e`.
pub fn formatSpec(buf: *[SPEC_BYTES]u8, e: CatalogEntry) []const u8 {
    // SPEC_BYTES covers three maximal usize values, so this cannot fail.
    return std.fmt.bufPrint(buf, "{d}c/{d}M/{d}G", .{
        e.default_vcpus,
        e.default_ram_mb,
        e.default_disk_mb / 1024,
    }) catch unreachable;
}

/// Writes `entries` as a human-readable table following the Diosix
/// sentence-case style guide. Nothing is truncated: a failure comes only from
/// the writer itself.
pub fn writeCatalogTable(
    w: *std.Io.Writer,
    entries: []const CatalogEntry,
) std.Io.Writer.Error!void {
    try w.writeAll(TABLE_HEADER);
    for (entries) |e| {
        var spec_buf: [SPEC_BYTES]u8 = undefined;
        const spec = formatSpec(&spec_buf, e);
        try w.print(
            "{s:<18} {s:<9} {s:<10} {s:<8} {s:<19} {s}\n",
            .{ e.id, e.tier, e.os_family, e.format, spec, e.title },
        );
    }
}

/// Writes `raw` with full RFC 8259 JSON string escaping (without quotes).
fn writeJsonEscapedStr(
    w: *std.Io.Writer,
    raw: []const u8,
) std.Io.Writer.Error!void {
    const hex_chars = "0123456789abcdef";
    for (raw) |ch| {
        switch (ch) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            0x08 => try w.writeAll("\\b"),
            0x0c => try w.writeAll("\\f"),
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
                    try w.writeAll(&seq);
                } else {
                    try w.writeByte(ch);
                }
            },
        }
    }
}

fn writeJsonFieldStr(
    w: *std.Io.Writer,
    prefix: []const u8,
    val: []const u8,
) std.Io.Writer.Error!void {
    try w.writeAll(prefix);
    try writeJsonEscapedStr(w, val);
    try w.writeByte('"');
}

/// Writes `entries` as deterministic JSON for Operator Agents. Nothing is
/// truncated: a failure comes only from the writer itself.
pub fn writeCatalogJson(
    w: *std.Io.Writer,
    entries: []const CatalogEntry,
) std.Io.Writer.Error!void {
    try w.writeAll("{\"catalog\":[");
    for (entries, 0..) |e, idx| {
        if (idx > 0) try w.writeByte(',');
        try writeJsonFieldStr(w, "{\"id\":\"", e.id);
        try writeJsonFieldStr(w, ",\"alias\":\"", e.alias);
        try writeJsonFieldStr(w, ",\"tier\":\"", e.tier);
        try writeJsonFieldStr(w, ",\"os_family\":\"", e.os_family);
        try writeJsonFieldStr(w, ",\"format\":\"", e.format);
        try writeJsonFieldStr(w, ",\"arch\":\"", e.arch);
        try w.print(",\"vcpus\":{d},\"ram_mb\":{d},\"disk_mb\":{d}", .{
            e.default_vcpus,
            e.default_ram_mb,
            e.default_disk_mb,
        });
        try writeJsonFieldStr(w, ",\"filename\":\"", e.filename);
        try writeJsonFieldStr(w, ",\"url\":\"", e.url);
        try writeJsonFieldStr(w, ",\"sha256\":\"", e.sha256);
        if (e.sha384.len > 0) {
            try writeJsonFieldStr(w, ",\"sha384\":\"", e.sha384);
        }
        try w.writeByte('}');
    }
    try w.writeAll("]}\n");
}

test "catalog/format: formats catalog table and JSON" {
    std.testing.refAllDecls(@This());
    const allocator = std.testing.allocator;

    var table_aw: std.Io.Writer.Allocating = .init(allocator);
    defer table_aw.deinit();
    try writeCatalogTable(&table_aw.writer, &catalog.OFFICIAL_CATALOG);
    const table = table_aw.written();
    try std.testing.expect(std.mem.startsWith(u8, table, "Catalog ID"));
    for (catalog.OFFICIAL_CATALOG) |e| {
        try std.testing.expect(std.mem.indexOf(u8, table, e.id) != null);
    }

    var json_aw: std.Io.Writer.Allocating = .init(allocator);
    defer json_aw.deinit();
    try writeCatalogJson(&json_aw.writer, &catalog.OFFICIAL_CATALOG);
    const json = json_aw.written();
    try std.testing.expect(std.mem.startsWith(u8, json, "{\"catalog\":["));
    try std.testing.expect(std.mem.endsWith(u8, json, "]}\n"));
    for (catalog.OFFICIAL_CATALOG) |e| {
        try std.testing.expect(std.mem.indexOf(u8, json, e.sha256) != null);
    }
}

test "catalog/format: formatSpec fits maximal values" {
    var buf: [SPEC_BYTES]u8 = undefined;
    var e = catalog.OFFICIAL_CATALOG[0];
    try std.testing.expectEqualStrings("2c/512M/1G", formatSpec(&buf, e));
    e.default_vcpus = std.math.maxInt(usize);
    e.default_ram_mb = std.math.maxInt(usize);
    e.default_disk_mb = std.math.maxInt(usize);
    try std.testing.expect(formatSpec(&buf, e).len <= SPEC_BYTES);
}

test "catalog/format: writeCatalogJson escapes quotes, backslashes & ctrl" {
    const alloc = std.testing.allocator;
    var bad = catalog.OFFICIAL_CATALOG[0];
    bad.id = "img\"evil\\n\n\x01";
    bad.url = "https://example.org/a\"b\\c\r\n";
    bad.filename = "x\t\"y.iso";

    var aw: std.Io.Writer.Allocating = .init(alloc);
    defer aw.deinit();
    try writeCatalogJson(&aw.writer, &.{bad});

    const parsed = try std.json.parseFromSlice(
        std.json.Value,
        alloc,
        aw.written(),
        .{},
    );
    defer parsed.deinit();
    const arr = parsed.value.object.get("catalog").?.array.items;
    try std.testing.expectEqual(@as(usize, 1), arr.len);
    const obj = arr[0].object;
    try std.testing.expectEqualStrings(bad.id, obj.get("id").?.string);
    try std.testing.expectEqualStrings(bad.url, obj.get("url").?.string);
    try std.testing.expectEqualStrings(
        bad.filename,
        obj.get("filename").?.string,
    );
}
