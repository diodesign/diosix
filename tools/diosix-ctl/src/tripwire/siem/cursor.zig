// SIEM Per-Sink Cursor and Webhook Secret Persistence.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");

/// Independent sequence cursors tracked per SIEM output sink.
pub const SinkCursors = struct {
    ocsf: u64 = 0,
    cef: u64 = 0,
    syslog: u64 = 0,
    webhook: u64 = 0,
};

/// Parse per-sink cursors from `path`, supporting legacy single integers.
pub fn readCursorsAtPath(path: []const u8) SinkCursors {
    var out = SinkCursors{};
    const raw = common.readBinaryFile(path, 512) catch return out;
    defer common.unmapBinaryFile(raw);
    const trimmed = common.trimWhitespace(raw);
    if (trimmed.len == 0) return out;
    if (std.fmt.parseInt(u64, trimmed, 10)) |single| {
        return .{
            .ocsf = single,
            .cef = single,
            .syslog = single,
            .webhook = single,
        };
    } else |_| {}

    const CursorKey = enum { ocsf, cef, syslog, webhook };
    var lines = std.mem.splitScalar(u8, trimmed, '\n');
    while (lines.next()) |raw_l| {
        const line = common.trimWhitespace(raw_l);
        if (line.len == 0 or line[0] == '#') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key_str = common.trimWhitespace(line[0..eq]);
        const val_str = common.trimWhitespace(line[eq + 1 ..]);
        const k = std.meta.stringToEnum(CursorKey, key_str) orelse continue;
        const v = std.fmt.parseInt(u64, val_str, 10) catch continue;
        switch (k) {
            .ocsf => out.ocsf = v,
            .cef => out.cef = v,
            .syslog => out.syslog = v,
            .webhook => out.webhook = v,
        }
    }
    return out;
}

/// Return the lowest cursor across all four sink slots.
pub fn readCursorAtPath(path: []const u8) u64 {
    const c = readCursorsAtPath(path);
    return @min(@min(c.ocsf, c.cef), @min(c.syslog, c.webhook));
}

/// Persist all four per-sink sequence cursors with private 0600 permissions.
pub fn writeCursorsAtPath(path: []const u8, cur: SinkCursors) !void {
    common.ensurePrivateParentDir(path);
    var buf: [160]u8 = undefined;
    const s = std.fmt.bufPrint(
        &buf,
        "ocsf={d}\ncef={d}\nsyslog={d}\nwebhook={d}\n",
        .{ cur.ocsf, cur.cef, cur.syslog, cur.webhook },
    ) catch return error.InvalidArg;
    try common.writePrivateFile(path, s);
}

/// Write a uniform `seq` cursor across every sink slot.
pub fn writeCursorAtPath(path: []const u8, seq: u64) !void {
    try writeCursorsAtPath(
        path,
        .{ .ocsf = seq, .cef = seq, .syslog = seq, .webhook = seq },
    );
}

/// Return minimum cursor among active sinks (`[0..3] = ocsf,cef,syslog,wh`).
pub fn minSelectedCursor(active: [4]bool, cur: SinkCursors) u64 {
    const vals = [4]u64{ cur.ocsf, cur.cef, cur.syslog, cur.webhook };
    var m: ?u64 = null;
    for (active, vals) |on, v| {
        if (!on) continue;
        m = if (m) |x| @min(x, v) else v;
    }
    return m orelse @min(
        @min(cur.ocsf, cur.cef),
        @min(cur.syslog, cur.webhook),
    );
}

/// Load `override_secret`, read `secret_path`, or generate a 256-bit key.
pub fn ensureWebhookSecretAlloc(
    allocator: std.mem.Allocator,
    override_secret: []const u8,
    secret_path: []const u8,
) ![]u8 {
    if (override_secret.len > 0) {
        return try allocator.dupe(u8, override_secret);
    }
    if (common.readBinaryFile(secret_path, 256)) |raw| {
        defer common.zeroAndUnmapBinaryFile(raw);
        const t = common.trimWhitespace(raw);
        if (t.len > 0) return try allocator.dupe(u8, t);
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }

    common.ensurePrivateParentDir(secret_path);
    var rnd: [32]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var hex = std.fmt.bytesToHex(rnd, .lower);
    std.crypto.secureZero(u8, &rnd);
    defer std.crypto.secureZero(u8, &hex);
    try common.writePrivateFile(secret_path, &hex);
    return try allocator.dupe(u8, &hex);
}

test "siem cursor comment parsing and minimum active selection" {
    const p = "/tmp/diosix-siem-cursor-unit.cursor";
    defer _ = std.os.linux.unlink(p);
    try common.writePrivateFile(
        p,
        "# cursor file\nocsf = 12\ncef=7\nsyslog=99\nwebhook=3\n",
    );
    const cur = readCursorsAtPath(p);
    try std.testing.expectEqual(@as(u64, 12), cur.ocsf);
    try std.testing.expectEqual(@as(u64, 7), cur.cef);
    try std.testing.expectEqual(@as(u64, 3), cur.webhook);
    try std.testing.expectEqual(
        @as(u64, 7),
        minSelectedCursor(.{ true, true, false, false }, cur),
    );
    std.testing.refAllDecls(@This());
}
