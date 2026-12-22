// Child Guest Manifest Header Insertion, Replacement & Pruning.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");

pub const HeaderUpdate = struct {
    prefix: []const u8,
    value: ?[]const u8,
};

pub fn isValidHeaderValue(val: []const u8) bool {
    for (val) |ch| {
        if (ch < 0x20 or ch == 0x7f) return false;
    }
    return true;
}

/// Inserts, replaces, or removes `# <key>:` header lines in `existing`.
pub fn formatManifestWithHeaders(
    allocator: std.mem.Allocator,
    existing: []const u8,
    updates: []const HeaderUpdate,
) ![]u8 {
    for (updates) |u| {
        if (u.prefix.len == 0) return error.InvalidManifestHeader;
        if (u.value) |v| {
            if (!isValidHeaderValue(v)) return error.InvalidManifestHeader;
        }
    }

    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    for (updates) |u| {
        if (u.value) |v| {
            const line = try allocator.print("{s} {s}\n", .{ u.prefix, v });
            defer allocator.free(line);
            try out.appendSlice(allocator, line);
        }
    }
    const hdr_len = out.items.len;
    const trimmed_end = std.mem.trimEnd(u8, existing, "\n");
    if (trimmed_end.len > 0) {
        var lines = std.mem.splitScalar(u8, trimmed_end, '\n');
        while (lines.next()) |line| {
            const trimmed = common.trimWhitespace(line);
            var matched = false;
            for (updates) |u| {
                if (std.mem.startsWith(u8, trimmed, u.prefix)) {
                    matched = true;
                    break;
                }
            }
            if (matched) continue;
            if (line.len == 0 and out.items.len == hdr_len) continue;
            try out.appendSlice(allocator, line);
            try out.append(allocator, '\n');
        }
    }

    if (out.items.len > common.MAX_MANIFEST_SIZE) {
        return error.ManifestTooLarge;
    }
    return out.toOwnedSlice(allocator);
}

/// Reads the manifest for `cid`, applies `updates` to `# diosix-*` headers,
/// and writes the updated manifest back to the hypervisor.
pub fn upsertManifestHeaders(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cid: usize,
    updates: []const HeaderUpdate,
) !void {
    const raw_buf = try allocator.alloc(u8, common.MAX_MANIFEST_SIZE);
    defer allocator.free(raw_buf);
    const existing_len = try client.getManifest(cid, raw_buf);
    const updated = try formatManifestWithHeaders(
        allocator,
        raw_buf[0..existing_len],
        updates,
    );
    defer allocator.free(updated);
    try client.setManifest(cid, updated);
}

test "manifest/headers: inserts, replaces, removes & rejects CR/LF" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    const base =
        \\# diosix-net-mode: local
        \\# diosix-net-ip: 10.0.3.2
        \\[vm]
        \\name = "worker"
    ;
    const next = try formatManifestWithHeaders(alloc, base, &.{
        .{ .prefix = "# diosix-net-mode:", .value = "wan" },
        .{ .prefix = "# diosix-net-ip:", .value = null },
        .{ .prefix = "# diosix-leaf:", .value = "true" },
    });
    defer alloc.free(next);
    try t.expect(std.mem.indexOf(u8, next, "# diosix-net-mode: wan\n") != null);
    try t.expect(std.mem.indexOf(u8, next, "# diosix-net-ip:") == null);
    try t.expect(std.mem.indexOf(u8, next, "# diosix-leaf: true\n") != null);
    try t.expect(std.mem.indexOf(u8, next, "name = \"worker\"") != null);

    // GAP-086: repeated header updates must not grow trailing newlines.
    const next2 = try formatManifestWithHeaders(alloc, next, &.{
        .{ .prefix = "# diosix-net-mode:", .value = "wan" },
    });
    defer alloc.free(next2);
    try t.expectEqualStrings(next, next2);

    try t.expectError(
        error.InvalidManifestHeader,
        formatManifestWithHeaders(alloc, base, &.{
            .{ .prefix = "# diosix-net-ip:", .value = "10.0.3.2\n# evil: 1" },
        }),
    );
}
