// Diosix Image & ISO Fail-Closed Digest Verification (`dsx image verify`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const catalog = @import("../catalog.zig");
const common = @import("../common.zig");

pub const VerifyResult = struct {
    sha256: [catalog.SHA256_HEX_LEN]u8 = @splat('0'),
    sha384: [catalog.SHA384_HEX_LEN]u8 = @splat('0'),
    verified: bool = false,
};

/// Verifies an image on disk against a required SHA-256 or SHA-384 digest,
/// failing closed if no pinned digest exists or on mismatch (DSX-018).
pub fn verifyImageFile(
    path: []const u8,
    expected_digest: ?[]const u8,
) !VerifyResult {
    const content = common.readBinaryFile(
        path,
        common.MAX_ELF_FILE_SIZE * 4,
    ) catch return error.FileNotFound;
    defer common.unmapBinaryFile(content);

    var res = VerifyResult{};
    _ = catalog.computeSha256Hex(content, &res.sha256);
    _ = catalog.computeSha384Hex(content, &res.sha384);
    const dig = expected_digest orelse return error.MissingExpectedChecksum;
    if (!catalog.isValidDigestHex(dig)) return error.InvalidChecksum;
    if (!catalog.verifyDigestHex(content, dig)) return error.ChecksumMismatch;
    res.verified = true;
    return res;
}

pub fn cmdImageVerify(
    images_dir: []const u8,
    iso_dir: []const u8,
    args: []const [*:0]const u8,
    active_catalog: []const catalog.CatalogEntry,
    json_flag: bool,
) !void {
    if (args.len < 2) {
        common.printStr(
            "Usage: dsx image verify <name> [--sha256|--sha384 <hex>] " ++
                "[--json]\n",
        );
        return common.failExit();
    }
    const img_name = std.mem.span(args[1]);
    if (!common.isSafeIdentifier(img_name) or
        !catalog.isValidImageName(img_name))
    {
        common.printStr("Error: Invalid image name.\n");
        return common.failExit();
    }
    const VerifyFlag = enum { @"--sha256", @"--sha384" };
    var expected_dig: ?[]const u8 = null;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.meta.stringToEnum(VerifyFlag, span)) |vf| {
            if (i + 1 >= args.len) {
                common.printFmt("Error: '{s}' requires a hex digest.\n", .{
                    span,
                });
                return common.failExit();
            }
            i += 1;
            const d = std.mem.span(args[i]);
            const ok = if (vf == .@"--sha384")
                catalog.isValidSha384Hex(d)
            else
                catalog.isValidSha256Hex(d);
            if (!ok) {
                common.printFmt("Error: Invalid digest for '{s}'.\n", .{span});
                return common.failExit();
            }
            expected_dig = d;
        }
    }
    if (expected_dig == null) {
        if (catalog.findEntryInSlice(active_catalog, img_name)) |entry| {
            expected_dig = catalog.pinnedDigest(entry);
        }
    }

    const allocator = std.heap.page_allocator;
    const is_iso = std.mem.endsWith(u8, img_name, ".iso");
    const base_dir = if (is_iso) iso_dir else images_dir;
    const path = try allocator.print("{s}/{s}", .{ base_dir, img_name });
    defer allocator.free(path);

    const vr = verifyImageFile(path, expected_dig) catch |err| {
        if (err == error.FileNotFound) {
            common.printFmt("Error: Image '{s}' not found.\n", .{img_name});
            return common.failExit();
        }
        var sha_hex: [catalog.SHA256_HEX_LEN]u8 = @splat('0');
        var sha384_hex: [catalog.SHA384_HEX_LEN]u8 = @splat('0');
        if (common.readBinaryFile(path, common.MAX_ELF_FILE_SIZE * 4)) |c| {
            defer common.unmapBinaryFile(c);
            _ = catalog.computeSha256Hex(c, &sha_hex);
            _ = catalog.computeSha384Hex(c, &sha384_hex);
        } else |_| {}
        if (json_flag) {
            const sn = try common.escapeJsonAlloc(allocator, img_name);
            defer allocator.free(sn);
            common.printFmt(
                "{{\"image\":\"{s}\",\"sha256\":\"{s}\"," ++
                    "\"sha384\":\"{s}\",\"verified\":false}}\n",
                .{ sn, &sha_hex, &sha384_hex },
            );
        } else if (err == error.MissingExpectedChecksum) {
            common.printFmt(
                "Error: No pinned checksum for '{s}' (pass --sha384).\n",
                .{img_name},
            );
        } else {
            common.printFmt(
                "Error: Image '{s}' digest mismatch ({s}).\n",
                .{ img_name, &sha384_hex },
            );
        }
        return common.failExit();
    };

    if (json_flag) {
        const safe_name = try common.escapeJsonAlloc(allocator, img_name);
        defer allocator.free(safe_name);
        common.printFmt(
            "{{\"image\":\"{s}\",\"sha256\":\"{s}\"," ++
                "\"sha384\":\"{s}\",\"verified\":true}}\n",
            .{ safe_name, &vr.sha256, &vr.sha384 },
        );
    } else {
        common.printFmt(
            "✓ Image '{s}' verified (SHA-384: {s})\n",
            .{ img_name, &vr.sha384 },
        );
    }
}

test "image/verify: DSX-018 fail-closed on missing or mismatched digest" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const td = ".zig-cache/test-dsx018-verify";
    common.ensureDirRecursive(td);
    defer @import("../charter/bundle/reader.zig").unlinkTree(td);

    const elf = "\x7fELF-diosix-verify-test";
    const path = td ++ "/node.elf";
    try common.writeFile(path, elf);

    try t.expectError(
        error.MissingExpectedChecksum,
        verifyImageFile(path, null),
    );
    try t.expectError(
        error.InvalidChecksum,
        verifyImageFile(path, "not-a-digest"),
    );
    const bad256: [catalog.SHA256_HEX_LEN]u8 = @splat('a');
    const bad384: [catalog.SHA384_HEX_LEN]u8 = @splat('b');
    try t.expectError(
        error.ChecksumMismatch,
        verifyImageFile(path, &bad256),
    );
    try t.expectError(
        error.ChecksumMismatch,
        verifyImageFile(path, &bad384),
    );

    var exp256: [catalog.SHA256_HEX_LEN]u8 = undefined;
    _ = catalog.computeSha256Hex(elf, &exp256);
    const vr256 = try verifyImageFile(path, &exp256);
    try t.expect(vr256.verified);

    var exp384: [catalog.SHA384_HEX_LEN]u8 = undefined;
    _ = catalog.computeSha384Hex(elf, &exp384);
    const vr384 = try verifyImageFile(path, &exp384);
    try t.expect(vr384.verified);
}
