// Diosix Image & ISO Fail-Closed Digest Verification (`dsx image verify`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const catalog = @import("../catalog.zig");
const common = @import("../common.zig");
const fetch_mod = @import("fetch.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;
const HASH_CHUNK_BYTES: usize = 64 * 1024;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const VerifyResult = struct {
    sha256: [catalog.SHA256_HEX_LEN]u8 = @splat('0'),
    sha384: [catalog.SHA384_HEX_LEN]u8 = @splat('0'),
    verified: bool = false,
};

/// Computes both SHA-256 and SHA-384 hex digests of an already-open regular
/// file descriptor in a single bounded streaming pass (up to `max_size`).
pub fn hashFdDualHex(
    fd: i32,
    max_size: usize,
    out_sha256: *[catalog.SHA256_HEX_LEN]u8,
    out_sha384: *[catalog.SHA384_HEX_LEN]u8,
) !void {
    var h256 = Sha256.init(.{});
    var h384 = Sha384.init(.{});
    var buf: [HASH_CHUNK_BYTES]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const rr: isize = @bitCast(linux.read(fd, &buf, buf.len));
        if (rr == E_INTR) continue;
        if (rr < 0) return error.ReadFailed;
        if (rr == 0) break;
        const n: usize = @intCast(rr);
        if (n > max_size -| total) return error.FileTooLarge;
        h256.update(buf[0..n]);
        h384.update(buf[0..n]);
        total += n;
    }
    var d256: [Sha256.digest_length]u8 = undefined;
    var d384: [Sha384.digest_length]u8 = undefined;
    h256.final(&d256);
    h384.final(&d384);
    _ = common.bytesToHex(&d256, out_sha256);
    _ = common.bytesToHex(&d384, out_sha384);
}

fn timingSafeHexMatch(
    comptime N: usize,
    computed: [N]u8,
    expected: []const u8,
) bool {
    if (expected.len != N) return false;
    var exp_low: [N]u8 = undefined;
    for (expected, 0..) |c, i| exp_low[i] = std.ascii.toLower(c);
    return std.crypto.timing_safe.eql([N]u8, computed, exp_low);
}

/// Checks an already-computed `(sha256, sha384)` pair against a hex digest.
pub fn checkComputedDigest(
    sha256: [catalog.SHA256_HEX_LEN]u8,
    sha384: [catalog.SHA384_HEX_LEN]u8,
    expected_digest: []const u8,
) !void {
    if (!catalog.isValidDigestHex(expected_digest)) {
        return error.InvalidChecksum;
    }
    const ok = if (expected_digest.len == catalog.SHA384_HEX_LEN)
        timingSafeHexMatch(catalog.SHA384_HEX_LEN, sha384, expected_digest)
    else
        timingSafeHexMatch(catalog.SHA256_HEX_LEN, sha256, expected_digest);
    if (!ok) return error.ChecksumMismatch;
}

/// Verifies an image on disk via `O_NOFOLLOW` + `S_ISREG` (up to
/// `MAX_MEDIA_FILE_SIZE`), populating `out_res` digests on a single read.
pub fn verifyImageFileInto(
    path: []const u8,
    expected_digest: ?[]const u8,
    out_res: *VerifyResult,
) !void {
    out_res.* = .{};
    const fd = try fetch_mod.openRegularFileNoFollowStrict(
        path,
        common.MAX_MEDIA_FILE_SIZE,
    );
    defer _ = linux.close(fd);

    try hashFdDualHex(
        fd,
        common.MAX_MEDIA_FILE_SIZE,
        &out_res.sha256,
        &out_res.sha384,
    );
    const dig = expected_digest orelse return error.MissingExpectedChecksum;
    try checkComputedDigest(out_res.sha256, out_res.sha384, dig);
    out_res.verified = true;
}

/// Verifies an image on disk against a required SHA-256 or SHA-384 digest,
/// failing closed if no pinned digest exists or on mismatch (DSX-018).
pub fn verifyImageFile(
    path: []const u8,
    expected_digest: ?[]const u8,
) !VerifyResult {
    var res = VerifyResult{};
    try verifyImageFileInto(path, expected_digest, &res);
    return res;
}

pub const VerifyTarget = struct {
    filename: []const u8,
    base_dir: []const u8,
    pinned_digest: ?[]const u8,
};

/// Resolves `<catalog-id|alias|filename>` to its on-disk filename, directory,
/// and catalog pinned digest (honoring `entry.filename` and `entry.format`).
pub fn resolveVerifyTarget(
    query: []const u8,
    images_dir: []const u8,
    iso_dir: []const u8,
    active_catalog: []const catalog.CatalogEntry,
) VerifyTarget {
    if (catalog.findEntryInSlice(active_catalog, query)) |entry| {
        const is_media = catalog.isInstallerMediaFormat(
            entry.format,
            entry.filename,
        );
        return .{
            .filename = entry.filename,
            .base_dir = if (is_media) iso_dir else images_dir,
            .pinned_digest = catalog.pinnedDigest(entry),
        };
    }
    const is_media = catalog.isInstallerMediaFormat("", query);
    return .{
        .filename = query,
        .base_dir = if (is_media) iso_dir else images_dir,
        .pinned_digest = null,
    };
}

pub fn cmdImageVerify(
    images_dir: []const u8,
    iso_dir: []const u8,
    args: []const [*:0]const u8,
    active_catalog: []const catalog.CatalogEntry,
    initial_json: bool,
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
    const VerifyFlag = enum { @"--sha256", @"--sha384", @"--json", @"-j" };
    var expected_dig: ?[]const u8 = null;
    var json_flag = initial_json;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.meta.stringToEnum(VerifyFlag, span)) |vf| {
            switch (vf) {
                .@"--json", .@"-j" => json_flag = true,
                .@"--sha256", .@"--sha384" => {
                    if (i + 1 >= args.len) {
                        common.printFmt(
                            "Error: '{s}' requires a hex digest.\n",
                            .{span},
                        );
                        return common.failExit();
                    }
                    i += 1;
                    const d = std.mem.span(args[i]);
                    const ok = if (vf == .@"--sha384")
                        catalog.isValidSha384Hex(d)
                    else
                        catalog.isValidSha256Hex(d);
                    if (!ok) {
                        common.printFmt(
                            "Error: Invalid digest for '{s}'.\n",
                            .{span},
                        );
                        return common.failExit();
                    }
                    expected_dig = d;
                },
            }
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            return common.failExit();
        } else {
            common.printFmt("Error: Unexpected argument '{s}'.\n", .{span});
            return common.failExit();
        }
    }

    const target = resolveVerifyTarget(
        img_name,
        images_dir,
        iso_dir,
        active_catalog,
    );
    if (expected_dig == null) expected_dig = target.pinned_digest;

    const allocator = std.heap.page_allocator;
    const path = try allocator.print(
        "{s}/{s}",
        .{ target.base_dir, target.filename },
    );
    defer allocator.free(path);

    var vr = VerifyResult{};
    verifyImageFileInto(path, expected_dig, &vr) catch |err| {
        switch (err) {
            error.FileNotFound => {
                common.printFmt(
                    "Error: Image '{s}' not found.\n",
                    .{target.filename},
                );
                return common.failExit();
            },
            error.FileTooLarge => {
                common.printFmt(
                    "Error: Image '{s}' exceeds maximum media size limit.\n",
                    .{target.filename},
                );
                return common.failExit();
            },
            error.SymlinkNotAllowed, error.NotRegularFile => {
                common.printFmt(
                    "Error: Image '{s}' rejected (must be regular file).\n",
                    .{target.filename},
                );
                return common.failExit();
            },
            error.MissingExpectedChecksum,
            error.InvalidChecksum,
            error.ChecksumMismatch,
            => {
                if (json_flag) {
                    const sn = try common.escapeJsonAlloc(
                        allocator,
                        target.filename,
                    );
                    defer allocator.free(sn);
                    common.printFmt(
                        "{{\"image\":\"{s}\",\"sha256\":\"{s}\"," ++
                            "\"sha384\":\"{s}\",\"verified\":false}}\n",
                        .{ sn, &vr.sha256, &vr.sha384 },
                    );
                } else if (err == error.MissingExpectedChecksum) {
                    common.printFmt(
                        "Error: No pinned checksum for '{s}' " ++
                            "(pass --sha384).\n",
                        .{target.filename},
                    );
                } else {
                    common.printFmt(
                        "Error: Image '{s}' digest mismatch ({s}).\n",
                        .{ target.filename, &vr.sha384 },
                    );
                }
                return common.failExit();
            },
            else => {
                common.printFmt(
                    "Error: Failed to verify image '{s}'.\n",
                    .{target.filename},
                );
                return common.failExit();
            },
        }
    };

    if (json_flag) {
        const safe_name = try common.escapeJsonAlloc(
            allocator,
            target.filename,
        );
        defer allocator.free(safe_name);
        common.printFmt(
            "{{\"image\":\"{s}\",\"sha256\":\"{s}\"," ++
                "\"sha384\":\"{s}\",\"verified\":true}}\n",
            .{ safe_name, &vr.sha256, &vr.sha384 },
        );
    } else {
        common.printFmt(
            "✓ Image '{s}' verified (SHA-384: {s})\n",
            .{ target.filename, &vr.sha384 },
        );
    }
}

test "image/verify: DSX-018 fail-closed, O_NOFOLLOW & catalog resolution" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const td = ".zig-cache/test-dsx018-verify";
    common.ensureDirRecursive(td);
    defer @import("../charter/bundle/reader.zig").unlinkTree(td);

    const elf = "\x7fELF-diosix-verify-test";
    const path = td ++ "/node.elf";
    try common.writeFile(path, elf);

    const sym = td ++ "/sym.elf";
    _ = linux.unlink(sym);
    _ = linux.symlink(path, sym);
    try t.expectError(error.SymlinkNotAllowed, verifyImageFile(sym, null));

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
    try t.expectError(error.ChecksumMismatch, verifyImageFile(path, &bad256));
    try t.expectError(error.ChecksumMismatch, verifyImageFile(path, &bad384));

    var exp256: [catalog.SHA256_HEX_LEN]u8 = undefined;
    _ = catalog.computeSha256Hex(elf, &exp256);
    const vr256 = try verifyImageFile(path, &exp256);
    try t.expect(vr256.verified);

    var exp384: [catalog.SHA384_HEX_LEN]u8 = undefined;
    _ = catalog.computeSha384Hex(elf, &exp384);
    const vr384 = try verifyImageFile(path, &exp384);
    try t.expect(vr384.verified);

    const resolved = resolveVerifyTarget(
        "alpine",
        "/var/lib/diosix/images",
        "/var/lib/diosix/iso",
        &catalog.OFFICIAL_CATALOG,
    );
    try t.expectEqualStrings(
        "alpine-standard-3.24.3-riscv64.iso",
        resolved.filename,
    );
    try t.expectEqualStrings("/var/lib/diosix/iso", resolved.base_dir);
    try t.expect(resolved.pinned_digest != null);

    const obsd = resolveVerifyTarget(
        "openbsd",
        "/var/lib/diosix/images",
        "/var/lib/diosix/iso",
        &catalog.OFFICIAL_CATALOG,
    );
    try t.expectEqualStrings("install79-riscv64.img", obsd.filename);
    try t.expectEqualStrings("/var/lib/diosix/iso", obsd.base_dir);
    try t.expect(obsd.pinned_digest != null);
}
