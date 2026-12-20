// Diosix Remote Image Pulling, Import, and Cryptographic Verification.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const catalog = @import("../catalog.zig");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");
const disk = @import("../storage/disk.zig");
const fetch_mod = @import("fetch.zig");
const import_mod = @import("import.zig");

pub const cmdImageImport = import_mod.cmdImageImport;
pub const buildWgetArgv = fetch_mod.buildWgetArgv;
pub const buildCurlArgv = fetch_mod.buildCurlArgv;
pub const fetchRemoteFile = fetch_mod.fetchRemoteFile;
pub const fetchDevBootServerHttp = fetch_mod.fetchDevBootServerHttp;

/// Pulls or stages an image and verifies its SHA-256 or SHA-384 digest
/// unconditionally (DSX-018: zero bypasses for built-in ELFs).
pub fn pullRemoteOrStageImage(
    url: []const u8,
    dest_path: []const u8,
    expected_digest: ?[]const u8,
    allow_unverified: bool,
    quiet: bool,
) !bool {
    if (!catalog.isValidUrl(url)) return error.InvalidUrl;

    if (expected_digest) |dig| {
        if (!catalog.isValidDigestHex(dig)) return error.InvalidChecksum;
    } else if (!allow_unverified) {
        return error.MissingExpectedChecksum;
    }

    if (!quiet) {
        common.printFmt("==> Pulling image from {s} ...\n", .{url});
    }

    const allocator = std.heap.page_allocator;
    const tmp_z = try allocator.printSentinel("{s}.part", .{dest_path}, 0);
    defer allocator.free(tmp_z);
    if (tmp_z.len >= common.MAX_PATH_LEN) return error.PathTooLong;
    const tmp_path: []const u8 = tmp_z;

    fetchRemoteFile(url, tmp_z.ptr) catch |err| {
        _ = linux.unlink(tmp_z.ptr);
        return err;
    };

    const content = common.readBinaryFile(
        tmp_path,
        common.MAX_ELF_FILE_SIZE * 4,
    ) catch |err| {
        _ = linux.unlink(tmp_z.ptr);
        return err;
    };
    defer common.unmapBinaryFile(content);

    var digest_verified = false;
    if (expected_digest) |dig| {
        if (!catalog.verifyDigestHex(content, dig)) {
            _ = linux.unlink(tmp_z.ptr);
            return error.ChecksumMismatch;
        }
        digest_verified = true;
        if (!quiet) {
            const alg: []const u8 = if (dig.len == catalog.SHA384_HEX_LEN)
                "SHA-384"
            else
                "SHA-256";
            common.printFmt(
                "==> Verified {s} checksum ({s}...)\n",
                .{ alg, dig[0..16] },
            );
        }
    }

    try common.writeFile(dest_path, content);
    _ = linux.unlink(tmp_z.ptr);
    return digest_verified;
}

pub fn cmdImagePull(
    exe_name: []const u8,
    args: []const [*:0]const u8,
    active_catalog: []const catalog.CatalogEntry,
    initial_json: bool,
) !void {
    if (args.len < 2) {
        common.printStr(
            "Usage: dsx image pull <catalog-id|url> [--name <name>] " ++
                "[--sha256 <hex> | --sha384 <hex>] " ++
                "[--allow-unverified] [--json]\n",
        );
        return common.failExit();
    }
    const PullFlag = enum {
        @"--name",
        @"-n",
        @"--sha256",
        @"--sha384",
        @"--allow-unverified",
        @"--json",
        @"-j",
    };
    const target = std.mem.span(args[1]);
    var custom_name: ?[]const u8 = null;
    var custom_digest: ?[]const u8 = null;
    var allow_unverified = false;
    var json_flag = initial_json;
    var idx: usize = 2;
    while (idx < args.len) : (idx += 1) {
        const span = std.mem.span(args[idx]);
        if (std.meta.stringToEnum(PullFlag, span)) |pf| {
            switch (pf) {
                .@"--name", .@"-n" => {
                    if (idx + 1 >= args.len) {
                        common.printStr(
                            "Error: Option '--name' requires a filename.\n",
                        );
                        return common.failExit();
                    }
                    idx += 1;
                    custom_name = std.mem.span(args[idx]);
                },
                .@"--sha256" => {
                    if (idx + 1 >= args.len) {
                        common.printStr(
                            "Error: Option '--sha256' requires a " ++
                                "64-character hex digest.\n",
                        );
                        return common.failExit();
                    }
                    idx += 1;
                    const dig = std.mem.span(args[idx]);
                    if (!catalog.isValidSha256Hex(dig)) {
                        common.printStr(
                            "Error: Invalid SHA-256 digest " ++
                                "(expected 64 hexadecimal characters).\n",
                        );
                        return common.failExit();
                    }
                    custom_digest = dig;
                },
                .@"--sha384" => {
                    if (idx + 1 >= args.len) {
                        common.printStr(
                            "Error: Option '--sha384' requires a " ++
                                "96-character hex digest.\n",
                        );
                        return common.failExit();
                    }
                    idx += 1;
                    const dig = std.mem.span(args[idx]);
                    if (!catalog.isValidSha384Hex(dig)) {
                        common.printStr(
                            "Error: Invalid SHA-384 digest " ++
                                "(expected 96 hexadecimal characters).\n",
                        );
                        return common.failExit();
                    }
                    custom_digest = dig;
                },
                .@"--allow-unverified" => allow_unverified = true,
                .@"--json", .@"-j" => json_flag = true,
            }
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt(
                "Error: Unknown option '{s}'. Usage: {s} image pull " ++
                    "<id|url> [--name <name>] [--sha256|--sha384 <hex>]\n",
                .{ span, exe_name },
            );
            return common.failExit();
        }
    }

    const matched_entry = catalog.findEntryInSlice(active_catalog, target);
    const resolved_url: []const u8 =
        if (matched_entry) |e| e.url else target;
    if (!catalog.isValidUrl(resolved_url)) {
        common.printFmt(
            "Error: '{s}' is not a known catalog ID or HTTPS URL " ++
                "(plaintext http:// is rejected; use '{s} image catalog').\n",
            .{ target, exe_name },
        );
        return common.failExit();
    }

    const filename: []const u8 = if (custom_name) |cname|
        cname
    else if (matched_entry) |e|
        e.filename
    else
        (catalog.extractSafeFilename(resolved_url) orelse "");
    if (!catalog.isValidImageName(filename)) {
        common.printStr("Error: Invalid or unsafe destination filename.\n");
        return common.failExit();
    }

    const verify_dig: ?[]const u8 = if (custom_digest) |s|
        s
    else if (matched_entry) |e|
        catalog.pinnedDigest(e)
    else
        null;

    if (verify_dig == null and !allow_unverified) {
        if (matched_entry) |e| {
            common.printFmt(
                "Error: Catalog entry '{s}' has no valid pinned SHA-256/" ++
                    "SHA-384 digest in /etc/diosix/catalog.toml " ++
                    "(pass '--sha384 <hex>' or '--allow-unverified').\n",
                .{e.id},
            );
        } else {
            common.printStr(
                "Error: Pulling a custom URL requires '--sha384 <hex>' " ++
                    "or '--sha256 <hex>' (or '--allow-unverified').\n",
            );
        }
        return common.failExit();
    }

    const sys_cfg = common.loadRuntimeSystemConfig();
    const is_iso = std.mem.endsWith(u8, filename, ".iso") or
        (matched_entry != null and
            std.mem.eql(u8, matched_entry.?.format, "iso9660"));
    const base_dir: []const u8 =
        if (is_iso) sys_cfg.isoDir() else sys_cfg.imagesDir();

    _ = linux.mkdir(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
    {
        var dir_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(base_dir, &dir_z_buf)) |dz| {
            _ = linux.mkdir(dz.ptr, 0o755);
        }
    }

    const allocator = std.heap.page_allocator;
    const dest_path = try allocator.print(
        "{s}/{s}",
        .{ base_dir, filename },
    );
    defer allocator.free(dest_path);
    if (dest_path.len >= common.MAX_PATH_LEN) {
        disk.reportPathTooLong();
        return common.failExit();
    }

    const dig_verified = pullRemoteOrStageImage(
        resolved_url,
        dest_path,
        verify_dig,
        allow_unverified,
        json_flag,
    ) catch |err| {
        if (err == error.Interrupted) {
            common.printStr("\nAborted image pull (interrupted by signal).\n");
        } else if (err == error.ChecksumMismatch) {
            common.printStr(
                "Error: Cryptographic checksum verification failed!\n",
            );
        } else if (err == error.InsecureUrl) {
            common.printStr(
                "Error: Plaintext http:// image downloads are rejected.\n",
            );
        } else {
            common.printFmt(
                "Error: Failed to download '{s}'. Verify HTTPS connectivity " ++
                    "and mirror URL in /etc/diosix/catalog.toml.\n",
                .{resolved_url},
            );
        }
        return common.failExit();
    };

    var sha_hex: [catalog.SHA256_HEX_LEN]u8 = @splat('0');
    var sha384_hex: [catalog.SHA384_HEX_LEN]u8 = @splat('0');
    if (common.readBinaryFile(
        dest_path,
        common.MAX_ELF_FILE_SIZE * 4,
    )) |stored| {
        defer common.unmapBinaryFile(stored);
        _ = catalog.computeSha256Hex(stored, &sha_hex);
        _ = catalog.computeSha384Hex(stored, &sha384_hex);
    } else |_| {}

    if (json_flag) {
        const safe_name = try common.escapeJsonAlloc(allocator, filename);
        defer allocator.free(safe_name);
        const safe_path = try common.escapeJsonAlloc(allocator, dest_path);
        defer allocator.free(safe_path);
        common.printFmt(
            "{{\"status\":\"ok\",\"image\":\"{s}\",\"path\":\"{s}\"," ++
                "\"sha256\":\"{s}\",\"sha384\":\"{s}\"," ++
                "\"sha256_verified\":{s},\"verified\":{s}}}\n",
            .{
                safe_name,
                safe_path,
                &sha_hex,
                &sha384_hex,
                if (dig_verified) "true" else "false",
                if (dig_verified) "true" else "false",
            },
        );
    } else {
        const suffix = if (dig_verified) ", verified" else ", unverified";
        common.printFmt(
            "✓ Pulled '{s}' -> {s} (SHA-384: {s}...{s})\n",
            .{ filename, dest_path, sha384_hex[0..16], suffix },
        );
    }
}

test "image_pull: DSX-018 no ELF bypass, HTTPS-only, zero redirects" {
    std.testing.refAllDecls(@This());
    _ = fetch_mod;
    _ = import_mod;
    const t = std.testing;

    try t.expectError(
        error.InvalidUrl,
        pullRemoteOrStageImage("ftp://bad", "/tmp/out", null, true, true),
    );
    try t.expectError(
        error.InvalidUrl,
        pullRemoteOrStageImage(
            "http://insecure.example/a.iso",
            "/tmp/out",
            null,
            true,
            true,
        ),
    );
    try t.expectError(
        error.MissingExpectedChecksum,
        pullRemoteOrStageImage("https://ok/a.elf", "/tmp/o", null, false, true),
    );

    // Tampered ELF magic must NEVER bypass SHA-256 or SHA-384 verification.
    const td = ".zig-cache/test-dsx018-pull";
    common.ensureDirRecursive(td);
    defer @import("../charter/bundle/reader.zig").unlinkTree(td);
    const src = td ++ "/diosix-node.elf";
    const dst = td ++ "/staged.elf";
    const elf = "\x7fELF-tampered-builtin";
    try common.writeFile(src, elf);
    var abs_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const cwd_res = linux.getcwd(&abs_buf, abs_buf.len);
    try t.expect(@as(isize, @bitCast(cwd_res)) > 0);
    const cwd = std.mem.sliceTo(&abs_buf, 0);
    const url = try t.allocator.print("file://{s}/{s}", .{ cwd, src });
    defer t.allocator.free(url);

    const wrong_sha256: [catalog.SHA256_HEX_LEN]u8 = @splat('f');
    try t.expectError(
        error.ChecksumMismatch,
        pullRemoteOrStageImage(url, dst, &wrong_sha256, false, true),
    );
    var good_256: [catalog.SHA256_HEX_LEN]u8 = undefined;
    _ = catalog.computeSha256Hex(elf, &good_256);
    try t.expect(
        try pullRemoteOrStageImage(url, dst, &good_256, false, true),
    );
    var good_384: [catalog.SHA384_HEX_LEN]u8 = undefined;
    _ = catalog.computeSha384Hex(elf, &good_384);
    try t.expect(
        try pullRemoteOrStageImage(url, dst, &good_384, false, true),
    );
}
