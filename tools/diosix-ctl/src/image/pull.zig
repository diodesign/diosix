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
const verify_mod = @import("verify.zig");

pub const PullResult = struct {
    sha256: [catalog.SHA256_HEX_LEN]u8 = @splat('0'),
    sha384: [catalog.SHA384_HEX_LEN]u8 = @splat('0'),
    verified: bool = false,
    sha256_verified: bool = false,
    sha384_verified: bool = false,
};

fn createCsprngStageFile(
    allocator: std.mem.Allocator,
    dest_path: []const u8,
) ![:0]u8 {
    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var rhex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &rhex);
    const tmp_z = try allocator.printSentinel(
        "{s}.part.{s}",
        .{ dest_path, &rhex },
        0,
    );
    errdefer allocator.free(tmp_z);
    if (tmp_z.len >= common.MAX_PATH_LEN) return error.PathTooLong;

    const fd_rc = linux.open(
        tmp_z.ptr,
        .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        },
        0o600,
    );
    const fd_s: isize = @bitCast(fd_rc);
    if (fd_s < 0) return error.WriteFailed;
    _ = linux.close(@intCast(fd_s));
    return tmp_z;
}

/// Pulls or stages an image via a CSPRNG `O_CREAT | O_EXCL | O_NOFOLLOW` temp
/// file, verifies its digest in a single streaming `O_NOFOLLOW` + `S_ISREG`
/// pass (up to `MAX_MEDIA_FILE_SIZE`), and atomically commits to `dest_path`.
pub fn pullRemoteOrStageImageDetailed(
    url: []const u8,
    dest_path: []const u8,
    expected_digest: ?[]const u8,
    allow_unverified: bool,
    quiet: bool,
) !PullResult {
    if (!catalog.isValidUrl(url)) return error.InvalidUrl;
    if (expected_digest) |dig| {
        if (!catalog.isValidDigestHex(dig)) return error.InvalidChecksum;
    } else if (!allow_unverified) {
        return error.MissingExpectedChecksum;
    }
    var dest_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const dest_z = common.toPathZ(dest_path, &dest_z_buf) orelse
        return error.PathTooLong;

    if (!quiet) {
        common.printFmt("==> Pulling image from {s} ...\n", .{url});
    }

    const allocator = std.heap.page_allocator;
    const tmp_z = try createCsprngStageFile(allocator, dest_path);
    defer allocator.free(tmp_z);
    var committed = false;
    defer if (!committed) {
        _ = linux.unlink(tmp_z.ptr);
    };

    try fetch_mod.fetchRemoteFile(url, tmp_z.ptr);

    const fd = try fetch_mod.openRegularFileNoFollowStrict(
        tmp_z,
        common.MAX_MEDIA_FILE_SIZE,
    );
    defer _ = linux.close(fd);

    var res = PullResult{};
    try verify_mod.hashFdDualHex(
        fd,
        common.MAX_MEDIA_FILE_SIZE,
        &res.sha256,
        &res.sha384,
    );

    if (expected_digest) |dig| {
        try verify_mod.checkComputedDigest(res.sha256, res.sha384, dig);
        res.verified = true;
        if (dig.len == catalog.SHA384_HEX_LEN) {
            res.sha384_verified = true;
        } else {
            res.sha256_verified = true;
        }
        if (!quiet) {
            const alg: []const u8 = if (res.sha384_verified)
                "SHA-384"
            else
                "SHA-256";
            common.printFmt(
                "==> Verified {s} checksum ({s}...)\n",
                .{ alg, dig[0..16] },
            );
        }
    }

    var dst_st: linux.Statx = undefined;
    const dsx: isize = @bitCast(linux.statx(
        linux.AT.FDCWD,
        dest_z.ptr,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .TYPE = true },
        &dst_st,
    ));
    if (dsx == 0 and
        (!dst_st.mask.TYPE or !linux.S.ISREG(@as(linux.mode_t, dst_st.mode))))
    {
        return error.SymlinkNotAllowed;
    }

    _ = linux.fchmod(fd, 0o644);
    _ = linux.fsync(fd);
    if (@as(isize, @bitCast(linux.rename(tmp_z.ptr, dest_z.ptr))) < 0) {
        return error.WriteFailed;
    }
    committed = true;
    return res;
}

/// Pulls or stages an image and verifies its SHA-256 or SHA-384 digest
/// unconditionally (DSX-018: zero bypasses for built-in ELFs).
pub fn pullRemoteOrStageImage(
    url: []const u8,
    dest_path: []const u8,
    expected_digest: ?[]const u8,
    allow_unverified: bool,
    quiet: bool,
) !bool {
    const res = try pullRemoteOrStageImageDetailed(
        url,
        dest_path,
        expected_digest,
        allow_unverified,
        quiet,
    );
    return res.verified;
}

/// Resolves the destination directory (`isoDir()` vs `imagesDir()`) using the
/// shared installer-media classifier so pull, verify, and install-guest agree.
pub fn resolvePullBaseDir(
    matched_entry: ?catalog.CatalogEntry,
    filename: []const u8,
    images_dir: []const u8,
    iso_dir: []const u8,
) []const u8 {
    const fmt = if (matched_entry) |e| e.format else "";
    return if (catalog.isInstallerMediaFormat(fmt, filename))
        iso_dir
    else
        images_dir;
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
        } else {
            common.printFmt("Error: Unexpected argument '{s}'.\n", .{span});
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
    const base_dir = resolvePullBaseDir(
        matched_entry,
        filename,
        sys_cfg.imagesDir(),
        sys_cfg.isoDir(),
    );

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

    const pull_res = pullRemoteOrStageImageDetailed(
        resolved_url,
        dest_path,
        verify_dig,
        allow_unverified,
        json_flag,
    ) catch |err| {
        switch (err) {
            error.Interrupted => common.printStr(
                "\nAborted image pull (interrupted by signal).\n",
            ),
            error.ChecksumMismatch => common.printStr(
                "Error: Cryptographic checksum verification failed!\n",
            ),
            error.InsecureUrl => common.printStr(
                "Error: Plaintext http:// image downloads are rejected.\n",
            ),
            error.FileTooLarge => common.printStr(
                "Error: Downloaded image exceeds maximum media size limit.\n",
            ),
            error.SymlinkNotAllowed => common.printStr(
                "Error: Image staging refused symlink target or source.\n",
            ),
            else => common.printFmt(
                "Error: Failed to download '{s}'. Verify HTTPS connectivity " ++
                    "and mirror URL in /etc/diosix/catalog.toml.\n",
                .{resolved_url},
            ),
        }
        return common.failExit();
    };

    if (json_flag) {
        const safe_name = try common.escapeJsonAlloc(allocator, filename);
        defer allocator.free(safe_name);
        const safe_path = try common.escapeJsonAlloc(allocator, dest_path);
        defer allocator.free(safe_path);
        common.printFmt(
            "{{\"status\":\"ok\",\"image\":\"{s}\",\"path\":\"{s}\"," ++
                "\"sha256\":\"{s}\",\"sha384\":\"{s}\"," ++
                "\"sha256_verified\":{s},\"sha384_verified\":{s}," ++
                "\"verified\":{s}}}\n",
            .{
                safe_name,
                safe_path,
                &pull_res.sha256,
                &pull_res.sha384,
                if (pull_res.sha256_verified) "true" else "false",
                if (pull_res.sha384_verified) "true" else "false",
                if (pull_res.verified) "true" else "false",
            },
        );
    } else {
        const suffix = if (pull_res.verified) ", verified" else ", unverified";
        common.printFmt(
            "✓ Pulled '{s}' -> {s} (SHA-384: {s}...{s})\n",
            .{ filename, dest_path, pull_res.sha384[0..16], suffix },
        );
    }
}

test "image_pull: DSX-018 CSPRNG stage, verified alg flags & no ELF bypass" {
    std.testing.refAllDecls(@This());
    _ = fetch_mod;
    _ = import_mod;
    _ = verify_mod;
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
    const r256 = try pullRemoteOrStageImageDetailed(
        url,
        dst,
        &good_256,
        false,
        true,
    );
    try t.expect(
        r256.verified and r256.sha256_verified and !r256.sha384_verified,
    );

    var good_384: [catalog.SHA384_HEX_LEN]u8 = undefined;
    _ = catalog.computeSha384Hex(elf, &good_384);
    const r384 = try pullRemoteOrStageImageDetailed(
        url,
        dst,
        &good_384,
        false,
        true,
    );
    try t.expect(
        r384.verified and r384.sha384_verified and !r384.sha256_verified,
    );

    const cat = &catalog.OFFICIAL_CATALOG;
    const img_d = "/var/lib/diosix/images";
    const iso_d = "/var/lib/diosix/iso";
    const obsd = catalog.findEntryInSlice(cat, "openbsd").?;
    try t.expectEqualStrings(
        iso_d,
        resolvePullBaseDir(obsd, obsd.filename, img_d, iso_d),
    );
    const node = catalog.findEntryInSlice(cat, "diosix-node").?;
    try t.expectEqualStrings(
        img_d,
        resolvePullBaseDir(node, node.filename, img_d, iso_d),
    );
}
