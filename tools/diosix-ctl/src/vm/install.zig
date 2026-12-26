// Diosix Hypervisor Guest Management CLI — Guest OS Installation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const catalog = @import("../catalog.zig");
const common = @import("../common.zig");
const storage = @import("../storage.zig");
const sysconfig = @import("../sysconfig.zig");
const vm_disk = @import("disk.zig");
const vm_run = @import("run.zig");
const owned = @import("owned.zig");

pub const resolveExistingDiskNoFollow = vm_disk.resolveExistingDiskNoFollow;

const MAX_PATH_LEN = common.MAX_PATH_LEN;
const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const OwnedStrings = owned.OwnedStrings;
const OOM_MSG = owned.OOM_MSG;

/// Arguments handed to `cmdRun`: "guest-shim" plus five option/value pairs
/// (--name, --vcpus, --ram, --disk, --cdrom).
const INSTALL_RUN_ARGC: usize = 11;

const printStr = common.printStr;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;

const InstallGuestOption = enum {
    @"--name",
    @"-n",
    @"--disk",
    @"-d",
    @"--size",
    @"-s",
    @"--vcpus",
    @"--ram",
    @"--sha256",
    @"--sha384",
    @"--allow-unverified",
};

pub const ResolvedInstallIso = struct {
    matched: ?catalog.CatalogEntry,
    full_iso_path: []const u8,
};

/// Resolves and validates the target ISO path, rejecting `..` traversal and
/// unsafe catalog filenames or absolute paths outside `iso_dir` (DSX-106).
pub fn resolveSafeIsoPath(
    strings: *OwnedStrings,
    iso_dir: []const u8,
    matched: ?catalog.CatalogEntry,
    os_query: []const u8,
) ![]const u8 {
    if (matched) |entry| {
        if (!catalog.isValidImageName(entry.filename)) return error.UnsafePath;
        return strings.print("{s}/{s}", .{ iso_dir, entry.filename });
    }
    if (os_query.len == 0 or
        std.mem.endsWith(u8, os_query, "/") or
        std.mem.indexOf(u8, os_query, "..") != null)
    {
        return error.UnsafePath;
    }
    const needs_ext = !std.mem.endsWith(u8, os_query, ".iso") and
        !std.mem.endsWith(u8, os_query, ".img");
    const ext: []const u8 = if (needs_ext) ".iso" else "";
    if (std.mem.startsWith(u8, os_query, "/")) {
        if (!common.isSafeStoragePath(os_query, iso_dir)) {
            return error.UnsafePath;
        }
        return strings.print("{s}{s}", .{ os_query, ext });
    }
    if (!catalog.isValidImageName(os_query)) return error.UnsafePath;
    return strings.print("{s}/{s}{s}", .{ iso_dir, os_query, ext });
}

/// Resolves the safe ISO path AND matches catalog entries by catalog ID/alias,
/// full-path basename, or extensionless stem BEFORE digest checks (DSX-106).
pub fn resolveCatalogAndIsoPath(
    strings: *OwnedStrings,
    active_catalog: []const catalog.CatalogEntry,
    iso_dir: []const u8,
    os_query: []const u8,
) !ResolvedInstallIso {
    var matched = catalog.findEntryInSlice(active_catalog, os_query);
    const full_iso_path = try resolveSafeIsoPath(
        strings,
        iso_dir,
        matched,
        os_query,
    );
    if (matched == null) {
        const base = if (std.mem.lastIndexOfScalar(u8, full_iso_path, '/')) |s|
            full_iso_path[s + 1 ..]
        else
            full_iso_path;
        matched = catalog.findEntryInSlice(active_catalog, base);
    }
    return .{ .matched = matched, .full_iso_path = full_iso_path };
}

/// Resolves the required SHA-256/SHA-384 digest, failing closed for unpinned
/// catalog entries AND uncataloged local/raw ISOs without `--allow-unverified`.
pub fn resolveExpectedInstallDigest(
    matched: ?catalog.CatalogEntry,
    cli_digest: ?[]const u8,
    allow_unverified: bool,
) !?[]const u8 {
    if (cli_digest) |dig| {
        if (!catalog.isValidDigestHex(dig)) return error.InvalidChecksum;
        return dig;
    }
    if (matched) |entry| {
        if (catalog.pinnedDigest(entry)) |pin| return pin;
        if (!allow_unverified) return error.UnpinnedCatalogEntry;
        return null;
    }
    if (!allow_unverified) return error.MissingExpectedChecksum;
    return null;
}

/// Verifies a cached local ISO with `O_NOFOLLOW` + `S_ISREG` and, when
/// `expected_hex` is set, verifies its SHA-256/SHA-384 digest in constant time
/// on the same open file descriptor (zero TOCTOU) (DSX-106).
pub fn verifyCachedIsoNoFollow(
    path: []const u8,
    expected_hex: ?[]const u8,
) !void {
    if (expected_hex) |dig| {
        if (!catalog.isValidDigestHex(dig)) return error.InvalidChecksum;
    }
    const fd = try catalog.openRegularFileNoFollow(
        path,
        common.MAX_MEDIA_FILE_SIZE,
    );
    defer _ = linux.close(fd);
    if (expected_hex) |dig| {
        return catalog.verifyFdDigestHex(fd, dig);
    }
}

fn nextArg(
    args: []const [*:0]const u8,
    idx: *usize,
    flag: []const u8,
) ?[]const u8 {
    if (idx.* + 1 >= args.len) {
        common.printFmt("Error: Option '{s}' requires a value.\n", .{flag});
        return null;
    }
    idx.* += 1;
    return std.mem.span(args[idx.*]);
}

pub fn cmdInstallGuest(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    const exe_name = common.getExeName();
    const sys_cfg = common.loadRuntimeSystemConfig();
    const allocator = std.heap.page_allocator;
    if (args.len == 0) {
        common.printFmt(
            \\Usage: {s} install-guest <os-name|iso> [--name <vm>]
            \\       [--disk <disk>] [--size <size>] [--vcpus <N>]
            \\       [--ram <size>] [--sha256|--sha384 <hex>]
            \\       [--allow-unverified]
            \\Examples:
            \\  {s} install-guest debian-riscv64 --disk debian-root --size 4GiB
            \\  {s} install-guest freebsd-riscv64 --name bsd-db --disk bsd-data
            \\
        , .{ exe_name, exe_name, exe_name });
        return;
    }

    var cat_mapped: ?[]const u8 = null;
    defer if (cat_mapped) |m| unmapBinaryFile(m);
    var parsed: [catalog.MAX_CATALOG_ENTRIES]catalog.CatalogEntry = undefined;
    var active_catalog: []const catalog.CatalogEntry =
        &catalog.OFFICIAL_CATALOG;
    if (readBinaryFile(sys_cfg.catalogConfigPath(), MAX_MANIFEST_SIZE)) |c| {
        cat_mapped = c;
        const n = catalog.parseCatalogToml(c, &parsed);
        if (n > 0) active_catalog = parsed[0..n];
    } else |_| {}

    var target_os: ?[]const u8 = null;
    var vm_name: ?[]const u8 = null;
    var disk_name: ?[]const u8 = null;
    var size_str: ?[]const u8 = null;
    var vcpus_opt: ?usize = null;
    var ram_opt: ?[]const u8 = null;
    var cli_digest: ?[]const u8 = null;
    var allow_unverified = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.meta.stringToEnum(InstallGuestOption, span)) |opt| {
            switch (opt) {
                .@"--name", .@"-n" => vm_name =
                    nextArg(args, &i, span) orelse return common.failExit(),
                .@"--disk", .@"-d" => disk_name =
                    nextArg(args, &i, span) orelse return common.failExit(),
                .@"--size", .@"-s" => size_str =
                    nextArg(args, &i, span) orelse return common.failExit(),
                .@"--ram" => ram_opt =
                    nextArg(args, &i, span) orelse return common.failExit(),
                .@"--vcpus" => {
                    const v = nextArg(args, &i, span) orelse
                        return common.failExit();
                    vcpus_opt = std.fmt.parseInt(usize, v, 10) catch {
                        printStr("Error: Invalid numeric '--vcpus'.\n");
                        return common.failExit();
                    };
                },
                .@"--sha256", .@"--sha384" => {
                    const d = nextArg(args, &i, span) orelse
                        return common.failExit();
                    const ok = if (opt == .@"--sha384")
                        catalog.isValidSha384Hex(d)
                    else
                        catalog.isValidSha256Hex(d);
                    if (!ok) {
                        common.printFmt("Error: Invalid '{s}' hex.\n", .{span});
                        return common.failExit();
                    }
                    cli_digest = d;
                },
                .@"--allow-unverified" => allow_unverified = true,
            }
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            return common.failExit();
        } else if (target_os == null) {
            target_os = span;
        }
    }

    const os_query = target_os orelse {
        printStr("Error: No OS catalog name or ISO specified.\n");
        return common.failExit();
    };
    var strings = OwnedStrings.init(allocator);
    defer strings.deinit();
    const iso_dir = sys_cfg.isoDir();
    const res = resolveCatalogAndIsoPath(
        &strings,
        active_catalog,
        iso_dir,
        os_query,
    ) catch {
        printStr("Error: Unsafe ISO filename or path traversal rejected.\n");
        return common.failExit();
    };
    const matched = res.matched;
    const full_iso_path = res.full_iso_path;
    const verify_dig = resolveExpectedInstallDigest(
        matched,
        cli_digest,
        allow_unverified,
    ) catch |err| {
        printStr(if (err == error.UnpinnedCatalogEntry)
            "Error: Catalog entry lacks pinned SHA-256/384 " ++
                "(pass --sha384 or --allow-unverified).\n"
        else
            "Error: Local ISO requires --sha256/--sha384 " ++
                "(or --allow-unverified).\n");
        return common.failExit();
    };

    const final_vm_name: []const u8 = if (vm_name) |n| n else if (matched) |e|
        e.alias
    else blk: {
        const base = if (std.mem.lastIndexOfScalar(u8, full_iso_path, '/')) |s|
            full_iso_path[s + 1 ..]
        else
            full_iso_path;
        const is_ext = std.mem.endsWith(u8, base, ".iso") or
            std.mem.endsWith(u8, base, ".img");
        break :blk if (is_ext and base.len > 4)
            base[0 .. base.len - 4]
        else
            base;
    };
    const final_disk_name = disk_name orelse final_vm_name;
    const disk_mb: usize = if (size_str) |s|
        common.parseMemorySizeMbStrict(s) orelse {
            common.printFmt("Error: Invalid '--size' value '{s}'.\n", .{s});
            return common.failExit();
        }
    else if (matched) |e|
        e.default_disk_mb
    else
        sys_cfg.install_default_disk_mb;
    const final_vcpus: usize = vcpus_opt orelse
        (if (matched) |e| e.default_vcpus else 2);
    const final_ram_str: []const u8 = if (ram_opt) |r| blk: {
        if (common.parseMemorySizeMbStrict(r) == null) {
            common.printFmt("Error: Invalid '--ram' value '{s}'.\n", .{r});
            return common.failExit();
        }
        break :blk r;
    } else if (matched) |e|
        strings.print("{d}M", .{e.default_ram_mb}) catch {
            printStr(OOM_MSG);
            return common.failExit();
        }
    else
        "1024M";

    _ = linux.mkdir(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
    const iso_dir_z = strings.dupe(iso_dir) catch {
        printStr(OOM_MSG);
        return common.failExit();
    };
    _ = linux.mkdir(iso_dir_z.ptr, 0o755);

    if (verifyCachedIsoNoFollow(full_iso_path, verify_dig)) {} else |err| {
        if (err == error.ChecksumMismatch or err == error.InvalidChecksum) {
            common.printFmt(
                "Error: Cached ISO '{s}' failed checksum verification.\n",
                .{full_iso_path},
            );
            return common.failExit();
        }
        if (err != error.FileNotFound) {
            common.printFmt(
                "Error: Cached ISO '{s}' rejected (symlink/non-regular).\n",
                .{full_iso_path},
            );
            return common.failExit();
        }
        const entry = matched orelse {
            common.printFmt(
                "Error: ISO '{s}' missing and '{s}' unknown in catalog.\n",
                .{ full_iso_path, os_query },
            );
            return common.failExit();
        };
        _ = storage.pullRemoteOrStageImage(
            entry.url,
            full_iso_path,
            verify_dig,
            allow_unverified,
            false,
        ) catch |pull_err| {
            switch (pull_err) {
                error.Interrupted => printStr(
                    "\nAborted guest installation (interrupted).\n",
                ),
                error.ChecksumMismatch => printStr(
                    "Error: Checksum verification failed for ISO!\n",
                ),
                else => common.printFmt("Error: Download failed ({s}).\n", .{
                    entry.url,
                }),
            }
            return common.failExit();
        };
        verifyCachedIsoNoFollow(full_iso_path, verify_dig) catch {
            printStr("Error: Downloaded ISO failed post-pull verify.\n");
            return common.failExit();
        };
    }

    var disk_path_buf: [MAX_PATH_LEN]u8 = undefined;
    const existing = resolveExistingDiskNoFollow(
        sys_cfg.disksDir(),
        final_disk_name,
        &disk_path_buf,
    ) catch {
        printStr("Error: Unsafe or symlink target '--disk' path rejected.\n");
        return common.failExit();
    };
    const disk_path = if (existing) |ep| blk: {
        common.printFmt("Reusing existing virtual disk '{s}'...\n", .{ep});
        break :blk ep;
    } else storage.provisionVirtualDisk(
        final_disk_name,
        disk_mb,
        &disk_path_buf,
    ) orelse {
        printStr("Error: Failed to provision target virtual disk.\n");
        return common.failExit();
    };

    const run_args = buildRunArgs(
        &strings,
        final_vm_name,
        final_vcpus,
        final_ram_str,
        disk_path,
        full_iso_path,
    ) catch {
        printStr(OOM_MSG);
        return common.failExit();
    };
    try vm_run.cmdRun(client, &run_args);
}

fn buildRunArgs(
    s: *OwnedStrings,
    vm_name: []const u8,
    vcpus: usize,
    ram: []const u8,
    disk: []const u8,
    cdrom: []const u8,
) ![INSTALL_RUN_ARGC][*:0]const u8 {
    return .{
        "guest-shim",
        "--name",
        (try s.dupe(vm_name)).ptr,
        "--vcpus",
        (try s.print("{d}", .{vcpus})).ptr,
        "--ram",
        (try s.dupe(ram)).ptr,
        "--disk",
        (try s.dupe(disk)).ptr,
        "--cdrom",
        (try s.dupe(cdrom)).ptr,
    };
}

test "vm_install: DSX-106 path/stem matching, O_NOFOLLOW & fail-closed checks" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var strings = OwnedStrings.init(t.allocator);
    defer strings.deinit();

    const args = try buildRunArgs(&strings, "vm", 4, "1024M", "/d", "/i.iso");
    try t.expectEqualStrings("/i.iso", std.mem.span(args[10]));

    const iso_d = "/var/lib/diosix/iso";
    const cat = &catalog.OFFICIAL_CATALOG;
    const deb_p = iso_d ++ "/debian-13.7.0-riscv64-netinst.iso";
    const r_full = try resolveCatalogAndIsoPath(&strings, cat, iso_d, deb_p);
    try t.expectEqualStrings("debian-riscv64", r_full.matched.?.id);
    const d_dig = try resolveExpectedInstallDigest(r_full.matched, null, false);
    try t.expect(d_dig != null);
    const deb_s = "debian-13.7.0-riscv64-netinst";
    const r_stem = try resolveCatalogAndIsoPath(&strings, cat, iso_d, deb_s);
    try t.expectEqualStrings("debian-riscv64", r_stem.matched.?.id);
    const r_ob = try resolveCatalogAndIsoPath(&strings, cat, iso_d, "openbsd");
    const ob_p = iso_d ++ "/install79-riscv64.img";
    try t.expectEqualStrings("openbsd-riscv64", r_ob.matched.?.id);
    try t.expectEqualStrings(ob_p, r_ob.full_iso_path);
    const r_oi = try resolveCatalogAndIsoPath(&strings, cat, iso_d, ob_p);
    try t.expectEqualStrings("openbsd-riscv64", r_oi.matched.?.id);
    const ob_dig = try resolveExpectedInstallDigest(r_ob.matched, null, false);
    try t.expect(ob_dig != null);
    const miss_e = error.MissingExpectedChecksum;
    try t.expectError(miss_e, resolveExpectedInstallDigest(null, null, false));
    try t.expect((try resolveExpectedInstallDigest(null, null, true)) == null);

    var bad_cat = catalog.OFFICIAL_CATALOG[0];
    bad_cat.filename = "../escape.iso";
    const ep = error.UnsafePath;
    try t.expectError(ep, resolveSafeIsoPath(&strings, iso_d, bad_cat, "x"));
    try t.expectError(ep, resolveSafeIsoPath(&strings, iso_d, null, "../a"));
    try t.expectError(ep, resolveSafeIsoPath(&strings, iso_d, null, "/etc"));
    var unpin = catalog.OFFICIAL_CATALOG[0];
    unpin.sha256 = "";
    unpin.sha384 = "";
    const up_e = error.UnpinnedCatalogEntry;
    try t.expectError(up_e, resolveExpectedInstallDigest(unpin, null, false));

    const td = ".zig-cache/test-dsx106-iso";
    common.ensureDirRecursive(td);
    defer @import("../charter/bundle/reader.zig").unlinkTree(td);
    const iso_p = td ++ "/cached.iso";
    const orig = "DIOSIX-ISO9660-PAYLOAD-DATA";
    try common.writeFile(iso_p, orig);
    const sym_p = td ++ "/link.iso";
    _ = linux.unlink(sym_p);
    const sym_rc: isize = @bitCast(linux.symlink("cached.iso", sym_p));
    try t.expectEqual(@as(isize, 0), sym_rc);
    const sl = error.SymlinkNotAllowed;
    try t.expectError(sl, verifyCachedIsoNoFollow(sym_p, null));
    var s256: [catalog.SHA256_HEX_LEN]u8 = undefined;
    var s384: [catalog.SHA384_HEX_LEN]u8 = undefined;
    _ = catalog.computeSha256Hex(orig, &s256);
    _ = catalog.computeSha384Hex(orig, &s384);
    try verifyCachedIsoNoFollow(iso_p, &s256);
    try verifyCachedIsoNoFollow(iso_p, &s384);
    try verifyCachedIsoNoFollow(iso_p, null);
    try common.writeFile(iso_p, "DIOSIX-ISO9660-PAYLOAD-DATB");
    const cm = error.ChecksumMismatch;
    try t.expectError(cm, verifyCachedIsoNoFollow(iso_p, &s256));
    try t.expectError(cm, verifyCachedIsoNoFollow(iso_p, &s384));
}
