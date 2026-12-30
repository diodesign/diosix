// Diosix Image/ISO Repository Listing and Management.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("api.zig");
const catalog = @import("catalog.zig");
const common = @import("common.zig");
const sysconfig = @import("sysconfig.zig");
const disk = @import("storage/disk.zig");
const image_fetch = @import("image/fetch.zig");
const image_pull = @import("image/pull.zig");
pub const image_import = @import("image/import.zig");

pub const pullRemoteOrStageImage = image_pull.pullRemoteOrStageImage;
pub const cmdImageVerify = image_import.cmdImageVerify;
pub const mmapVerifiedNodeImage = image_import.mmapVerifiedNodeImage;
pub const fetchAndStageStewardNodeImage =
    image_fetch.fetchAndStageStewardNodeImage;

const SYMLINK_PROBE_BYTES: usize = 1;

fn makeDir(path: []const u8) void {
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(path, &z_buf)) |z| {
        _ = linux.mkdir(z.ptr, 0o755);
    }
}

fn listImagesInDir(
    dir_path: []const u8,
    iso_dir: []const u8,
    only_elf: bool,
    active_catalog: []const catalog.CatalogEntry,
    json_out: ?*std.ArrayList(u8),
    first_json: *bool,
) usize {
    var reader = common.DirReader.open(dir_path) orelse return 0;
    defer reader.close();

    const allocator = std.heap.page_allocator;
    var count: usize = 0;
    while (reader.nextName()) |dname| {
        if (std.mem.startsWith(u8, dname, ".")) continue;
        if (only_elf and !std.mem.endsWith(u8, dname, ".elf")) continue;

        var file_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
        const file_z = disk.joinPathZ(
            &file_z_buf,
            dir_path,
            dname,
        ) orelse {
            common.printFmt("Error: Path too long for '{s}'.\n", .{dname});
            continue;
        };
        const file_path: []const u8 = file_z;

        var link_probe: [SYMLINK_PROBE_BYTES]u8 = undefined;
        const link_res = linux.readlink(
            file_z.ptr,
            &link_probe,
            link_probe.len,
        );
        const link_signed: isize = @bitCast(link_res);
        if (link_signed > 0) continue;

        const size_mb = disk.fileSizeBytes(file_z.ptr) / disk.MIB_BYTES;
        const is_iso = !only_elf and
            (catalog.isInstallerMediaFormat("", dname) or
                std.mem.eql(u8, dir_path, iso_dir));
        const meta = catalog.inferImageMetadata(
            dname,
            is_iso,
            active_catalog,
        );

        if (json_out) |out| {
            if (!first_json.*) {
                out.append(allocator, ',') catch continue;
            }
            first_json.* = false;
            out.appendSlice(allocator, "{\"name\":\"") catch continue;
            common.writeJsonEscaped(out, allocator, dname) catch continue;
            out.appendSlice(allocator, "\",\"tier\":\"") catch continue;
            common.writeJsonEscaped(out, allocator, meta.tier) catch
                continue;
            out.appendSlice(allocator, "\",\"os_family\":\"") catch
                continue;
            common.writeJsonEscaped(out, allocator, meta.os_family) catch
                continue;
            out.appendSlice(allocator, "\",\"format\":\"") catch continue;
            common.writeJsonEscaped(out, allocator, meta.format) catch
                continue;
            const sz_part = allocator.print(
                "\",\"size_mb\":{d},\"path\":\"",
                .{size_mb},
            ) catch continue;
            defer allocator.free(sz_part);
            out.appendSlice(allocator, sz_part) catch continue;
            common.writeJsonEscaped(out, allocator, file_path) catch
                continue;
            out.appendSlice(allocator, "\"}") catch continue;
        } else {
            var size_buf: [disk.SIZE_STR_BYTES]u8 = undefined;
            const size_str = disk.formatSizeMb(&size_buf, size_mb);
            common.printFmt(
                "{s:<28} {s:<9} {s:<16} {s:<8} {s:<10} {s}\n",
                .{
                    dname,
                    meta.tier,
                    meta.os_family,
                    meta.format,
                    size_str,
                    file_path,
                },
            );
        }
        count += 1;
    }
    return count;
}

fn printCatalog(
    active_catalog: []const catalog.CatalogEntry,
    json_flag: bool,
) !void {
    var aw: std.Io.Writer.Allocating = .init(std.heap.page_allocator);
    defer aw.deinit();
    if (json_flag) {
        try catalog.writeCatalogJson(&aw.writer, active_catalog);
    } else {
        try catalog.writeCatalogTable(&aw.writer, active_catalog);
    }
    common.printStr(aw.written());
}

fn imageList(
    images_dir: []const u8,
    iso_dir: []const u8,
    active_catalog: []const catalog.CatalogEntry,
    include_remote: bool,
    json_flag: bool,
) !void {
    _ = linux.mkdir(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
    makeDir(images_dir);
    makeDir(iso_dir);

    var first_json = true;
    if (json_flag) {
        const allocator = std.heap.page_allocator;
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        if (include_remote) {
            try out.appendSlice(allocator, "{\"local\":[");
        } else {
            try out.append(allocator, '[');
        }
        _ = listImagesInDir(
            images_dir,
            iso_dir,
            false,
            active_catalog,
            &out,
            &first_json,
        );
        _ = listImagesInDir(
            iso_dir,
            iso_dir,
            false,
            active_catalog,
            &out,
            &first_json,
        );
        if (include_remote) {
            try out.appendSlice(allocator, "],");
            var aw: std.Io.Writer.Allocating = .init(allocator);
            defer aw.deinit();
            try catalog.writeCatalogJson(&aw.writer, active_catalog);
            const cat_json = aw.written();
            if (cat_json.len > 1 and cat_json[0] == '{') {
                try out.appendSlice(allocator, cat_json[1..]);
            } else {
                try out.appendSlice(allocator, "\"catalog\":[]}\n");
            }
        } else {
            try out.appendSlice(allocator, "]\n");
        }
        common.printStr(out.items);
        return;
    }

    common.printStr(
        "Image / ISO name             Tier      OS family        " ++
            "Format   Size       Path\n",
    );
    common.printStr(
        "--------------------------------------------------------" ++
            "---------------------------------------\n",
    );
    _ = listImagesInDir(
        images_dir,
        iso_dir,
        false,
        active_catalog,
        null,
        &first_json,
    );
    _ = listImagesInDir(
        iso_dir,
        iso_dir,
        false,
        active_catalog,
        null,
        &first_json,
    );
    if (include_remote) {
        common.printStr("\nRemote catalog:\n");
        try printCatalog(active_catalog, false);
    }
}

pub const DeleteTarget = struct {
    base_dir: []const u8,
    has_ext: bool,
};

pub fn resolveDeleteTarget(
    img_name: []const u8,
    images_dir: []const u8,
    iso_dir: []const u8,
) DeleteTarget {
    const is_media = catalog.isInstallerMediaFormat("", img_name);
    const has_ext = is_media or
        std.mem.endsWith(u8, img_name, ".elf") or
        std.mem.endsWith(u8, img_name, ".bin");
    return .{
        .base_dir = if (is_media) iso_dir else images_dir,
        .has_ext = has_ext,
    };
}

fn imageDelete(
    exe_name: []const u8,
    images_dir: []const u8,
    iso_dir: []const u8,
    args: []const [*:0]const u8,
) !void {
    if (args.len < 2) {
        common.printStr("Usage: dsx image delete <name>\n");
        return common.failExit();
    }
    for (args[2..]) |arg| {
        const span = std.mem.span(arg);
        if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt(
                "Error: Unknown option '{s}' for '{s} image delete'.\n",
                .{ span, exe_name },
            );
            return common.failExit();
        }
    }
    const img_name = std.mem.span(args[1]);
    if (!common.isSafeIdentifier(img_name) or
        !catalog.isValidImageName(img_name))
    {
        common.printStr("Error: Invalid image name.\n");
        return common.failExit();
    }

    const allocator = std.heap.page_allocator;
    const target = resolveDeleteTarget(img_name, images_dir, iso_dir);
    const exts = if (target.has_ext)
        &[_][]const u8{""}
    else
        &[_][]const u8{ "", ".elf", ".bin" };

    for (exts) |ext| {
        const path = try allocator.print("{s}/{s}{s}", .{
            target.base_dir,
            img_name,
            ext,
        });
        defer allocator.free(path);
        var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
        const z_path = common.toPathZ(path, &z_buf) orelse {
            disk.reportPathTooLong();
            return common.failExit();
        };
        const un_res = linux.unlink(z_path.ptr);
        const un_signed: isize = @bitCast(un_res);
        if (un_signed == 0) {
            common.printFmt("✓ Image '{s}' deleted.\n", .{img_name});
            return;
        }
    }
    common.printFmt("Error: Image '{s}' not found.\n", .{img_name});
    common.failExit();
}

pub fn cmdImage(client: *api.DiosixClient, args: []const [*:0]const u8) !void {
    const exe_name = common.getExeName();
    const sys_cfg = common.loadRuntimeSystemConfig();
    const images_dir = sys_cfg.imagesDir();
    const iso_dir = sys_cfg.isoDir();
    _ = client;
    if (args.len == 0) {
        common.printFmt(
            \\Usage:
            \\  {s} image list [--remote] [--json]       List images/ISOs
            \\  {s} image catalog [--json]               List official catalog
            \\  {s} image pull <id|url> [options]        Pull & verify digest
            \\      [--name <name>] [--sha256|--sha384 <hex>]
            \\      [--allow-unverified] [--json]
            \\  {s} image import <file> [--name <name>]  Import local image
            \\  {s} image verify <name> [--sha256|--sha384 <hex>] [--json]
            \\  {s} image delete <name>                  Delete repository image
            \\
        , .{ exe_name, exe_name, exe_name, exe_name, exe_name, exe_name });
        return;
    }

    var cat_mapped: ?[]const u8 = null;
    defer if (cat_mapped) |m| common.unmapBinaryFile(m);
    var parsed_entries: [catalog.MAX_CATALOG_ENTRIES]catalog.CatalogEntry =
        undefined;
    var active_catalog: []const catalog.CatalogEntry =
        &catalog.OFFICIAL_CATALOG;
    if (common.readBinaryFile(
        sys_cfg.catalogConfigPath(),
        common.MAX_MANIFEST_SIZE,
    )) |content| {
        cat_mapped = content;
        const count = catalog.parseCatalogToml(content, &parsed_entries);
        if (count > 0) {
            active_catalog = parsed_entries[0..count];
        }
    } else |_| {}

    const ImageSubcmd = enum {
        catalog,
        list,
        ls,
        pull,
        fetch,
        import,
        add,
        verify,
        delete,
        rm,
    };
    const subcmd = std.mem.span(args[0]);
    const parsed_subcmd = std.meta.stringToEnum(ImageSubcmd, subcmd) orelse {
        common.printFmt(
            "Unknown image subcommand '{s}'. Use '{s} image' for usage.\n",
            .{ subcmd, exe_name },
        );
        return common.failExit();
    };

    const RemoteFlag = enum { @"--remote", @"-r" };
    var remote_flag = false;
    var json_flag = false;
    if (parsed_subcmd == .list or parsed_subcmd == .ls or
        parsed_subcmd == .catalog)
    {
        for (args[1..]) |arg| {
            const span = std.mem.span(arg);
            if (common.isJsonFlag(span)) {
                json_flag = true;
            } else if (parsed_subcmd != .catalog and
                std.meta.stringToEnum(RemoteFlag, span) != null)
            {
                remote_flag = true;
            } else if (std.mem.startsWith(u8, span, "-")) {
                common.printFmt(
                    "Error: Unknown option '{s}' for '{s} image {s}'.\n",
                    .{ span, exe_name, subcmd },
                );
                return common.failExit();
            }
        }
    }

    switch (parsed_subcmd) {
        .catalog => try printCatalog(active_catalog, json_flag),
        .list, .ls => try imageList(
            images_dir,
            iso_dir,
            active_catalog,
            remote_flag,
            json_flag,
        ),
        .pull, .fetch => {
            try image_pull.cmdImagePull(
                exe_name,
                args,
                active_catalog,
                json_flag,
            );
        },
        .import, .add => {
            try image_import.cmdImageImport(exe_name, args);
        },
        .verify => {
            try cmdImageVerify(
                images_dir,
                iso_dir,
                args,
                active_catalog,
                json_flag,
            );
        },
        .delete, .rm => try imageDelete(exe_name, images_dir, iso_dir, args),
    }
}

test "image: declarations & fetchAndStageStewardNodeImage fail-closed" {
    std.testing.refAllDecls(@This());
    _ = image_fetch;
    _ = image_pull;
    _ = image_import;
    const t = std.testing;
    const bad_hex: [96]u8 = @splat('z');
    try t.expectError(
        error.MissingExpectedDigest,
        fetchAndStageStewardNodeImage(0, sysconfig.DEFAULT_IMAGES_DIR, null),
    );
    try t.expectError(
        error.InvalidExpectedDigest,
        fetchAndStageStewardNodeImage(0, sysconfig.DEFAULT_IMAGES_DIR, "short"),
    );
    try t.expectError(
        error.InvalidExpectedDigest,
        fetchAndStageStewardNodeImage(
            0,
            sysconfig.DEFAULT_IMAGES_DIR,
            &bad_hex,
        ),
    );
    try t.expectError(
        error.UntrustedImagePath,
        fetchAndStageStewardNodeImage(0, sysconfig.AGENT_WORK_DIR, null),
    );

    const img_d = "/var/lib/diosix/images";
    const iso_d = "/var/lib/diosix/iso";
    const obsd = resolveDeleteTarget("install79-riscv64.img", img_d, iso_d);
    try t.expectEqualStrings(iso_d, obsd.base_dir);
    try t.expect(obsd.has_ext);
    const deb = resolveDeleteTarget("debian.iso", img_d, iso_d);
    try t.expectEqualStrings(iso_d, deb.base_dir);
    try t.expect(deb.has_ext);
    const node = resolveDeleteTarget("diosix-node", img_d, iso_d);
    try t.expectEqualStrings(img_d, node.base_dir);
    try t.expect(!node.has_ext);
}
