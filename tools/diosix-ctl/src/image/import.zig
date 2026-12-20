// Diosix Local Image & ISO Import Handler (dsx image import).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const skills_loader = @import("../agent/skills/loader.zig");
const catalog = @import("../catalog.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const disk = @import("../storage/disk.zig");

const ImportFlag = enum { @"--name", @"-n" };

pub const StagedImageTemp = struct {
    dfd: i32,
    wfd: i32,
    tmp_z: [:0]const u8,
};

pub fn isAgentWritablePath(dir_path: []const u8) bool {
    const work = sysconfig.AGENT_WORK_DIR;
    if (std.mem.eql(u8, dir_path, work)) return true;
    return dir_path.len > work.len and
        std.mem.startsWith(u8, dir_path, work) and
        dir_path[work.len] == '/';
}

pub fn openImagesDirNoFollow(images_dir: []const u8) !i32 {
    if (images_dir.len == 0 or isAgentWritablePath(images_dir)) {
        return error.UntrustedImagePath;
    }
    return if (images_dir[0] == '/')
        skills_loader.openAbsoluteDirNoFollow(images_dir)
    else
        skills_loader.openPathDirComponentsNoFollow(linux.AT.FDCWD, images_dir);
}

/// Opens and memory-maps a verified regular ELF image under `images_dir` with
/// component-wise `O_NOFOLLOW`, rejecting UID-1000 `AGENT_WORK_DIR` paths,
/// symlinks, group/world-writable modes, and non-root owners (DSX-017).
pub fn mmapVerifiedNodeImage(
    images_dir: []const u8,
    basename: []const u8,
    require_root_owner: bool,
) ![]u8 {
    if (!common.isSafeIdentifier(basename) or
        std.mem.indexOfScalar(u8, basename, '/') != null)
    {
        return error.InvalidImagePath;
    }
    const dfd = try openImagesDirNoFollow(images_dir);
    defer _ = linux.close(dfd);

    var dst: linux.Statx = undefined;
    const dsx: isize = @bitCast(linux.statx(
        dfd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true, .UID = true },
        &dst,
    ));
    if (dsx < 0 or !dst.mask.TYPE or !dst.mask.MODE or !dst.mask.UID) {
        return error.StatFailed;
    }
    if (!linux.S.ISDIR(@as(linux.mode_t, dst.mode))) return error.NotDirectory;
    if (require_root_owner and (dst.uid != 0 or (dst.mode & 0o022) != 0)) {
        return error.UntrustedImageOwner;
    }

    var bbuf: [256]u8 = undefined;
    const bz = common.toPathZ(basename, &bbuf) orelse return error.PathTooLong;
    const rc = linux.openat(
        dfd,
        bz.ptr,
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    const fd_s: isize = @bitCast(rc);
    if (fd_s < 0) {
        return if (linux.errno(rc) == .LOOP)
            error.SymlinkBlocked
        else
            error.FileNotFound;
    }
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true },
        &st,
    ));
    if (sx < 0 or !st.mask.TYPE or !st.mask.MODE or !st.mask.UID or
        !st.mask.SIZE)
    {
        return error.StatFailed;
    }
    if (!linux.S.ISREG(@as(linux.mode_t, st.mode))) return error.NotRegularFile;
    if ((st.mode & 0o022) != 0) return error.InsecureImagePermissions;
    if (require_root_owner and st.uid != 0) return error.UntrustedImageOwner;
    if (st.size < 4 or st.size > common.MAX_ELF_FILE_SIZE) {
        return error.InvalidImageSize;
    }

    const fsize: usize = @intCast(st.size);
    const mlen = std.mem.alignForward(usize, fsize, common.DEV_MEM_PAGE_SIZE);
    const mres = linux.mmap(
        null,
        mlen,
        .{ .READ = true },
        .{ .TYPE = .PRIVATE },
        fd,
        0,
    );
    if (linux.errno(mres) != .SUCCESS) return error.OutOfMemory;
    const mapped: [*]u8 = @ptrFromInt(mres);
    const slice = mapped[0..fsize];
    if (!std.mem.eql(u8, slice[0..4], "\x7fELF")) {
        common.unmapBinaryFile(slice);
        return error.InvalidElfHeader;
    }
    return slice;
}

/// Opens an exclusive `O_NOFOLLOW` temp file inside root-owned `images_dir`.
pub fn openStagedImageTemp(
    images_dir: []const u8,
    tmp_buf: *[64]u8,
) !StagedImageTemp {
    if (isAgentWritablePath(images_dir)) return error.UntrustedImagePath;
    common.ensureDirRecursive(images_dir);
    const dfd = try openImagesDirNoFollow(images_dir);
    errdefer _ = linux.close(dfd);
    if (linux.geteuid() == 0) {
        _ = linux.fchown(dfd, 0, 0);
        _ = linux.fchmod(dfd, 0o755);
    }
    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var rhex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &rhex);
    const tz = std.fmt.bufPrintSentinel(
        tmp_buf,
        ".img-{s}.tmp",
        .{&rhex},
        0,
    ) catch return error.PathTooLong;
    const wfl: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const wfd_s: isize = @bitCast(linux.openat(dfd, tz.ptr, wfl, 0o644));
    if (wfd_s < 0) return error.WriteFailed;
    return .{ .dfd = dfd, .wfd = @intCast(wfd_s), .tmp_z = tz };
}

pub fn verifySha384DigestHex(
    digest: [48]u8,
    expected_hex: []const u8,
) !void {
    if (expected_hex.len != 96) return error.InvalidExpectedDigest;
    var got: [96]u8 = undefined;
    _ = common.bytesToHex(&digest, &got);
    var exp_low: [96]u8 = undefined;
    for (expected_hex, 0..) |c, i| exp_low[i] = std.ascii.toLower(c);
    if (!std.crypto.timing_safe.eql([96]u8, got, exp_low)) {
        return error.ImageDigestMismatch;
    }
}

pub fn readHttp200InitialBody(sfd: i32, hbuf: *[4096]u8) ![]const u8 {
    const e_intr: isize = -@as(isize, @backingInt(linux.E.INTR));
    var hlen: usize = 0;
    while (hlen < hbuf.len) {
        const rr: isize = @bitCast(linux.recvfrom(
            sfd,
            hbuf[hlen..].ptr,
            hbuf.len - hlen,
            0,
            null,
            null,
        ));
        if (rr == e_intr) continue;
        if (rr <= 0) return error.InvalidHttpResponse;
        hlen += @intCast(rr);
        if (std.mem.indexOf(u8, hbuf[0..hlen], "\r\n\r\n")) |sep| {
            const hdr = hbuf[0..sep];
            const le = std.mem.indexOf(u8, hdr, "\r\n") orelse hdr.len;
            if (!std.mem.startsWith(u8, hdr[0..le], "HTTP/1.1 200 ")) {
                return error.UpstreamFailed;
            }
            return hbuf[sep + 4 .. hlen];
        }
    }
    return error.InvalidHttpResponse;
}

/// Finalizes a staged image temp file to root-owned `0644` `basename` without
/// following symlinks at the target path (DSX-017 / C3-2).
pub fn commitStagedImageTemp(
    tmp: StagedImageTemp,
    basename: []const u8,
) !void {
    if (!common.isSafeIdentifier(basename) or
        std.mem.indexOfScalar(u8, basename, '/') != null)
    {
        return error.InvalidImagePath;
    }
    var bbuf: [256]u8 = undefined;
    const bz = common.toPathZ(basename, &bbuf) orelse return error.PathTooLong;
    var cur_st: linux.Statx = undefined;
    const csx: isize = @bitCast(linux.statx(
        tmp.dfd,
        bz.ptr,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .TYPE = true },
        &cur_st,
    ));
    if (csx == 0 and
        (!cur_st.mask.TYPE or !linux.S.ISREG(@as(linux.mode_t, cur_st.mode))))
    {
        return error.SymlinkBlocked;
    }
    _ = linux.fchmod(tmp.wfd, 0o644);
    if (linux.geteuid() == 0) _ = linux.fchown(tmp.wfd, 0, 0);
    _ = linux.fsync(tmp.wfd);
    if (@as(isize, @bitCast(
        linux.renameat(tmp.dfd, tmp.tmp_z.ptr, tmp.dfd, bz.ptr),
    )) < 0) {
        return error.WriteFailed;
    }
}

pub fn cmdImageImport(
    exe_name: []const u8,
    args: []const [*:0]const u8,
) !void {
    const sys_cfg = common.loadRuntimeSystemConfig();
    if (args.len < 2) {
        common.printStr("Usage: dsx image import <file> [--name <name>]\n");
        return;
    }
    const src_file = std.mem.span(args[1]);
    var custom_name: ?[]const u8 = null;
    var idx: usize = 2;
    while (idx < args.len) : (idx += 1) {
        const span = std.mem.span(args[idx]);
        if (std.meta.stringToEnum(ImportFlag, span)) |_| {
            if (idx + 1 >= args.len) {
                common.printStr(
                    "Error: Option '--name' requires a filename.\n",
                );
                return;
            }
            idx += 1;
            custom_name = std.mem.span(args[idx]);
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt(
                "Error: Unknown option '{s}'. " ++
                    "Usage: {s} image import <file> [--name <name>]\n",
                .{ span, exe_name },
            );
            return;
        }
    }

    const is_iso = std.mem.endsWith(u8, src_file, ".iso") or
        (custom_name != null and std.mem.endsWith(u8, custom_name.?, ".iso"));
    const base_dir: []const u8 =
        if (is_iso) sys_cfg.isoDir() else sys_cfg.imagesDir();

    _ = linux.mkdir(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
    {
        var dir_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(base_dir, &dir_z_buf)) |dz| {
            _ = linux.mkdir(dz.ptr, 0o755);
        }
    }

    const filename: []const u8 = if (custom_name) |cname| cname else blk: {
        if (std.mem.lastIndexOfScalar(u8, src_file, '/')) |slash| {
            break :blk src_file[slash + 1 ..];
        }
        break :blk src_file;
    };

    if (!catalog.isValidImageName(filename)) {
        common.printStr(
            "Error: Invalid destination image filename " ++
                "(must not contain path separators or '..').\n",
        );
        return;
    }

    const allocator = std.heap.page_allocator;
    const dest_path = try allocator.print(
        "{s}/{s}",
        .{ base_dir, filename },
    );
    defer allocator.free(dest_path);
    if (dest_path.len >= common.MAX_PATH_LEN) {
        disk.reportPathTooLong();
        return;
    }

    if (common.readBinaryFile(
        src_file,
        common.MAX_ELF_FILE_SIZE * 4,
    )) |content| {
        defer common.unmapBinaryFile(content);
        _ = common.writeFile(dest_path, content) catch {
            common.printStr("Error: Failed to write image to repository.\n");
            return;
        };
    } else |_| {
        common.printStr("Error: Could not read source image file.\n");
        return;
    }

    common.printFmt(
        "✓ Image '{s}' successfully imported into {s}.\n",
        .{ filename, dest_path },
    );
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
            "Usage: dsx image verify <name> [--sha256 <hex>] [--json]\n",
        );
        return;
    }
    const img_name = std.mem.span(args[1]);
    if (!common.isSafeIdentifier(img_name) or
        !catalog.isValidImageName(img_name))
    {
        common.printStr("Error: Invalid image name.\n");
        return;
    }
    var expected_sha: ?[]const u8 = null;
    var i: usize = 2;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.mem.eql(u8, span, "--sha256") and i + 1 < args.len) {
            i += 1;
            expected_sha = std.mem.span(args[i]);
        }
    }
    if (expected_sha == null) {
        if (catalog.findEntryInSlice(active_catalog, img_name)) |entry| {
            if (catalog.hasPinnedSha256(entry)) expected_sha = entry.sha256;
        }
    }

    const allocator = std.heap.page_allocator;
    const is_iso = std.mem.endsWith(u8, img_name, ".iso");
    const base_dir = if (is_iso) iso_dir else images_dir;
    const path = try allocator.print("{s}/{s}", .{ base_dir, img_name });
    defer allocator.free(path);
    const content = common.readBinaryFile(
        path,
        common.MAX_ELF_FILE_SIZE * 4,
    ) catch {
        common.printFmt("Error: Image '{s}' not found.\n", .{img_name});
        return;
    };
    defer common.unmapBinaryFile(content);

    var sha_hex: [catalog.SHA256_HEX_LEN]u8 = @splat('0');
    _ = catalog.computeSha256Hex(content, &sha_hex);
    const verified = if (expected_sha) |sha|
        catalog.verifySha256Hex(content, sha)
    else
        true;

    if (json_flag) {
        const safe_name = try common.escapeJsonAlloc(allocator, img_name);
        defer allocator.free(safe_name);
        common.printFmt(
            "{{\"image\":\"{s}\",\"sha256\":\"{s}\",\"verified\":{s}}}\n",
            .{ safe_name, &sha_hex, if (verified) "true" else "false" },
        );
    } else if (verified) {
        common.printFmt(
            "✓ Image '{s}' SHA-256: {s}\n",
            .{ img_name, &sha_hex },
        );
    } else {
        common.printFmt(
            "Error: Image '{s}' SHA-256 mismatch ({s}).\n",
            .{ img_name, &sha_hex },
        );
    }
}

test "image/import: option enum & DSX-017 nofollow image verification" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(
        ImportFlag.@"--name",
        std.meta.stringToEnum(ImportFlag, "--name").?,
    );

    const td = ".zig-cache/test-dsx017-img";
    common.ensureDirRecursive(td);
    defer @import("../charter/bundle/reader.zig").unlinkTree(td);

    // Reject UID-1000 AGENT_WORK_DIR path unconditionally.
    try t.expectError(
        error.UntrustedImagePath,
        mmapVerifiedNodeImage(
            sysconfig.AGENT_WORK_DIR,
            "diosix-node.elf",
            false,
        ),
    );
    var tb: [64]u8 = undefined;
    try t.expectError(
        error.UntrustedImagePath,
        openStagedImageTemp(sysconfig.AGENT_WORK_DIR, &tb),
    );

    // Stage valid ELF via atomic temp helper & read back safely.
    const elf = "\x7fELF-diosix-node-test";
    const stg = try openStagedImageTemp(td, &tb);
    defer _ = linux.close(stg.dfd);
    defer _ = linux.close(stg.wfd);
    try net_http.writeAllFd(stg.wfd, elf);
    try commitStagedImageTemp(stg, "diosix-node.elf");
    const mapped = try mmapVerifiedNodeImage(td, "diosix-node.elf", false);
    defer common.unmapBinaryFile(mapped);
    try t.expectEqualStrings(elf, mapped);

    // Symlink rejected by mmapVerifiedNodeImage and commitStagedImageTemp.
    _ = linux.symlink("/etc/passwd", td ++ "/sym.elf");
    try t.expectError(
        error.SymlinkBlocked,
        mmapVerifiedNodeImage(td, "sym.elf", false),
    );
    const stg2 = try openStagedImageTemp(td, &tb);
    defer _ = linux.close(stg2.dfd);
    defer _ = linux.close(stg2.wfd);
    defer _ = linux.unlinkat(stg2.dfd, stg2.tmp_z.ptr, 0);
    try t.expectError(
        error.SymlinkBlocked,
        commitStagedImageTemp(stg2, "sym.elf"),
    );

    // Non-ELF and group/world-writable regular files rejected.
    try common.writeFileWithMode(td ++ "/notelf.elf", "plain-text", 0o644);
    try t.expectError(
        error.InvalidElfHeader,
        mmapVerifiedNodeImage(td, "notelf.elf", false),
    );
    try common.writeFileWithMode(td ++ "/loose.elf", elf, 0o664);
    try t.expectError(
        error.InsecureImagePermissions,
        mmapVerifiedNodeImage(td, "loose.elf", false),
    );
}
