// Virtual Disk Format Detection, Path Resolution & Provisioning.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../common.zig");
const console = @import("../console.zig");
const loader = @import("../loader.zig");
const sysconfig = @import("../sysconfig.zig");
const seed = @import("seed.zig");

pub const EXT4_SUPERBLOCK_OFFSET: usize = 1024;
pub const EXT4_MAGIC_OFFSET: usize = EXT4_SUPERBLOCK_OFFSET + 56;
pub const EXT4_SUPER_MAGIC: u16 = 0xef53;
pub const MIB_BYTES: usize = 1024 * 1024;
pub const MAX_VIRTUAL_DISK_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;

pub const SIZE_STR_BYTES: usize = 24;
pub const ATTACHED_LABEL_BYTES: usize = 160;
pub const EXT4_LABEL_MAX: usize = 16;

const DEFAULT_DISK_LABEL = "diosix-data";
const STAGING_PATH_MAX: usize = 128;

const SizeUnit = enum {
    m,
    mb,
    mib,
    g,
    gb,
    gib,
    k,
    kb,
    kib,
};

/// Strictly parses a disk or RAM size string into whole MiB, rejecting empty
/// strings, zero, unknown units (e.g. `100T`), trailing garbage, or overflow.
pub fn parseDiskSizeMb(raw: []const u8) ?usize {
    const str = common.trimAscii(raw);
    if (str.len == 0) return null;
    var num_len: usize = 0;
    while (num_len < str.len and std.ascii.isDigit(str[num_len])) {
        num_len += 1;
    }
    if (num_len == 0) return null;
    const base_val = std.fmt.parseInt(usize, str[0..num_len], 10) catch
        return null;
    if (base_val == 0) return null;

    const unit_raw = common.trimAscii(str[num_len..]);
    if (unit_raw.len == 0) return base_val;
    if (unit_raw.len > 4) return null;
    var lower_buf: [4]u8 = undefined;
    for (unit_raw, 0..) |c, i| lower_buf[i] = std.ascii.toLower(c);
    const unit = std.meta.stringToEnum(
        SizeUnit,
        lower_buf[0..unit_raw.len],
    ) orelse return null;

    return switch (unit) {
        .m, .mb, .mib => base_val,
        .g, .gb, .gib => std.math.mul(usize, base_val, 1024) catch null,
        .k, .kb, .kib => blk: {
            const mb = base_val / 1024;
            break :blk if (mb == 0) null else mb;
        },
    };
}

/// Computes `size_mb * MIB_BYTES` with overflow and bound checks (DSX-049).
pub fn checkedDiskSizeBytes(size_mb: usize) ?u64 {
    if (size_mb == 0) return null;
    const bytes = std.math.mul(u64, @as(u64, size_mb), MIB_BYTES) catch
        return null;
    if (bytes > MAX_VIRTUAL_DISK_BYTES) return null;
    return bytes;
}

pub fn reportPathTooLong() void {
    common.printStr("Error: Path too long.\n");
}

pub fn joinPathZ(buf: []u8, dir: []const u8, name: []const u8) ?[:0]const u8 {
    return std.mem.printSentinel(buf, "{s}/{s}", .{ dir, name }, 0) catch null;
}

pub fn fileSizeBytes(path_z: [*:0]const u8) u64 {
    const fd_res = linux.open(
        path_z,
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) return 0;
    const fd: i32 = @intCast(fd_signed);
    defer _ = linux.close(fd);
    const end_off = linux.lseek(fd, 0, linux.SEEK.END);
    const end_signed: isize = @bitCast(end_off);
    return if (end_signed > 0) @intCast(end_signed) else 0;
}

pub fn formatSizeMb(buf: *[SIZE_STR_BYTES]u8, size_mb: u64) []const u8 {
    return if (size_mb >= 1024)
        std.fmt.bufPrint(buf, "{d} GB", .{size_mb / 1024}) catch unreachable
    else
        std.fmt.bufPrint(buf, "{d} MB", .{size_mb}) catch unreachable;
}

pub fn isSafeNameUnderDir(name: []const u8, dir: []const u8) bool {
    const allocator = std.heap.page_allocator;
    var scratch: [console.STACK_FMT_BYTES]u8 = undefined;
    const prefix = console.formatSpill(
        allocator,
        &scratch,
        "{s}/",
        .{dir},
    ) catch return false;
    defer prefix.deinit(allocator);
    return common.isSafeStoragePath(name, prefix.text);
}

pub fn ext4LabelZ(
    name: []const u8,
    out: *[EXT4_LABEL_MAX + 1]u8,
) [:0]const u8 {
    const src = if (name.len == 0) DEFAULT_DISK_LABEL else name;
    const len = @min(src.len, EXT4_LABEL_MAX);
    @memmove(out[0..len], src[0..len]);
    out[len] = 0;
    return out[0..len :0];
}

pub fn detectDiskFormat(file_path_z: [*:0]const u8) []const u8 {
    const fd_res = linux.open(
        @ptrCast(file_path_z),
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) return "raw";
    const fd: i32 = @intCast(fd_signed);
    defer _ = linux.close(fd);

    const seek_res = linux.lseek(fd, EXT4_MAGIC_OFFSET, linux.SEEK.SET);
    const seek_signed: isize = @bitCast(seek_res);
    if (seek_signed == EXT4_MAGIC_OFFSET) {
        var magic_buf: [@sizeOf(u16)]u8 = undefined;
        const nread_res = linux.read(fd, &magic_buf, magic_buf.len);
        const nread: isize = @bitCast(nread_res);
        if (nread == magic_buf.len and
            std.mem.readInt(u16, &magic_buf, .little) == EXT4_SUPER_MAGIC)
        {
            return "ext4";
        }
    }
    return "raw";
}

pub fn resolveDiskPath(disk_name: []const u8, out_buf: []u8) ?[]const u8 {
    const sys_cfg = common.loadRuntimeSystemConfig();
    const disks_dir = sys_cfg.disksDir();
    if (!isSafeNameUnderDir(disk_name, disks_dir)) {
        return null;
    }
    if (std.mem.startsWith(u8, disk_name, "/")) return disk_name;
    const has_ext = std.mem.endsWith(u8, disk_name, ".img") or
        std.mem.endsWith(u8, disk_name, ".raw");
    const ext = if (has_ext) "" else ".img";
    return std.fmt.bufPrint(
        out_buf,
        "{s}/{s}{s}",
        .{ disks_dir, disk_name, ext },
    ) catch null;
}

fn cleanupStageTree(stage_dir: []const u8) void {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    for ([_][]const u8{ "images/default.bin", "images/Image" }) |f| {
        if (joinPathZ(&pbuf, stage_dir, f)) |pz| _ = linux.unlink(pz.ptr);
    }
    seed.cleanupStageTree(stage_dir);
    for ([_][]const u8{ "disks", "images" }) |d| {
        if (joinPathZ(&pbuf, stage_dir, d)) |pz| _ = linux.rmdir(pz.ptr);
    }
}

/// Formats `disk_path_z` as ext4 populated directly from a private userland
/// staging directory (`mkfs.ext4 -d`), avoiding host kernel loop-mounts of
/// guest-writable filesystems (DSX-049).
pub fn formatAndSeedDisk(
    disk_path_z: [*:0]const u8,
    disk_label: []const u8,
) !void {
    const sys_cfg = common.loadRuntimeSystemConfig();
    var label_buf: [EXT4_LABEL_MAX + 1]u8 = undefined;
    const label_z = ext4LabelZ(disk_label, &label_buf);

    const allocator = std.heap.page_allocator;
    const cfg_img = try allocator.print("{s}/Image", .{sys_cfg.imagesDir()});
    defer allocator.free(cfg_img);

    _ = linux.mkdir(sysconfig.RUN_DIOSIX_DIR, 0o755);
    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var rnd_hex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &rnd_hex);
    var stage_buf: [STAGING_PATH_MAX]u8 = undefined;
    const stage_dir = std.mem.printSentinel(
        &stage_buf,
        "{s}.{s}",
        .{ sysconfig.DISK_STAGING_PREFIX, &rnd_hex },
        0,
    ) catch return error.PathTooLong;
    if (@as(isize, @bitCast(linux.mkdir(stage_dir.ptr, 0o700))) < 0) {
        return error.StageDirFailed;
    }
    defer {
        cleanupStageTree(stage_dir);
        _ = linux.rmdir(stage_dir.ptr);
    }

    const confined = @import("seed/confined.zig");
    const root_fd = confined.openRootDirFd(stage_dir) orelse
        return error.StageDirFailed;
    {
        defer _ = linux.close(root_fd);
        if (!confined.mkdirRelConfined(root_fd, "images", 0o755) or
            !confined.mkdirRelConfined(root_fd, "disks", 0o755) or
            !confined.mkdirRelConfined(root_fd, "keys", 0o700))
        {
            return error.StageDirFailed;
        }
        const copy_sources = [_][]const u8{
            cfg_img,
            loader.DEFAULT_GUEST_IMAGE_PATH,
        };
        for (copy_sources) |src| {
            if (common.readBinaryFile(src, common.MAX_ELF_FILE_SIZE)) |raw| {
                defer common.unmapBinaryFile(raw);
                if (!confined.writeFileRelConfined(
                    root_fd,
                    "images/default.bin",
                    raw,
                    0o644,
                ) or !confined.writeFileRelConfined(
                    root_fd,
                    "images/Image",
                    raw,
                    0o644,
                )) return error.StageDirFailed;
                break;
            } else |_| {}
        }
    }

    const pk_owned = seed.resolveManagementPubkey(allocator, null) catch null;
    defer if (pk_owned) |pk| allocator.free(pk);
    const safe_host = if (seed.isValidSeedHostname(disk_label))
        disk_label
    else
        DEFAULT_DISK_LABEL;
    var ip_buf: [32]u8 = undefined;
    var gw_buf: [32]u8 = undefined;
    try seed.seedMountedRootfs(allocator, stage_dir, .{
        .hostname = safe_host,
        .ip = seed.deriveSubnetHostIp(sys_cfg.subnetPrefix(), 2, &ip_buf),
        .gateway = seed.deriveSubnetHostIp(sys_cfg.subnetPrefix(), 1, &gw_buf),
        .pubkey_line = pk_owned orelse "",
    });

    const mkfs_bin = sysconfig.resolveBin(
        sysconfig.MKFS_EXT4_BIN,
        sysconfig.MKFS_EXT4_LOCAL_BIN,
    );
    const mkfs_argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        mkfs_bin.ptr,
        "-F",
        "-q",
        "-L",
        label_z.ptr,
        "-d",
        stage_dir.ptr,
        disk_path_z,
        null,
    };
    if (common.runSubprocess(mkfs_argv) != 0) return error.FormatDiskFailed;
}

/// Extends a virtual disk image to `new_size_bytes` (refusing to shrink or
/// follow symlinks) and resizes its ext4 filesystem in place when ext4.
pub fn resizeVirtualDisk(
    z_path: [*:0]const u8,
    new_size_bytes: u64,
) !void {
    if (new_size_bytes == 0 or new_size_bytes > MAX_VIRTUAL_DISK_BYTES) {
        return error.DiskSizeTooLarge;
    }
    const fd_res = linux.open(
        z_path,
        .{
            .ACCMODE = .RDWR,
            .NOFOLLOW = true,
            .NONBLOCK = true,
            .CLOEXEC = true,
        },
        0,
    );
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) return error.FileNotFound;
    const fd: i32 = @intCast(fd_signed);

    var st: linux.Statx = undefined;
    const st_rc: isize = @bitCast(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true },
        &st,
    ));
    if (st_rc < 0 or !st.mask.TYPE or
        !linux.S.ISREG(@as(linux.mode_t, st.mode)))
    {
        _ = linux.close(fd);
        return error.NotRegularFile;
    }

    const end_off = linux.lseek(fd, 0, linux.SEEK.END);
    const end_signed: isize = @bitCast(end_off);
    const cur_size: u64 = if (end_signed > 0) @intCast(end_signed) else 0;
    if (new_size_bytes < cur_size) {
        _ = linux.close(fd);
        return error.CannotShrinkDisk;
    }

    const trunc_rc = linux.ftruncate(fd, @intCast(new_size_bytes));
    _ = linux.close(fd);
    if (@as(isize, @bitCast(trunc_rc)) < 0) return error.ResizeFailed;

    if (std.mem.eql(u8, detectDiskFormat(z_path), "ext4")) {
        const resize_bin = sysconfig.resolveBin(
            sysconfig.RESIZE2FS_BIN,
            sysconfig.RESIZE2FS_LOCAL_BIN,
        );
        const resize_argv: [*:null]const ?[*:0]const u8 =
            &[_:null]?[*:0]const u8{
                resize_bin.ptr,
                "-f",
                z_path,
                null,
            };
        if (common.runSubprocess(resize_argv) != 0) {
            return error.ResizeFilesystemFailed;
        }
    }
}

pub fn provisionVirtualDiskAtLock(
    name: []const u8,
    size_mb: usize,
    out_path_buf: []u8,
    lock_path: []const u8,
) ?[]const u8 {
    const size_bytes = checkedDiskSizeBytes(size_mb) orelse return null;
    const sys_cfg = common.loadRuntimeSystemConfig();
    _ = linux.mkdir(sysconfig.VAR_LIB_DIOSIX_DIR, 0o755);
    {
        var dir_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(sys_cfg.disksDir(), &dir_z_buf)) |dz| {
            _ = linux.mkdir(dz.ptr, 0o755);
        }
    }

    const path = resolveDiskPath(name, out_path_buf) orelse return null;
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const z_path = common.toPathZ(path, &z_buf) orelse return null;

    var lk = common.FileLock.acquireExclusive(lock_path) catch return null;
    defer lk.release();

    var att_buf: [ATTACHED_LABEL_BYTES]u8 = undefined;
    const att_str = common.findAttachedGuest(path, &att_buf);
    if (!std.mem.eql(u8, att_str, "-")) return null;

    // O_CREAT | O_EXCL | O_NOFOLLOW ensures existing or symlinked disks are
    // never truncated or reformatted.
    const fd_res = linux.open(
        z_path.ptr,
        .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        },
        common.DEFAULT_FILE_MODE,
    );
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) return null;
    const fd: i32 = @intCast(fd_signed);
    var committed = false;
    defer if (!committed) {
        _ = linux.unlink(z_path.ptr);
    };

    const trunc_rc: isize = @bitCast(linux.ftruncate(fd, @intCast(size_bytes)));
    _ = linux.close(fd);
    if (trunc_rc < 0) return null;

    formatAndSeedDisk(z_path.ptr, name) catch return null;
    committed = true;
    return path;
}

pub fn provisionVirtualDisk(
    name: []const u8,
    size_mb: usize,
    out_path_buf: []u8,
) ?[]const u8 {
    return provisionVirtualDiskAtLock(
        name,
        size_mb,
        out_path_buf,
        sysconfig.GUESTS_LOCK_PATH,
    );
}

test "storage/disk: resolveDiskPath, parseDiskSizeMb & O_EXCL safety" {
    std.testing.refAllDecls(@This());
    _ = seed;
    const t = std.testing;
    var buf: [common.MAX_PATH_LEN]u8 = undefined;
    try t.expectEqualStrings(
        "/var/lib/diosix/disks/data.img",
        resolveDiskPath("data", &buf).?,
    );
    try t.expect(resolveDiskPath("../etc/shadow", &buf) == null);

    try t.expectEqual(@as(?usize, 1024), parseDiskSizeMb("1GiB"));
    try t.expectEqual(@as(?usize, 512), parseDiskSizeMb("512M"));
    try t.expectEqual(@as(?usize, 256), parseDiskSizeMb("256 MB"));
    try t.expectEqual(@as(?usize, 2), parseDiskSizeMb("2048K"));
    try t.expect(parseDiskSizeMb("") == null);
    try t.expect(parseDiskSizeMb("0M") == null);
    try t.expect(parseDiskSizeMb("garbage") == null);
    try t.expect(parseDiskSizeMb("100T") == null);
    try t.expect(parseDiskSizeMb("512K") == null);
    try t.expect(parseDiskSizeMb("99999999999999999999G") == null);

    // O_CREAT | O_EXCL refuses to overwrite an existing disk file.
    const existing = "/tmp/diosix-test-excl-disk.img";
    const lock_p = "/tmp/diosix-test-excl-disk.lock";
    _ = linux.unlink(existing);
    _ = linux.unlink(lock_p);
    defer {
        _ = linux.unlink(existing);
        _ = linux.unlink(lock_p);
    }
    try common.writePrivateFile(existing, "KEEP-DATA");
    try t.expect(
        provisionVirtualDiskAtLock(existing, 16, &buf, lock_p) == null,
    );
    const kept = try common.readBinaryFile(existing, 64);
    defer common.unmapBinaryFile(kept);
    try t.expectEqualStrings("KEEP-DATA", kept);
}

test "storage/disk: formatSizeMb, checkedDiskSizeBytes & isSafeNameUnderDir" {
    const t = std.testing;
    var buf: [SIZE_STR_BYTES]u8 = undefined;
    try t.expectEqualStrings("0 MB", formatSizeMb(&buf, 0));
    try t.expectEqualStrings("1023 MB", formatSizeMb(&buf, 1023));
    try t.expectEqualStrings("1 GB", formatSizeMb(&buf, 1024));
    try t.expectEqualStrings("3 GB", formatSizeMb(&buf, 3500));

    try t.expect(checkedDiskSizeBytes(0) == null);
    try t.expectEqual(@as(?u64, 1024 * MIB_BYTES), checkedDiskSizeBytes(1024));
    try t.expect(checkedDiskSizeBytes(std.math.maxInt(usize)) == null);
    try t.expectError(
        error.DiskSizeTooLarge,
        resizeVirtualDisk("/tmp/no-such-disk", MAX_VIRTUAL_DISK_BYTES + 1),
    );

    const dir = "/var/lib/diosix/disks";
    try t.expect(isSafeNameUnderDir("data", dir));
    try t.expect(isSafeNameUnderDir("/var/lib/diosix/disks/a", dir));
    try t.expect(!isSafeNameUnderDir("/var/lib/diosix/disks-x/a", dir));
    try t.expect(isSafeNameUnderDir("/tmp/a.img", dir));
    try t.expect(!isSafeNameUnderDir("/etc/passwd", dir));
    try t.expect(!isSafeNameUnderDir("../x", dir));
}
