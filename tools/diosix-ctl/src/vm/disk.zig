// Safe Child VM Disk & CD-ROM Resolution (`O_NOFOLLOW` + `S_ISREG`).
//
// Shared by `vm/stage.zig`, `vm/run.zig`, and `vm/install.zig` (`GAP-047`,
// `GAP-056`) so path-traversal and symlink protections are enforced once.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../common.zig");
const storage = @import("../storage.zig");
const owned = @import("owned.zig");

const MAX_PATH_LEN = common.MAX_PATH_LEN;
const OwnedStrings = owned.OwnedStrings;

pub const DiskProbe = enum { regular, missing, unsafe };

pub fn probeRegularFileNoFollow(path_z: [*:0]const u8) DiskProbe {
    const fd_res = linux.open(
        path_z,
        .{
            .ACCMODE = .RDONLY,
            .NOFOLLOW = true,
            .CLOEXEC = true,
            .NONBLOCK = true,
        },
        0,
    );
    const fd_s: isize = @bitCast(fd_res);
    if (fd_s < 0) {
        return if (linux.errno(fd_res) == .NOENT) .missing else .unsafe;
    }
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(
        linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .TYPE = true }, &st),
    );
    if (sx < 0 or (st.mode & linux.S.IFMT) != linux.S.IFREG) return .unsafe;
    return .regular;
}

pub fn formatPath(
    buf: *[MAX_PATH_LEN]u8,
    comptime fmt: []const u8,
    args: anytype,
) error{PathTooLong}![]const u8 {
    return std.fmt.bufPrint(buf, fmt, args) catch error.PathTooLong;
}

pub fn copyPath(
    buf: *[MAX_PATH_LEN]u8,
    path: []const u8,
) error{PathTooLong}![]const u8 {
    return formatPath(buf, "{s}", .{path});
}

fn stripDiskExt(name: []const u8) []const u8 {
    if (std.mem.endsWith(u8, name, ".img") or
        std.mem.endsWith(u8, name, ".raw"))
    {
        return name[0 .. name.len - 4];
    }
    return name;
}

/// Resolves `--disk` safely: validates paths via `isSafeStoragePath`, rejects
/// digit-prefixed non-size names & symlinks, and propagates provisioning errors
/// instead of returning rejected paths (`GAP-047`, `GAP-056`).
pub fn resolveRunDisk(
    disk_str: ?[]const u8,
    vm_name: []const u8,
    final_disk_buf: *[MAX_PATH_LEN]u8,
) error{
    PathTooLong,
    OutOfMemory,
    UnsafePath,
    DiskProvisionFailed,
    InvalidDiskSize,
}![]const u8 {
    const sys_cfg = common.loadRuntimeSystemConfig();
    const disks_dir = sys_cfg.disksDir();
    const d = disk_str orelse return "";
    if (std.mem.startsWith(u8, d, "/")) {
        if (!common.isSafeStoragePath(d, disks_dir)) return error.UnsafePath;
        return d;
    }
    if (d.len > 0 and std.ascii.isDigit(d[0])) {
        const d_mb = common.parseMemorySizeMbStrict(d) orelse
            return error.InvalidDiskSize;
        return storage.provisionVirtualDisk(
            vm_name,
            d_mb,
            final_disk_buf,
        ) orelse error.DiskProvisionFailed;
    }
    if (!common.isSafeIdentifier(d)) return error.UnsafePath;
    const disk_base = stripDiskExt(d);
    if (!common.isSafeIdentifier(disk_base)) return error.UnsafePath;
    const allocator = std.heap.page_allocator;
    const test_path = try allocator.print(
        "{s}/{s}.img",
        .{ disks_dir, disk_base },
    );
    defer allocator.free(test_path);
    var strings = OwnedStrings.init(allocator);
    defer strings.deinit();
    const z_test = try strings.dupe(test_path);
    return switch (probeRegularFileNoFollow(z_test.ptr)) {
        .regular => copyPath(final_disk_buf, test_path),
        .unsafe => error.UnsafePath,
        .missing => storage.provisionVirtualDisk(
            disk_base,
            sys_cfg.default_disk_mb,
            final_disk_buf,
        ) orelse error.DiskProvisionFailed,
    };
}

/// Checks whether a target disk already exists as a regular file (`O_NOFOLLOW`)
/// so `cmdInstallGuest` skips reformatting an existing `--disk` (`GAP-047`).
pub fn resolveExistingDiskNoFollow(
    disks_dir: []const u8,
    disk_name: []const u8,
    out_buf: *[MAX_PATH_LEN]u8,
) !?[]const u8 {
    const is_abs = std.mem.startsWith(u8, disk_name, "/");
    const path_s: []const u8 = if (is_abs) blk: {
        if (!common.isSafeStoragePath(disk_name, disks_dir)) {
            return error.UnsafePath;
        }
        break :blk try copyPath(out_buf, disk_name);
    } else blk: {
        if (!common.isSafeIdentifier(disk_name)) return error.UnsafePath;
        const base = stripDiskExt(disk_name);
        if (!common.isSafeIdentifier(base)) return error.UnsafePath;
        break :blk try formatPath(out_buf, "{s}/{s}.img", .{ disks_dir, base });
    };
    var zbuf: [MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path_s, &zbuf) orelse return error.PathTooLong;
    return switch (probeRegularFileNoFollow(pz.ptr)) {
        .regular => path_s,
        .missing => null,
        .unsafe => error.UnsafePath,
    };
}

/// Resolves and validates `--cdrom` against `iso_dir` (`GAP-047`).
pub fn resolveRunCdromPath(
    allocator: std.mem.Allocator,
    cdrom_opt: ?[]const u8,
    iso_dir: []const u8,
    owned_out: *?[]u8,
) ![]const u8 {
    const c = cdrom_opt orelse return "";
    if (std.mem.startsWith(u8, c, "/")) {
        if (!common.isSafeStoragePath(c, iso_dir)) return error.UnsafePath;
        return c;
    }
    if (!common.isSafeIdentifier(c)) return error.UnsafePath;
    const has_ext = std.mem.endsWith(u8, c, ".iso") or
        std.mem.endsWith(u8, c, ".img") or
        std.mem.endsWith(u8, c, ".raw");
    const ext: []const u8 = if (has_ext) "" else ".iso";
    const joined = try allocator.print("{s}/{s}{s}", .{ iso_dir, c, ext });
    owned_out.* = joined;
    return joined;
}

test "vm/disk: GAP-047 & GAP-056 safe disk, cdrom, symlink & existing checks" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var buf: [MAX_PATH_LEN]u8 = undefined;
    try t.expectEqualStrings("", try resolveRunDisk(null, "t", &buf));
    try t.expectError(
        error.UnsafePath,
        resolveRunDisk("/etc/shadow", "t", &buf),
    );
    try t.expectError(
        error.UnsafePath,
        resolveRunDisk("../escape.img", "t", &buf),
    );
    try t.expectError(
        error.InvalidDiskSize,
        resolveRunDisk("2026-data", "t", &buf),
    );
    const too_long: [MAX_PATH_LEN + 1]u8 = @splat('d');
    try t.expectError(error.PathTooLong, copyPath(&buf, &too_long));

    const td = "/tmp/diosix-test-vmdisk";
    common.ensureDirRecursive(td);
    const reg = td ++ "/exist.img";
    const sym = td ++ "/link.img";
    _ = linux.unlink(reg);
    _ = linux.unlink(sym);
    defer {
        _ = linux.unlink(reg);
        _ = linux.unlink(sym);
    }
    try common.writeFile(reg, "DISK");
    _ = linux.symlink(reg, sym);
    try t.expectEqualStrings(
        reg,
        (try resolveExistingDiskNoFollow(td, "exist", &buf)).?,
    );
    try t.expect(
        (try resolveExistingDiskNoFollow(td, "absent", &buf)) == null,
    );
    try t.expectError(
        error.UnsafePath,
        resolveExistingDiskNoFollow(td, "link", &buf),
    );

    var owned_cd: ?[]u8 = null;
    defer if (owned_cd) |p| t.allocator.free(p);
    try t.expectError(
        error.UnsafePath,
        resolveRunCdromPath(t.allocator, "/etc/passwd", td, &owned_cd),
    );
    try t.expectError(
        error.UnsafePath,
        resolveRunCdromPath(t.allocator, "../x.iso", td, &owned_cd),
    );
    const ok_cd = try resolveRunCdromPath(
        t.allocator,
        "alpine",
        td,
        &owned_cd,
    );
    try t.expectEqualStrings(td ++ "/alpine.iso", ok_cd);

    var owned_img: ?[]u8 = null;
    defer if (owned_img) |p| t.allocator.free(p);
    const ok_img = try resolveRunCdromPath(
        t.allocator,
        "install79-riscv64.img",
        td,
        &owned_img,
    );
    try t.expectEqualStrings(td ++ "/install79-riscv64.img", ok_img);
}
