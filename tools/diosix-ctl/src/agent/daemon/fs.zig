// Symlink-Safe Ownership & Permission Helpers for Root Daemons (DSX-052).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const skills = @import("../skills.zig");

fn openParentDirNoFollow(path: []const u8) !i32 {
    const last_slash = std.mem.lastIndexOfScalar(u8, path, '/') orelse
        return skills.openDirNoFollow(linux.AT.FDCWD, ".");
    if (last_slash == 0) {
        return skills.openDirNoFollow(linux.AT.FDCWD, "/");
    }
    const parent = path[0..last_slash];
    if (parent[0] == '/') {
        return skills.loader.openAbsoluteDirNoFollow(parent);
    }
    return skills.loader.openPathDirComponentsNoFollow(linux.AT.FDCWD, parent);
}

/// Opens `path` with `O_NOFOLLOW` across every path component, verifies its
/// file type (`S_ISREG` or `S_ISDIR`), and applies `fchown`/`fchmod` directly
/// on the opened descriptor so symlinks can never be followed (DSX-052).
pub fn chownAndChmodPathNoFollow(
    path: []const u8,
    uid: linux.uid_t,
    gid: linux.gid_t,
    mode: linux.mode_t,
    expect_dir: bool,
) !void {
    const trimmed = std.mem.trimEnd(u8, path, "/");
    if (trimmed.len == 0) return error.InvalidPath;
    const last_slash = std.mem.lastIndexOfScalar(u8, trimmed, '/');
    const leaf = if (last_slash) |ls| trimmed[ls + 1 ..] else trimmed;
    if (leaf.len == 0 or std.mem.eql(u8, leaf, ".") or
        std.mem.eql(u8, leaf, ".."))
    {
        return error.InvalidPath;
    }

    const parent_fd = try openParentDirNoFollow(trimmed);
    defer _ = linux.close(parent_fd);

    var l_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const lz = common.toPathZ(leaf, &l_buf) orelse return error.PathTooLong;
    const fl: linux.O = .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .CLOEXEC = true,
        .NONBLOCK = true,
        .DIRECTORY = expect_dir,
    };
    const fd_rc = linux.openat(parent_fd, lz.ptr, fl, 0);
    const fd_s: isize = @bitCast(fd_rc);
    if (fd_s < 0) {
        return switch (linux.errno(fd_rc)) {
            .LOOP => error.SymlinkBlocked,
            .NOTDIR => error.UnexpectedFileType,
            .ACCES, .PERM => error.AccessDenied,
            else => error.FileNotFound,
        };
    }
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const sx = linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true },
        &st,
    );
    if (@as(isize, @bitCast(sx)) < 0 or !st.mask.TYPE) return error.StatFailed;
    const fmode: linux.mode_t = @intCast(st.mode);
    if (expect_dir) {
        if (!linux.S.ISDIR(fmode)) return error.UnexpectedFileType;
    } else {
        if (!linux.S.ISREG(fmode)) return error.UnexpectedFileType;
    }
    if (@as(isize, @bitCast(linux.fchown(fd, uid, gid))) < 0) {
        return error.ChownFailed;
    }
    if (@as(isize, @bitCast(linux.fchmod(fd, mode))) < 0) {
        return error.ChmodFailed;
    }
}

pub fn chownAndChmodBestEffort(
    path: []const u8,
    uid: linux.uid_t,
    gid: linux.gid_t,
    mode: linux.mode_t,
    expect_dir: bool,
) void {
    chownAndChmodPathNoFollow(path, uid, gid, mode, expect_dir) catch {};
}

pub fn chownDirContents(
    dir_path: []const u8,
    uid: linux.uid_t,
    gid: linux.gid_t,
    skip_name_opt: ?[]const u8,
) void {
    const dfd = skills.loader.openAbsoluteDirNoFollow(dir_path) catch return;
    defer _ = linux.close(dfd);

    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    while (true) {
        const rc: isize = @bitCast(linux.getdents64(dfd, &dbuf, dbuf.len));
        if (rc <= 0) break;
        const total: usize = @intCast(rc);
        var off: usize = 0;
        while (off < total) {
            const de: *const common.LinuxDirent64 = @ptrCast(@alignCast(
                dbuf[off..].ptr,
            ));
            if (de.d_reclen == 0 or off + de.d_reclen > total) break;
            const dname = skills.direntName(dbuf[off .. off + de.d_reclen]);
            off += de.d_reclen;
            if (std.mem.eql(u8, dname, ".") or std.mem.eql(u8, dname, "..")) {
                continue;
            }
            if (skip_name_opt) |skip| {
                if (std.mem.eql(u8, dname, skip)) continue;
            }
            var n_buf: [common.MAX_PATH_LEN]u8 = undefined;
            const nz = common.toPathZ(dname, &n_buf) orelse continue;
            _ = linux.fchownat(
                dfd,
                nz.ptr,
                uid,
                gid,
                linux.AT.SYMLINK_NOFOLLOW,
            );
        }
    }
}

test "agent/daemon/fs: symlink-safe chown/chmod blocks symlinks" {
    const t = std.testing;
    const td = ".zig-cache/test-daemon-fs-nofollow";
    common.ensureDirRecursive(td);
    defer @import("../../charter/bundle/reader.zig").unlinkTree(td);
    const secret = td ++ "/secret.txt";
    try common.writeFileWithMode(secret, "topsecret\n", 0o600);
    const link = td ++ "/resolved_models.toml";
    _ = linux.symlink("secret.txt", link);
    const uid = linux.geteuid();
    const gid = linux.getegid();
    try t.expectError(
        error.SymlinkBlocked,
        chownAndChmodPathNoFollow(link, uid, gid, 0o644, false),
    );
    var st: linux.Statx = undefined;
    const rc = linux.statx(
        linux.AT.FDCWD,
        secret,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .MODE = true },
        &st,
    );
    try t.expect(@as(isize, @bitCast(rc)) == 0);
    try t.expectEqual(@as(u16, 0o600), st.mode & 0o777);
    try chownAndChmodPathNoFollow(secret, uid, gid, 0o640, false);
}
