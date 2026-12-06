// Root-FD Confined Filesystem Traversal & Symlink-Safe Writing for Disks.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");

const STAGING_PATH_MAX: usize = 256;

fn errMatches(rc: usize, e: linux.E) bool {
    const signed: isize = @bitCast(rc);
    return signed < 0 and @as(usize, @intCast(-signed)) == @backingInt(e);
}

pub fn openRootDirFd(mnt_dir: []const u8) ?i32 {
    var buf: [STAGING_PATH_MAX]u8 = undefined;
    const p = common.toPathZ(mnt_dir, &buf) orelse return null;
    const rc: isize = @bitCast(linux.open(
        p.ptr,
        .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true },
        0,
    ));
    if (rc < 0) return null;
    return @intCast(rc);
}

fn openStepDirConfined(dir_fd: i32, comp: []const u8, mode: u32) ?i32 {
    if (comp.len == 0 or std.mem.eql(u8, comp, ".") or
        std.mem.eql(u8, comp, ".."))
    {
        return null;
    }
    var buf: [128]u8 = undefined;
    const cz = common.toPathZ(comp, &buf) orelse return null;
    _ = linux.mkdirat(dir_fd, cz.ptr, mode);
    const rc: isize = @bitCast(linux.openat(
        dir_fd,
        cz.ptr,
        .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        },
        0,
    ));
    if (rc < 0) return null;
    return @intCast(rc);
}

fn openWalkDirConfined(root_fd: i32, rel_dir: []const u8, mode: u32) ?i32 {
    if (rel_dir.len == 0) {
        const dup_rc: isize = @bitCast(linux.openat(
            root_fd,
            ".",
            .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true },
            0,
        ));
        return if (dup_rc < 0) null else @intCast(dup_rc);
    }
    var cur_fd: i32 = root_fd;
    var it = std.mem.splitScalar(u8, rel_dir, '/');
    while (it.next()) |comp| {
        const next_fd = openStepDirConfined(cur_fd, comp, mode) orelse {
            if (cur_fd != root_fd) _ = linux.close(cur_fd);
            return null;
        };
        if (cur_fd != root_fd) _ = linux.close(cur_fd);
        cur_fd = next_fd;
    }
    if (cur_fd == root_fd) return null;
    return cur_fd;
}

pub fn mkdirRelConfined(root_fd: i32, rel: []const u8, mode: u32) void {
    if (openWalkDirConfined(root_fd, rel, mode)) |fd| {
        _ = linux.close(fd);
    }
}

pub fn writeFileRelConfined(
    root_fd: i32,
    rel: []const u8,
    content: []const u8,
    mode: u32,
) bool {
    const slash = std.mem.lastIndexOfScalar(u8, rel, '/');
    const parent_rel = if (slash) |s| rel[0..s] else "";
    const file_name = if (slash) |s| rel[s + 1 ..] else rel;
    if (file_name.len == 0 or std.mem.eql(u8, file_name, ".") or
        std.mem.eql(u8, file_name, ".."))
    {
        return false;
    }
    var fbuf: [128]u8 = undefined;
    const fz = common.toPathZ(file_name, &fbuf) orelse return false;

    const dir_fd = openWalkDirConfined(root_fd, parent_rel, 0o755) orelse
        return false;
    defer _ = linux.close(dir_fd);

    const chk_rc = linux.openat(
        dir_fd,
        fz.ptr,
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    const chk_s: isize = @bitCast(chk_rc);
    if (chk_s >= 0) {
        _ = linux.close(@intCast(chk_s));
    } else if (!errMatches(chk_rc, .NOENT)) {
        return false;
    }

    var tbuf: [144]u8 = undefined;
    const pid_u: u32 = @bitCast(linux.getpid());
    const tmp_z = std.mem.printSentinel(
        &tbuf,
        ".diosix-seed.{d}.tmp",
        .{pid_u},
        0,
    ) catch return false;
    _ = linux.unlinkat(dir_fd, tmp_z.ptr, 0);
    const tfd_s: isize = @bitCast(linux.openat(
        dir_fd,
        tmp_z.ptr,
        .{
            .ACCMODE = .WRONLY,
            .CREAT = true,
            .EXCL = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        },
        mode,
    ));
    if (tfd_s < 0) return false;
    const tfd: i32 = @intCast(tfd_s);

    var off: usize = 0;
    var write_ok = true;
    while (off < content.len) {
        const w_s: isize = @bitCast(
            linux.write(tfd, content.ptr + off, content.len - off),
        );
        if (w_s <= 0) {
            if (w_s < 0 and @as(usize, @intCast(-w_s)) ==
                @backingInt(linux.E.INTR))
            {
                continue;
            }
            write_ok = false;
            break;
        }
        off += @intCast(w_s);
    }
    if (write_ok) {
        while (true) {
            const fs_s: isize = @bitCast(linux.fsync(tfd));
            if (fs_s < 0 and @as(usize, @intCast(-fs_s)) ==
                @backingInt(linux.E.INTR))
            {
                continue;
            }
            if (fs_s < 0 and @as(usize, @intCast(-fs_s)) !=
                @backingInt(linux.E.INVAL))
            {
                write_ok = false;
            }
            break;
        }
    }
    _ = linux.close(tfd);
    if (!write_ok) {
        _ = linux.unlinkat(dir_fd, tmp_z.ptr, 0);
        return false;
    }
    const r_s: isize = @bitCast(
        linux.renameat(dir_fd, tmp_z.ptr, dir_fd, fz.ptr),
    );
    if (r_s < 0) {
        _ = linux.unlinkat(dir_fd, tmp_z.ptr, 0);
        return false;
    }
    _ = linux.fsync(dir_fd);
    return true;
}

test "storage/seed/confined: declarations compile" {
    std.testing.refAllDecls(@This());
}
