// Recursive Directory Creation and Advisory Flock Synchronization.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const output = @import("output.zig");

pub const MAX_PATH_LEN: usize = output.MAX_PATH_LEN;
pub const DEFAULT_FILE_MODE: usize = 0o644;
pub const PRIVATE_FILE_MODE: usize = 0o600;

pub fn writeFileWithMode(
    path: []const u8,
    content: []const u8,
    mode: usize,
) !void {
    var path_buf: [MAX_PATH_LEN]u8 = undefined;
    const zpath = output.toPathZ(path, &path_buf) orelse
        return error.PathTooLong;

    var raw_tmp_buf: [MAX_PATH_LEN]u8 = undefined;
    const pid = linux.getpid();
    const raw_tmp = std.fmt.bufPrint(
        &raw_tmp_buf,
        "{s}.tmp.{d}",
        .{ path, pid },
    ) catch return error.PathTooLong;
    var tmp_buf: [MAX_PATH_LEN]u8 = undefined;
    const tmp_slice = output.toPathZ(raw_tmp, &tmp_buf) orelse
        return error.PathTooLong;

    const flags: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .TRUNC = true,
    };
    const fd_res = linux.open(tmp_slice.ptr, flags, @intCast(mode));
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) return error.CannotOpenFile;
    const fd: i32 = @intCast(fd_signed);
    var renamed = false;
    defer if (!renamed) {
        _ = linux.unlink(tmp_slice.ptr);
    };
    {
        defer _ = linux.close(fd);
        _ = linux.fchmod(fd, @intCast(mode));
        var written: usize = 0;
        while (written < content.len) {
            const rem = content.len - written;
            const rc = linux.write(fd, content.ptr + written, rem);
            const signed_rc: isize = @bitCast(rc);
            if (signed_rc <= 0) return error.WriteFailed;
            written += @intCast(signed_rc);
        }
        _ = linux.fsync(fd);
    }
    const ren_rc: isize = @bitCast(linux.rename(tmp_slice.ptr, zpath.ptr));
    if (ren_rc < 0) return error.WriteFailed;
    renamed = true;
}

pub fn writeFile(path: []const u8, content: []const u8) !void {
    return writeFileWithMode(path, content, DEFAULT_FILE_MODE);
}

pub fn writePrivateFile(path: []const u8, content: []const u8) !void {
    return writeFileWithMode(path, content, PRIVATE_FILE_MODE);
}

pub fn ensureDirRecursive(path: []const u8) void {
    if (path.len == 0 or path.len >= MAX_PATH_LEN) return;
    var buf: [MAX_PATH_LEN]u8 = undefined;
    var i: usize = 1;
    while (i <= path.len) : (i += 1) {
        if (i == path.len or path[i] == '/') {
            @memcpy(buf[0..i], path[0..i]);
            buf[i] = 0;
            const z: [*:0]const u8 = @ptrCast(buf[0..i :0]);
            _ = linux.mkdir(z, 0o755);
        }
    }
}

pub fn ensureParentDir(file_path: []const u8) void {
    if (std.mem.lastIndexOfScalar(u8, file_path, '/')) |slash| {
        if (slash > 0) ensureDirRecursive(file_path[0..slash]);
    }
}

/// Exclusive advisory file lock backed by `flock(2)`.
pub const FileLock = struct {
    fd: i32,

    pub fn acquireExclusive(lock_path: []const u8) !FileLock {
        ensureParentDir(lock_path);
        var z_buf: [MAX_PATH_LEN]u8 = undefined;
        const z = output.toPathZ(lock_path, &z_buf) orelse
            return error.PathTooLong;
        const flags: linux.O = .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .CLOEXEC = true,
        };
        const fd_res = linux.open(z.ptr, flags, 0o600);
        const fd_signed: isize = @bitCast(fd_res);
        if (fd_signed < 0) return error.LockFailed;
        const fd: i32 = @intCast(fd_signed);
        errdefer _ = linux.close(fd);

        while (true) {
            const rc = linux.flock(fd, std.posix.LOCK.EX);
            const signed_rc: isize = @bitCast(rc);
            if (signed_rc >= 0) break;
            if (linux.errno(rc) == .INTR) continue;
            return error.LockFailed;
        }
        return .{ .fd = fd };
    }

    pub fn release(self: *FileLock) void {
        if (self.fd < 0) return;
        _ = linux.flock(self.fd, std.posix.LOCK.UN);
        _ = linux.close(self.fd);
        self.fd = -1;
    }
};

test "common/flock: acquireExclusive and release round-trip" {
    std.testing.refAllDecls(@This());
    const lock_path = "/tmp/diosix-test-common.lock";
    var z_buf: [MAX_PATH_LEN]u8 = undefined;
    const pz = output.toPathZ(lock_path, &z_buf).?;
    defer _ = linux.unlink(pz.ptr);

    var lk = try FileLock.acquireExclusive(lock_path);
    lk.release();
    // Releasing twice must be a safe no-op.
    lk.release();
}
