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

fn fillRandomBytes(out: []u8) !void {
    const gr_rc = linux.getrandom(out.ptr, out.len, 0);
    const gr_signed: isize = @bitCast(gr_rc);
    if (gr_signed == @as(isize, @intCast(out.len))) return;

    const fd_res = linux.open(
        "/dev/urandom",
        .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
        0,
    );
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) return error.EntropyUnavailable;
    const fd: i32 = @intCast(fd_signed);
    defer _ = linux.close(fd);
    var total: usize = 0;
    while (total < out.len) {
        const rc = linux.read(fd, out.ptr + total, out.len - total);
        const r_s: isize = @bitCast(rc);
        if (r_s < 0 and linux.errno(rc) == .INTR) continue;
        if (r_s <= 0) return error.EntropyUnavailable;
        total += @intCast(r_s);
    }
}

pub fn writeFileWithMode(
    path: []const u8,
    content: []const u8,
    mode: usize,
) !void {
    var path_buf: [MAX_PATH_LEN]u8 = undefined;
    const zpath = output.toPathZ(path, &path_buf) orelse
        return error.PathTooLong;

    var rnd: [8]u8 = undefined;
    try fillRandomBytes(&rnd);
    const hex = std.fmt.bytesToHex(rnd, .lower);

    var raw_tmp_buf: [MAX_PATH_LEN]u8 = undefined;
    const raw_tmp = std.fmt.bufPrint(
        &raw_tmp_buf,
        "{s}.tmp.{s}",
        .{ path, &hex },
    ) catch return error.PathTooLong;
    var tmp_buf: [MAX_PATH_LEN]u8 = undefined;
    const tmp_slice = output.toPathZ(raw_tmp, &tmp_buf) orelse
        return error.PathTooLong;

    const flags: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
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
            if (signed_rc < 0 and linux.errno(rc) == .INTR) continue;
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
            if (output.toPathZ(path[0..i], &buf)) |z| {
                _ = linux.mkdir(z.ptr, 0o755);
            }
        }
    }
}

pub fn ensureParentDir(file_path: []const u8) void {
    if (std.mem.lastIndexOfScalar(u8, file_path, '/')) |slash| {
        if (slash > 0) ensureDirRecursive(file_path[0..slash]);
    }
}

const SHARED_TRAVERSAL_DIRS = [_][]const u8{
    "/",
    "/tmp",
    "/var/tmp",
    "/etc",
    "/etc/diosix",
    "/run",
    "/var/run",
    "/run/diosix",
    "/run/diosix/agent",
    "/run/diosix/charter",
    "/var",
    "/var/log",
    "/var/lib",
    "/var/lib/diosix",
    "/var/lib/diosix/charter",
    "/var/lib/diosix/agent",
};

/// Returns true if `raw_path` names a shared multi-UID traversal directory
/// that must never be `chmod 0o700`.
pub fn isSharedTraversalDir(raw_path: []const u8) bool {
    var trimmed = raw_path;
    while (trimmed.len > 1 and trimmed[trimmed.len - 1] == '/') {
        trimmed = trimmed[0 .. trimmed.len - 1];
    }
    for (SHARED_TRAVERSAL_DIRS) |shared| {
        if (std.mem.eql(u8, trimmed, shared)) return true;
    }
    return false;
}

pub fn ensurePrivateDir(path: []const u8) void {
    if (path.len == 0 or path.len >= MAX_PATH_LEN) return;
    if (isSharedTraversalDir(path)) {
        ensureDirRecursive(path);
        return;
    }
    if (std.mem.lastIndexOfScalar(u8, path, '/')) |slash| {
        if (slash > 0) ensureDirRecursive(path[0..slash]);
    }
    var buf: [MAX_PATH_LEN]u8 = undefined;
    if (output.toPathZ(path, &buf)) |z| {
        _ = linux.mkdir(z.ptr, 0o700);
        const fd_res = linux.open(
            z.ptr,
            .{
                .ACCMODE = .RDONLY,
                .DIRECTORY = true,
                .NOFOLLOW = true,
                .CLOEXEC = true,
            },
            0,
        );
        const fd_s: isize = @bitCast(fd_res);
        if (fd_s >= 0) {
            const fd: i32 = @intCast(fd_s);
            defer _ = linux.close(fd);
            _ = linux.fchmod(fd, 0o700);
        }
    }
}

pub fn ensurePrivateParentDir(file_path: []const u8) void {
    if (std.mem.lastIndexOfScalar(u8, file_path, '/')) |slash| {
        if (slash > 0) ensurePrivateDir(file_path[0..slash]);
    }
}

/// Advisory file lock backed by `flock(2)`.
pub const FileLock = struct {
    fd: i32,

    fn acquireWithOp(lock_path: []const u8, lock_op: i32) !FileLock {
        ensureParentDir(lock_path);
        var z_buf: [MAX_PATH_LEN]u8 = undefined;
        const z = output.toPathZ(lock_path, &z_buf) orelse
            return error.PathTooLong;
        const flags: linux.O = .{
            .ACCMODE = .RDWR,
            .CREAT = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        };
        const fd_res = linux.open(z.ptr, flags, 0o600);
        const fd_signed: isize = @bitCast(fd_res);
        if (fd_signed < 0) return error.LockFailed;
        const fd: i32 = @intCast(fd_signed);
        errdefer _ = linux.close(fd);

        var st: linux.Statx = undefined;
        const st_rc: isize = @bitCast(linux.statx(
            fd,
            "",
            linux.AT.EMPTY_PATH,
            .{ .TYPE = true },
            &st,
        ));
        if (st_rc < 0 or (st.mode & linux.S.IFMT) != linux.S.IFREG) {
            return error.LockFailed;
        }

        while (true) {
            const rc = linux.flock(fd, lock_op);
            const signed_rc: isize = @bitCast(rc);
            if (signed_rc >= 0) break;
            const err = linux.errno(rc);
            if (err == .INTR) continue;
            if (err == .AGAIN) return error.WouldBlock;
            return error.LockFailed;
        }
        return .{ .fd = fd };
    }

    pub fn acquireExclusive(lock_path: []const u8) !FileLock {
        return acquireWithOp(lock_path, std.posix.LOCK.EX);
    }

    pub fn tryAcquireExclusive(lock_path: []const u8) !FileLock {
        return acquireWithOp(
            lock_path,
            std.posix.LOCK.EX | std.posix.LOCK.NB,
        );
    }

    pub fn acquireShared(lock_path: []const u8) !FileLock {
        return acquireWithOp(lock_path, std.posix.LOCK.SH);
    }

    pub fn release(self: *FileLock) void {
        if (self.fd < 0) return;
        _ = linux.flock(self.fd, std.posix.LOCK.UN);
        _ = linux.close(self.fd);
        self.fd = -1;
    }
};

test "common/flock: shared traversal guard and FileLock round-trip" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const lock_path = "/tmp/diosix-test-common.lock";
    var z_buf: [MAX_PATH_LEN]u8 = undefined;
    const pz = output.toPathZ(lock_path, &z_buf).?;
    defer _ = linux.unlink(pz.ptr);

    var lk = try FileLock.acquireExclusive(lock_path);
    lk.release();
    // Releasing twice must be a safe no-op.
    lk.release();

    try t.expect(isSharedTraversalDir("/tmp"));
    try t.expect(isSharedTraversalDir("/tmp/"));
    try t.expect(isSharedTraversalDir("/run/diosix"));
    try t.expect(isSharedTraversalDir("/etc/diosix"));
    try t.expect(isSharedTraversalDir("/var/log"));
    try t.expect(isSharedTraversalDir("/run/diosix/agent"));
    try t.expect(!isSharedTraversalDir("/var/lib/diosix/keys"));
    try t.expect(!isSharedTraversalDir("/var/lib/diosix/tripwire"));
    try t.expect(!isSharedTraversalDir("/root/.ssh"));
    try t.expect(!isSharedTraversalDir("/run/diosix/tripwire/canaries"));

    var tmp_st_before: linux.Statx = undefined;
    try t.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.statx(
            linux.AT.FDCWD,
            "/tmp",
            linux.AT.SYMLINK_NOFOLLOW,
            .{ .MODE = true },
            &tmp_st_before,
        ))),
    );
    const priv_dir = "/tmp/diosix-test-privdir";
    _ = linux.rmdir(priv_dir);
    defer _ = linux.rmdir(priv_dir);

    ensurePrivateDir("/tmp");
    ensurePrivateParentDir("/tmp/diosix-test-privdir/secret");

    var tmp_st_after: linux.Statx = undefined;
    try t.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.statx(
            linux.AT.FDCWD,
            "/tmp",
            linux.AT.SYMLINK_NOFOLLOW,
            .{ .MODE = true },
            &tmp_st_after,
        ))),
    );
    try t.expectEqual(
        tmp_st_before.mode & 0o777,
        tmp_st_after.mode & 0o777,
    );

    var priv_st: linux.Statx = undefined;
    try t.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.statx(
            linux.AT.FDCWD,
            priv_dir,
            linux.AT.SYMLINK_NOFOLLOW,
            .{ .MODE = true },
            &priv_st,
        ))),
    );
    try t.expectEqual(@as(u16, 0o700), priv_st.mode & 0o777);

    // DSX-049: ensurePrivateDir & FileLock refuse symlinks via O_NOFOLLOW.
    const sym_tgt_dir = "/tmp/diosix-test-sym-tgt-dir";
    const sym_dir = "/tmp/diosix-test-sym-dir";
    _ = linux.unlink(sym_dir);
    _ = linux.rmdir(sym_tgt_dir);
    _ = linux.mkdir(sym_tgt_dir, 0o755);
    _ = linux.chmod(sym_tgt_dir, 0o755);
    defer {
        _ = linux.unlink(sym_dir);
        _ = linux.rmdir(sym_tgt_dir);
    }
    _ = linux.symlink(sym_tgt_dir, sym_dir);
    ensurePrivateDir(sym_dir);
    var tgt_st: linux.Statx = undefined;
    try t.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.statx(
            linux.AT.FDCWD,
            sym_tgt_dir,
            linux.AT.SYMLINK_NOFOLLOW,
            .{ .MODE = true },
            &tgt_st,
        ))),
    );
    try t.expectEqual(@as(u16, 0o755), tgt_st.mode & 0o777);

    const sym_lock_tgt = "/tmp/diosix-test-sym-lock-tgt";
    const sym_lock = "/tmp/diosix-test-sym-lock";
    _ = linux.unlink(sym_lock);
    _ = linux.unlink(sym_lock_tgt);
    defer {
        _ = linux.unlink(sym_lock);
        _ = linux.unlink(sym_lock_tgt);
    }
    try writePrivateFile(sym_lock_tgt, "keep");
    _ = linux.symlink(sym_lock_tgt, sym_lock);
    try t.expectError(error.LockFailed, FileLock.acquireExclusive(sym_lock));
}
