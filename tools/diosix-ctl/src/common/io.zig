// Safe Bounded File I/O, Symlink-Hardened Appends, and Aligned Dirent Walker.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const dirent = @import("dirent.zig");
const flock = @import("flock.zig");
const output = @import("output.zig");

pub const MAX_PATH_LEN: usize = output.MAX_PATH_LEN;
pub const DEV_MEM_PAGE_SIZE: usize = 4096;
pub const PRIVATE_FILE_MODE: usize = flock.PRIVATE_FILE_MODE;

pub const LinuxDirent64 = dirent.LinuxDirent64;
pub const DirentIter = dirent.DirentIter;
pub const DirReader = dirent.DirReader;

const PROBE_BUF_BYTES: usize = 4096;

fn readRetry(fd: i32, dst: []u8) !usize {
    while (true) {
        const rc = linux.read(fd, dst.ptr, dst.len);
        const signed_rc: isize = @bitCast(rc);
        if (signed_rc < 0) {
            if (linux.errno(rc) == .INTR) continue;
            return error.ReadFailed;
        }
        return @intCast(signed_rc);
    }
}

fn allocAnonPages(bytes: usize) ![*]u8 {
    const alloc_size = std.mem.alignForward(usize, bytes, DEV_MEM_PAGE_SIZE);
    const res = linux.mmap(
        null,
        alloc_size,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
        -1,
        0,
    );
    if (linux.errno(res) != .SUCCESS) return error.OutOfMemory;
    return @ptrFromInt(res);
}

fn trimOrFreeAnonPages(
    buf: [*]u8,
    mapped_cap: usize,
    used_len: usize,
) []u8 {
    if (used_len == 0) {
        if (mapped_cap > 0) _ = linux.munmap(buf, mapped_cap);
        return @constCast(&[_]u8{});
    }
    const used_alloc = std.mem.alignForward(usize, used_len, DEV_MEM_PAGE_SIZE);
    if (used_alloc < mapped_cap) {
        _ = linux.munmap(buf + used_alloc, mapped_cap - used_alloc);
    }
    return buf[0..used_len];
}

fn checkEofOrTooLarge(fd: i32) !void {
    var extra: [1]u8 = undefined;
    const n = try readRetry(fd, &extra);
    if (n > 0) return error.FileTooLarge;
}

/// Reads a regular file or procfs/sysfs pseudo-file up to `max_size` bytes
/// into an anonymous private mapping via bounded `read(2)` loops.
/// Eliminates file-backed `mmap` `SIGBUS` crashes on concurrent truncation,
/// avoids mapping `max_size` on 0-byte files, rejects FIFOs/devices via
/// `O_NONBLOCK` + `statx(S_ISREG)`, and returns `error.FileTooLarge` on
/// overflow instead of silently truncating.
pub fn readBinaryFile(path: []const u8, max_size: usize) ![]u8 {
    return readBinaryFileImpl(path, max_size, false);
}

/// Like `readBinaryFile`, but passes `O_NOFOLLOW` so symlinks are rejected
/// (`error.SymlinkNotAllowed`) in addition to non-regular files (`S_ISREG`).
pub fn readBinaryFileNoFollow(path: []const u8, max_size: usize) ![]u8 {
    return readBinaryFileImpl(path, max_size, true);
}

fn readBinaryFileImpl(
    path: []const u8,
    max_size: usize,
    nofollow: bool,
) ![]u8 {
    if (max_size == 0) return @constCast(&[_]u8{});
    if (path.len == 0) return error.FileNotFound;
    var path_buf: [MAX_PATH_LEN]u8 = undefined;
    if (path.len >= path_buf.len) return error.PathTooLong;
    const zpath = output.toPathZ(path, &path_buf) orelse
        return error.InvalidPath;

    const fd_res = linux.open(
        zpath.ptr,
        .{
            .ACCMODE = .RDONLY,
            .CLOEXEC = true,
            .NONBLOCK = true,
            .NOFOLLOW = nofollow,
        },
        0,
    );
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) {
        return switch (linux.errno(fd_res)) {
            .NOENT => error.FileNotFound,
            .LOOP => error.SymlinkNotAllowed,
            else => error.CannotOpenFile,
        };
    }
    const fd: i32 = @intCast(fd_signed);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const st_rc: isize = @bitCast(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .SIZE = true },
        &st,
    ));
    if (st_rc < 0) return error.CannotOpenFile;
    if ((st.mode & linux.S.IFMT) != linux.S.IFREG) {
        return error.CannotOpenFile;
    }

    if (st.size > 0) {
        const known_sz = std.math.cast(usize, st.size) orelse
            return error.FileTooLarge;
        if (known_sz > max_size) return error.FileTooLarge;
        const init_cap = std.mem.alignForward(
            usize,
            known_sz,
            DEV_MEM_PAGE_SIZE,
        );
        var buf = try allocAnonPages(init_cap);
        var mapped_cap = init_cap;
        var total_read: usize = 0;
        var err_cleanup = true;
        defer if (err_cleanup) {
            if (total_read > 0) std.crypto.secureZero(u8, buf[0..total_read]);
            _ = linux.munmap(buf, mapped_cap);
        };

        while (total_read < known_sz) {
            const n = try readRetry(fd, buf[total_read..known_sz]);
            if (n == 0) {
                err_cleanup = false;
                return trimOrFreeAnonPages(buf, mapped_cap, total_read);
            }
            total_read += n;
        }
        // Check whether the file grew concurrently past `st.size`.
        var extra: [1]u8 = undefined;
        const extra_n = try readRetry(fd, &extra);
        if (extra_n == 0) {
            err_cleanup = false;
            return trimOrFreeAnonPages(buf, mapped_cap, total_read);
        }
        if (total_read >= max_size) return error.FileTooLarge;
        // File grew: continue bounded incremental reading up to `max_size`.
        const grown = try continueBoundedRead(
            fd,
            &buf,
            &mapped_cap,
            &total_read,
            extra[0],
            max_size,
        );
        err_cleanup = false;
        return grown;
    }

    // `st.size == 0`: either a 0-byte regular file or a procfs/sysfs file.
    // Probe with a small stack buffer first so 0-byte files allocate nothing.
    var probe: [PROBE_BUF_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &probe);
    const first_lim: usize = @min(probe.len, max_size);
    var probe_len: usize = 0;
    while (probe_len < first_lim) {
        const n = try readRetry(fd, probe[probe_len..first_lim]);
        if (n == 0) break;
        probe_len += n;
    }
    if (probe_len == 0) return @constCast(&[_]u8{});

    const max_aligned = std.mem.alignForward(
        usize,
        max_size,
        DEV_MEM_PAGE_SIZE,
    );
    var mapped_cap: usize = @min(
        std.mem.alignForward(usize, probe_len, DEV_MEM_PAGE_SIZE),
        max_aligned,
    );
    var buf = try allocAnonPages(mapped_cap);
    @memcpy(buf[0..probe_len], probe[0..probe_len]);
    var total_read: usize = probe_len;
    var err_cleanup = true;
    defer if (err_cleanup) {
        if (total_read > 0) std.crypto.secureZero(u8, buf[0..total_read]);
        _ = linux.munmap(buf, mapped_cap);
    };

    if (probe_len < first_lim) {
        // Reached EOF within the initial probe.
        err_cleanup = false;
        return trimOrFreeAnonPages(buf, mapped_cap, total_read);
    }
    if (total_read >= max_size) {
        try checkEofOrTooLarge(fd);
        err_cleanup = false;
        return trimOrFreeAnonPages(buf, mapped_cap, total_read);
    }

    var extra: [1]u8 = undefined;
    const extra_n = try readRetry(fd, &extra);
    if (extra_n == 0) {
        err_cleanup = false;
        return trimOrFreeAnonPages(buf, mapped_cap, total_read);
    }
    const grown = try continueBoundedRead(
        fd,
        &buf,
        &mapped_cap,
        &total_read,
        extra[0],
        max_size,
    );
    err_cleanup = false;
    return grown;
}

fn continueBoundedRead(
    fd: i32,
    buf_ptr: *[*]u8,
    mapped_cap: *usize,
    total_read: *usize,
    first_byte: u8,
    max_size: usize,
) ![]u8 {
    const max_aligned = std.mem.alignForward(
        usize,
        max_size,
        DEV_MEM_PAGE_SIZE,
    );
    var pending_opt: ?u8 = first_byte;
    while (true) {
        if (total_read.* >= mapped_cap.*) {
            if (total_read.* >= max_size) {
                if (pending_opt != null) return error.FileTooLarge;
                try checkEofOrTooLarge(fd);
                return trimOrFreeAnonPages(
                    buf_ptr.*,
                    mapped_cap.*,
                    total_read.*,
                );
            }
            const doubled = std.math.mul(usize, mapped_cap.*, 2) catch
                max_aligned;
            const next_cap = @min(
                std.mem.alignForward(usize, doubled, DEV_MEM_PAGE_SIZE),
                max_aligned,
            );
            const new_buf = try allocAnonPages(next_cap);
            @memcpy(new_buf[0..total_read.*], buf_ptr.*[0..total_read.*]);
            std.crypto.secureZero(u8, buf_ptr.*[0..total_read.*]);
            _ = linux.munmap(buf_ptr.*, mapped_cap.*);
            buf_ptr.* = new_buf;
            mapped_cap.* = next_cap;
        }
        if (pending_opt) |b| {
            buf_ptr.*[total_read.*] = b;
            total_read.* += 1;
            pending_opt = null;
        }
        const limit: usize = @min(mapped_cap.*, max_size);
        if (total_read.* >= limit) {
            if (total_read.* >= max_size) {
                try checkEofOrTooLarge(fd);
                return trimOrFreeAnonPages(
                    buf_ptr.*,
                    mapped_cap.*,
                    total_read.*,
                );
            }
            continue;
        }
        const n = try readRetry(fd, buf_ptr.*[total_read.*..limit]);
        if (n == 0) {
            return trimOrFreeAnonPages(buf_ptr.*, mapped_cap.*, total_read.*);
        }
        total_read.* += n;
    }
}

pub fn unmapBinaryFile(slice: []const u8) void {
    if (slice.len > 0) {
        const alloc_size = std.mem.alignForward(
            usize,
            slice.len,
            DEV_MEM_PAGE_SIZE,
        );
        _ = linux.munmap(@constCast(slice.ptr), alloc_size);
    }
}

pub fn zeroAndUnmapBinaryFile(slice: []u8) void {
    if (slice.len > 0) {
        std.crypto.secureZero(u8, slice);
        unmapBinaryFile(slice);
    }
}

pub fn fileExistsPath(path: [*:0]const u8) bool {
    const fd_res = linux.open(
        path,
        .{ .ACCMODE = .RDONLY, .CLOEXEC = true, .NONBLOCK = true },
        0,
    );
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed >= 0) {
        _ = linux.close(@intCast(fd_signed));
        return true;
    }
    return false;
}

pub fn appendFileLine(path: [*:0]const u8, line: []const u8) !void {
    const flags: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const fd_res = linux.open(path, flags, PRIVATE_FILE_MODE);
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) return error.CannotOpenFile;
    const fd: i32 = @intCast(fd_signed);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const st_rc: isize = @bitCast(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true },
        &st,
    ));
    if (st_rc < 0 or (st.mode & linux.S.IFMT) != linux.S.IFREG) {
        return error.CannotOpenFile;
    }
    const chmod_rc: isize = @bitCast(linux.fchmod(fd, PRIVATE_FILE_MODE));
    if (chmod_rc < 0) return error.CannotOpenFile;

    const need_nl = line.len == 0 or line[line.len - 1] != '\n';
    var owned: ?[]u8 = null;
    defer if (owned) |buf| std.heap.page_allocator.free(buf);
    const payload: []const u8 = if (need_nl) blk: {
        const b = try std.heap.page_allocator.alloc(u8, line.len + 1);
        owned = b;
        @memcpy(b[0..line.len], line);
        b[line.len] = '\n';
        break :blk b;
    } else line;

    var written: usize = 0;
    while (written < payload.len) {
        const rc = linux.write(
            fd,
            payload.ptr + written,
            payload.len - written,
        );
        const signed_rc: isize = @bitCast(rc);
        if (signed_rc < 0 and linux.errno(rc) == .INTR) continue;
        if (signed_rc <= 0) return error.WriteFailed;
        written += @intCast(signed_rc);
    }
}

test "DSX-088 & DSX-049: readBinaryFile and appendFileLine safety" {
    _ = dirent;
    std.testing.refAllDecls(@This());
    const t = std.testing;

    // 1. DSX-088: 0-byte regular file short-circuits cleanly even with 2 GiB
    // max_size (would fail or map 2 GiB anonymously under old code).
    const empty_p = "/tmp/diosix-test-empty-io.bin";
    _ = linux.unlink(empty_p);
    defer _ = linux.unlink(empty_p);
    try flock.writePrivateFile(empty_p, "");
    const empty_data = try readBinaryFile(empty_p, 2048 * 1024 * 1024);
    defer unmapBinaryFile(empty_data);
    try t.expectEqual(@as(usize, 0), empty_data.len);

    // 2. DSX-088: Concurrent truncation after read does NOT cause SIGBUS.
    const trunc_p = "/tmp/diosix-test-trunc-io.bin";
    _ = linux.unlink(trunc_p);
    defer _ = linux.unlink(trunc_p);
    var big_payload: [8192]u8 = @splat('Z');
    try flock.writePrivateFile(trunc_p, &big_payload);
    const loaded = try readBinaryFile(trunc_p, 65536);
    defer unmapBinaryFile(loaded);
    try flock.writePrivateFile(trunc_p, "");
    try t.expectEqual(@as(usize, 8192), loaded.len);
    try t.expectEqual(@as(u8, 'Z'), loaded[8191]);

    // 3. DSX-088: Oversized procfs pseudo-file fails with FileTooLarge instead
    // of silently truncating at max_size.
    try t.expectError(error.FileTooLarge, readBinaryFile("/proc/cmdline", 1));
    const cmdline = try readBinaryFile("/proc/cmdline", 4096);
    defer unmapBinaryFile(cmdline);
    try t.expect(cmdline.len > 0);

    // 4. DSX-049: appendFileLine refuses symlinks via O_NOFOLLOW.
    const tgt = "/tmp/diosix-test-append-tgt";
    const sym = "/tmp/diosix-test-append-sym";
    _ = linux.unlink(tgt);
    _ = linux.unlink(sym);
    defer _ = linux.unlink(tgt);
    defer _ = linux.unlink(sym);
    try flock.writePrivateFile(tgt, "orig\n");
    _ = linux.symlink(tgt, sym);
    try t.expectError(error.CannotOpenFile, appendFileLine(sym, "evil"));
    const after_sym = try readBinaryFile(tgt, 256);
    defer unmapBinaryFile(after_sym);
    try t.expectEqualStrings("orig\n", after_sym);

    // 5. GAP-047 & GAP-053: readBinaryFileNoFollow rejects symlinks, and
    // appendFileLine enforces 0o600 via fchmod on pre-existing files.
    try t.expectError(
        error.SymlinkNotAllowed,
        readBinaryFileNoFollow(sym, 256),
    );
    const nf_data = try readBinaryFileNoFollow(tgt, 256);
    defer unmapBinaryFile(nf_data);
    try t.expectEqualStrings("orig\n", nf_data);
    try flock.writeFileWithMode(tgt, "loose\n", 0o644);
    try appendFileLine(tgt, "tight");
    var st_chk: linux.Statx = undefined;
    const st_r: isize = @bitCast(linux.statx(
        linux.AT.FDCWD,
        tgt,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .MODE = true },
        &st_chk,
    ));
    try t.expect(st_r >= 0);
    try t.expectEqual(@as(u16, 0o600), st_chk.mode & 0o777);
}
