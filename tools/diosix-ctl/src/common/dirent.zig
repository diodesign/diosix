// Aligned, Bounds-Checked Linux `getdents64` Directory Walker.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const output = @import("output.zig");

const MAX_PATH_LEN: usize = output.MAX_PATH_LEN;
const DIRENT_BUF_BYTES: usize = 4096;

pub const LinuxDirent64 = extern struct {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
    d_name: [0]u8,
};

pub const DirentIter = struct {
    buf: []const u8,
    pos: usize = 0,

    pub const Entry = struct {
        name: []const u8,
        d_type: u8,
        d_ino: u64,
    };

    pub fn init(buf: []const u8) DirentIter {
        return .{ .buf = buf, .pos = 0 };
    }

    /// Safely decodes the next `linux_dirent64` record without requiring
    /// pointer alignment and enforcing strict `d_reclen` and NUL bounds.
    pub fn next(self: *DirentIter) ?Entry {
        const name_off = @offsetOf(LinuxDirent64, "d_name");
        if (self.pos >= self.buf.len) return null;
        if (self.buf.len - self.pos < name_off) {
            self.pos = self.buf.len;
            return null;
        }
        const raw = self.buf[self.pos..];
        const dent: *align(1) const LinuxDirent64 = @ptrCast(raw.ptr);
        const reclen: usize = dent.d_reclen;
        if (reclen < name_off + 1 or reclen > raw.len) {
            self.pos = self.buf.len;
            return null;
        }
        const name_field = raw[name_off..reclen];
        const nul_idx = std.mem.indexOfScalar(u8, name_field, 0) orelse {
            self.pos = self.buf.len;
            return null;
        };
        const out = Entry{
            .name = name_field[0..nul_idx],
            .d_type = dent.d_type,
            .d_ino = dent.d_ino,
        };
        self.pos += reclen;
        return out;
    }
};

pub const DirReader = struct {
    fd: i32,
    buf: [DIRENT_BUF_BYTES]u8 align(@alignOf(LinuxDirent64)) = undefined,
    iter: DirentIter = DirentIter.init(&.{}),

    pub fn open(dir_path: []const u8) ?DirReader {
        var z_buf: [MAX_PATH_LEN]u8 = undefined;
        const z = output.toPathZ(dir_path, &z_buf) orelse return null;
        const rc: isize = @bitCast(linux.open(
            z.ptr,
            .{
                .ACCMODE = .RDONLY,
                .DIRECTORY = true,
                .NOFOLLOW = true,
                .CLOEXEC = true,
            },
            0,
        ));
        if (rc < 0) return null;
        return .{ .fd = @intCast(rc) };
    }

    pub fn close(self: *DirReader) void {
        if (self.fd >= 0) {
            _ = linux.close(self.fd);
            self.fd = -1;
        }
    }

    pub fn next(self: *DirReader) ?DirentIter.Entry {
        while (true) {
            if (self.iter.next()) |e| return e;
            const nread_res = linux.getdents64(
                self.fd,
                &self.buf,
                self.buf.len,
            );
            const nread: isize = @bitCast(nread_res);
            if (nread <= 0) return null;
            const total: usize = @intCast(nread);
            if (total > self.buf.len) return null;
            self.iter = DirentIter.init(self.buf[0..total]);
        }
    }

    pub fn nextName(self: *DirReader) ?[]const u8 {
        const e = self.next() orelse return null;
        return e.name;
    }
};

test "DSX-087: DirentIter handles unaligned buffers and corrupt d_reclen" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    var raw_unaligned: [65]u8 = @splat(0);
    const slice = raw_unaligned[1..]; // Deliberately 1-byte misaligned.
    const name_off = @offsetOf(LinuxDirent64, "d_name");
    std.mem.writeInt(u64, slice[0..8], 42, .little);
    std.mem.writeInt(u16, slice[16..18], @intCast(name_off + 6), .little);
    slice[18] = 8;
    @memcpy(slice[name_off .. name_off + 5], "a.img");
    slice[name_off + 5] = 0;

    // Second record with d_reclen == 0 must terminate iteration cleanly.
    const p2 = name_off + 6;
    std.mem.writeInt(u16, slice[p2 + 16 .. p2 + 18], 0, .little);

    var it = DirentIter.init(slice);
    const e1 = it.next().?;
    try t.expectEqualStrings("a.img", e1.name);
    try t.expectEqual(@as(u64, 42), e1.d_ino);
    try t.expect(it.next() == null);

    // Out-of-bounds d_reclen must also terminate cleanly.
    std.mem.writeInt(u16, slice[p2 + 16 .. p2 + 18], 9999, .little);
    var it2 = DirentIter.init(slice);
    try t.expect(it2.next() != null);
    try t.expect(it2.next() == null);
}
