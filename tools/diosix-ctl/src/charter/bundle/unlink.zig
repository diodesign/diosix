// Safe Confined Directory Tree Removal Helper for Mission Bundles.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const skills = @import("../../agent/skills.zig");
const common = @import("../../common.zig");

fn unlinkTreeAt(parent_fd: i32, name_z: [*:0]const u8, depth: usize) void {
    if (depth > 16) return;
    const name = std.mem.span(name_z);
    const fd = skills.openDirNoFollow(parent_fd, name) catch {
        _ = linux.unlinkat(parent_fd, name_z, 0);
        return;
    };
    defer _ = linux.close(fd);

    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    var pass: usize = 0;
    while (pass < 64) : (pass += 1) {
        _ = linux.lseek(fd, 0, linux.SEEK.SET);
        var saw_entry = false;
        var deleted_any = false;
        while (true) {
            const rc: isize = @bitCast(linux.getdents64(fd, &dbuf, dbuf.len));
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
                if (std.mem.eql(u8, dname, ".") or
                    std.mem.eql(u8, dname, ".."))
                {
                    continue;
                }
                saw_entry = true;
                var nz_buf: [256]u8 = undefined;
                const nz = common.toPathZ(dname, &nz_buf) orelse continue;
                const urc: isize = @bitCast(linux.unlinkat(fd, nz.ptr, 0));
                if (urc >= 0) {
                    deleted_any = true;
                } else {
                    unlinkTreeAt(fd, nz.ptr, depth + 1);
                    const rrc: isize = @bitCast(
                        linux.unlinkat(fd, nz.ptr, linux.AT.REMOVEDIR),
                    );
                    if (rrc >= 0) deleted_any = true;
                }
            }
        }
        if (!saw_entry or !deleted_any) break;
    }
    _ = linux.unlinkat(parent_fd, name_z, linux.AT.REMOVEDIR);
}

/// Removes a directory tree without following symlinks, bounded to depth 16.
pub fn unlinkTree(dir_path: []const u8) void {
    var rbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const rz = common.toPathZ(dir_path, &rbuf) orelse return;
    unlinkTreeAt(linux.AT.FDCWD, rz.ptr, 0);
}

test "charter/bundle/unlink: unlinkTree removes test scratch dir" {
    std.testing.refAllDecls(@This());
    const p = ".zig-cache/test-bundle-unlink/sub";
    common.ensureDirRecursive(p);
    try common.writeFile(p ++ "/x.txt", "ok");
    unlinkTree(".zig-cache/test-bundle-unlink");
    try std.testing.expect(!common.fileExistsPath(p ++ "/x.txt"));
}
