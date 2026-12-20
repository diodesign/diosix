// Safe Confined Directory Tree Removal Helper for Mission Bundles.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const skills = @import("../../agent/skills.zig");
const common = @import("../../common.zig");

/// Removes a directory entry or subtree at `parent_fd`/`name_z` without
/// following symlinks. Returns true when an entry/directory was removed
/// (DSX-100: avoids redundant AT.REMOVEDIR breaking retry loops early).
pub fn unlinkTreeAt(parent_fd: i32, name_z: [*:0]const u8, depth: usize) bool {
    if (depth > 16) return false;
    const name = std.mem.span(name_z);
    const fd = skills.openDirNoFollow(parent_fd, name) catch {
        const urc: isize = @bitCast(linux.unlinkat(parent_fd, name_z, 0));
        return urc >= 0;
    };
    defer _ = linux.close(fd);

    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    var removed_any = false;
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
                    removed_any = true;
                } else if (unlinkTreeAt(fd, nz.ptr, depth + 1)) {
                    deleted_any = true;
                    removed_any = true;
                }
            }
        }
        if (!saw_entry or !deleted_any) break;
    }
    const rrc: isize = @bitCast(
        linux.unlinkat(parent_fd, name_z, linux.AT.REMOVEDIR),
    );
    return rrc >= 0 or removed_any;
}

/// Removes a directory tree without following symlinks, bounded to depth 16.
pub fn unlinkTree(dir_path: []const u8) void {
    var rbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const rz = common.toPathZ(dir_path, &rbuf) orelse return;
    _ = unlinkTreeAt(linux.AT.FDCWD, rz.ptr, 0);
}

test "charter/bundle/unlink: unlinkTree removes nested multi-subdir trees" {
    std.testing.refAllDecls(@This());
    const root = ".zig-cache/test-bundle-unlink";
    const s1 = root ++ "/a/deep";
    const s2 = root ++ "/b/deep";
    common.ensureDirRecursive(s1);
    common.ensureDirRecursive(s2);
    try common.writeFile(s1 ++ "/x.txt", "ok");
    try common.writeFile(s2 ++ "/y.txt", "ok");
    unlinkTree(root);
    try std.testing.expect(!common.fileExistsPath(s1 ++ "/x.txt"));
    try std.testing.expect(!common.fileExistsPath(s2 ++ "/y.txt"));
    try std.testing.expect(!common.fileExistsPath(root));
}
