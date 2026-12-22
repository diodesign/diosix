// Symlink-Safe Component-Wise Mission Bundle Readers & Skill Pruner (GAP-085).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const skills_loader = @import("../../agent/skills/loader.zig");
const unlink = @import("../../charter/bundle/unlink.zig");
const common = @import("../../common.zig");

/// Reads `rel` under `base_dir` walking every directory component with
/// `O_DIRECTORY | O_NOFOLLOW` and leaf `O_NOFOLLOW` + `S_ISREG` (`GAP-085`).
pub fn readRelFileNoFollowAlloc(
    allocator: std.mem.Allocator,
    base_dir: []const u8,
    rel: []const u8,
    max_bytes: usize,
) ![]u8 {
    const base_fd = try skills_loader.openAbsoluteDirNoFollow(base_dir);
    defer _ = linux.close(base_fd);
    if (std.mem.lastIndexOfScalar(u8, rel, '/')) |slash| {
        const sub_dir = rel[0..slash];
        const leaf = rel[slash + 1 ..];
        const dir_fd = try skills_loader.openPathDirComponentsNoFollow(
            base_fd,
            sub_dir,
        );
        defer _ = linux.close(dir_fd);
        return skills_loader.readRegularFileNoFollowStrict(
            allocator,
            dir_fd,
            leaf,
            max_bytes,
        );
    }
    return skills_loader.readRegularFileNoFollowStrict(
        allocator,
        base_fd,
        rel,
        max_bytes,
    );
}

pub fn readAbsFileNoFollowAlloc(
    allocator: std.mem.Allocator,
    abs_path: []const u8,
    max_bytes: usize,
) ![]u8 {
    if (abs_path.len < 2 or abs_path[0] != '/') return error.InvalidPath;
    const slash = std.mem.lastIndexOfScalar(u8, abs_path, '/') orelse
        return error.InvalidPath;
    const dir_p = if (slash == 0) "/" else abs_path[0..slash];
    const leaf = abs_path[slash + 1 ..];
    return readRelFileNoFollowAlloc(allocator, dir_p, leaf, max_bytes);
}

/// Prunes any skill directory under `<bundle_dir>/skills/` not in `allowed`.
pub fn pruneRevokedSkills(
    bundle_fd: i32,
    allowed: []const []const u8,
) void {
    const sfd_s: isize = @bitCast(linux.openat(
        bundle_fd,
        "skills",
        .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        },
        0,
    ));
    if (sfd_s < 0) return;
    const sfd: i32 = @intCast(sfd_s);
    defer _ = linux.close(sfd);

    var dbuf: [4096]u8 align(@alignOf(linux.dirent64)) = undefined;
    while (true) {
        const n_s: isize = @bitCast(linux.getdents64(sfd, &dbuf, dbuf.len));
        if (n_s <= 0) break;
        const n: usize = @intCast(n_s);
        var pos: usize = 0;
        while (pos < n) {
            const ent: *const linux.dirent64 = @ptrCast(@alignCast(&dbuf[pos]));
            pos += ent.reclen;
            const name_ptr: [*:0]const u8 = @ptrCast(&ent.name);
            const nm = std.mem.sliceTo(name_ptr, 0);
            if (std.mem.eql(u8, nm, ".") or std.mem.eql(u8, nm, "..")) {
                continue;
            }
            var keep = false;
            for (allowed) |sk| {
                if (std.mem.eql(u8, nm, sk)) {
                    keep = true;
                    break;
                }
            }
            if (!keep) {
                var nz: [256]u8 = undefined;
                if (common.toPathZ(nm, &nz)) |z| {
                    _ = unlink.unlinkTreeAt(sfd, z.ptr, 0);
                    _ = linux.unlinkat(sfd, z.ptr, 0);
                }
            }
        }
    }
}

test "pkg/mission/io: rejects symlinks during component-wise O_NOFOLLOW read" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const base = "/tmp/dsx-mission-io-test";
    _ = linux.unlink(base ++ "/sym.md");
    _ = linux.unlink(base ++ "/real.md");
    _ = linux.rmdir(base);
    _ = linux.mkdir(base, 0o700);
    defer {
        _ = linux.unlink(base ++ "/sym.md");
        _ = linux.unlink(base ++ "/real.md");
        _ = linux.rmdir(base);
    }
    try common.writePrivateFile(base ++ "/real.md", "ok");
    _ = linux.symlink(base ++ "/real.md", base ++ "/sym.md");
    const got = try readRelFileNoFollowAlloc(t.allocator, base, "real.md", 64);
    defer t.allocator.free(got);
    try t.expectEqualStrings("ok", got);
    try t.expectError(
        error.SymlinkBlocked,
        readRelFileNoFollowAlloc(t.allocator, base, "sym.md", 64),
    );
}
