// Confined Filesystem Loader for agentskills.io SKILL.md and References.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const skills = @import("../skills.zig");

const SkillEntry = skills.SkillEntry;
const SkillSource = skills.SkillSource;
const MAX_SKILL_BODY_BYTES = skills.MAX_SKILL_BODY_BYTES;
const MAX_SKILL_REF_BYTES = skills.MAX_SKILL_REF_BYTES;
const MAX_SKILLS_LOADED = skills.MAX_SKILLS_LOADED;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub fn direntName(entry_bytes: []const u8) []const u8 {
    const off = @offsetOf(common.LinuxDirent64, "d_name");
    if (entry_bytes.len <= off) return "";
    return std.mem.sliceTo(entry_bytes[off..], 0);
}

pub fn openDirNoFollow(parent_fd: i32, path: []const u8) !i32 {
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &z_buf) orelse return error.PathTooLong;
    const rc = linux.openat(
        parent_fd,
        pz.ptr,
        .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        },
        0,
    );
    const signed: isize = @bitCast(rc);
    if (signed < 0) {
        return switch (linux.errno(rc)) {
            .LOOP, .NOTDIR => error.SymlinkBlocked,
            .ACCES, .PERM => error.AccessDenied,
            else => error.FileNotFound,
        };
    }
    return @intCast(signed);
}

/// Walks every directory segment of `rel_dir` one component at a time with
/// `O_DIRECTORY | O_NOFOLLOW` so no intermediate symlink can be traversed.
pub fn openPathDirComponentsNoFollow(
    start_fd: i32,
    rel_dir: []const u8,
) !i32 {
    var cur_fd = try openDirNoFollow(start_fd, ".");
    errdefer _ = linux.close(cur_fd);

    var it = std.mem.splitScalar(u8, rel_dir, '/');
    while (it.next()) |seg| {
        if (seg.len == 0) continue;
        if (std.mem.eql(u8, seg, ".") or std.mem.eql(u8, seg, "..")) {
            return error.InvalidPath;
        }
        const next_fd = try openDirNoFollow(cur_fd, seg);
        _ = linux.close(cur_fd);
        cur_fd = next_fd;
    }
    return cur_fd;
}

/// Walks an absolute directory path from `/` component-by-component with
/// `O_DIRECTORY | O_NOFOLLOW` (DSX-061 / DSX-096).
pub fn openAbsoluteDirNoFollow(abs_dir: []const u8) !i32 {
    if (abs_dir.len == 0 or abs_dir[0] != '/') return error.InvalidPath;
    const root_fd = try openDirNoFollow(linux.AT.FDCWD, "/");
    defer _ = linux.close(root_fd);
    if (abs_dir.len == 1) return openDirNoFollow(linux.AT.FDCWD, "/");
    return openPathDirComponentsNoFollow(root_fd, abs_dir[1..]);
}

pub fn readRegularFileNoFollowStrict(
    allocator: std.mem.Allocator,
    dir_fd: i32,
    rel_name: []const u8,
    max_bytes: usize,
) ![]u8 {
    if (dir_fd != linux.AT.FDCWD and
        std.mem.indexOfScalar(u8, rel_name, '/') != null)
    {
        return error.InvalidPath;
    }
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const rz = common.toPathZ(rel_name, &z_buf) orelse
        return error.PathTooLong;
    const fd_rc = linux.openat(
        dir_fd,
        rz.ptr,
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    const fd_s: isize = @bitCast(fd_rc);
    if (fd_s < 0) {
        return switch (linux.errno(fd_rc)) {
            .NOENT => error.FileNotFound,
            .LOOP => error.SymlinkBlocked,
            .ACCES, .PERM => error.AccessDenied,
            else => error.ReadFailed,
        };
    }
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const sx = linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true, .SIZE = true },
        &st,
    );
    if (@as(isize, @bitCast(sx)) < 0) {
        return error.StatFailed;
    }
    if (!st.mask.TYPE or !st.mask.SIZE) return error.StatFailed;
    if (!linux.S.ISREG(@as(linux.mode_t, st.mode))) {
        return error.NotRegularFile;
    }
    if (st.size > max_bytes) {
        return error.FileTooLarge;
    }

    const cap: usize = @intCast(st.size);
    var out = std.ArrayList(u8).empty;
    errdefer {
        std.crypto.secureZero(u8, out.items);
        out.deinit(allocator);
    }
    try out.ensureTotalCapacity(allocator, cap + 1);

    var chunk: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &chunk);
    while (true) {
        const n_s: isize = @bitCast(linux.read(fd, &chunk, chunk.len));
        if (n_s == E_INTR) continue;
        if (n_s < 0) return error.ReadFailed;
        if (n_s == 0) break;
        const n: usize = @intCast(n_s);
        if (out.items.len + n > max_bytes) return error.FileTooLarge;
        try out.appendSlice(allocator, chunk[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

pub fn readRegularFileNoFollow(
    allocator: std.mem.Allocator,
    dir_fd: i32,
    rel_name: []const u8,
    max_bytes: usize,
) ![]u8 {
    return readRegularFileNoFollowStrict(
        allocator,
        dir_fd,
        rel_name,
        max_bytes,
    ) catch |err| switch (err) {
        error.SymlinkBlocked => error.FileNotFound,
        else => err,
    };
}

fn scanSkillsRoot(
    allocator: std.mem.Allocator,
    root_path: []const u8,
    source: SkillSource,
    allowed_csv: ?[]const u8,
    out: *std.ArrayList(SkillEntry),
) void {
    const root_fd = openDirNoFollow(linux.AT.FDCWD, root_path) catch return;
    defer _ = linux.close(root_fd);

    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    while (out.items.len < MAX_SKILLS_LOADED) {
        const rc: isize = @bitCast(linux.getdents64(
            root_fd,
            &dbuf,
            dbuf.len,
        ));
        if (rc <= 0) break;
        const total: usize = @intCast(rc);
        var off: usize = 0;
        while (off < total and out.items.len < MAX_SKILLS_LOADED) {
            const de: *const common.LinuxDirent64 = @ptrCast(@alignCast(
                dbuf[off..].ptr,
            ));
            if (de.d_reclen == 0 or off + de.d_reclen > total) break;
            const dname = direntName(dbuf[off .. off + de.d_reclen]);
            off += de.d_reclen;
            if (!skills.isValidSkillName(dname)) continue;
            if (source == .mission and
                skills.isReservedPlatformSkill(dname))
            {
                continue;
            }
            if (!skills.isSkillAllowedByCsv(dname, allowed_csv)) continue;

            var dup = false;
            for (out.items) |existing| {
                if (std.mem.eql(u8, existing.name, dname)) {
                    dup = true;
                    break;
                }
            }
            if (dup) continue;

            const sfd = openDirNoFollow(root_fd, dname) catch continue;
            defer _ = linux.close(sfd);
            const raw = readRegularFileNoFollow(
                allocator,
                sfd,
                "SKILL.md",
                MAX_SKILL_BODY_BYTES,
            ) catch continue;
            defer allocator.free(raw);

            const entry = skills.parseSkillMd(
                allocator,
                dname,
                raw,
                source,
            ) catch continue;
            out.append(allocator, entry) catch {
                var mut = entry;
                mut.deinit(allocator);
                return;
            };
        }
    }
}

pub fn listSkillsFromDirs(
    allocator: std.mem.Allocator,
    builtin_dir: []const u8,
    mission_dir: []const u8,
    allowed_csv: ?[]const u8,
) ![]SkillEntry {
    var list = std.ArrayList(SkillEntry).empty;
    errdefer {
        for (list.items) |*s| s.deinit(allocator);
        list.deinit(allocator);
    }
    scanSkillsRoot(allocator, builtin_dir, .builtin, allowed_csv, &list);
    scanSkillsRoot(allocator, mission_dir, .mission, allowed_csv, &list);
    return list.toOwnedSlice(allocator);
}

pub fn listSkills(
    allocator: std.mem.Allocator,
    allowed_csv: ?[]const u8,
) ![]SkillEntry {
    return listSkillsFromDirs(
        allocator,
        sysconfig.BUILTIN_SKILLS_DIR,
        sysconfig.MISSION_SKILLS_DIR,
        allowed_csv,
    );
}

pub fn freeSkills(allocator: std.mem.Allocator, items: []SkillEntry) void {
    for (items) |*s| s.deinit(allocator);
    allocator.free(items);
}

const FoundSkillDir = struct {
    fd: i32,
    source: SkillSource,
};

fn findSkillDirFd(
    builtin_dir: []const u8,
    mission_dir: []const u8,
    name: []const u8,
) !FoundSkillDir {
    if (!skills.isValidSkillName(name)) return error.InvalidSkillName;
    if (openDirNoFollow(linux.AT.FDCWD, builtin_dir)) |bfd| {
        defer _ = linux.close(bfd);
        if (openDirNoFollow(bfd, name)) |sfd| {
            return .{ .fd = sfd, .source = .builtin };
        } else |_| {}
    } else |_| {}

    if (!skills.isReservedPlatformSkill(name)) {
        if (openDirNoFollow(linux.AT.FDCWD, mission_dir)) |mfd| {
            defer _ = linux.close(mfd);
            if (openDirNoFollow(mfd, name)) |sfd| {
                return .{ .fd = sfd, .source = .mission };
            } else |_| {}
        } else |_| {}
    }
    return error.FileNotFound;
}

pub fn readSkillFromDirs(
    allocator: std.mem.Allocator,
    builtin_dir: []const u8,
    mission_dir: []const u8,
    name: []const u8,
    allowed_csv: ?[]const u8,
) !SkillEntry {
    if (!skills.isValidSkillName(name)) return error.InvalidSkillName;
    if (!skills.isSkillAllowedByCsv(name, allowed_csv)) {
        return error.AccessDenied;
    }
    const found = try findSkillDirFd(builtin_dir, mission_dir, name);
    defer _ = linux.close(found.fd);
    const raw = try readRegularFileNoFollow(
        allocator,
        found.fd,
        "SKILL.md",
        MAX_SKILL_BODY_BYTES,
    );
    defer allocator.free(raw);
    return skills.parseSkillMd(allocator, name, raw, found.source);
}

pub fn readSkillRefFromDirs(
    allocator: std.mem.Allocator,
    builtin_dir: []const u8,
    mission_dir: []const u8,
    name: []const u8,
    rel_subpath: []const u8,
    allowed_csv: ?[]const u8,
) ![]u8 {
    if (!skills.isValidSkillName(name)) return error.InvalidSkillName;
    if (!skills.isSkillAllowedByCsv(name, allowed_csv)) {
        return error.AccessDenied;
    }
    if (!skills.isSafeSubpath(rel_subpath)) return error.InvalidPath;
    const found = try findSkillDirFd(builtin_dir, mission_dir, name);
    defer _ = linux.close(found.fd);
    const sfd = found.fd;

    const last_slash = std.mem.lastIndexOfScalar(u8, rel_subpath, '/') orelse
        return error.InvalidPath;
    const dir_part = rel_subpath[0..last_slash];
    const leaf = rel_subpath[last_slash + 1 ..];
    if (leaf.len == 0) return error.InvalidPath;

    const sub_fd = try openPathDirComponentsNoFollow(sfd, dir_part);
    defer _ = linux.close(sub_fd);

    const bytes = try readRegularFileNoFollowStrict(
        allocator,
        sub_fd,
        leaf,
        MAX_SKILL_REF_BYTES,
    );
    errdefer allocator.free(bytes);
    if (!std.unicode.utf8ValidateSlice(bytes) or
        skills.hasControlChars(bytes, true))
    {
        return error.InvalidSkillRefContent;
    }
    return bytes;
}

test "skills/loader: openat O_NOFOLLOW rejects symlinks" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    const root_dir = ".zig-cache/test-skills-nofollow";
    common.ensureDirRecursive(
        root_dir ++ "/builtin/demo-skill/references/nested",
    );
    defer @import("../../charter/bundle/reader.zig").unlinkTree(root_dir);

    const demo_md =
        \\---
        \\name: demo-skill
        \\description: Valid skill.
        \\---
        \\Body.
    ;
    try common.writeFile(
        root_dir ++ "/builtin/demo-skill/SKILL.md",
        demo_md,
    );
    try common.writeFile(
        root_dir ++ "/builtin/demo-skill/references/nested/ok.md",
        "safe nested ref\n",
    );
    _ = linux.symlink(
        "/etc/passwd",
        root_dir ++ "/builtin/demo-skill/references/link.md",
    );
    _ = linux.symlink(
        "/etc",
        root_dir ++ "/builtin/demo-skill/references/sub",
    );
    const list = try listSkillsFromDirs(
        alloc,
        root_dir ++ "/builtin",
        root_dir ++ "/missing",
        "*",
    );
    defer freeSkills(alloc, list);
    try t.expectEqual(@as(usize, 1), list.len);
    var sk = try readSkillFromDirs(
        alloc,
        root_dir ++ "/builtin",
        root_dir ++ "/missing",
        "demo-skill",
        "*",
    );
    defer sk.deinit(alloc);
    try t.expectEqual(SkillSource.builtin, sk.source);
    // Leaf symlink blocked.
    try t.expectError(
        error.SymlinkBlocked,
        readSkillRefFromDirs(
            alloc,
            root_dir ++ "/builtin",
            root_dir ++ "/missing",
            "demo-skill",
            "references/link.md",
            "*",
        ),
    );
    // DSX-061: intermediate directory symlink traversal blocked.
    try t.expectError(
        error.SymlinkBlocked,
        readSkillRefFromDirs(
            alloc,
            root_dir ++ "/builtin",
            root_dir ++ "/missing",
            "demo-skill",
            "references/sub/passwd",
            "*",
        ),
    );
    // Legitimate nested non-symlink reference still works.
    const ok_ref = try readSkillRefFromDirs(
        alloc,
        root_dir ++ "/builtin",
        root_dir ++ "/missing",
        "demo-skill",
        "references/nested/ok.md",
        "*",
    );
    defer alloc.free(ok_ref);
    try t.expectEqualStrings("safe nested ref\n", ok_ref);
}
