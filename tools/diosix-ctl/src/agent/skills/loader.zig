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
    const rc: isize = @bitCast(linux.openat(
        parent_fd,
        pz.ptr,
        .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        },
        0,
    ));
    if (rc < 0) return error.FileNotFound;
    return @intCast(rc);
}

pub fn readRegularFileNoFollow(
    allocator: std.mem.Allocator,
    dir_fd: i32,
    rel_name: []const u8,
    max_bytes: usize,
) ![]u8 {
    var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const rz = common.toPathZ(rel_name, &z_buf) orelse
        return error.PathTooLong;
    const fd_s: isize = @bitCast(linux.openat(
        dir_fd,
        rz.ptr,
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    ));
    if (fd_s < 0) return error.FileNotFound;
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
    errdefer out.deinit(allocator);
    try out.ensureTotalCapacity(allocator, cap + 1);

    var chunk: [4096]u8 = undefined;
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

fn findSkillDirFd(
    builtin_dir: []const u8,
    mission_dir: []const u8,
    name: []const u8,
) !i32 {
    if (!skills.isValidSkillName(name)) return error.InvalidSkillName;
    if (openDirNoFollow(linux.AT.FDCWD, builtin_dir)) |bfd| {
        defer _ = linux.close(bfd);
        if (openDirNoFollow(bfd, name)) |sfd| return sfd else |_| {}
    } else |_| {}

    if (!skills.isReservedPlatformSkill(name)) {
        if (openDirNoFollow(linux.AT.FDCWD, mission_dir)) |mfd| {
            defer _ = linux.close(mfd);
            if (openDirNoFollow(mfd, name)) |sfd| return sfd else |_| {}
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
    const sfd = try findSkillDirFd(builtin_dir, mission_dir, name);
    defer _ = linux.close(sfd);
    const raw = try readRegularFileNoFollow(
        allocator,
        sfd,
        "SKILL.md",
        MAX_SKILL_BODY_BYTES,
    );
    defer allocator.free(raw);
    const src: SkillSource = if (skills.isReservedPlatformSkill(name))
        .builtin
    else
        .mission;
    return skills.parseSkillMd(allocator, name, raw, src);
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
    const sfd = try findSkillDirFd(builtin_dir, mission_dir, name);
    defer _ = linux.close(sfd);

    const slash = std.mem.indexOfScalar(u8, rel_subpath, '/') orelse
        return error.InvalidPath;
    const sub_dir = rel_subpath[0..slash];
    const rest = rel_subpath[slash + 1 ..];
    const sub_fd = try openDirNoFollow(sfd, sub_dir);
    defer _ = linux.close(sub_fd);

    const bytes = try readRegularFileNoFollow(
        allocator,
        sub_fd,
        rest,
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
    common.ensureDirRecursive(root_dir ++ "/builtin/demo-skill/references");
    defer _ = linux.rmdir(root_dir ++ "/builtin/demo-skill/references");
    defer _ = linux.unlink(root_dir ++ "/builtin/demo-skill/SKILL.md");
    defer _ = linux.unlink(
        root_dir ++ "/builtin/demo-skill/references/link.md",
    );
    defer _ = linux.rmdir(root_dir ++ "/builtin/demo-skill");
    defer _ = linux.rmdir(root_dir ++ "/builtin");
    defer _ = linux.rmdir(root_dir);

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
    _ = linux.symlink(
        "/etc/passwd",
        root_dir ++ "/builtin/demo-skill/references/link.md",
    );
    const list = try listSkillsFromDirs(
        alloc,
        root_dir ++ "/builtin",
        root_dir ++ "/missing",
        "*",
    );
    defer freeSkills(alloc, list);
    try t.expectEqual(@as(usize, 1), list.len);
    try t.expectError(
        error.FileNotFound,
        readSkillRefFromDirs(
            alloc,
            root_dir ++ "/builtin",
            root_dir ++ "/missing",
            "demo-skill",
            "references/link.md",
            "*",
        ),
    );
}
