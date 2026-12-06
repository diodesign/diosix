// Zero-TOCTOU Single-Read Directory Tree Loader for Mission Bundles.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const skills = @import("../../agent/skills.zig");
const charter_mod = @import("../../charter.zig");
const common = @import("../../common.zig");
const contract = @import("../contract.zig");

pub const MAX_BUNDLE_TOTAL_BYTES: usize = 1024 * 1024;
pub const MAX_BUNDLE_FILE_BYTES: usize = 256 * 1024;

pub const BundleFile = struct {
    rel_path: []u8,
    bytes: []u8,
    sha384_hex: [charter_mod.SHA384_HEX_LEN]u8,

    pub fn deinit(self: *BundleFile, allocator: std.mem.Allocator) void {
        allocator.free(self.rel_path);
        allocator.free(self.bytes);
    }
};

pub const LoadedBundle = struct {
    charter_bytes: []u8,
    files: std.ArrayList(BundleFile) = .empty,
    total_bytes: usize = 0,

    pub fn deinit(self: *LoadedBundle, allocator: std.mem.Allocator) void {
        allocator.free(self.charter_bytes);
        for (self.files.items) |*f| f.deinit(allocator);
        self.files.deinit(allocator);
    }

    pub fn findFile(
        self: *const LoadedBundle,
        rel_path: []const u8,
    ) ?*const BundleFile {
        for (self.files.items) |*f| {
            if (std.mem.eql(u8, f.rel_path, rel_path)) return f;
        }
        return null;
    }
};

fn readRegularEntry(
    allocator: std.mem.Allocator,
    dir_fd: i32,
    name: []const u8,
    rel_path: []const u8,
    bundle: *LoadedBundle,
) !void {
    if (!contract.isSafeBundleRelPath(rel_path)) {
        return error.InvalidBundleEntry;
    }
    if (bundle.files.items.len >= charter_mod.MAX_BUNDLE_FILES) {
        return error.TooManyBundleFiles;
    }
    const data = try skills.readRegularFileNoFollow(
        allocator,
        dir_fd,
        name,
        MAX_BUNDLE_FILE_BYTES,
    );
    errdefer allocator.free(data);
    if (bundle.total_bytes + data.len > MAX_BUNDLE_TOTAL_BYTES) {
        return error.BundleTooLarge;
    }
    if (!std.unicode.utf8ValidateSlice(data)) return error.InvalidUtf8;

    const rel_copy = try allocator.dupe(u8, rel_path);
    errdefer allocator.free(rel_copy);
    var hex: [charter_mod.SHA384_HEX_LEN]u8 = undefined;
    _ = common.sha384Hex(data, &hex);
    try bundle.files.append(allocator, .{
        .rel_path = rel_copy,
        .bytes = data,
        .sha384_hex = hex,
    });
    bundle.total_bytes += data.len;
}

fn collectSkillSubdir(
    allocator: std.mem.Allocator,
    skill_fd: i32,
    skill_name: []const u8,
    subdir_name: []const u8,
    bundle: *LoadedBundle,
) !void {
    const sub_fd = try skills.openDirNoFollow(skill_fd, subdir_name);
    defer _ = linux.close(sub_fd);

    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    while (true) {
        const rc: isize = @bitCast(linux.getdents64(sub_fd, &dbuf, dbuf.len));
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
            if (std.mem.eql(u8, dname, ".") or std.mem.eql(u8, dname, "..")) {
                continue;
            }
            if (dname.len == 0 or dname[0] == '.') {
                return error.InvalidBundleEntry;
            }
            const rel = try allocator.print(
                "skills/{s}/{s}/{s}",
                .{ skill_name, subdir_name, dname },
            );
            defer allocator.free(rel);
            if (!contract.isSafeBundleRelPath(rel)) {
                return error.InvalidBundleEntry;
            }
            try readRegularEntry(allocator, sub_fd, dname, rel, bundle);
        }
    }
}

fn collectSkillsTree(
    allocator: std.mem.Allocator,
    root_fd: i32,
    bundle: *LoadedBundle,
) !void {
    const skills_fd = try skills.openDirNoFollow(root_fd, "skills");
    defer _ = linux.close(skills_fd);

    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    while (true) {
        const rc: isize = @bitCast(linux.getdents64(
            skills_fd,
            &dbuf,
            dbuf.len,
        ));
        if (rc <= 0) break;
        const total: usize = @intCast(rc);
        var off: usize = 0;
        while (off < total) {
            const de: *const common.LinuxDirent64 = @ptrCast(@alignCast(
                dbuf[off..].ptr,
            ));
            if (de.d_reclen == 0 or off + de.d_reclen > total) break;
            const sname = skills.direntName(dbuf[off .. off + de.d_reclen]);
            off += de.d_reclen;
            if (std.mem.eql(u8, sname, ".") or std.mem.eql(u8, sname, "..")) {
                continue;
            }
            if (!skills.isValidSkillName(sname)) {
                return error.InvalidSkillName;
            }
            if (skills.isReservedPlatformSkill(sname)) {
                return error.ReservedPlatformSkillShadow;
            }

            const sfd = try skills.openDirNoFollow(skills_fd, sname);
            defer _ = linux.close(sfd);

            var saw_skill_md = false;
            var sbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) =
                undefined;
            while (true) {
                const src: isize = @bitCast(linux.getdents64(
                    sfd,
                    &sbuf,
                    sbuf.len,
                ));
                if (src <= 0) break;
                const stot: usize = @intCast(src);
                var soff: usize = 0;
                while (soff < stot) {
                    const sde: *const common.LinuxDirent64 = @ptrCast(
                        @alignCast(sbuf[soff..].ptr),
                    );
                    if (sde.d_reclen == 0 or soff + sde.d_reclen > stot) break;
                    const ename = skills.direntName(
                        sbuf[soff .. soff + sde.d_reclen],
                    );
                    soff += sde.d_reclen;
                    if (std.mem.eql(u8, ename, ".") or
                        std.mem.eql(u8, ename, ".."))
                    {
                        continue;
                    }
                    if (std.mem.eql(u8, ename, "SKILL.md")) {
                        saw_skill_md = true;
                        const rel = try allocator.print(
                            "skills/{s}/SKILL.md",
                            .{sname},
                        );
                        defer allocator.free(rel);
                        try readRegularEntry(
                            allocator,
                            sfd,
                            ename,
                            rel,
                            bundle,
                        );
                        const bf = bundle.findFile(rel).?;
                        var parsed_sk = try skills.parseSkillMd(
                            allocator,
                            sname,
                            bf.bytes,
                            .mission,
                        );
                        parsed_sk.deinit(allocator);
                    } else if (std.mem.eql(u8, ename, "references") or
                        std.mem.eql(u8, ename, "scripts") or
                        std.mem.eql(u8, ename, "assets"))
                    {
                        try collectSkillSubdir(
                            allocator,
                            sfd,
                            sname,
                            ename,
                            bundle,
                        );
                    } else {
                        return error.UnexpectedBundleEntry;
                    }
                }
            }
            if (!saw_skill_md) return error.MissingSkillMd;
        }
    }
}

fn bundleFileLessThan(_: void, a: BundleFile, b: BundleFile) bool {
    return std.mem.lessThan(u8, a.rel_path, b.rel_path);
}

/// Reads an entire mission bundle directory into memory once using
/// `openat(O_NOFOLLOW)` + `fstat` (zero TOCTOU re-reads).
pub fn readBundleDirectoryOnce(
    allocator: std.mem.Allocator,
    dir_path: []const u8,
) !LoadedBundle {
    const root_fd = try skills.openDirNoFollow(linux.AT.FDCWD, dir_path);
    defer _ = linux.close(root_fd);

    const charter_bytes = try skills.readRegularFileNoFollow(
        allocator,
        root_fd,
        "charter.toml",
        common.MAX_MANIFEST_SIZE,
    );
    var bundle = LoadedBundle{
        .charter_bytes = charter_bytes,
        .total_bytes = charter_bytes.len,
    };
    errdefer bundle.deinit(allocator);

    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    while (true) {
        const rc: isize = @bitCast(linux.getdents64(
            root_fd,
            &dbuf,
            dbuf.len,
        ));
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
                std.mem.eql(u8, dname, "..") or
                std.mem.eql(u8, dname, "charter.toml"))
            {
                continue;
            }
            if (std.mem.eql(u8, dname, "INSTRUCTIONS.md") or
                std.mem.eql(u8, dname, "RULES.md"))
            {
                try readRegularEntry(allocator, root_fd, dname, dname, &bundle);
            } else if (std.mem.eql(u8, dname, "skills")) {
                try collectSkillsTree(allocator, root_fd, &bundle);
            } else {
                return error.UnexpectedBundleEntry;
            }
        }
    }

    std.mem.sort(BundleFile, bundle.files.items, {}, bundleFileLessThan);
    return bundle;
}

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

pub fn unlinkTree(dir_path: []const u8) void {
    var rbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const rz = common.toPathZ(dir_path, &rbuf) orelse return;
    unlinkTreeAt(linux.AT.FDCWD, rz.ptr, 0);
}

test "charter/bundle/reader: declarations compile" {
    std.testing.refAllDecls(@This());
}
