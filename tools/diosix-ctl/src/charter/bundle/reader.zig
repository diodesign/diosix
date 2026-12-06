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
pub const unlink = @import("unlink.zig");

pub const unlinkTree = unlink.unlinkTree;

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

const TopEntryKind = enum {
    @".",
    @"..",
    @"charter.toml",
    @"INSTRUCTIONS.md",
    @"RULES.md",
    @"swarm.toml",
    skills,
    prompts,
    startup,
};

const RoleTreeSpec = struct {
    dir_name: []const u8,
    root_file: []const u8,
    suffix: []const u8,
};

const PROMPTS_TREE = RoleTreeSpec{
    .dir_name = "prompts",
    .root_file = "root.md",
    .suffix = ".md",
};

const STARTUP_TREE = RoleTreeSpec{
    .dir_name = "startup",
    .root_file = "root.sh",
    .suffix = ".sh",
};

fn isValidRoleFilename(fname: []const u8, suffix: []const u8) bool {
    if (fname.len <= suffix.len or fname[0] == '.') return false;
    if (!std.mem.endsWith(u8, fname, suffix)) return false;
    const stem = fname[0 .. fname.len - suffix.len];
    return common.isValidVmIdentifier(stem);
}

fn collectRoleSubdir(
    allocator: std.mem.Allocator,
    parent_fd: i32,
    top_dir: []const u8,
    sub_name: []const u8,
    suffix: []const u8,
    bundle: *LoadedBundle,
) !void {
    const sub_fd = try skills.openDirNoFollow(parent_fd, sub_name);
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
            if (!isValidRoleFilename(dname, suffix)) {
                return error.UnexpectedBundleEntry;
            }
            const rel = try allocator.print(
                "{s}/{s}/{s}",
                .{ top_dir, sub_name, dname },
            );
            defer allocator.free(rel);
            try readRegularEntry(allocator, sub_fd, dname, rel, bundle);
        }
    }
}

fn collectRoleTree(
    allocator: std.mem.Allocator,
    root_fd: i32,
    spec: RoleTreeSpec,
    bundle: *LoadedBundle,
) !void {
    const tree_fd = try skills.openDirNoFollow(root_fd, spec.dir_name);
    defer _ = linux.close(tree_fd);

    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    while (true) {
        const rc: isize = @bitCast(linux.getdents64(
            tree_fd,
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
            if (std.mem.eql(u8, dname, ".") or std.mem.eql(u8, dname, "..")) {
                continue;
            }
            if (std.mem.eql(u8, dname, spec.root_file)) {
                const rel = try allocator.print(
                    "{s}/{s}",
                    .{ spec.dir_name, dname },
                );
                defer allocator.free(rel);
                try readRegularEntry(allocator, tree_fd, dname, rel, bundle);
            } else if (std.mem.eql(u8, dname, "stewards") or
                std.mem.eql(u8, dname, "units"))
            {
                try collectRoleSubdir(
                    allocator,
                    tree_fd,
                    spec.dir_name,
                    dname,
                    spec.suffix,
                    bundle,
                );
            } else {
                return error.UnexpectedBundleEntry;
            }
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
            const kind = std.meta.stringToEnum(TopEntryKind, dname) orelse
                return error.UnexpectedBundleEntry;
            switch (kind) {
                .@".", .@"..", .@"charter.toml" => continue,
                .@"INSTRUCTIONS.md", .@"RULES.md", .@"swarm.toml" => {
                    try readRegularEntry(
                        allocator,
                        root_fd,
                        dname,
                        dname,
                        &bundle,
                    );
                },
                .skills => try collectSkillsTree(allocator, root_fd, &bundle),
                .prompts => try collectRoleTree(
                    allocator,
                    root_fd,
                    PROMPTS_TREE,
                    &bundle,
                ),
                .startup => try collectRoleTree(
                    allocator,
                    root_fd,
                    STARTUP_TREE,
                    &bundle,
                ),
            }
        }
    }

    std.mem.sort(BundleFile, bundle.files.items, {}, bundleFileLessThan);
    return bundle;
}

test "charter/bundle/reader: loads swarm.toml, prompts, startup scripts" {
    std.testing.refAllDecls(@This());
    _ = unlink;
    const t = std.testing;
    try t.expect(isValidRoleFilename("ops-steward.md", ".md"));
    try t.expect(!isValidRoleFilename(".hidden.sh", ".sh"));
    try t.expect(!isValidRoleFilename("bad..id.sh", ".sh"));

    const bdir = ".zig-cache/test-reader-appliance";
    unlinkTree(bdir);
    defer unlinkTree(bdir);
    common.ensureDirRecursive(bdir ++ "/prompts/stewards");
    common.ensureDirRecursive(bdir ++ "/startup/stewards");
    try common.writeFile(bdir ++ "/charter.toml", "[charter]\nid = \"t\"\n");
    try common.writeFile(bdir ++ "/swarm.toml", "[swarm]\nname = \"t\"\n");
    try common.writeFile(bdir ++ "/prompts/root.md", "Root prompt\n");
    try common.writeFile(
        bdir ++ "/prompts/stewards/ops-steward.md",
        "Ops prompt\n",
    );
    try common.writeFile(bdir ++ "/startup/root.sh", "#!/bin/sh\necho root\n");
    try common.writeFile(
        bdir ++ "/startup/stewards/ops-steward.sh",
        "#!/bin/sh\necho ops\n",
    );

    var b = try readBundleDirectoryOnce(t.allocator, bdir);
    defer b.deinit(t.allocator);
    try t.expectEqual(@as(usize, 5), b.files.items.len);
    try t.expect(b.findFile("swarm.toml") != null);
    try t.expect(b.findFile("prompts/root.md") != null);
    try t.expect(b.findFile("prompts/stewards/ops-steward.md") != null);
    try t.expect(b.findFile("startup/root.sh") != null);
    try t.expect(b.findFile("startup/stewards/ops-steward.sh") != null);
}
