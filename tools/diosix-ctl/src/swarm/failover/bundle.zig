// Verified `charter/bundle/` Path Validation & Collection for Failover Sync.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const skills = @import("../../agent/skills.zig");
const charter_mod = @import("../../charter.zig");
const bundle_reader = @import("../../charter/bundle/reader.zig");
const contract = @import("../../charter/contract.zig");
const common = @import("../../common.zig");

pub const BUNDLE_PREFIX = "charter/bundle/";
pub const MAX_SINGLE_ITEM_BYTES: usize = bundle_reader.MAX_BUNDLE_FILE_BYTES;
pub const MAX_BUNDLE_FILES: usize = contract.MAX_BUNDLE_FILES;
pub const MAX_BUNDLE_TOTAL_BYTES: usize = bundle_reader.MAX_BUNDLE_TOTAL_BYTES;

pub const PackedItem = struct {
    rel_path: []u8,
    data: []u8,
};

fn isValidRoleFile(fname: []const u8, suffix: []const u8) bool {
    if (fname.len <= suffix.len or fname[0] == '.') return false;
    if (!std.mem.endsWith(u8, fname, suffix)) return false;
    return common.isValidVmIdentifier(fname[0 .. fname.len - suffix.len]);
}

/// Validates a relative path beneath `charter/bundle/` against
/// `contract.isSafeBundleRelPath` and the canonical mission bundle topology.
pub fn isAllowedBundleSubPath(sub: []const u8) bool {
    if (!contract.isSafeBundleRelPath(sub)) return false;
    const TopFile = enum {
        @"charter.toml",
        @"swarm.toml",
        @"INSTRUCTIONS.md",
        @"RULES.md",
        @"prompts/root.md",
        @"startup/root.sh",
    };
    if (std.meta.stringToEnum(TopFile, sub) != null) return true;

    if (std.mem.startsWith(u8, sub, "prompts/stewards/")) {
        const rest = sub["prompts/stewards/".len..];
        return std.mem.indexOfScalar(u8, rest, '/') == null and
            isValidRoleFile(rest, ".md");
    }
    if (std.mem.startsWith(u8, sub, "prompts/units/")) {
        const rest = sub["prompts/units/".len..];
        return std.mem.indexOfScalar(u8, rest, '/') == null and
            isValidRoleFile(rest, ".md");
    }
    if (std.mem.startsWith(u8, sub, "startup/stewards/")) {
        const rest = sub["startup/stewards/".len..];
        return std.mem.indexOfScalar(u8, rest, '/') == null and
            isValidRoleFile(rest, ".sh");
    }
    if (std.mem.startsWith(u8, sub, "startup/units/")) {
        const rest = sub["startup/units/".len..];
        return std.mem.indexOfScalar(u8, rest, '/') == null and
            isValidRoleFile(rest, ".sh");
    }
    if (std.mem.startsWith(u8, sub, "skills/")) {
        var it = std.mem.splitScalar(u8, sub["skills/".len..], '/');
        const sname = it.next() orelse return false;
        if (!skills.isValidSkillName(sname)) return false;
        if (skills.isReservedPlatformSkill(sname)) return false;
        const part2 = it.next() orelse return false;
        const part3 = it.next();
        if (it.next() != null) return false;
        if (part3 == null) return std.mem.eql(u8, part2, "SKILL.md");
        const SubDir = enum { references, scripts, assets };
        if (std.meta.stringToEnum(SubDir, part2) == null) return false;
        return part3.?.len > 0 and part3.?[0] != '.';
    }
    return false;
}

fn readRelNoFollow(
    allocator: std.mem.Allocator,
    root_fd: i32,
    rel_sub: []const u8,
) ![]u8 {
    var cur_fd: i32 = root_fd;
    var close_cur = false;
    defer if (close_cur) {
        _ = linux.close(cur_fd);
    };
    var it = std.mem.splitScalar(u8, rel_sub, '/');
    while (it.next()) |seg| {
        const is_last = it.peek() == null;
        if (is_last) {
            return skills.readRegularFileNoFollow(
                allocator,
                cur_fd,
                seg,
                MAX_SINGLE_ITEM_BYTES,
            );
        }
        const next_fd = try skills.openDirNoFollow(cur_fd, seg);
        if (close_cur) _ = linux.close(cur_fd);
        cur_fd = next_fd;
        close_cur = true;
    }
    return error.InvalidBundleEntry;
}

fn appendBundleItem(
    allocator: std.mem.Allocator,
    items: *std.ArrayList(PackedItem),
    bundle_count: *usize,
    bundle_bytes: *usize,
    sub: []const u8,
    data: []u8,
) !void {
    if (!isAllowedBundleSubPath(sub)) {
        allocator.free(data);
        return;
    }
    errdefer allocator.free(data);
    const is_charter = std.mem.eql(u8, sub, "charter.toml");
    if (!is_charter and bundle_count.* >= MAX_BUNDLE_FILES) {
        return error.TooManyBundleFiles;
    }
    const next_bytes = std.math.add(usize, bundle_bytes.*, data.len) catch
        return error.BundleTooLarge;
    if (next_bytes > MAX_BUNDLE_TOTAL_BYTES) {
        return error.BundleTooLarge;
    }
    const rel = try allocator.print("{s}{s}", .{ BUNDLE_PREFIX, sub });
    errdefer allocator.free(rel);
    try items.append(allocator, .{ .rel_path = rel, .data = data });
    if (!is_charter) bundle_count.* += 1;
    bundle_bytes.* = next_bytes;
}

fn walkBundleSubdir(
    allocator: std.mem.Allocator,
    parent_fd: i32,
    rel_prefix: []const u8,
    dir_name: []const u8,
    depth: u8,
    items: *std.ArrayList(PackedItem),
    bundle_count: *usize,
    bundle_bytes: *usize,
) !void {
    if (depth > 3) return;
    const sub_fd = skills.openDirNoFollow(parent_fd, dir_name) catch return;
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
            if (std.mem.eql(u8, dname, ".") or std.mem.eql(u8, dname, "..") or
                dname.len == 0 or dname[0] == '.') continue;
            const sub = if (rel_prefix.len > 0)
                try allocator.print("{s}/{s}", .{ rel_prefix, dname })
            else
                try allocator.dupe(u8, dname);
            defer allocator.free(sub);
            if (isAllowedBundleSubPath(sub)) {
                const data = skills.readRegularFileNoFollow(
                    allocator,
                    sub_fd,
                    dname,
                    MAX_SINGLE_ITEM_BYTES,
                ) catch continue;
                try appendBundleItem(
                    allocator,
                    items,
                    bundle_count,
                    bundle_bytes,
                    sub,
                    data,
                );
            } else {
                try walkBundleSubdir(
                    allocator,
                    sub_fd,
                    sub,
                    dname,
                    depth + 1,
                    items,
                    bundle_count,
                    bundle_bytes,
                );
            }
        }
    }
}

pub fn collectCharterBundleItems(
    allocator: std.mem.Allocator,
    state_dir: []const u8,
    items: *std.ArrayList(PackedItem),
) !void {
    const bdir = try allocator.print("{s}/charter/bundle", .{state_dir});
    defer allocator.free(bdir);
    const bfd = skills.openDirNoFollow(linux.AT.FDCWD, bdir) catch return;
    defer _ = linux.close(bfd);

    var bundle_count: usize = 0;
    var bundle_bytes: usize = 0;

    const charter_bytes = skills.readRegularFileNoFollow(
        allocator,
        bfd,
        "charter.toml",
        MAX_SINGLE_ITEM_BYTES,
    ) catch null;
    if (charter_bytes) |cb| {
        var cb_owned = true;
        errdefer if (cb_owned) allocator.free(cb);
        const parsed = try allocator.create(charter_mod.ParsedCharter);
        defer allocator.destroy(parsed);
        const has_manifest = if (charter_mod.parseCharterTomlInto(cb, parsed))
            parsed.bundle_file_count > 0
        else |_|
            false;
        cb_owned = false;
        try appendBundleItem(
            allocator,
            items,
            &bundle_count,
            &bundle_bytes,
            "charter.toml",
            cb,
        );
        if (has_manifest) {
            for (parsed.bundle_files[0..parsed.bundle_file_count]) |entry| {
                const sub = entry.path();
                if (!isAllowedBundleSubPath(sub)) {
                    return error.InvalidBundleEntry;
                }
                const data = try readRelNoFollow(allocator, bfd, sub);
                var got_hex: [charter_mod.SHA384_HEX_LEN]u8 = undefined;
                _ = common.sha384Hex(data, &got_hex);
                if (!std.mem.eql(u8, &got_hex, &entry.sha384_hex)) {
                    allocator.free(data);
                    return error.BundleDigestMismatch;
                }
                try appendBundleItem(
                    allocator,
                    items,
                    &bundle_count,
                    &bundle_bytes,
                    sub,
                    data,
                );
            }
            return;
        }
    }

    const top_files = [_][]const u8{
        "swarm.toml",
        "INSTRUCTIONS.md",
        "RULES.md",
    };
    for (top_files) |tf| {
        const data = skills.readRegularFileNoFollow(
            allocator,
            bfd,
            tf,
            MAX_SINGLE_ITEM_BYTES,
        ) catch continue;
        try appendBundleItem(
            allocator,
            items,
            &bundle_count,
            &bundle_bytes,
            tf,
            data,
        );
    }
    const top_dirs = [_][]const u8{ "prompts", "startup", "skills" };
    for (top_dirs) |td| {
        try walkBundleSubdir(
            allocator,
            bfd,
            td,
            td,
            1,
            items,
            &bundle_count,
            &bundle_bytes,
        );
    }
}

test "swarm/failover/bundle: validates canonical bundle subpaths" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isAllowedBundleSubPath("prompts/stewards/ops.md"));
    try t.expect(isAllowedBundleSubPath("prompts/units/web.md"));
    try t.expect(isAllowedBundleSubPath("skills/db-ops/SKILL.md"));
    try t.expect(isAllowedBundleSubPath("skills/db-ops/references/a.md"));
    try t.expect(isAllowedBundleSubPath("startup/stewards/ops.sh"));
    try t.expect(isAllowedBundleSubPath("startup/units/web.sh"));
    try t.expect(!isAllowedBundleSubPath("charter.sig"));
    try t.expect(!isAllowedBundleSubPath("ROGUE.txt"));
    try t.expect(!isAllowedBundleSubPath("../escape.txt"));
}
