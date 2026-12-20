// Atomic Mission Bundle Directory Staging, Swap & Rollback (DSX-121).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const confined = @import("../../storage/seed/confined.zig");
const sysconfig = @import("../../sysconfig.zig");
const reader = @import("reader.zig");

pub const LoadedBundle = reader.LoadedBundle;
pub const unlinkTree = reader.unlinkTree;

pub fn writeStagedBundleDirAt(
    allocator: std.mem.Allocator,
    tmp_prefix: []const u8,
    bundle: *const LoadedBundle,
) ![]u8 {
    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var rhex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &rhex);

    const tmp_dir = try std.fmt.allocPrint(
        allocator,
        "{s}.{s}",
        .{ tmp_prefix, &rhex },
    );
    errdefer {
        unlinkTree(tmp_dir);
        allocator.free(tmp_dir);
    }

    net_http.ensureDirRecursive(tmp_dir);
    const tmp_fd = confined.openRootDirFd(tmp_dir) orelse
        return error.StageFailed;
    defer _ = linux.close(tmp_fd);

    if (!confined.writeFileRelConfined(
        tmp_fd,
        "charter.toml",
        bundle.charter_bytes,
        0o644,
    )) return error.StageFailed;

    for (bundle.files.items) |f| {
        if (!confined.writeFileRelConfined(
            tmp_fd,
            f.rel_path,
            f.bytes,
            0o644,
        )) {
            return error.StageFailed;
        }
    }
    _ = linux.fsync(tmp_fd);
    return tmp_dir;
}

pub fn writeStagedBundleDir(
    allocator: std.mem.Allocator,
    bundle: *const LoadedBundle,
) ![]u8 {
    return writeStagedBundleDirAt(
        allocator,
        sysconfig.MISSION_BUNDLE_TMP_DIR,
        bundle,
    );
}

/// Atomically swaps `tmp_dir` into `target_dir`. When `keep_backup` is true
/// and an existing bundle dir was present, returns `true` leaving the previous
/// directory at `tmp_dir` so callers can cleanly roll back on M-mode seal
/// failure (DSX-121).
pub fn activateStagedBundleDirIntoWithBackup(
    allocator: std.mem.Allocator,
    target_dir: []const u8,
    old_prefix: []const u8,
    tmp_dir: []const u8,
    keep_backup: bool,
) !bool {
    var cur_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    var tmp_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    var old_z_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const cur_z = common.toPathZ(target_dir, &cur_z_buf) orelse
        return error.StageFailed;
    const tmp_z = common.toPathZ(tmp_dir, &tmp_z_buf) orelse
        return error.StageFailed;

    if (!common.fileExistsPath(cur_z.ptr)) {
        const r_s: isize = @bitCast(linux.rename(tmp_z.ptr, cur_z.ptr));
        if (r_s < 0) return error.StageFailed;
        return false;
    }

    const ex_rc = linux.renameat2(
        linux.AT.FDCWD,
        tmp_z.ptr,
        linux.AT.FDCWD,
        cur_z.ptr,
        .{ .EXCHANGE = true },
    );
    const ex_s: isize = @bitCast(ex_rc);
    if (ex_s >= 0) {
        if (!keep_backup) unlinkTree(tmp_dir);
        return keep_backup;
    }

    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var rhex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &rhex);
    const old_dir = try std.fmt.allocPrint(
        allocator,
        "{s}.{s}",
        .{ old_prefix, &rhex },
    );
    defer allocator.free(old_dir);
    const old_z = common.toPathZ(old_dir, &old_z_buf) orelse
        return error.StageFailed;

    unlinkTree(old_dir);
    if (@as(isize, @bitCast(linux.rename(cur_z.ptr, old_z.ptr))) < 0) {
        return error.StageFailed;
    }
    if (@as(isize, @bitCast(linux.rename(tmp_z.ptr, cur_z.ptr))) < 0) {
        _ = linux.rename(old_z.ptr, cur_z.ptr);
        return error.StageFailed;
    }
    if (keep_backup) {
        if (@as(isize, @bitCast(linux.rename(old_z.ptr, tmp_z.ptr))) >= 0) {
            return true;
        }
    }
    unlinkTree(old_dir);
    return false;
}

pub fn activateStagedBundleDirWithBackup(
    allocator: std.mem.Allocator,
    tmp_dir: []const u8,
    keep_backup: bool,
) !bool {
    return activateStagedBundleDirIntoWithBackup(
        allocator,
        sysconfig.MISSION_BUNDLE_DIR,
        sysconfig.MISSION_BUNDLE_OLD_DIR,
        tmp_dir,
        keep_backup,
    );
}

/// Restores `backup_dir` back onto `target_dir` if sealing fails.
pub fn rollbackActivatedBundleDirInto(
    allocator: std.mem.Allocator,
    target_dir: []const u8,
    old_prefix: []const u8,
    backup_dir: []const u8,
    had_prev: bool,
) void {
    if (had_prev) {
        _ = activateStagedBundleDirIntoWithBackup(
            allocator,
            target_dir,
            old_prefix,
            backup_dir,
            false,
        ) catch {};
    } else {
        unlinkTree(target_dir);
    }
}

pub fn rollbackActivatedBundleDir(
    allocator: std.mem.Allocator,
    backup_dir: []const u8,
    had_prev: bool,
) void {
    rollbackActivatedBundleDirInto(
        allocator,
        sysconfig.MISSION_BUNDLE_DIR,
        sysconfig.MISSION_BUNDLE_OLD_DIR,
        backup_dir,
        had_prev,
    );
}

fn makeTestBundle(
    allocator: std.mem.Allocator,
    charter_txt: []const u8,
    rel_path: []const u8,
    file_txt: []const u8,
) !LoadedBundle {
    var b = LoadedBundle{
        .charter_bytes = try allocator.dupe(u8, charter_txt),
    };
    errdefer b.deinit(allocator);
    var hex: [96]u8 = undefined;
    _ = common.sha384Hex(file_txt, &hex);
    try b.files.append(allocator, .{
        .rel_path = try allocator.dupe(u8, rel_path),
        .bytes = try allocator.dupe(u8, file_txt),
        .sha384_hex = hex,
    });
    return b;
}

test "charter/bundle/stage: atomic stage, swap, backup & seal-fail rollback" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const a = t.allocator;

    const root = ".zig-cache/test-bundle-stage";
    unlinkTree(root);
    defer unlinkTree(root);
    common.ensureDirRecursive(root);

    const target = root ++ "/bundle";
    const tmp_pfx = root ++ "/bundle.new";
    const old_pfx = root ++ "/bundle.old";

    // 1. Fresh deploy (no previous bundle) + rollback removes target cleanly.
    var b1 = try makeTestBundle(a, "version = 1\n", "INSTRUCTIONS.md", "v1\n");
    defer b1.deinit(a);
    const s0 = try writeStagedBundleDirAt(a, tmp_pfx, &b1);
    defer {
        unlinkTree(s0);
        a.free(s0);
    }
    const had0 = try activateStagedBundleDirIntoWithBackup(
        a,
        target,
        old_pfx,
        s0,
        true,
    );
    try t.expect(!had0);
    try t.expect(common.fileExistsPath(target ++ "/charter.toml"));
    rollbackActivatedBundleDirInto(a, target, old_pfx, s0, had0);
    try t.expect(!common.fileExistsPath(target ++ "/charter.toml"));

    // 2. Activate v1, then swap to v2 with keep_backup=true and roll back on
    // simulated M-mode seal failure (DSX-121 / C3-5).
    const s1 = try writeStagedBundleDirAt(a, tmp_pfx, &b1);
    defer {
        unlinkTree(s1);
        a.free(s1);
    }
    try t.expect(!(try activateStagedBundleDirIntoWithBackup(
        a,
        target,
        old_pfx,
        s1,
        false,
    )));

    var b2 = try makeTestBundle(a, "version = 2\n", "RULES.md", "v2-rules\n");
    defer b2.deinit(a);
    const s2 = try writeStagedBundleDirAt(a, tmp_pfx, &b2);
    defer {
        unlinkTree(s2);
        a.free(s2);
    }
    const had_prev = try activateStagedBundleDirIntoWithBackup(
        a,
        target,
        old_pfx,
        s2,
        true,
    );
    try t.expect(had_prev);
    const c_v2 = try common.readBinaryFile(target ++ "/charter.toml", 1024);
    defer common.unmapBinaryFile(c_v2);
    try t.expectEqualStrings("version = 2\n", c_v2);
    try t.expect(common.fileExistsPath(target ++ "/RULES.md"));
    try t.expect(!common.fileExistsPath(target ++ "/INSTRUCTIONS.md"));

    // Backup at `s2` holds previous v1 tree; rollback restores v1 atomically.
    const bk_v1_path = try a.print("{s}/charter.toml", .{s2});
    defer a.free(bk_v1_path);
    const bk_v1 = try common.readBinaryFile(bk_v1_path, 1024);
    defer common.unmapBinaryFile(bk_v1);
    try t.expectEqualStrings("version = 1\n", bk_v1);

    rollbackActivatedBundleDirInto(a, target, old_pfx, s2, had_prev);
    const c_restored = try common.readBinaryFile(
        target ++ "/charter.toml",
        1024,
    );
    defer common.unmapBinaryFile(c_restored);
    try t.expectEqualStrings("version = 1\n", c_restored);
    try t.expect(common.fileExistsPath(target ++ "/INSTRUCTIONS.md"));
    try t.expect(!common.fileExistsPath(target ++ "/RULES.md"));

    // 3. Upgrade v1 -> v2 with keep_backup=false cleans up backup tree.
    const s3 = try writeStagedBundleDirAt(a, tmp_pfx, &b2);
    defer {
        unlinkTree(s3);
        a.free(s3);
    }
    try t.expect(!(try activateStagedBundleDirIntoWithBackup(
        a,
        target,
        old_pfx,
        s3,
        false,
    )));
    const c_final = try common.readBinaryFile(target ++ "/charter.toml", 1024);
    defer common.unmapBinaryFile(c_final);
    try t.expectEqualStrings("version = 2\n", c_final);
    var s3z: [common.MAX_PATH_LEN]u8 = undefined;
    try t.expect(!common.fileExistsPath(common.toPathZ(s3, &s3z).?.ptr));
}
