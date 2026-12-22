// Streaming SHA-384 Regular-File Hasher & Symlink/Permission Anomaly Scanner.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const skills = @import("../../agent/skills.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const canary = @import("../canary.zig");

const Sha384 = std.crypto.hash.sha2.Sha384;
pub const SHA384_HEX_LEN: usize = Sha384.digest_length * 2;
pub const MAX_WATCHED_BYTES: usize = 16 * 1024 * 1024;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const FileHashError = error{
    NotFound,
    AccessDenied,
    SymlinkOrNonRegular,
    TooLarge,
    IoError,
    PathTooLong,
};

fn mapOpenErrno(rc: isize) FileHashError {
    const e_int = -rc;
    if (e_int == @backingInt(linux.E.NOENT)) return error.NotFound;
    if (e_int == @backingInt(linux.E.ACCES) or
        e_int == @backingInt(linux.E.PERM))
    {
        return error.AccessDenied;
    }
    if (e_int == @backingInt(linux.E.LOOP) or
        e_int == @backingInt(linux.E.NOTDIR))
    {
        return error.SymlinkOrNonRegular;
    }
    return error.IoError;
}

fn openDirFdNoFollow(abs_dir: []const u8) FileHashError!i32 {
    var dbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const dz = common.toPathZ(abs_dir, &dbuf) orelse
        return error.PathTooLong;
    const rc: isize = @bitCast(linux.openat(
        linux.AT.FDCWD,
        dz.ptr,
        .{
            .ACCMODE = .RDONLY,
            .DIRECTORY = true,
            .NOFOLLOW = true,
            .CLOEXEC = true,
        },
        0,
    ));
    if (rc < 0) return mapOpenErrno(rc);
    return @intCast(rc);
}

pub fn hashFileSha384Hex(
    abs_path: []const u8,
    out_hex: *[SHA384_HEX_LEN]u8,
) FileHashError!void {
    const slash = std.mem.lastIndexOfScalar(u8, abs_path, '/') orelse
        return error.NotFound;
    const dir_p = if (slash == 0) "/" else abs_path[0..slash];
    const base_p = abs_path[slash + 1 ..];
    const dfd = try openDirFdNoFollow(dir_p);
    defer _ = linux.close(dfd);

    var bbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const bz = common.toPathZ(base_p, &bbuf) orelse
        return error.PathTooLong;
    const f_rc: isize = @bitCast(linux.openat(
        dfd,
        bz.ptr,
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    ));
    if (f_rc < 0) return mapOpenErrno(f_rc);
    const fd: i32 = @intCast(f_rc);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true, .SIZE = true },
        &st,
    ));
    if (sx < 0 or !st.mask.TYPE or !st.mask.SIZE) return error.IoError;
    if (!linux.S.ISREG(@as(linux.mode_t, st.mode))) {
        return error.SymlinkOrNonRegular;
    }
    if (st.size > MAX_WATCHED_BYTES) return error.TooLarge;

    var h = Sha384.init(.{});
    var buf: [8192]u8 = undefined;
    var total: usize = 0;
    while (true) {
        const n_s: isize = @bitCast(linux.read(fd, &buf, buf.len));
        if (n_s == E_INTR) continue;
        if (n_s < 0) return error.IoError;
        if (n_s == 0) break;
        const n: usize = @intCast(n_s);
        total +|= n;
        if (total > MAX_WATCHED_BYTES) return error.TooLarge;
        h.update(buf[0..n]);
    }
    var dig: [Sha384.digest_length]u8 = undefined;
    h.final(&dig);
    _ = common.bytesToHex(&dig, out_hex);
}

/// Hashes a watched symlink path (like `/usr/sbin/dsx`) as
/// `SHA-384("symlink:" || readlink_target)` if symlink, or regular file bytes.
pub fn hashSymlinkOrRegularSha384Hex(
    abs_path: []const u8,
    out_hex: *[SHA384_HEX_LEN]u8,
) FileHashError!void {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(abs_path, &pbuf) orelse return error.PathTooLong;
    var target: [common.MAX_PATH_LEN]u8 = undefined;
    const rc: isize = @bitCast(linux.readlink(pz.ptr, &target, target.len));
    if (rc >= 0) {
        var h = Sha384.init(.{});
        h.update("symlink:");
        h.update(target[0..@intCast(rc)]);
        var dig: [Sha384.digest_length]u8 = undefined;
        h.final(&dig);
        _ = common.bytesToHex(&dig, out_hex);
        return;
    }
    return hashFileSha384Hex(abs_path, out_hex);
}

fn scanWatchedDirEntries(
    allocator: std.mem.Allocator,
    dp: []const u8,
    toml_only: bool,
    seen: *std.StringHashMap(void),
    list: *std.ArrayList([]u8),
    anomalies_out: ?*std.ArrayList([]u8),
) !void {
    const dfd = openDirFdNoFollow(dp) catch |err| {
        if (err != error.NotFound) {
            if (anomalies_out) |anoms| {
                const m = try allocator.print("unreadable_dir:{s}", .{dp});
                try anoms.append(allocator, m);
            }
        }
        return;
    };
    defer _ = linux.close(dfd);
    var dummy_hex: [SHA384_HEX_LEN]u8 = undefined;
    var dbuf: [4096]u8 align(@alignOf(common.LinuxDirent64)) = undefined;
    while (true) {
        const rc: isize = @bitCast(linux.getdents64(dfd, &dbuf, dbuf.len));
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
            if (dname.len == 0 or std.mem.eql(u8, dname, ".") or
                std.mem.eql(u8, dname, "..")) continue;
            if (toml_only and !std.mem.endsWith(u8, dname, ".toml")) continue;
            const full = try allocator.print("{s}/{s}", .{ dp, dname });
            if (seen.contains(full)) {
                allocator.free(full);
                continue;
            }
            if (de.d_type == linux.DT.LNK) {
                if (anomalies_out) |anoms| {
                    const m = try allocator.print("symlink:{s}", .{full});
                    allocator.free(full);
                    try anoms.append(allocator, m);
                    continue;
                }
                allocator.free(full);
                continue;
            }
            hashFileSha384Hex(full, &dummy_hex) catch |err| {
                if (anomalies_out) |anoms| {
                    const pfx = switch (err) {
                        error.SymlinkOrNonRegular => "symlink_or_nonreg",
                        error.AccessDenied => "unreadable",
                        else => "hash_error",
                    };
                    const m = try allocator.print("{s}:{s}", .{ pfx, full });
                    allocator.free(full);
                    try anoms.append(allocator, m);
                    continue;
                }
                allocator.free(full);
                continue;
            };
            seen.put(full, {}) catch {
                allocator.free(full);
                return error.OutOfMemory;
            };
            try list.append(allocator, full);
        }
    }
}

pub fn collectWatchedPathsAlloc(
    allocator: std.mem.Allocator,
    watched_files: []const []const u8,
    watched_symlinks: []const []const u8,
    watched_dirs: []const []const u8,
    watched_toml_dirs: []const []const u8,
    anomalies_out: ?*std.ArrayList([]u8),
) !std.ArrayList([]u8) {
    var list: std.ArrayList([]u8) = .empty;
    errdefer {
        for (list.items) |p| allocator.free(p);
        list.deinit(allocator);
    }
    var seen = std.StringHashMap(void).init(allocator);
    defer seen.deinit();

    var dummy_hex: [SHA384_HEX_LEN]u8 = undefined;
    for (watched_files) |fp| {
        hashFileSha384Hex(fp, &dummy_hex) catch |err| {
            if (err != error.NotFound) {
                if (anomalies_out) |anoms| {
                    const pfx = switch (err) {
                        error.SymlinkOrNonRegular => "symlink_or_nonreg",
                        error.AccessDenied => "unreadable",
                        else => "hash_error",
                    };
                    const m = try allocator.print("{s}:{s}", .{ pfx, fp });
                    try anoms.append(allocator, m);
                }
            }
            continue;
        };
        const dup = try allocator.dupe(u8, fp);
        seen.put(dup, {}) catch {
            allocator.free(dup);
            return error.OutOfMemory;
        };
        try list.append(allocator, dup);
    }
    for (watched_symlinks) |sp| {
        hashSymlinkOrRegularSha384Hex(sp, &dummy_hex) catch |err| {
            if (err != error.NotFound) {
                if (anomalies_out) |anoms| {
                    const m = try allocator.print("hash_error:{s}", .{sp});
                    try anoms.append(allocator, m);
                }
            }
            continue;
        };
        const dup = try allocator.dupe(u8, sp);
        seen.put(dup, {}) catch {
            allocator.free(dup);
            return error.OutOfMemory;
        };
        try list.append(allocator, dup);
    }
    for (watched_dirs) |dp| {
        try scanWatchedDirEntries(
            allocator,
            dp,
            false,
            &seen,
            &list,
            anomalies_out,
        );
    }
    for (watched_toml_dirs) |td| {
        try scanWatchedDirEntries(
            allocator,
            td,
            true,
            &seen,
            &list,
            anomalies_out,
        );
    }
    return list;
}

/// Atomically updates or removes `managed_path` in an existing FIM baseline
/// without rescanning directories or altering unrelated baseline entries.
pub fn syncBaselineEntryAtPath(
    allocator: std.mem.Allocator,
    fim_path: []const u8,
    max_baseline_bytes: usize,
    managed_path: []const u8,
) void {
    const raw = common.readBinaryFile(fim_path, max_baseline_bytes) catch
        return;
    defer common.unmapBinaryFile(raw);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);

    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_l| {
        const ln = common.trimWhitespace(raw_l);
        if (ln.len == 0) continue;
        const sp = std.mem.indexOfScalar(u8, ln, ' ') orelse continue;
        const path = common.trimWhitespace(ln[sp + 1 ..]);
        if (std.mem.eql(u8, path, managed_path)) continue;
        out.appendSlice(allocator, ln) catch return;
        out.append(allocator, '\n') catch return;
    }

    var hex: [SHA384_HEX_LEN]u8 = undefined;
    if (hashFileSha384Hex(managed_path, &hex)) |_| {
        const row = allocator.print(
            "{s} {s}\n",
            .{ hex, managed_path },
        ) catch return;
        defer allocator.free(row);
        out.appendSlice(allocator, row) catch return;
    } else |err| switch (err) {
        error.NotFound => {},
        else => return,
    }

    common.writePrivateFile(fim_path, out.items) catch {};
}

fn guestExpectsCanaries(
    client: *api.DiosixClient,
    expect_canaries: bool,
) bool {
    if (expect_canaries) return true;
    if (common.fileExistsPath(sysconfig.PARENT_RECOVERY_ENV_PATH) or
        common.fileExistsPath(sysconfig.PARENT_MAINT_SSH_KEY_PATH))
    {
        return true;
    }
    if (!builtin.is_test and client.dev_fd != null) {
        var mbuf: [4096]u8 = undefined;
        if (client.getManifest(common.CID_SELF, &mbuf)) |mlen| {
            return canary.extractManifestToken(mbuf[0..mlen]) != null;
        } else |_| {}
    }
    return false;
}

/// Fail-closed guest canary verification: flags missing `guest-canaries.meta`
/// when canaries are expected, corrupted metadata, or tampered decoy files.
pub fn checkGuestCanaries(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    expect_canaries: bool,
) bool {
    const raw_meta = common.readBinaryFile(
        sysconfig.TRIPWIRE_CANARY_META_PATH,
        256,
    ) catch |err| {
        if (err == error.FileNotFound) {
            return guestExpectsCanaries(client, expect_canaries);
        }
        return true;
    };
    defer common.unmapBinaryFile(raw_meta);
    const tok = common.trimWhitespace(raw_meta);
    if (!std.mem.startsWith(u8, tok, canary.CANARY_PREFIX)) return true;

    const exp_env = canary.formatMaintEnvAlloc(allocator, tok) catch
        return true;
    defer allocator.free(exp_env);
    const act_env = common.readBinaryFile(
        sysconfig.PARENT_RECOVERY_ENV_PATH,
        4096,
    ) catch return true;
    defer common.unmapBinaryFile(act_env);
    if (!std.mem.eql(u8, exp_env, act_env)) return true;

    const exp_ssh = canary.formatDecoySshKeyAlloc(allocator, tok) catch
        return true;
    defer allocator.free(exp_ssh);
    const act_ssh = common.readBinaryFile(
        sysconfig.PARENT_MAINT_SSH_KEY_PATH,
        4096,
    ) catch return true;
    defer common.unmapBinaryFile(act_ssh);
    return !std.mem.eql(u8, exp_ssh, act_ssh);
}

test "tripwire/fim/scan: flags symlinks while hashing regular files" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const d = "/tmp/diosix-fim-scan-unit";
    const reg = d ++ "/good.txt";
    const sym = d ++ "/link.txt";
    const mgd = d ++ "/managed.conf";
    const base_p = d ++ "/base.sha384";
    const miss_p = d ++ "/missing.sha384";
    for ([_][]const u8{ sym, reg, mgd, base_p, miss_p }) |p| {
        var zb: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(p, &zb)) |pz| _ = linux.unlink(pz.ptr);
    }
    _ = linux.rmdir(d);
    _ = linux.mkdir(d, 0o700);
    defer {
        for ([_][]const u8{ sym, reg, mgd, base_p, miss_p }) |p| {
            var zb: [common.MAX_PATH_LEN]u8 = undefined;
            if (common.toPathZ(p, &zb)) |pz| _ = linux.unlink(pz.ptr);
        }
        _ = linux.rmdir(d);
    }
    try common.writePrivateFile(reg, "hello");
    _ = linux.symlink(reg, sym);
    var anoms: std.ArrayList([]u8) = .empty;
    defer {
        for (anoms.items) |a| t.allocator.free(a);
        anoms.deinit(t.allocator);
    }
    var files = try collectWatchedPathsAlloc(
        t.allocator,
        &.{},
        &.{},
        &.{d},
        &.{},
        &anoms,
    );
    defer {
        for (files.items) |p| t.allocator.free(p);
        files.deinit(t.allocator);
    }
    try t.expectEqual(@as(usize, 1), files.items.len);
    try t.expectEqual(@as(usize, 1), anoms.items.len);

    // Missing baseline must remain absent when syncing a managed entry.
    try common.writePrivateFile(mgd, "v1\n");
    syncBaselineEntryAtPath(t.allocator, miss_p, 64 * 1024, mgd);
    try t.expect(!common.fileExistsPath(miss_p));

    // Adding a managed entry preserves unrelated hashes in the baseline.
    var keep_hex: [SHA384_HEX_LEN]u8 = undefined;
    try hashFileSha384Hex(reg, &keep_hex);
    const keep_row = try t.allocator.print("{s} {s}\n", .{ keep_hex, reg });
    defer t.allocator.free(keep_row);
    try common.writePrivateFile(base_p, keep_row);

    syncBaselineEntryAtPath(t.allocator, base_p, 64 * 1024, mgd);
    const after_add = try common.readBinaryFile(base_p, 64 * 1024);
    defer common.unmapBinaryFile(after_add);
    try t.expect(std.mem.indexOf(u8, after_add, keep_row) != null);
    try t.expect(std.mem.indexOf(u8, after_add, mgd) != null);

    // Unlinking the managed file drops only its entry.
    _ = linux.unlink(mgd);
    syncBaselineEntryAtPath(t.allocator, base_p, 64 * 1024, mgd);
    const after_del = try common.readBinaryFile(base_p, 64 * 1024);
    defer common.unmapBinaryFile(after_del);
    try t.expectEqualStrings(keep_row, after_del);

    // GAP-086: watched_symlinks hashes target; watched_toml_dirs filters .toml.
    const cfg = d ++ "/ok.toml";
    try common.writePrivateFile(cfg, "k = 1\n");
    defer _ = linux.unlink(cfg);
    var h1: [SHA384_HEX_LEN]u8 = undefined;
    var h2: [SHA384_HEX_LEN]u8 = undefined;
    try hashSymlinkOrRegularSha384Hex(sym, &h1);
    _ = linux.unlink(sym);
    _ = linux.symlink("/evil/target", sym);
    try hashSymlinkOrRegularSha384Hex(sym, &h2);
    try t.expect(!std.mem.eql(u8, &h1, &h2));
    var t_files = try collectWatchedPathsAlloc(
        t.allocator,
        &.{},
        &.{sym},
        &.{},
        &.{d},
        null,
    );
    defer {
        for (t_files.items) |p| t.allocator.free(p);
        t_files.deinit(t.allocator);
    }
    try t.expectEqual(@as(usize, 2), t_files.items.len);
}
