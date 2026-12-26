// Symlink-Safe Root-Owned File Open, Read & Atomic Write Primitives.
//
// Prevents confused-deputy symlink/TOCTOU attacks when UID 0 broker handlers
// read root-trusted inputs or write root-owned runtime state stamps.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const passkey = @import("../../passkey.zig");
const skills_loader = @import("../skills/loader.zig");
const sysconfig = @import("../../sysconfig.zig");

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

/// Rejects `..` traversal and agent-writable directory prefixes.
pub fn isUntrustedOrAgentPath(path: []const u8) bool {
    if (path.len == 0 or path.len >= common.MAX_PATH_LEN) return true;
    for (path) |c| if (c == 0) return true;
    if (std.mem.indexOf(u8, path, "..") != null) return true;
    const denied = [_][]const u8{
        sysconfig.AGENT_WORK_DIR,
        sysconfig.AGENT_STATE_DIR,
        sysconfig.AGENT_OBS_DIR,
        sysconfig.TMP_DIR_PREFIX,
        "/var/tmp",
        "/dev/shm",
    };
    for (denied) |pfx| {
        if (std.mem.eql(u8, path, pfx)) return true;
        if (std.mem.startsWith(u8, path, pfx) and path.len > pfx.len and
            path[pfx.len] == '/')
        {
            return true;
        }
    }
    return false;
}

fn splitParentAndLeaf(path: []const u8) !struct {
    parent: []const u8,
    leaf: []const u8,
} {
    const trimmed = std.mem.trimEnd(u8, path, "/");
    if (trimmed.len == 0) return error.InvalidPath;
    const slash = std.mem.lastIndexOfScalar(u8, trimmed, '/');
    const parent = if (slash) |s|
        (if (s == 0) "/" else trimmed[0..s])
    else
        ".";
    const leaf = if (slash) |s| trimmed[s + 1 ..] else trimmed;
    if (leaf.len == 0 or std.mem.eql(u8, leaf, ".") or
        std.mem.eql(u8, leaf, "..")) return error.InvalidPath;
    return .{ .parent = parent, .leaf = leaf };
}

fn openParentDirStrict(parent: []const u8) !i32 {
    if (std.mem.eql(u8, parent, "/")) {
        return skills_loader.openDirNoFollow(linux.AT.FDCWD, "/");
    }
    if (parent[0] == '/') {
        return skills_loader.openAbsoluteDirNoFollow(parent);
    }
    return skills_loader.openPathDirComponentsNoFollow(linux.AT.FDCWD, parent);
}

/// Opens `path` read-only with `O_NOFOLLOW | O_CLOEXEC`, validating regular
/// file type, optional owner UID, and non-group/world-writable mode.
pub fn openOwnedForUid(
    path: []const u8,
    expected_uid_opt: ?linux.uid_t,
    max_bytes: usize,
) !i32 {
    if (isUntrustedOrAgentPath(path)) return error.UntrustedPath;
    const parts = try splitParentAndLeaf(path);
    const pfd = try openParentDirStrict(parts.parent);
    defer _ = linux.close(pfd);

    var lbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const lz = common.toPathZ(parts.leaf, &lbuf) orelse
        return error.PathTooLong;
    const rc = linux.openat(
        pfd,
        lz.ptr,
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    const fd_s: isize = @bitCast(rc);
    if (fd_s < 0) {
        return switch (linux.errno(rc)) {
            .NOENT => error.FileNotFound,
            .LOOP => error.SymlinkBlocked,
            .ACCES, .PERM => error.AccessDenied,
            else => error.OpenFailed,
        };
    }
    const fd: i32 = @intCast(fd_s);
    errdefer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true },
        &st,
    ));
    if (sx < 0 or !st.mask.TYPE or !st.mask.MODE or !st.mask.UID or
        !st.mask.SIZE) return error.StatFailed;
    if (!linux.S.ISREG(@as(linux.mode_t, st.mode))) {
        return error.NotRegularFile;
    }
    if (expected_uid_opt) |want_uid| {
        if (st.uid != want_uid) return error.UntrustedOwner;
    }
    if ((st.mode & 0o022) != 0) return error.InsecurePermissions;
    if (st.size > max_bytes) return error.FileTooLarge;
    return fd;
}

pub fn openRootOwned(path: []const u8, require_root: bool) !i32 {
    return openOwnedForUid(
        path,
        if (require_root) 0 else null,
        common.MAX_MANIFEST_SIZE,
    );
}

pub fn readOwnedForUidAlloc(
    allocator: std.mem.Allocator,
    path: []const u8,
    max_bytes: usize,
    expected_uid_opt: ?linux.uid_t,
) ![]u8 {
    const fd = try openOwnedForUid(path, expected_uid_opt, max_bytes);
    defer _ = linux.close(fd);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var chunk: [4096]u8 = undefined;
    while (true) {
        const rr: isize = @bitCast(linux.read(fd, &chunk, chunk.len));
        if (rr == E_INTR) continue;
        if (rr < 0) return error.ReadFailed;
        if (rr == 0) break;
        const n: usize = @intCast(rr);
        if (out.items.len + n > max_bytes) return error.FileTooLarge;
        try out.appendSlice(allocator, chunk[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

pub fn readRootOwnedAlloc(
    allocator: std.mem.Allocator,
    path: []const u8,
    max_bytes: usize,
    require_root: bool,
) ![]u8 {
    return readOwnedForUidAlloc(
        allocator,
        path,
        max_bytes,
        if (require_root) 0 else null,
    );
}

/// Loads the root-owned pinned Principal ML-DSA-87 public key from
/// `/etc/diosix/principal.pub` via `O_NOFOLLOW`, requiring lowercase hex.
pub fn readRootPinnedPrincipalKey(
    allocator: std.mem.Allocator,
    require_root: bool,
) ?[api.MISSION_PUBKEY_LEN]u8 {
    const raw = readRootOwnedAlloc(
        allocator,
        sysconfig.SWARM_TRUSTED_PRINCIPAL_PUB_PATH,
        32 * 1024,
        require_root,
    ) catch return null;
    defer allocator.free(raw);
    const trimmed = common.trimWhitespace(raw);
    if (trimmed.len != api.MISSION_PUBKEY_LEN * 2) return null;
    for (trimmed) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!ok) return null;
    }
    var out: [api.MISSION_PUBKEY_LEN]u8 = undefined;
    const dec = passkey.hexToBytes(trimmed, &out) orelse return null;
    if (dec.len != api.MISSION_PUBKEY_LEN) return null;
    return out;
}

/// Validates parent directory ownership/mode and atomically writes `path`
/// via `O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync`, and `renameat`.
pub fn writeOwnedAtomicForUid(
    path: []const u8,
    content: []const u8,
    mode: linux.mode_t,
    expected_parent_uid_opt: ?linux.uid_t,
) !void {
    if (isUntrustedOrAgentPath(path)) return error.UntrustedPath;
    const parts = try splitParentAndLeaf(path);
    const pfd = try openParentDirStrict(parts.parent);
    defer _ = linux.close(pfd);

    var pst: linux.Statx = undefined;
    const psx: isize = @bitCast(linux.statx(
        pfd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true, .UID = true },
        &pst,
    ));
    if (psx < 0 or !pst.mask.TYPE or !pst.mask.MODE or !pst.mask.UID) {
        return error.StatFailed;
    }
    if (!linux.S.ISDIR(@as(linux.mode_t, pst.mode))) {
        return error.NotDirectory;
    }
    if (expected_parent_uid_opt) |want_uid| {
        if (pst.uid != want_uid) return error.UntrustedOwner;
    }
    if ((pst.mode & 0o022) != 0) return error.InsecurePermissions;

    var rnd: [8]u8 = undefined;
    try common.generateEntropyBytes(&rnd);
    var hex: [16]u8 = undefined;
    _ = common.bytesToHex(&rnd, &hex);
    var tbuf: [64]u8 = undefined;
    const tz = std.fmt.bufPrintSentinel(
        &tbuf,
        ".dsx-rt-{s}.tmp",
        .{&hex},
        0,
    ) catch return error.PathTooLong;

    const wfl: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const fd_s: isize = @bitCast(linux.openat(pfd, tz.ptr, wfl, mode));
    if (fd_s < 0) return error.WriteFailed;
    const wfd: i32 = @intCast(fd_s);
    errdefer _ = linux.unlinkat(pfd, tz.ptr, 0);

    net_http.writeAllFd(wfd, content) catch {
        _ = linux.close(wfd);
        return error.WriteFailed;
    };
    _ = linux.fchmod(wfd, mode);
    while (true) {
        const fs_rc: isize = @bitCast(linux.fsync(wfd));
        if (fs_rc == E_INTR) continue;
        if (fs_rc < 0) {
            _ = linux.close(wfd);
            return error.WriteFailed;
        }
        break;
    }
    _ = linux.close(wfd);

    var lbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const lz = common.toPathZ(parts.leaf, &lbuf) orelse
        return error.PathTooLong;
    const rn: isize = @bitCast(linux.renameat(pfd, tz.ptr, pfd, lz.ptr));
    if (rn < 0) return error.WriteFailed;
}

pub fn writeRootOwnedAtomic(
    path: []const u8,
    content: []const u8,
    mode: linux.mode_t,
) !void {
    return writeOwnedAtomicForUid(
        path,
        content,
        mode,
        if (!builtin.is_test) 0 else null,
    );
}

pub const DEFAULT_IMAGE_BASENAME = "diosix-node.elf";

pub fn extractAllowedCatalogImageBasename(req_img: []const u8) ![]const u8 {
    if (req_img.len == 0) return DEFAULT_IMAGE_BASENAME;
    if (std.mem.startsWith(u8, req_img, "http://") or
        std.mem.startsWith(u8, req_img, "https://"))
    {
        return error.RemoteImageUrlDenied;
    }
    if (req_img[0] == '-' or std.mem.indexOf(u8, req_img, "..") != null) {
        return error.InvalidImagePath;
    }
    const img_pfx = sysconfig.DEFAULT_IMAGES_DIR ++ "/";
    const base = if (std.mem.startsWith(u8, req_img, img_pfx))
        req_img[img_pfx.len..]
    else if (std.mem.indexOfScalar(u8, req_img, '/') != null)
        return error.UnconfinedImagePath
    else
        req_img;
    if (!common.isSafeIdentifier(base) or !std.mem.endsWith(u8, base, ".elf")) {
        return error.InvalidImagePath;
    }
    return base;
}

/// Verifies that an image file under `images_dir` is a root-owned, non-group/
/// non-world-writable regular file (no symlinks) and, when `expected_sha384`
/// is provided, matches its SHA-384 digest cleanly.
pub fn verifyCatalogImageFile(
    images_dir: []const u8,
    basename: []const u8,
    expected_sha384_opt: ?[]const u8,
    require_root_owner: bool,
) !void {
    const dfd = try skills_loader.openDirNoFollow(linux.AT.FDCWD, images_dir);
    defer _ = linux.close(dfd);
    var bbuf: [256]u8 = undefined;
    const bz = common.toPathZ(basename, &bbuf) orelse return error.PathTooLong;
    const rc = linux.openat(
        dfd,
        bz.ptr,
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    );
    const fd_s: isize = @bitCast(rc);
    if (fd_s < 0) {
        return if (linux.errno(rc) == .LOOP)
            error.SymlinkBlocked
        else
            error.ImageNotFound;
    }
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true },
        &st,
    ));
    if (sx < 0 or !st.mask.TYPE or !st.mask.MODE or !st.mask.UID) {
        return error.StatFailed;
    }
    if (!linux.S.ISREG(@as(linux.mode_t, st.mode))) return error.NotRegularFile;
    if ((st.mode & 0o022) != 0) return error.InsecureImagePermissions;
    if (require_root_owner and st.uid != 0) return error.UntrustedImageOwner;
    if (st.size == 0 or st.size > common.MAX_ELF_FILE_SIZE) {
        return error.InvalidImageSize;
    }

    if (expected_sha384_opt) |exp_hex| {
        if (exp_hex.len != 96) return error.InvalidExpectedDigest;
        var hasher = std.crypto.hash.sha2.Sha384.init(.{});
        var chunk: [8192]u8 = undefined;
        while (true) {
            const rr: isize = @bitCast(linux.read(fd, &chunk, chunk.len));
            if (rr == E_INTR) continue;
            if (rr < 0) return error.ReadFailed;
            if (rr == 0) break;
            hasher.update(chunk[0..@intCast(rr)]);
        }
        var digest: [48]u8 = undefined;
        hasher.final(&digest);
        var got_hex: [96]u8 = undefined;
        _ = common.bytesToHex(&digest, &got_hex);
        if (!std.ascii.eqlIgnoreCase(&got_hex, exp_hex)) {
            return error.ImageDigestMismatch;
        }
    }
}

test "agent/broker/trusted_file: blocks symlinks, loose modes, & agent dirs" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const td = ".zig-cache/test-broker-trusted-file";
    common.ensureDirRecursive(td);
    defer @import("../../charter/bundle/reader.zig").unlinkTree(td);

    // Reject agent-writable prefixes and traversal.
    for ([_][]const u8{
        sysconfig.AGENT_WORK_DIR ++ "/a.toml",
        sysconfig.AGENT_STATE_DIR ++ "/s.txt",
        sysconfig.AGENT_OBS_DIR ++ "/o.log",
        "/tmp/evil.toml",
        "/var/lib/diosix/charter/../agent/x",
    }) |bad| {
        try t.expect(isUntrustedOrAgentPath(bad));
        try t.expectError(
            error.UntrustedPath,
            openOwnedForUid(bad, null, 1024),
        );
    }

    const ok_p = td ++ "/ok.txt";
    try writeOwnedAtomicForUid(ok_p, "trusted\n", 0o644, linux.geteuid());
    const got = try readOwnedForUidAlloc(
        t.allocator,
        ok_p,
        1024,
        linux.geteuid(),
    );
    defer t.allocator.free(got);
    try t.expectEqualStrings("trusted\n", got);

    // Reject wrong owner UID.
    try t.expectError(
        error.UntrustedOwner,
        openOwnedForUid(ok_p, linux.geteuid() +% 1, 1024),
    );

    // Reject symlink.
    const sym_p = td ++ "/sym.txt";
    _ = linux.symlink("ok.txt", sym_p);
    try t.expectError(error.SymlinkBlocked, openOwnedForUid(sym_p, null, 1024));

    // Reject group-writable (0664) and world-writable (0646).
    const gw_p = td ++ "/gw.txt";
    try common.writeFileWithMode(gw_p, "x", 0o664);
    try t.expectError(
        error.InsecurePermissions,
        openOwnedForUid(gw_p, null, 1024),
    );
    const ww_p = td ++ "/ww.txt";
    try common.writeFileWithMode(ww_p, "x", 0o646);
    try t.expectError(
        error.InsecurePermissions,
        openOwnedForUid(ww_p, null, 1024),
    );

    // Reject directory (non-regular file).
    const sub_d = td ++ "/subdir";
    common.ensureDirRecursive(sub_d);
    try t.expectError(
        error.NotRegularFile,
        openOwnedForUid(sub_d, null, 1024),
    );
}
