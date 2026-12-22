// Credential Auto-Discovery, Hidden TTY Prompting, and Root Key Removal.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const console = @import("../../console.zig");
const net_http = @import("../../net/http.zig");
const skills = @import("../skills.zig");
const sysconfig = @import("../../sysconfig.zig");
const quota = @import("quota.zig");

pub const MAX_CRED_INPUT_BYTES: usize = 16 * 1024;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const ResolvedCredInput = struct {
    raw: []u8,
    source: []u8,

    pub fn deinit(self: *ResolvedCredInput, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.raw);
        allocator.free(self.raw);
        allocator.free(self.source);
    }
};

fn readFdLimitedAlloc(
    allocator: std.mem.Allocator,
    fd: i32,
    max_bytes: usize,
) ![]u8 {
    var out = std.ArrayList(u8).empty;
    errdefer {
        std.crypto.secureZero(u8, out.items);
        out.deinit(allocator);
    }
    var buf: [1024]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    while (true) {
        const rc: isize = @bitCast(linux.read(fd, &buf, buf.len));
        if (rc == E_INTR) continue;
        if (rc < 0) return error.ReadFailed;
        if (rc == 0) break;
        const n: usize = @intCast(rc);
        if (out.items.len + n > max_bytes) return error.FileTooLarge;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

pub fn readStdinLimitedAlloc(
    allocator: std.mem.Allocator,
    max_bytes: usize,
) ![]u8 {
    return readFdLimitedAlloc(allocator, linux.STDIN_FILENO, max_bytes);
}

fn tryReadImmediatePipeAlloc(
    allocator: std.mem.Allocator,
    fd: i32,
    timeout_ms: i32,
) ?[]u8 {
    var pfd = [_]linux.pollfd{.{
        .fd = fd,
        .events = linux.POLL.IN,
        .revents = 0,
    }};
    var prc: isize = 0;
    while (true) {
        prc = @bitCast(linux.poll(&pfd, 1, timeout_ms));
        if (prc == E_INTR) continue;
        break;
    }
    if (prc <= 0) return null;
    if ((pfd[0].revents & linux.POLL.IN) == 0) return null;
    const raw = readFdLimitedAlloc(allocator, fd, MAX_CRED_INPUT_BYTES) catch
        return null;
    if (common.trimWhitespace(raw).len == 0) {
        std.crypto.secureZero(u8, raw);
        allocator.free(raw);
        return null;
    }
    return raw;
}

fn isUntrustedTempDir(path: []const u8) bool {
    return std.mem.eql(u8, path, "/tmp") or
        std.mem.startsWith(u8, path, "/tmp/") or
        std.mem.eql(u8, path, "/var/tmp") or
        std.mem.startsWith(u8, path, "/var/tmp/") or
        std.mem.eql(u8, path, "/dev/shm") or
        std.mem.startsWith(u8, path, "/dev/shm/");
}

/// Opens `path` once via component-wise `O_NOFOLLOW`, validates non-world-
/// writable parent dir and `statx(AT.EMPTY_PATH)` (`S_ISREG`, `uid`, `0600`),
/// and returns the verified descriptor to prevent TOCTOU races (DSX-062).
fn openTrustedCredFileForUid(path: []const u8, want_uid: linux.uid_t) !i32 {
    const err_untrusted = error.UntrustedCredentialFile;
    if (path.len == 0 or isUntrustedTempDir(path)) return err_untrusted;
    const last_slash = std.mem.lastIndexOfScalar(u8, path, '/');
    const leaf = if (last_slash) |ls| path[ls + 1 ..] else path;
    if (leaf.len == 0 or std.mem.eql(u8, leaf, ".") or
        std.mem.eql(u8, leaf, "..")) return err_untrusted;

    const pfd = blk: {
        if (last_slash) |ls| {
            if (ls == 0) {
                break :blk skills.openDirNoFollow(linux.AT.FDCWD, "/") catch
                    return err_untrusted;
            }
            const parent = path[0..ls];
            if (isUntrustedTempDir(parent)) return err_untrusted;
            if (parent[0] == '/') {
                break :blk skills.loader.openAbsoluteDirNoFollow(parent) catch
                    return err_untrusted;
            }
            break :blk skills.loader.openPathDirComponentsNoFollow(
                linux.AT.FDCWD,
                parent,
            ) catch return err_untrusted;
        }
        break :blk skills.openDirNoFollow(linux.AT.FDCWD, ".") catch
            return err_untrusted;
    };
    defer _ = linux.close(pfd);

    var pst: linux.Statx = undefined;
    const psx: isize = @bitCast(linux.statx(
        pfd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true },
        &pst,
    ));
    if (psx < 0 or !pst.mask.TYPE or !pst.mask.MODE) return err_untrusted;
    if (!linux.S.ISDIR(@as(linux.mode_t, pst.mode)) or (pst.mode & 0o002) != 0)
        return err_untrusted;

    var l_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const lz = common.toPathZ(leaf, &l_buf) orelse return err_untrusted;
    const ro_flags: linux.O = .{
        .ACCMODE = .RDONLY,
        .NOFOLLOW = true,
        .CLOEXEC = true,
        .NONBLOCK = true,
    };
    const fd_s: isize = @bitCast(linux.openat(pfd, lz.ptr, ro_flags, 0));
    if (fd_s < 0) return err_untrusted;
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
        !st.mask.SIZE) return err_untrusted;
    if (!linux.S.ISREG(@as(linux.mode_t, st.mode))) return err_untrusted;
    if (st.uid != want_uid or (st.mode & 0o077) != 0) return err_untrusted;
    if (st.size > MAX_CRED_INPUT_BYTES) return error.FileTooLarge;
    return fd;
}

/// Validates that `path` is a non-symlink regular file owned by `want_uid`
/// with strict `0600`/`0400` permissions inside a non-world-writable parent.
pub fn isTrustedCredFileForUid(path: []const u8, want_uid: linux.uid_t) bool {
    const fd = openTrustedCredFileForUid(path, want_uid) catch return false;
    _ = linux.close(fd);
    return true;
}

pub fn isTrustedCredFile(path: []const u8) bool {
    return isTrustedCredFileForUid(path, linux.geteuid());
}

/// Opens, validates, and reads a trusted credential file from one fd with
/// zeroized stack/error buffers so no TOCTOU window exists.
pub fn readTrustedCredFileForUidAlloc(
    allocator: std.mem.Allocator,
    path: []const u8,
    want_uid: linux.uid_t,
) ![]u8 {
    const fd = try openTrustedCredFileForUid(path, want_uid);
    defer _ = linux.close(fd);
    return readFdLimitedAlloc(allocator, fd, MAX_CRED_INPUT_BYTES);
}

pub fn readCredInputAlloc(
    allocator: std.mem.Allocator,
    use_stdin: bool,
    key_file_opt: ?[]const u8,
) ![]u8 {
    if (use_stdin) {
        return readStdinLimitedAlloc(allocator, MAX_CRED_INPUT_BYTES);
    }
    const path = key_file_opt orelse return error.MissingInput;
    return readTrustedCredFileForUidAlloc(allocator, path, linux.geteuid());
}

fn tryReadSystemCredFileAlloc(
    allocator: std.mem.Allocator,
) ?ResolvedCredInput {
    const fallbacks = [_][]const u8{
        sysconfig.ROOT_DIOSIXRC_PATH,
        sysconfig.ETC_DIOSIXRC_PATH,
        sysconfig.STAGED_HOST_RC_PATH,
    };
    const uid = linux.geteuid();
    for (fallbacks) |p| {
        const raw = readTrustedCredFileForUidAlloc(allocator, p, uid) catch
            continue;
        const src = allocator.dupe(u8, p) catch {
            std.crypto.secureZero(u8, raw);
            allocator.free(raw);
            return null;
        };
        return .{ .raw = raw, .source = src };
    }
    return null;
}

/// Prompts interactively for a key or `.diosixrc` line with terminal echo off.
pub fn promptHiddenCredLineAlloc(allocator: std.mem.Allocator) ![]u8 {
    if (!console.isTty(linux.STDIN_FILENO)) return error.MissingInput;
    var saved: linux.termios = undefined;
    const g_rc: isize = @bitCast(linux.ioctl(
        linux.STDIN_FILENO,
        console.TCGETS,
        @intFromPtr(&saved),
    ));
    if (g_rc < 0) return error.MissingInput;
    var noecho = saved;
    noecho.lflag.ECHO = false;
    const s_rc: isize = @bitCast(linux.ioctl(
        linux.STDIN_FILENO,
        console.TCSETS,
        @intFromPtr(&noecho),
    ));
    if (s_rc < 0) return error.MissingInput;
    defer {
        _ = linux.ioctl(
            linux.STDIN_FILENO,
            console.TCSETS,
            @intFromPtr(&saved),
        );
        console.writeAll(linux.STDOUT_FILENO, "\n");
    }

    console.writeAll(
        linux.STDOUT_FILENO,
        "Enter API key or KEY=VALUE (input hidden): ",
    );
    var out = std.ArrayList(u8).empty;
    errdefer {
        std.crypto.secureZero(u8, out.items);
        out.deinit(allocator);
    }
    var ch: [1]u8 = undefined;
    defer std.crypto.secureZero(u8, &ch);
    while (out.items.len < MAX_CRED_INPUT_BYTES) {
        const rc: isize = @bitCast(linux.read(linux.STDIN_FILENO, &ch, 1));
        if (rc == E_INTR) continue;
        if (rc <= 0) break;
        if (ch[0] == '\n') break;
        if (ch[0] == '\r') continue;
        try out.append(allocator, ch[0]);
    }
    const trimmed = common.trimWhitespace(out.items);
    if (trimmed.len == 0) return error.MissingInput;
    const res = try allocator.dupe(u8, trimmed);
    std.crypto.secureZero(u8, out.items);
    out.deinit(allocator);
    return res;
}

/// Auto-resolves credential input from piped stdin, trusted rc, or TTY prompt.
pub fn resolveAutoCredInputAlloc(
    allocator: std.mem.Allocator,
) !ResolvedCredInput {
    if (!console.isTty(linux.STDIN_FILENO)) {
        if (tryReadImmediatePipeAlloc(
            allocator,
            linux.STDIN_FILENO,
            150,
        )) |raw| {
            return .{ .raw = raw, .source = try allocator.dupe(u8, "stdin") };
        }
    }
    if (tryReadSystemCredFileAlloc(allocator)) |cred| {
        return cred;
    }
    const line = try promptHiddenCredLineAlloc(allocator);
    errdefer {
        std.crypto.secureZero(u8, line);
        allocator.free(line);
    }
    return .{
        .raw = line,
        .source = try allocator.dupe(u8, "interactive tty"),
    };
}

fn writeZeroBytesFd(fd: i32, total: u64) !void {
    const zeros: [4096]u8 = @splat(0);
    var rem: u64 = @min(total, 16 * 1024 * 1024);
    while (rem > 0) {
        const want: usize = @intCast(@min(rem, zeros.len));
        const rc: isize = @bitCast(linux.write(fd, &zeros, want));
        if (rc == E_INTR) continue;
        if (rc <= 0) return error.ScrubFailed;
        rem -= @intCast(rc);
    }
    while (true) {
        const fs_rc: isize = @bitCast(linux.fsync(fd));
        if (fs_rc == E_INTR) continue;
        if (fs_rc < 0) return error.ScrubFailed;
        break;
    }
}

/// Overwrites `path` in-place with zero bytes + `fsync` before unlinking.
/// Succeeds cleanly when `path` is already absent (`ENOENT`).
pub fn scrubAndUnlinkSecretFile(path: []const u8) !void {
    var p_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &p_buf) orelse return error.PathTooLong;
    const rw_fl: linux.O = .{
        .ACCMODE = .RDWR,
        .NOFOLLOW = true,
        .CLOEXEC = true,
        .NONBLOCK = true,
    };
    const fd_rc = linux.open(pz.ptr, rw_fl, 0);
    const fd_s: isize = @bitCast(fd_rc);
    if (fd_s >= 0) {
        const fd: i32 = @intCast(fd_s);
        defer _ = linux.close(fd);
        var st: linux.Statx = undefined;
        const sx: isize = @bitCast(linux.statx(
            fd,
            "",
            linux.AT.EMPTY_PATH,
            .{ .TYPE = true, .SIZE = true },
            &st,
        ));
        if (sx >= 0 and st.mask.TYPE and st.mask.SIZE and
            linux.S.ISREG(@as(linux.mode_t, st.mode)) and st.size > 0)
        {
            try writeZeroBytesFd(fd, st.size);
        }
    } else if (linux.errno(fd_rc) != .NOENT and linux.errno(fd_rc) != .LOOP) {
        return error.ScrubFailed;
    }
    try unlinkChecked(path);
}

fn unlinkChecked(path: []const u8) !void {
    var p_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &p_buf) orelse return error.PathTooLong;
    const urc = linux.unlink(pz.ptr);
    if (@as(isize, @bitCast(urc)) < 0 and linux.errno(urc) != .NOENT) {
        return error.UnlinkFailed;
    }
}

/// Scrubs and deletes stored root key, caches, and staged host rc (DSX-062).
pub fn cmdClearKeyImpl(client: *api.DiosixClient, json_f: bool) !void {
    if (net_http.isHasParent(client)) {
        common.printStr(
            "Error: Child VMs cannot modify root upstream keys.\n",
        );
        return error.PermissionDenied;
    }
    scrubAndUnlinkSecretFile(sysconfig.LLM_SECRET_KEY_PATH) catch |e| {
        common.printFmt(
            "Error: Failed to scrub {s}: {s}.\n",
            .{ sysconfig.LLM_SECRET_KEY_PATH, @errorName(e) },
        );
        return e;
    };
    const aux_paths = [_][]const u8{
        sysconfig.AGENT_MODELS_CACHE_PATH,
        sysconfig.LEGACY_AGENT_MODELS_CACHE_PATH,
        sysconfig.STAGED_HOST_RC_PATH,
    };
    for (aux_paths) |p| {
        unlinkChecked(p) catch |e| {
            common.printFmt(
                "Error: Failed to remove {s}: {s}.\n",
                .{ p, @errorName(e) },
            );
            return e;
        };
    }
    const proxy_running = !builtin.is_test and
        net_http.isPidFileRunning(sysconfig.LLM_PROXY_PID_PATH) != null;
    if (json_f) {
        common.printFmt(
            "{{\"status\":\"cleared\",\"path\":\"{s}\"," ++
                "\"staged_rc_cleared\":true,\"proxy_running\":{}}}\n",
            .{ sysconfig.LLM_SECRET_KEY_PATH, proxy_running },
        );
    } else {
        common.printFmt(
            "✓ Scrubbed & cleared root credentials ({s}) and staged host rc.\n",
            .{sysconfig.LLM_SECRET_KEY_PATH},
        );
    }
}

pub fn cmdClearKey(client: *api.DiosixClient, json_f: bool) void {
    cmdClearKeyImpl(client, json_f) catch quota.failExit();
}

test "agent/admin/key_input: open-once cred validation and zero-scrub unlink" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const base = ".zig-cache/test-rc-sec";
    common.ensureDirRecursive(base);
    defer @import("../../charter/bundle/reader.zig").unlinkTree(base);

    try common.writePrivateFile(base ++ "/.diosixrc", "OPENROUTER_API_KEY=k\n");
    const raw_ok = try readCredInputAlloc(
        t.allocator,
        false,
        base ++ "/.diosixrc",
    );
    defer t.allocator.free(raw_ok);
    try t.expectEqualStrings("OPENROUTER_API_KEY=k\n", raw_ok);

    // DSX-062: world-readable/group-readable 0644 file is rejected.
    const loose_dir = base ++ "/loose";
    common.ensureDirRecursive(loose_dir);
    try common.writeFileWithMode(
        loose_dir ++ "/.diosixrc",
        "OPENROUTER_API_KEY=k\n",
        0o644,
    );
    try t.expectError(
        error.UntrustedCredentialFile,
        readCredInputAlloc(t.allocator, false, loose_dir ++ "/.diosixrc"),
    );

    // DSX-062: wrong owner UID, /tmp paths, and symlinks are rejected.
    try t.expect(!isTrustedCredFileForUid(
        base ++ "/.diosixrc",
        linux.geteuid() +% 1,
    ));
    try t.expect(!isTrustedCredFile("/tmp/.diosixrc"));
    const sym_dir = base ++ "/sym";
    common.ensureDirRecursive(sym_dir);
    _ = linux.symlink("../.diosixrc", sym_dir ++ "/.diosixrc");
    try t.expectError(
        error.UntrustedCredentialFile,
        readCredInputAlloc(t.allocator, false, sym_dir ++ "/.diosixrc"),
    );

    // GAP-087: scrubAndUnlinkSecretFile overwrites inode with zeros.
    const sec_p = base ++ "/llm.secret";
    const hard_p = base ++ "/llm.secret.inode";
    try common.writePrivateFile(sec_p, "api_key = \"sk-top-secret\"\n");
    _ = linux.link(sec_p, hard_p);
    try scrubAndUnlinkSecretFile(sec_p);
    try t.expect(!common.fileExistsPath(sec_p));
    const after = try common.readBinaryFile(hard_p, 128);
    defer common.unmapBinaryFile(after);
    try t.expect(after.len > 0 and std.mem.allEqual(u8, after, 0));

    var p_idle: [2]i32 = undefined;
    try t.expectEqual(@as(isize, 0), @as(
        isize,
        @bitCast(linux.pipe2(&p_idle, .{ .CLOEXEC = true })),
    ));
    defer {
        _ = linux.close(p_idle[0]);
        _ = linux.close(p_idle[1]);
    }
    try t.expect(tryReadImmediatePipeAlloc(t.allocator, p_idle[0], 5) == null);

    var p_data: [2]i32 = undefined;
    try t.expectEqual(@as(isize, 0), @as(
        isize,
        @bitCast(linux.pipe2(&p_data, .{ .CLOEXEC = true })),
    ));
    defer _ = linux.close(p_data[0]);
    const msg = "OPENROUTER_API_KEY=ok\n";
    _ = linux.write(p_data[1], msg.ptr, msg.len);
    _ = linux.close(p_data[1]);
    const got = tryReadImmediatePipeAlloc(t.allocator, p_data[0], 50).?;
    defer t.allocator.free(got);
    try t.expectEqualStrings(msg, got);
}
