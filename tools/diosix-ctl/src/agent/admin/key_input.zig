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

/// Validates that `path` is a non-symlink regular file owned by `want_uid`
/// with strict `0600`/`0400` permissions inside a non-world-writable parent
/// directory (DSX-062).
pub fn isTrustedCredFileForUid(path: []const u8, want_uid: linux.uid_t) bool {
    if (path.len == 0 or isUntrustedTempDir(path)) return false;
    const last_slash = std.mem.lastIndexOfScalar(u8, path, '/');
    const leaf = if (last_slash) |ls| path[ls + 1 ..] else path;
    if (leaf.len == 0 or std.mem.eql(u8, leaf, ".") or
        std.mem.eql(u8, leaf, "..")) return false;

    const pfd = blk: {
        if (last_slash) |ls| {
            if (ls == 0) {
                break :blk skills.openDirNoFollow(linux.AT.FDCWD, "/") catch
                    return false;
            }
            const parent = path[0..ls];
            if (isUntrustedTempDir(parent)) return false;
            if (parent[0] == '/') {
                break :blk skills.loader.openAbsoluteDirNoFollow(parent) catch
                    return false;
            }
            break :blk skills.loader.openPathDirComponentsNoFollow(
                linux.AT.FDCWD,
                parent,
            ) catch return false;
        }
        break :blk skills.openDirNoFollow(linux.AT.FDCWD, ".") catch
            return false;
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
    if (psx < 0 or !pst.mask.TYPE or !pst.mask.MODE) return false;
    if (!linux.S.ISDIR(@as(linux.mode_t, pst.mode))) return false;
    // Reject world-writable parent directories (e.g. /tmp or 0777 dirs).
    if ((pst.mode & 0o002) != 0) return false;

    var l_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const lz = common.toPathZ(leaf, &l_buf) orelse return false;
    const fd_s: isize = @bitCast(linux.openat(
        pfd,
        lz.ptr,
        .{
            .ACCMODE = .RDONLY,
            .NOFOLLOW = true,
            .CLOEXEC = true,
            .NONBLOCK = true,
        },
        0,
    ));
    if (fd_s < 0) return false;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const sx: isize = @bitCast(linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true, .UID = true },
        &st,
    ));
    if (sx < 0 or !st.mask.TYPE or !st.mask.MODE or !st.mask.UID) return false;
    if (!linux.S.ISREG(@as(linux.mode_t, st.mode))) return false;
    if (st.uid != want_uid) return false;
    // Require strict 0600/0400 (no group or other permissions).
    if ((st.mode & 0o077) != 0) return false;
    return true;
}

pub fn isTrustedCredFile(path: []const u8) bool {
    return isTrustedCredFileForUid(path, linux.geteuid());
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
    if (!isTrustedCredFile(path)) return error.UntrustedCredentialFile;
    return skills.loader.readRegularFileNoFollowStrict(
        allocator,
        linux.AT.FDCWD,
        path,
        MAX_CRED_INPUT_BYTES,
    );
}

/// Discovers trusted credential files WITHOUT upward `cwd`-to-`/` traversal
/// (DSX-062). When `start_dir_opt` is given, checks ONLY `start_dir/.diosixrc`;
/// otherwise checks fixed root-owned system paths with ownership/0600 checks.
pub fn discoverCredentialFileAlloc(
    allocator: std.mem.Allocator,
    start_dir_opt: ?[]const u8,
) ?[]u8 {
    if (start_dir_opt) |dir| {
        if (dir.len == 0 or std.mem.eql(u8, dir, "/")) return null;
        const cand = allocator.print("{s}/.diosixrc", .{dir}) catch return null;
        if (isTrustedCredFile(cand)) return cand;
        allocator.free(cand);
        return null;
    }

    const fallbacks = [_][]const u8{
        sysconfig.ROOT_DIOSIXRC_PATH,
        sysconfig.ETC_DIOSIXRC_PATH,
        sysconfig.STAGED_HOST_RC_PATH,
    };
    for (fallbacks) |p| {
        if (isTrustedCredFile(p)) {
            return allocator.dupe(u8, p) catch null;
        }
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
    if (discoverCredentialFileAlloc(allocator, null)) |path| {
        errdefer allocator.free(path);
        const raw = try skills.loader.readRegularFileNoFollowStrict(
            allocator,
            linux.AT.FDCWD,
            path,
            MAX_CRED_INPUT_BYTES,
        );
        return .{ .raw = raw, .source = path };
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

/// Clears stored root key, model caches, and staged host rc file (DSX-062).
pub fn cmdClearKey(client: *api.DiosixClient, json_f: bool) void {
    if (net_http.isHasParent(client)) {
        common.printStr(
            "Error: Child VMs cannot modify root upstream keys.\n",
        );
        return quota.failExit();
    }
    const paths = [_][]const u8{
        sysconfig.LLM_SECRET_KEY_PATH,
        sysconfig.AGENT_MODELS_CACHE_PATH,
        sysconfig.LEGACY_AGENT_MODELS_CACHE_PATH,
        sysconfig.STAGED_HOST_RC_PATH,
    };
    var p_buf: [common.MAX_PATH_LEN]u8 = undefined;
    for (paths) |p| {
        if (common.toPathZ(p, &p_buf)) |pz| {
            _ = linux.unlink(pz.ptr);
        }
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
            "✓ Cleared root gateway credentials ({s}) and staged host rc.\n",
            .{sysconfig.LLM_SECRET_KEY_PATH},
        );
    }
}

test "agent/admin/key_input: blocks upward walk, bad mode, wrong owner, /tmp" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const base = ".zig-cache/test-rc-sec";
    const nested = base ++ "/sub/leaf";
    common.ensureDirRecursive(nested);
    defer @import("../../charter/bundle/reader.zig").unlinkTree(base);

    // DSX-062: upward traversal from nested dir to parent .diosixrc is blocked.
    try common.writePrivateFile(base ++ "/.diosixrc", "OPENROUTER_API_KEY=k\n");
    try t.expect(discoverCredentialFileAlloc(t.allocator, nested) == null);

    // Trusted 0600 file directly in start_dir is accepted.
    const direct = discoverCredentialFileAlloc(t.allocator, base).?;
    defer t.allocator.free(direct);
    try t.expectEqualStrings(base ++ "/.diosixrc", direct);

    // DSX-062: world-readable/group-readable 0644 file is rejected.
    const loose_dir = base ++ "/loose";
    common.ensureDirRecursive(loose_dir);
    try common.writeFileWithMode(
        loose_dir ++ "/.diosixrc",
        "OPENROUTER_API_KEY=k\n",
        0o644,
    );
    try t.expect(discoverCredentialFileAlloc(t.allocator, loose_dir) == null);
    try t.expectError(
        error.UntrustedCredentialFile,
        readCredInputAlloc(t.allocator, false, loose_dir ++ "/.diosixrc"),
    );

    // DSX-062: wrong owner UID and /tmp paths are rejected.
    try t.expect(!isTrustedCredFileForUid(
        base ++ "/.diosixrc",
        linux.geteuid() +% 1,
    ));
    try t.expect(!isTrustedCredFile("/tmp/.diosixrc"));

    // Symlink credential file is rejected.
    const sym_dir = base ++ "/sym";
    common.ensureDirRecursive(sym_dir);
    _ = linux.symlink("../.diosixrc", sym_dir ++ "/.diosixrc");
    try t.expect(discoverCredentialFileAlloc(t.allocator, sym_dir) == null);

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
