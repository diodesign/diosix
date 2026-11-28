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

pub fn readCredInputAlloc(
    allocator: std.mem.Allocator,
    use_stdin: bool,
    key_file_opt: ?[]const u8,
) ![]u8 {
    if (use_stdin) {
        return readStdinLimitedAlloc(allocator, MAX_CRED_INPUT_BYTES);
    }
    const path = key_file_opt orelse return error.MissingInput;
    return skills.readRegularFileNoFollow(
        allocator,
        linux.AT.FDCWD,
        path,
        MAX_CRED_INPUT_BYTES,
    );
}

fn isReadableRegularFile(allocator: std.mem.Allocator, path: []const u8) bool {
    const pz = allocator.dupeSentinel(u8, path, 0) catch return false;
    defer allocator.free(pz);
    const fd_s: isize = @bitCast(linux.openat(
        linux.AT.FDCWD,
        pz.ptr,
        .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .CLOEXEC = true },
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
        .{ .TYPE = true },
        &st,
    ));
    if (sx < 0 or !st.mask.TYPE) return false;
    return linux.S.ISREG(@as(linux.mode_t, st.mode));
}

fn getCwdAlloc(allocator: std.mem.Allocator) ?[]u8 {
    const buf = allocator.alloc(u8, 4096) catch return null;
    defer allocator.free(buf);
    const rc: isize = @bitCast(linux.getcwd(buf.ptr, buf.len));
    if (rc <= 0) return null;
    const cwd = std.mem.sliceTo(buf, 0);
    if (cwd.len == 0) return null;
    return allocator.dupe(u8, cwd) catch null;
}

/// Walks upward from `start_dir_opt` (or cwd) for `.diosixrc`, then checks
/// `/root/.diosixrc`, `/etc/diosix/diosixrc`, and `STAGED_HOST_RC_PATH`.
pub fn discoverCredentialFileAlloc(
    allocator: std.mem.Allocator,
    start_dir_opt: ?[]const u8,
) ?[]u8 {
    const owned_cwd = if (start_dir_opt) |d|
        (allocator.dupe(u8, d) catch return null)
    else
        getCwdAlloc(allocator);
    defer if (owned_cwd) |c| allocator.free(c);

    if (owned_cwd) |start_dir| {
        var cur: []const u8 = start_dir;
        while (cur.len > 0) {
            const cand = if (std.mem.eql(u8, cur, "/"))
                allocator.dupe(u8, "/.diosixrc")
            else
                allocator.print("{s}/.diosixrc", .{cur});
            if (cand) |c| {
                if (isReadableRegularFile(allocator, c)) return c;
                allocator.free(c);
            } else |_| {}
            if (std.mem.eql(u8, cur, "/")) break;
            const slash = std.mem.lastIndexOfScalar(u8, cur, '/') orelse break;
            cur = if (slash == 0) "/" else cur[0..slash];
        }
    }

    if (builtin.is_test and start_dir_opt != null) return null;
    const fallbacks = [_][]const u8{
        "/root/.diosixrc",
        "/etc/diosix/diosixrc",
        sysconfig.STAGED_HOST_RC_PATH,
    };
    for (fallbacks) |p| {
        if (isReadableRegularFile(allocator, p)) {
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

/// Auto-resolves credential input from piped stdin, `.diosixrc`, or TTY prompt.
pub fn resolveAutoCredInputAlloc(
    allocator: std.mem.Allocator,
) !ResolvedCredInput {
    // Non-TTY callers (e.g. `ssh host "dsx agent set-key"`) often leave fd 0
    // open without bytes; poll briefly so idle pipes fall through to rc scan.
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
        const raw = try skills.readRegularFileNoFollow(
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

/// Clears stored root key and model cache without removing staged host rc.
pub fn cmdClearKey(client: *api.DiosixClient, json_f: bool) void {
    if (net_http.isHasParent(client)) {
        common.printStr(
            "Error: Child VMs cannot modify root upstream keys.\n",
        );
        return quota.failExit();
    }
    var p_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(sysconfig.LLM_SECRET_KEY_PATH, &p_buf)) |pz| {
        _ = linux.unlink(pz.ptr);
    }
    if (common.toPathZ(sysconfig.AGENT_MODELS_CACHE_PATH, &p_buf)) |cz| {
        _ = linux.unlink(cz.ptr);
    }
    if (json_f) {
        common.printFmt(
            "{{\"status\":\"cleared\",\"path\":\"{s}\"}}\n",
            .{sysconfig.LLM_SECRET_KEY_PATH},
        );
    } else {
        common.printFmt(
            "✓ Cleared root gateway credentials ({s}).\n",
            .{sysconfig.LLM_SECRET_KEY_PATH},
        );
    }
}

test "agent/admin/key_input: discovers nested .diosixrc upward" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const base = ".zig-cache/test-rc-walk";
    const nested = base ++ "/sub/leaf";
    common.ensureDirRecursive(nested);
    defer @import("../../charter/bundle/reader.zig").unlinkTree(base);

    try common.writePrivateFile(base ++ "/.diosixrc", "OPENROUTER_API_KEY=k\n");
    const found = discoverCredentialFileAlloc(t.allocator, nested).?;
    defer t.allocator.free(found);
    try t.expectEqualStrings(base ++ "/.diosixrc", found);

    try t.expect(discoverCredentialFileAlloc(
        t.allocator,
        ".zig-cache/nonexistent-dir-rc",
    ) == null);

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
