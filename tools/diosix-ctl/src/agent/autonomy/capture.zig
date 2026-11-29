// Bounded Child Output Capture, Path-Confined File Reads & ObsLog.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const sysconfig = @import("../../sysconfig.zig");
const common = @import("../../common.zig");
const skills = @import("../skills.zig");

pub const MAX_CAPTURE_BYTES: usize = 16384;
pub const MAX_OFFLOAD_INLINE_BYTES: usize = 2048;
pub const MAX_READ_FILE_BYTES: usize = 8192;
const MAX_MASKED_HEAD_BYTES: usize = 256;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const ActionResult = struct {
    ok: bool = false,
    exit_code: i32 = 0,
    stdout: []u8 = &.{},
    stderr: []u8 = &.{},
    truncated: bool = false,
    offload_path: []u8 = &.{},

    pub fn deinit(self: *ActionResult, allocator: std.mem.Allocator) void {
        freeOpt(allocator, self.stdout);
        freeOpt(allocator, self.stderr);
        freeOpt(allocator, self.offload_path);
        self.* = .{};
    }
};

fn freeOpt(allocator: std.mem.Allocator, slice: []u8) void {
    if (slice.len > 0) allocator.free(slice);
}

fn dupeOpt(allocator: std.mem.Allocator, src: []const u8) []u8 {
    if (src.len == 0) return @constCast(&.{});
    return allocator.dupe(u8, src) catch @constCast(&.{});
}

pub fn makeResult(
    allocator: std.mem.Allocator,
    ok: bool,
    exit_code: i32,
    out_msg: []const u8,
    err_msg: []const u8,
) ActionResult {
    return .{
        .ok = ok,
        .exit_code = exit_code,
        .stdout = dupeOpt(allocator, out_msg),
        .stderr = dupeOpt(allocator, err_msg),
    };
}

fn drainTwoPipes(
    allocator: std.mem.Allocator,
    out_fd: linux.fd_t,
    err_fd: linux.fd_t,
    out_buf: *std.ArrayListUnmanaged(u8),
    err_buf: *std.ArrayListUnmanaged(u8),
    trunc: *bool,
) void {
    const fds = [2]linux.fd_t{ out_fd, err_fd };
    const bufs = [2]*std.ArrayListUnmanaged(u8){ out_buf, err_buf };
    var open = [2]bool{ true, true };
    var chunk: [2048]u8 = undefined;
    const mask = linux.POLL.IN | linux.POLL.HUP | linux.POLL.ERR |
        linux.POLL.NVAL;

    while (open[0] or open[1]) {
        var pfds: [2]linux.pollfd = undefined;
        var map: [2]usize = undefined;
        var nfds: usize = 0;
        for (0..2) |idx| {
            if (!open[idx]) continue;
            const p_in = linux.POLL.IN;
            pfds[nfds] = .{ .fd = fds[idx], .events = p_in, .revents = 0 };
            map[nfds] = idx;
            nfds += 1;
        }
        const prc: isize = @bitCast(linux.poll(&pfds, nfds, -1));
        if (prc < 0) {
            if (prc == E_INTR) continue;
            break;
        }
        for (0..nfds) |i| {
            if ((pfds[i].revents & mask) == 0) continue;
            const s = map[i];
            const r: isize = @bitCast(linux.read(fds[s], &chunk, chunk.len));
            if (r <= 0) {
                if (r != E_INTR) open[s] = false;
                continue;
            }
            const got: usize = @intCast(r);
            const take = @min(got, MAX_CAPTURE_BYTES -| bufs[s].items.len);
            if (take > 0) {
                bufs[s].appendSlice(allocator, chunk[0..take]) catch {
                    trunc.* = true;
                };
            }
            if (got > take) trunc.* = true;
        }
    }
}

fn appendAuditLine(prog: [*:0]const u8, res: *const ActionResult) void {
    common.ensureParentDir(sysconfig.AGENT_LOG_PATH);
    var p_buf: [256]u8 = undefined;
    const lp = common.toPathZ(sysconfig.AGENT_LOG_PATH, &p_buf) orelse return;
    const fl: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .CLOEXEC = true,
    };
    const fd_s: isize = @bitCast(linux.open(lp.ptr, fl, 0o600));
    if (fd_s < 0) return;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    var buf: [256]u8 = undefined;
    const line = std.fmt.bufPrint(
        &buf,
        "[capture] cmd={s} rc={d} out={d}B\n",
        .{ std.mem.span(prog), res.exit_code, res.stdout.len },
    ) catch return;
    _ = linux.write(fd, line.ptr, line.len);
}

fn failPipes(
    allocator: std.mem.Allocator,
    a: [2]linux.fd_t,
    b: [2]linux.fd_t,
    msg: []const u8,
) ActionResult {
    for ([4]linux.fd_t{ a[0], a[1], b[0], b[1] }) |fd| {
        if (fd >= 0) _ = linux.close(fd);
    }
    return makeResult(allocator, false, -1, "", msg);
}

pub fn spawnCapturedSubprocess(
    allocator: std.mem.Allocator,
    argv: [*:null]const ?[*:0]const u8,
    append_log: bool,
) ActionResult {
    const prog = argv[0] orelse
        return makeResult(allocator, false, -1, "", "missing argv[0]");
    var out_fds: [2]linux.fd_t = .{ -1, -1 };
    var err_fds: [2]linux.fd_t = .{ -1, -1 };
    const p1: isize = @bitCast(linux.pipe2(&out_fds, .{ .CLOEXEC = true }));
    const p2: isize = if (p1 >= 0)
        @bitCast(linux.pipe2(&err_fds, .{ .CLOEXEC = true }))
    else
        -1;
    if (p1 < 0 or p2 < 0) {
        return failPipes(allocator, out_fds, err_fds, "pipe2 failed");
    }
    const pid_s: isize = @bitCast(linux.fork());
    if (pid_s < 0) return failPipes(allocator, out_fds, err_fds, "fork failed");
    if (pid_s == 0) {
        _ = linux.close(out_fds[0]);
        _ = linux.close(err_fds[0]);
        const ro: linux.O = .{ .ACCMODE = .RDONLY };
        const dfd_s: isize = @bitCast(linux.open("/dev/null", ro, 0));
        if (dfd_s >= 0) {
            const dfd: i32 = @intCast(dfd_s);
            _ = linux.dup2(dfd, linux.STDIN_FILENO);
            if (dfd > 2) _ = linux.close(dfd);
        }
        _ = linux.dup2(out_fds[1], linux.STDOUT_FILENO);
        _ = linux.dup2(err_fds[1], linux.STDERR_FILENO);
        if (out_fds[1] > 2) _ = linux.close(out_fds[1]);
        if (err_fds[1] > 2) _ = linux.close(err_fds[1]);
        const envp = [_:null]?[*:0]const u8{
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/bin",
        };
        _ = linux.execve(prog, argv, &envp);
        linux.exit_group(127);
    }
    _ = linux.close(out_fds[1]);
    _ = linux.close(err_fds[1]);
    var out_list: std.ArrayListUnmanaged(u8) = .empty;
    defer out_list.deinit(allocator);
    var err_list: std.ArrayListUnmanaged(u8) = .empty;
    defer err_list.deinit(allocator);
    var trunc = false;
    drainTwoPipes(
        allocator,
        out_fds[0],
        err_fds[0],
        &out_list,
        &err_list,
        &trunc,
    );
    _ = linux.close(out_fds[0]);
    _ = linux.close(err_fds[0]);

    var status: i32 = 0;
    const child: linux.pid_t = @intCast(pid_s);
    while (true) {
        const w_s: isize = @bitCast(linux.waitpid(child, &status, 0));
        if (w_s == E_INTR) continue;
        if (w_s < 0) return makeResult(allocator, false, -1, "", "wait failed");
        break;
    }
    const st_u: u32 = @bitCast(status);
    const ec: i32 = if (linux.W.IFEXITED(st_u))
        @intCast(linux.W.EXITSTATUS(st_u))
    else
        -1;
    const res = ActionResult{
        .ok = ec == 0,
        .exit_code = ec,
        .stdout = out_list.toOwnedSlice(allocator) catch @constCast(&.{}),
        .stderr = err_list.toOwnedSlice(allocator) catch @constCast(&.{}),
        .truncated = trunc,
    };
    if (append_log) appendAuditLine(prog, &res);
    return res;
}

pub fn isSafeAgentReadPath(path: []const u8) bool {
    if (path.len < 2 or path.len >= 256 or path[0] != '/') return false;
    for (path) |c| if (c == 0) return false;
    for ([_][]const u8{ "//", "/./", "/../" }) |seq| {
        if (std.mem.indexOf(u8, path, seq) != null) return false;
    }
    if (std.mem.endsWith(u8, path, "/..") or
        std.mem.endsWith(u8, path, "/.")) return false;

    const denied = "/keys/|.secret|/secrets|authorized_passkeys|" ++
        "dev_authorized_keys|authorized_keys|id_management|" ++
        "/root/.ssh|/etc/shadow";
    var d_it = std.mem.splitScalar(u8, denied, '|');
    while (d_it.next()) |tok| {
        if (path.len < tok.len) continue;
        for (0..path.len - tok.len + 1) |i| {
            if (std.ascii.eqlIgnoreCase(path[i..][0..tok.len], tok)) {
                return false;
            }
        }
    }
    const allowed = sysconfig.AGENT_WORK_DIR ++ "/|" ++
        sysconfig.MISSION_BUNDLE_DIR ++ "/|" ++
        sysconfig.BUILTIN_SKILLS_DIR ++ "/|/run/diosix/agent/state/";
    var a_it = std.mem.splitScalar(u8, allowed, '|');
    while (a_it.next()) |p| {
        if (std.mem.startsWith(u8, path, p) and path.len > p.len) return true;
    }
    const lp = "/var/log/diosix";
    if (std.mem.startsWith(u8, path, lp) and path.len > lp.len) {
        const c = path[lp.len];
        if (c == '-' or c == '.' or c == '/') return true;
    }
    return std.mem.eql(u8, path, sysconfig.CHARTER_AUDIT_LOG_PATH) or
        std.mem.eql(u8, path, sysconfig.WHISPER_SPOOL_PATH) or
        std.mem.eql(u8, path, "/etc/diosix/agent.toml");
}

pub fn readConfinedFileResult(
    allocator: std.mem.Allocator,
    path: []const u8,
) ActionResult {
    if (!isSafeAgentReadPath(path)) {
        return makeResult(allocator, false, 1, "", "read_file path blocked");
    }
    const slash = std.mem.lastIndexOfScalar(u8, path, '/') orelse
        return makeResult(allocator, false, 1, "", "invalid file path");
    const dir_s = if (slash == 0) "/" else path[0..slash];
    const base = path[slash + 1 ..];
    if (base.len == 0) return makeResult(allocator, false, 1, "", "empty name");
    var dir_buf: [256]u8 = undefined;
    const dir_z = common.toPathZ(dir_s, &dir_buf) orelse
        return makeResult(allocator, false, 1, "", "path too long");
    const o_f: linux.O = .{
        .ACCMODE = .RDONLY,
        .DIRECTORY = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const dfd_s: isize = @bitCast(linux.open(dir_z.ptr, o_f, 0));
    if (dfd_s < 0) return makeResult(allocator, false, 2, "", "open failed");
    const dfd: linux.fd_t = @intCast(dfd_s);
    defer _ = linux.close(dfd);

    const rf = skills.readRegularFileNoFollow;
    const data = rf(allocator, dfd, base, MAX_READ_FILE_BYTES) catch |err| {
        return makeResult(
            allocator,
            false,
            1,
            "",
            if (err == error.FileTooBig) "exceeds 8KiB" else "read error",
        );
    };
    return .{ .ok = true, .exit_code = 0, .stdout = data };
}

pub const ObsEntry = struct {
    turn: usize,
    tool: []u8,
    target: []u8,
    ok: bool,
    exit_code: i32,
    stdout: []u8,
    stderr: []u8,
    offload_path: []u8,
};

fn freeObsEntry(allocator: std.mem.Allocator, e: ObsEntry) void {
    allocator.free(e.tool);
    allocator.free(e.target);
    freeOpt(allocator, e.stdout);
    freeOpt(allocator, e.stderr);
    freeOpt(allocator, e.offload_path);
}

pub const ObsLog = struct {
    allocator: std.mem.Allocator,
    obs_dir: []const u8 = sysconfig.AGENT_OBS_DIR,
    entries: std.ArrayListUnmanaged(ObsEntry) = .empty,
    next_seq: usize = 1,
    offload_enabled: bool = true,
    obs_inline_bytes: usize = MAX_OFFLOAD_INLINE_BYTES,
    masked_head_bytes: usize = 96,

    pub fn deinit(self: *ObsLog) void {
        for (self.entries.items) |e| freeObsEntry(self.allocator, e);
        self.entries.deinit(self.allocator);
    }

    fn offloadPayload(self: *ObsLog, out: []const u8, err: []const u8) []u8 {
        if (!self.offload_enabled or
            out.len + err.len <= self.obs_inline_bytes) return @constCast(&.{});
        var pbuf: [256]u8 = undefined;
        const path = std.fmt.bufPrint(&pbuf, "{s}/obs-{d}-{d}.log", .{
            self.obs_dir, linux.getpid(), self.next_seq,
        }) catch return @constCast(&.{});
        self.next_seq += 1;
        const body = std.fmt.allocPrint(
            self.allocator,
            "[stdout]\n{s}\n[stderr]\n{s}\n",
            .{ out, err },
        ) catch return @constCast(&.{});
        defer self.allocator.free(body);
        common.writePrivateFile(path, body) catch return @constCast(&.{});
        return self.allocator.dupe(u8, path) catch @constCast(&.{});
    }

    fn appendEntry(
        self: *ObsLog,
        turn: usize,
        tool: []const u8,
        target: []const u8,
        res: *const ActionResult,
    ) !void {
        const off = if (res.offload_path.len > 0)
            dupeOpt(self.allocator, res.offload_path)
        else
            self.offloadPayload(res.stdout, res.stderr);
        errdefer freeOpt(self.allocator, off);
        const cap_e: usize = if (off.len > 0)
            self.obs_inline_bytes / 2
        else
            self.obs_inline_bytes;
        const t_s = try self.allocator.dupe(u8, tool);
        errdefer self.allocator.free(t_s);
        const tgt_s = try self.allocator.dupe(u8, target);
        errdefer self.allocator.free(tgt_s);
        const out_s = res.stdout[0..@min(res.stdout.len, cap_e)];
        const err_s = res.stderr[0..@min(res.stderr.len, cap_e)];
        const entry = ObsEntry{
            .turn = turn,
            .tool = t_s,
            .target = tgt_s,
            .ok = res.ok,
            .exit_code = res.exit_code,
            .stdout = dupeOpt(self.allocator, out_s),
            .stderr = dupeOpt(self.allocator, err_s),
            .offload_path = off,
        };
        errdefer freeObsEntry(self.allocator, entry);
        try self.entries.append(self.allocator, entry);
    }

    pub fn record(
        self: *ObsLog,
        turn: usize,
        tool: []const u8,
        target: []const u8,
        res: *const ActionResult,
    ) void {
        self.appendEntry(turn, tool, target, res) catch {};
    }

    pub fn formatContextAlloc(self: *const ObsLog) ![]u8 {
        if (self.entries.items.len == 0) return self.allocator.dupe(u8, "");
        var max_t: usize = 0;
        for (self.entries.items) |e| max_t = @max(max_t, e.turn);
        var out: std.ArrayListUnmanaged(u8) = .empty;
        errdefer out.deinit(self.allocator);
        try out.appendSlice(self.allocator, "<observations>\n");
        for (self.entries.items) |e| {
            const st = if (e.ok) "ok" else "err";
            try out.print(self.allocator, "[turn {d}] {s}({s}) {s} exit={d}", .{
                e.turn, e.tool, e.target, st, e.exit_code,
            });
            if (e.turn < max_t) {
                const use_err = !e.ok and e.stderr.len > 0;
                const raw = if (use_err) e.stderr else e.stdout;
                var hbuf: [MAX_MASKED_HEAD_BYTES]u8 = undefined;
                const head = sanitizeHead(raw, &hbuf, self.masked_head_bytes);
                try out.print(self.allocator, " [masked out={d}B err={d}B", .{
                    e.stdout.len, e.stderr.len,
                });
                const op = e.offload_path;
                if (op.len > 0) {
                    try out.print(self.allocator, " file={s}", .{op});
                }
                if (head.len > 0) {
                    try out.print(self.allocator, " head=\"{s}\"", .{head});
                }
                try out.appendSlice(self.allocator, "]\n");
                continue;
            }
            try out.append(self.allocator, '\n');
            if (e.stdout.len > 0) {
                try out.print(self.allocator, "stdout:\n{s}\n", .{e.stdout});
            }
            if (e.stderr.len > 0) {
                try out.print(self.allocator, "stderr:\n{s}\n", .{e.stderr});
            }
            const op = e.offload_path;
            if (op.len > 0) {
                try out.print(self.allocator, "[full output: {s}]\n", .{op});
            }
        }
        try out.appendSlice(self.allocator, "</observations>\n");
        return out.toOwnedSlice(self.allocator);
    }
};

fn sanitizeHead(
    src: []const u8,
    buf: *[MAX_MASKED_HEAD_BYTES]u8,
    cap: usize,
) []const u8 {
    const trimmed = common.trimWhitespace(src);
    const n = @min(trimmed.len, @min(cap, buf.len));
    for (trimmed[0..n], 0..) |c, i| {
        buf[i] = switch (c) {
            '\n', '\r', '\t' => ' ',
            else => if (c >= 0x20 and c < 0x7f) c else '?',
        };
    }
    return buf[0..n];
}

test "autonomy/capture: subprocess capture, path safety & ObsLog masking" {
    const t = std.testing;
    const argv = [_:null]?[*:0]const u8{
        "/bin/sh", "-c", "printf 'hi-out'; printf 'hi-err' >&2; exit 7",
    };
    var res = spawnCapturedSubprocess(t.allocator, &argv, false);
    defer res.deinit(t.allocator);
    try t.expect(!res.ok and res.exit_code == 7);
    try t.expectEqualStrings("hi-out", res.stdout);
    try t.expectEqualStrings("hi-err", res.stderr);
    try t.expect(isSafeAgentReadPath("/var/lib/diosix/agent/chat_summary.md"));
    try t.expect(isSafeAgentReadPath("/var/log/diosix-agent.log"));
    for ([_][]const u8{
        "/var/lib/diosix/keys/llm.secret",
        "/etc/diosix/agent.secrets.toml",
        "/var/lib/diosix/agent/../keys/k",
        "/etc/shadow",
    }) |bad| try t.expect(!isSafeAgentReadPath(bad));

    var obs = ObsLog{ .allocator = t.allocator, .offload_enabled = false };
    defer obs.deinit();
    var long_old: [140]u8 = @splat('z');
    @memcpy(long_old[128..], "-hidden-tail");
    var r1 = makeResult(t.allocator, true, 0, &long_old, "");
    defer r1.deinit(t.allocator);
    var r2 = makeResult(t.allocator, false, 1, "", "fresh-error-detail");
    defer r2.deinit(t.allocator);
    obs.record(1, "run_cmd", "list", &r1);
    obs.record(2, "ssh_child", "kv-1", &r2);
    const rendered = try obs.formatContextAlloc();
    defer t.allocator.free(rendered);
    try t.expect(std.mem.indexOf(u8, rendered, "[masked") != null);
    try t.expect(std.mem.indexOf(u8, rendered, "-hidden-tail") == null);
    try t.expect(std.mem.indexOf(u8, rendered, "fresh-error-detail") != null);
}
