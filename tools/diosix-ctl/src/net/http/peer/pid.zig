// PID-Reuse-Safe Daemon Liveness Checks via /proc/<pid>/stat Starttime & Comm.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../../common.zig");

pub const ProcStatInfo = struct {
    comm: [32]u8 = @splat(0),
    comm_len: usize = 0,
    state: u8 = 0,
    starttime: u64 = 0,

    pub fn commSlice(self: *const ProcStatInfo) []const u8 {
        return self.comm[0..self.comm_len];
    }
};

/// Parses `/proc/<pid>/stat` extracting `comm` (even when it contains spaces
/// or parentheses), process `state` (field 3), and `starttime` (field 22).
pub fn parseProcStat(raw: []const u8) ?ProcStatInfo {
    const open_p = std.mem.indexOfScalar(u8, raw, '(') orelse return null;
    const close_p = std.mem.lastIndexOfScalar(u8, raw, ')') orelse return null;
    if (close_p <= open_p + 1 or close_p + 2 >= raw.len) return null;

    var info = ProcStatInfo{};
    const raw_comm = raw[open_p + 1 .. close_p];
    const take: usize = @min(raw_comm.len, info.comm.len);
    @memcpy(info.comm[0..take], raw_comm[0..take]);
    info.comm_len = take;

    var it = std.mem.tokenizeScalar(u8, raw[close_p + 1 ..], ' ');
    const st_tok = it.next() orelse return null;
    if (st_tok.len == 0) return null;
    info.state = st_tok[0];

    // Field 3 is index 0 (`state`); field 22 (`starttime`) is index 19.
    var field_idx: usize = 1;
    while (it.next()) |tok| : (field_idx += 1) {
        if (field_idx == 19) {
            const clean = std.mem.trimEnd(u8, tok, "\r\n");
            info.starttime = std.fmt.parseInt(u64, clean, 10) catch
                return null;
            return info;
        }
    }
    return null;
}

pub fn readProcStat(pid: i32) ?ProcStatInfo {
    if (pid <= 1) return null;
    var pbuf: [64]u8 = undefined;
    const path = std.fmt.bufPrint(&pbuf, "/proc/{d}/stat", .{pid}) catch
        return null;
    const raw = common.readBinaryFile(path, 4096) catch return null;
    defer common.unmapBinaryFile(raw);
    return parseProcStat(raw);
}

fn isExpectedDaemonComm(comm: []const u8, self_comm: []const u8) bool {
    if (std.mem.eql(u8, comm, "dsx") or
        std.mem.eql(u8, comm, "diosix-ctl"))
    {
        return true;
    }
    if (self_comm.len > 0 and std.mem.eql(u8, comm, self_comm)) return true;
    return false;
}

/// Writes `<pid> <starttime>\n` with `0o600` permissions so stale PID files
/// cannot falsely match an unrelated process after PID wraparound (DSX-117).
pub fn writePidFile(pid_path: []const u8, pid: i32) void {
    var buf: [64]u8 = undefined;
    const content = if (readProcStat(pid)) |st|
        std.fmt.bufPrint(&buf, "{d} {d}\n", .{ pid, st.starttime }) catch return
    else
        std.fmt.bufPrint(&buf, "{d}\n", .{pid}) catch return;
    common.writePrivateFile(pid_path, content) catch {};
}

/// Returns the running daemon PID iff the PID file points to a live,
/// non-zombie Diosix process whose `/proc/<pid>/stat` `starttime` matches.
pub fn isPidFileRunning(pid_path: []const u8) ?i32 {
    const raw = common.readBinaryFile(pid_path, 128) catch return null;
    defer common.unmapBinaryFile(raw);
    var tok = std.mem.tokenizeAny(u8, common.trimWhitespace(raw), " \t\r\n");
    const pid_s = tok.next() orelse return null;
    const pid = std.fmt.parseInt(i32, pid_s, 10) catch return null;
    if (pid <= 1) return null;
    const rc: isize = @bitCast(linux.kill(pid, @fromBackingInt(@intCast(0))));
    if (rc != 0) return null;

    const st = readProcStat(pid) orelse return null;
    if (st.state == 'Z' or st.state == 'X' or st.state == 'x') return null;

    if (tok.next()) |rec_start_s| {
        const rec_start = std.fmt.parseInt(u64, rec_start_s, 10) catch
            return null;
        if (rec_start == 0 or st.starttime != rec_start) return null;
    }

    const self_stat = readProcStat(linux.getpid());
    const self_comm = if (self_stat) |*ss| ss.commSlice() else "";
    if (!isExpectedDaemonComm(st.commSlice(), self_comm)) return null;
    return pid;
}

test "net/http/peer/pid: parses /proc/stat and blocks PID reuse" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    const sample =
        "42 (dsx (worker)) S 1 42 42 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 1 0 " ++
        "9876543 1024 100 18446744073709551615 0 0 0\n";
    const parsed = parseProcStat(sample).?;
    try t.expectEqualStrings("dsx (worker)", parsed.commSlice());
    try t.expectEqual(@as(u8, 'S'), parsed.state);
    try t.expectEqual(@as(u64, 9876543), parsed.starttime);

    const pid_p = ".zig-cache/test-dsx117-pid.pid";
    defer _ = linux.unlink(pid_p);

    const self_pid = linux.getpid();
    writePidFile(pid_p, self_pid);
    try t.expectEqual(@as(?i32, self_pid), isPidFileRunning(pid_p));

    // Simulated PID reuse: same PID, mismatched starttime must return null.
    var bad_buf: [64]u8 = undefined;
    const bad_s = try std.fmt.bufPrint(&bad_buf, "{d} 1\n", .{self_pid});
    try common.writePrivateFile(pid_p, bad_s);
    try t.expectEqual(@as(?i32, null), isPidFileRunning(pid_p));

    // PID 1 (init) must never match.
    try common.writePrivateFile(pid_p, "1\n");
    try t.expectEqual(@as(?i32, null), isPidFileRunning(pid_p));
}
