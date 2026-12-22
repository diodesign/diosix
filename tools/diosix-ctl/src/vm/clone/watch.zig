// Network quarantine and PID-validated daemon signaling for clone rekeying.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");

const WATCHDOG_PID_PATH = if (@hasDecl(sysconfig, "WATCHDOG_PID_PATH"))
    sysconfig.WATCHDOG_PID_PATH
else
    @import("../../tripwire/watchdog.zig").WATCHDOG_PID_PATH;

// Linux uapi/linux/sockios.h & uapi/linux/if.h constants for NIC quarantine.
pub const SIOCGIFFLAGS: u32 = 0x8913;
pub const SIOCSIFFLAGS: u32 = 0x8914;
pub const IFF_UP: i16 = 0x0001;

const SYS_CLASS_NET_PATH = "/sys/class/net";

pub const IfreqFlags = extern struct {
    name: [16]u8 = @splat(0),
    flags: i16 = 0,
    pad: [22]u8 = @splat(0),
};

pub const CLONE_DAEMON_PIDS = [_][]const u8{
    "/var/run/dropbear.pid",      sysconfig.SWARM_PID_PATH,
    sysconfig.AGENT_PID_PATH,     sysconfig.LLM_PROXY_PID_PATH,
    sysconfig.BOARD_PID_PATH,     sysconfig.DNS_PID_PATH,
    sysconfig.PKG_PROXY_PID_PATH, sysconfig.DECOY_PID_PATH,
    sysconfig.KV_PID_PATH,        sysconfig.VSOCK_CTRL_PID_PATH,
    WATCHDOG_PID_PATH,
};

fn isChildMacIf(if_name: []const u8) bool {
    var path_buf: [64]u8 = undefined;
    const p = std.fmt.bufPrint(&path_buf, "/sys/class/net/{s}/address", .{
        if_name,
    }) catch return false;
    const raw = common.readBinaryFile(p, 64) catch return false;
    defer common.unmapBinaryFile(raw);
    return std.mem.startsWith(u8, common.trimAscii(raw), "02:00:00:00:");
}

pub fn quarantineInterfaces(only_child_mac: bool) void {
    const stype = linux.SOCK.DGRAM | linux.SOCK.CLOEXEC;
    const s_rc: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
    if (s_rc < 0) return;
    const sock: i32 = @intCast(s_rc);
    defer _ = linux.close(sock);
    var dr = common.DirReader.open(SYS_CLASS_NET_PATH) orelse return;
    defer dr.close();
    while (dr.nextName()) |ifn| {
        if (std.mem.eql(u8, ifn, ".") or std.mem.eql(u8, ifn, "..") or
            std.mem.eql(u8, ifn, "lo") or ifn.len >= 16) continue;
        if (only_child_mac and !isChildMacIf(ifn)) continue;
        var ifr: IfreqFlags = .{};
        @memcpy(ifr.name[0..ifn.len], ifn);
        const rc: isize = @bitCast(
            linux.ioctl(sock, SIOCGIFFLAGS, @intFromPtr(&ifr)),
        );
        if (rc < 0) continue;
        if ((ifr.flags & IFF_UP) != 0) {
            ifr.flags &= ~IFF_UP;
            _ = linux.ioctl(sock, SIOCSIFFLAGS, @intFromPtr(&ifr));
        }
    }
}

pub const PidTarget = struct { pid: i32, starttime: ?u64 = null };

pub fn parsePidFileContent(raw: []const u8) ?PidTarget {
    var tok = std.mem.tokenizeAny(u8, common.trimWhitespace(raw), " \t\r\n");
    const pid = std.fmt.parseInt(i32, tok.next() orelse return null, 10) catch
        return null;
    if (pid <= 1) return null;
    if (tok.next()) |st_s| {
        const st = std.fmt.parseInt(u64, st_s, 10) catch return null;
        return if (st == 0) null else .{ .pid = pid, .starttime = st };
    }
    return .{ .pid = pid, .starttime = null };
}

pub fn resolveSignalTargetPid(pid_path: []const u8) ?i32 {
    const raw = common.readBinaryFile(pid_path, 128) catch return null;
    defer common.unmapBinaryFile(raw);
    const target = parsePidFileContent(raw) orelse return null;
    if (target.starttime) |exp| {
        const st = net_http.peer.pid_mod.readProcStat(target.pid) orelse
            return null;
        if (st.state == 'Z' or st.state == 'X' or st.state == 'x' or
            st.starttime != exp) return null;
    }
    return target.pid;
}

pub fn signalCloneDaemons() void {
    const self_pid = linux.getpid();
    const ppid = linux.getppid();
    for (CLONE_DAEMON_PIDS) |pid_path| {
        const pid = resolveSignalTargetPid(pid_path) orelse continue;
        if (pid <= 1 or pid == self_pid or pid == ppid) continue;
        _ = linux.kill(pid, linux.SIG.TERM);
    }
}

test "vm/clone/watch: DSX-117 PID starttime validation & watchdog list" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(@as(usize, 40), @sizeOf(IfreqFlags));
    const pt = parsePidFileContent("1234 9876543\n").?;
    try t.expect(pt.pid == 1234 and pt.starttime.? == 9876543);
    try t.expect(parsePidFileContent("42\n").?.starttime == null and
        parsePidFileContent("1 999\n") == null and
        parsePidFileContent("1234 bad\n") == null);
    const pid_f = ".zig-cache/test-clone-pid.pid";
    defer _ = linux.unlink(pid_f);
    const me = linux.getpid();
    net_http.writePidFile(pid_f, me);
    try t.expectEqual(@as(?i32, me), resolveSignalTargetPid(pid_f));
    var bp: [48]u8 = undefined;
    try common.writePrivateFile(pid_f, try std.fmt.bufPrint(&bp, "{d} 1\n", .{
        me,
    }));
    try t.expectEqual(@as(?i32, null), resolveSignalTargetPid(pid_f));
    var has_wd = false;
    for (CLONE_DAEMON_PIDS) |p| {
        if (std.mem.eql(u8, p, WATCHDOG_PID_PATH)) has_wd = true;
    }
    try t.expect(has_wd);
}
