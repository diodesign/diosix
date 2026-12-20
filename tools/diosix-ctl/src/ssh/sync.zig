// IPv4 Parsing and Root-VM-Only Pinned SSH Execution Helpers.
//
// Inner-VM SSH has been removed (DSX-016 / DSX-047). Only loopback Root-VM
// SSH with strict pinned host keys (`StrictHostKeyChecking=yes`) and pinned
// CNSA/PQC OpenSSH algorithms (never unpinned Dropbear `dbclient` or TOFU)
// is permitted here.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");
const ssh_quote = @import("quote.zig");
const ssh = @import("../ssh.zig");

pub fn parseIpv4(s: []const u8) ?u32 {
    var parts: [4]u8 = undefined;
    var part_idx: usize = 0;
    var cur_val: u32 = 0;
    var has_digits = false;

    for (s) |c| {
        if (c >= '0' and c <= '9') {
            cur_val = cur_val * 10 + (c - '0');
            if (cur_val > 255) return null;
            has_digits = true;
        } else if (c == '.') {
            if (!has_digits or part_idx >= 3) return null;
            parts[part_idx] = @intCast(cur_val);
            part_idx += 1;
            cur_val = 0;
            has_digits = false;
        } else {
            return null;
        }
    }
    if (!has_digits or part_idx != 3) return null;
    parts[3] = @intCast(cur_val);
    return @as(u32, parts[0]) |
        (@as(u32, parts[1]) << 8) |
        (@as(u32, parts[2]) << 16) |
        (@as(u32, parts[3]) << 24);
}

pub fn isDropbearBinary(bin_z: [:0]const u8) bool {
    const bin = std.mem.span(bin_z.ptr);
    if (std.mem.endsWith(u8, bin, "dbclient") or
        std.mem.endsWith(u8, bin, "dropbear"))
    {
        return true;
    }
    var link_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const rl_res = linux.readlink(bin_z.ptr, &link_buf, link_buf.len);
    const rl_signed: isize = @bitCast(rl_res);
    if (rl_signed > 0) {
        const target = link_buf[0..@intCast(rl_signed)];
        return std.mem.indexOf(u8, target, "dropbear") != null or
            std.mem.indexOf(u8, target, "dbclient") != null;
    }
    return false;
}

pub fn isRootLoopbackHost(host_ip: []const u8) bool {
    return std.mem.eql(u8, host_ip, "127.0.0.1") or
        std.mem.eql(u8, host_ip, "localhost");
}

fn redirectStderrToDevNull() void {
    const devnull_res = linux.open(
        sysconfig.DEV_NULL_PATH,
        .{ .ACCMODE = .WRONLY },
        0,
    );
    const devnull_signed: isize = @bitCast(devnull_res);
    if (devnull_signed >= 0) {
        const fd: i32 = @intCast(devnull_signed);
        _ = linux.dup2(fd, linux.STDERR_FILENO);
        if (fd > 2) _ = linux.close(fd);
    }
}

/// Runs a strictly pinned OpenSSH command targeting Root VM loopback only.
/// Rejects all child/remote hosts, rejects unpinned TOFU, and skips Dropbear.
pub fn runSshCommand(
    key_str: ?[:0]const u8,
    dest_str: [:0]const u8,
    cmd_str: ?[:0]const u8,
    silence_stderr: bool,
) u32 {
    const dest_span = std.mem.span(dest_str.ptr);
    const host_ip = if (std.mem.indexOfScalar(u8, dest_span, '@')) |at|
        dest_span[at + 1 ..]
    else
        dest_span;
    if (!isRootLoopbackHost(host_ip)) {
        common.printStr(
            "Error: Inner-VM SSH has been removed; refusing non-loopback " ++
                "SSH target.\n",
        );
        return 1;
    }
    const kh_status = ssh_quote.lookupKnownHostStatus(host_ip);
    if (kh_status != .pinned) {
        common.printStr(
            "Error: Refusing unpinned SSH without verified " ++
                "/root/.ssh/known_hosts entry (TOFU disabled).\n",
        );
        return 1;
    }

    const pid_res = linux.fork();
    const pid_signed: isize = @bitCast(pid_res);
    if (pid_signed < 0) return 255;
    if (pid_signed == 0) {
        if (silence_stderr) redirectStderrToDevNull();
        const envp: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
            "HOME=/root",
            "TERM=xterm",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:" ++
                "/sbin:/bin",
            null,
        };
        for (sysconfig.SSH_CLIENT_BINS) |bin| {
            var z_bin_buf: [common.MAX_PATH_LEN]u8 = undefined;
            const bin_z = common.toPathZ(bin, &z_bin_buf) orelse continue;
            // DSX-047: Never use unpinned Dropbear `dbclient`.
            if (isDropbearBinary(bin_z)) continue;
            var argv_buf: [26:null]?[*:0]const u8 = @splat(null);
            var argc: usize = 0;
            argv_buf[argc] = bin_z.ptr;
            argv_buf[argc + 1] = "-F";
            argv_buf[argc + 2] = sysconfig.DEV_NULL_PATH;
            argv_buf[argc + 3] = "-o";
            argv_buf[argc + 4] = "BatchMode=yes";
            argv_buf[argc + 5] = "-o";
            argv_buf[argc + 6] = "KexAlgorithms=mlkem768x25519-sha256";
            argv_buf[argc + 7] = "-o";
            argv_buf[argc + 8] = "Ciphers=aes256-gcm@openssh.com";
            argv_buf[argc + 9] = "-o";
            argv_buf[argc + 10] = "MACs=hmac-sha2-512-etm@openssh.com";
            argv_buf[argc + 11] = "-o";
            argv_buf[argc + 12] =
                "HostKeyAlgorithms=ssh-ed25519,ecdsa-sha2-nistp384";
            argc += 13;
            if (key_str) |ks| {
                argv_buf[argc] = "-i";
                argv_buf[argc + 1] = ks.ptr;
                argc += 2;
            }
            argv_buf[argc] = "-o";
            argv_buf[argc + 1] = "StrictHostKeyChecking=yes";
            argv_buf[argc + 2] = dest_str.ptr;
            argc += 3;
            if (cmd_str) |cs| {
                argv_buf[argc] = cs.ptr;
                argc += 1;
            }
            argv_buf[argc] = null;
            _ = linux.execve(bin_z.ptr, &argv_buf, envp);
        }
        linux.exit(127);
    }

    const child_pid: linux.pid_t = @intCast(pid_signed);
    var status: i32 = 0;
    var wait_ok = false;
    while (true) {
        const wait_res = linux.waitpid(child_pid, &status, 0);
        const wait_signed: isize = @bitCast(wait_res);
        if (wait_signed >= 0) {
            wait_ok = true;
            break;
        }
        if (linux.errno(wait_res) == .INTR) continue;
        break;
    }
    if (!wait_ok) return common.SUBPROCESS_WAIT_ERR;
    return if (status == 0) 0 else 1;
}

pub fn execSsh(
    key_path: ?[]const u8,
    username: []const u8,
    ip_addr: []const u8,
    remote_cmd: ?[]const u8,
) !void {
    if (!ssh.isValidSshUsername(username) or !ssh.isValidSshIp(ip_addr)) {
        return error.InvalidSshTarget;
    }
    if (!isRootLoopbackHost(ip_addr)) {
        return error.InnerVmSshRemoved;
    }
    const allocator = std.heap.page_allocator;
    const key_str: ?[:0]const u8 = if (key_path) |kp|
        try allocator.dupeSentinel(u8, kp, 0)
    else
        null;
    defer if (key_str) |ks| allocator.free(ks);

    const dest_str = try allocator.printSentinel(
        "{s}@{s}",
        .{ username, ip_addr },
        0,
    );
    defer allocator.free(dest_str);

    const cmd_str: ?[:0]const u8 = if (remote_cmd) |rc|
        try allocator.dupeSentinel(u8, rc, 0)
    else
        null;
    defer if (cmd_str) |cs| allocator.free(cs);

    if (runSshCommand(key_str, dest_str, cmd_str, false) != 0) {
        return error.SshCommandFailed;
    }
}

test "ssh_sync: rejects child SSH targets and validates IPv4 & Dropbear check" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(parseIpv4("127.0.0.1") != null);
    try t.expect(parseIpv4("10.0.3.2") != null);
    try t.expect(parseIpv4("256.0.0.1") == null);
    try t.expect(!isDropbearBinary("/usr/bin/openssh-ssh"));
    try t.expect(isDropbearBinary("/usr/local/bin/dbclient"));
    try t.expect(isRootLoopbackHost("127.0.0.1"));
    try t.expect(isRootLoopbackHost("localhost"));
    try t.expect(!isRootLoopbackHost("10.0.3.2"));
    try t.expectError(
        error.InnerVmSshRemoved,
        execSsh(null, "root", "10.0.3.2", null),
    );
    try t.expectEqual(
        @as(u32, 1),
        runSshCommand(null, "root@10.0.3.2", null, true),
    );
}
