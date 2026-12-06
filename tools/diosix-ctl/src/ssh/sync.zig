// Guest SSH IPv4 Parsing and Non-Blocking Port Reachability Helpers.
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

pub fn isSshPortOpen(ip_str: []const u8) bool {
    const ip_addr = parseIpv4(ip_str) orelse return false;
    const sock_flags =
        linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC;
    const fd_res = linux.socket(linux.AF.INET, sock_flags, 0);
    const fd_signed: isize = @bitCast(fd_res);
    if (fd_signed < 0) return false;
    const fd: i32 = @intCast(fd_signed);
    defer _ = linux.close(fd);

    var addr: linux.sockaddr.in = undefined;
    addr.family = linux.AF.INET;
    addr.port = std.mem.nativeToBig(u16, 22);
    addr.addr = ip_addr;

    const connect_res = linux.connect(
        fd,
        @ptrCast(&addr),
        @sizeOf(linux.sockaddr.in),
    );
    const connect_signed: isize = @bitCast(connect_res);
    if (connect_signed == 0) return true;

    const neg_rc: usize = @bitCast(-connect_signed);
    const err_code: u32 = @truncate(neg_rc);
    if (err_code == @backingInt(linux.E.INPROGRESS)) {
        var pfd = [_]linux.pollfd{.{
            .fd = fd,
            .events = linux.POLL.OUT,
            .revents = 0,
        }};
        const poll_res = linux.poll(&pfd, 1, 1000);
        const poll_signed: isize = @bitCast(poll_res);
        const revents = pfd[0].revents;
        const ready = (revents & linux.POLL.OUT) != 0 and
            (revents & (linux.POLL.ERR | linux.POLL.HUP)) == 0;
        if (poll_signed > 0 and ready) {
            var so_error: i32 = 0;
            var optlen: u32 = @sizeOf(i32);
            const gs_rc: isize = @bitCast(linux.getsockopt(
                fd,
                linux.SOL.SOCKET,
                linux.SO.ERROR,
                @ptrCast(&so_error),
                &optlen,
            ));
            return gs_rc == 0 and so_error == 0;
        }
    }
    return false;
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
    const kh_status = ssh_quote.lookupKnownHostStatus(host_ip);
    if (kh_status == .read_error) {
        common.printStr(
            "Error: /root/.ssh/known_hosts unreadable or exceeds limit; " ++
                "refusing SSH.\n",
        );
        return 1;
    }

    const pid_res = linux.fork();
    const pid_signed: isize = @bitCast(pid_res);
    if (pid_signed < 0) return 255;
    if (pid_signed == 0) {
        if (silence_stderr) redirectStderrToDevNull();
        const kh_opt: [:0]const u8 = if (kh_status == .pinned)
            "StrictHostKeyChecking=yes"
        else
            "StrictHostKeyChecking=accept-new";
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
            const is_db = isDropbearBinary(bin_z);
            var argv_buf: [26:null]?[*:0]const u8 = @splat(null);
            var argc: usize = 0;
            argv_buf[argc] = bin_z.ptr;
            argc += 1;
            if (is_db) {
                if (cmd_str != null) {
                    argv_buf[argc] = "-o";
                    argv_buf[argc + 1] = "BatchMode=yes";
                    argc += 2;
                }
            } else {
                argv_buf[argc] = "-F";
                argv_buf[argc + 1] = sysconfig.DEV_NULL_PATH;
                argv_buf[argc + 2] = "-o";
                argv_buf[argc + 3] = "BatchMode=yes";
                argv_buf[argc + 4] = "-o";
                argv_buf[argc + 5] = "KexAlgorithms=mlkem768x25519-sha256";
                argv_buf[argc + 6] = "-o";
                argv_buf[argc + 7] =
                    "Ciphers=aes256-gcm@openssh.com," ++
                    "chacha20-poly1305@openssh.com";
                argv_buf[argc + 8] = "-o";
                argv_buf[argc + 9] =
                    "MACs=hmac-sha2-512-etm@openssh.com," ++
                    "hmac-sha2-256-etm@openssh.com";
                argv_buf[argc + 10] = "-o";
                argv_buf[argc + 11] =
                    "HostKeyAlgorithms=ssh-ed25519,ecdsa-sha2-nistp384";
                argc += 12;
            }
            if (key_str) |ks| {
                argv_buf[argc] = "-i";
                argv_buf[argc + 1] = ks.ptr;
                argc += 2;
            }
            argv_buf[argc] = "-o";
            argv_buf[argc + 1] = kh_opt.ptr;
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

    const LoopbackHost = enum { @"127.0.0.1", localhost };
    const is_local = std.meta.stringToEnum(LoopbackHost, ip_addr) != null;
    if (!is_local) {
        var attempts: usize = 0;
        var printed_waiting = false;
        var ssh_ready = false;
        while (attempts < 45) : (attempts += 1) {
            if (isSshPortOpen(ip_addr)) {
                ssh_ready = true;
                break;
            }
            if (!printed_waiting) {
                common.printStr(
                    "Waiting for guest to finish booting and " ++
                        "start SSH service...\n",
                );
                printed_waiting = true;
            }
            var req = linux.timespec{ .sec = 1, .nsec = 0 };
            var rem: linux.timespec = undefined;
            _ = linux.nanosleep(&req, &rem);
        }
        if (!ssh_ready) {
            common.printStr(
                "Error: SSH service not reachable on guest " ++
                    "(port 22 closed or timed out).\n",
            );
            common.printStr(
                "Note: If the guest is running a minimal payload without " ++
                    "an SSH daemon, SSH connections are not supported.\n",
            );
            return error.SshUnreachable;
        }
    }

    if (runSshCommand(key_str, dest_str, cmd_str, false) != 0) {
        return error.SshCommandFailed;
    }
}

test "ssh_sync: parseIpv4 and declarations compile cleanly" {
    std.testing.refAllDecls(@This());
    try std.testing.expect(parseIpv4("127.0.0.1") != null);
    try std.testing.expect(parseIpv4("10.0.3.2") != null);
    try std.testing.expect(parseIpv4("256.0.0.1") == null);
    try std.testing.expect(!isDropbearBinary("/usr/bin/openssh-ssh"));
    try std.testing.expect(isDropbearBinary("/usr/local/bin/dbclient"));
}
