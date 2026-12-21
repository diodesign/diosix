// Root-VM SSH Utilities & Strict Inner-VM SSH Removal Gate.
//
// Inner-VM SSH has been completely removed (DSX-016 / DSX-047). Operators
// control inner VMs through typed non-shell VirtIO-vsock RPCs (`dsx ctrl`)
// or serial console (`dsx console`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("api.zig");
const common = @import("common.zig");
const sysconfig = @import("sysconfig.zig");
const ssh_quote = @import("ssh/quote.zig");
const ssh_sync = @import("ssh/sync.zig");

pub const parseIpv4 = ssh_sync.parseIpv4;
pub const isDropbearBinary = ssh_sync.isDropbearBinary;
pub const runSshCommand = ssh_sync.runSshCommand;
pub const execSsh = ssh_sync.execSsh;
pub const quotePosixShellArg = ssh_quote.quotePosixShellArg;
pub const joinArgs = ssh_quote.joinArgs;

const MAX_SSH_TOKEN_LEN: usize = 64;
const MAX_KNOWN_HOSTS_BYTES: usize = 64 * 1024;

/// Removes any cached host key entry for `ip_addr` from
/// `/root/.ssh/known_hosts` when a VM IP is reclaimed.
pub fn pruneKnownHost(ip_addr: []const u8) void {
    if (@import("builtin").is_test or !isValidSshIp(ip_addr)) return;
    var lk = common.FileLock.acquireExclusive(
        sysconfig.KNOWN_HOSTS_LOCK_PATH,
    ) catch return;
    defer lk.release();

    const content = common.readBinaryFile(
        sysconfig.ROOT_KNOWN_HOSTS_PATH,
        MAX_KNOWN_HOSTS_BYTES,
    ) catch return;
    defer common.unmapBinaryFile(content);

    const allocator = std.heap.page_allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    var line_it = std.mem.splitScalar(u8, content, '\n');
    while (line_it.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (line.len == 0) continue;
        if (ssh_quote.knownHostLineMatches(line, ip_addr)) continue;
        out.appendSlice(allocator, line) catch return;
        out.append(allocator, '\n') catch return;
    }
    common.writePrivateFile(
        sysconfig.ROOT_KNOWN_HOSTS_PATH,
        out.items,
    ) catch {};
}

/// Validates an SSH username (`[A-Za-z0-9._-]`, non-empty, no leading `-`).
pub fn isValidSshUsername(name: []const u8) bool {
    if (name.len == 0 or name.len > MAX_SSH_TOKEN_LEN or name[0] == '-') {
        return false;
    }
    for (name) |c| {
        const ok = std.ascii.isAlphanumeric(c) or
            c == '.' or c == '_' or c == '-';
        if (!ok) return false;
    }
    return true;
}

fn isValidIpv6Literal(ip: []const u8) bool {
    if (ip.len < 2 or ip.len > 39) return false;
    if (std.mem.indexOfScalar(u8, ip, ':') == null) return false;
    var saw_double_colon = false;
    var groups: usize = 0;
    var i: usize = 0;
    while (i < ip.len) {
        if (ip[i] == ':') {
            if (i + 1 < ip.len and ip[i + 1] == ':') {
                if (saw_double_colon) return false;
                saw_double_colon = true;
                i += 2;
                continue;
            }
            if (i == 0 or i + 1 == ip.len) return false;
            i += 1;
            continue;
        }
        const start = i;
        while (i < ip.len and ip[i] != ':') : (i += 1) {
            if (!std.ascii.isHex(ip[i])) return false;
        }
        const glen = i - start;
        if (glen == 0 or glen > 4) return false;
        groups += 1;
    }
    return if (saw_double_colon) groups <= 7 else groups == 8;
}

/// Strictly validates an IPv4 address, RFC 4291 IPv6 literal, or `"localhost"`.
pub fn isValidSshIp(ip: []const u8) bool {
    if (ip.len == 0 or ip.len > MAX_SSH_TOKEN_LEN or ip[0] == '-') {
        return false;
    }
    if (std.mem.eql(u8, ip, "localhost")) return true;
    if (parseIpv4(ip) != null) return true;
    return isValidIpv6Literal(ip);
}

var private_key_buf: [common.MAX_PATH_LEN]u8 = undefined;

pub fn findPrivateKey() ?[]const u8 {
    const sys_cfg = common.loadRuntimeSystemConfig();
    if (std.fmt.bufPrint(
        &private_key_buf,
        "{s}/id_management",
        .{sys_cfg.keysDir()},
    )) |cfg_key| {
        var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(cfg_key, &z_buf)) |kz| {
            if (common.fileExistsPath(kz.ptr)) return cfg_key;
        }
    } else |_| {
        common.printStr("Warning: Keys directory path too long.\n");
    }
    return null;
}

pub fn cmdSsh(client: *api.DiosixClient, args: []const [*:0]const u8) !void {
    const exe_name = common.getExeName();
    if (args.len == 0) {
        common.printFmt(
            "Error: Inner-VM SSH has been removed. Use '{s} ctrl' " ++
                "(typed M-mode RPC) or '{s} console <name|cid>'.\n",
            .{ exe_name, exe_name },
        );
        common.failExit();
        return;
    }

    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const SshOption = enum { @"--user", @"-u", @"--" };
    var target_arg: []const u8 = "";
    var username: []const u8 = "root";
    var remote_cmd: ?[]const u8 = null;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const span = std.mem.span(args[i]);
        if (std.meta.stringToEnum(SshOption, span)) |opt| {
            switch (opt) {
                .@"--user", .@"-u" => {
                    if (i + 1 >= args.len) {
                        common.printStr(
                            "Error: Option '--user' requires a username.\n",
                        );
                        common.failExit();
                        return;
                    }
                    i += 1;
                    username = std.mem.span(args[i]);
                },
                .@"--" => {
                    if (i + 1 < args.len) {
                        remote_cmd = try joinArgs(allocator, args[i + 1 ..]);
                    }
                    break;
                },
            }
        } else if (target_arg.len == 0 and !std.mem.startsWith(u8, span, "-")) {
            target_arg = span;
        } else if (target_arg.len > 0 and
            remote_cmd == null and
            !std.mem.startsWith(u8, span, "-"))
        {
            remote_cmd = try joinArgs(allocator, args[i..]);
            break;
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            common.failExit();
            return;
        }
    }

    if (target_arg.len == 0) {
        common.printStr("Error: No target specified.\n");
        common.failExit();
        return;
    }

    var target_str: []const u8 = target_arg;
    if (std.mem.indexOfScalar(u8, target_arg, '@')) |at_idx| {
        username = target_arg[0..at_idx];
        target_str = target_arg[at_idx + 1 ..];
    }
    if (!isValidSshUsername(username)) {
        common.printStr("Error: Invalid SSH username.\n");
        common.failExit();
        return;
    }

    const resolved_cid: usize = common.parseCid(target_str) catch 0;
    const SelfAlias = enum { root, self };
    const is_self = std.meta.stringToEnum(SelfAlias, target_str) != null or
        resolved_cid == 1;
    if (!is_self) {
        _ = ssh_quote.enforceChildSshAccess(
            client,
            resolved_cid,
            target_str,
            target_str,
        );
        common.failExit();
        return;
    }

    const key_file = findPrivateKey();
    execSsh(key_file, username, "127.0.0.1", remote_cmd) catch {
        common.failExit();
        return;
    };
}

test "ssh: strict IPv4/IPv6 validation rejects deadbeef and option injection" {
    std.testing.refAllDecls(@This());
    _ = ssh_quote;
    _ = ssh_sync;
    const t = std.testing;
    try t.expect(parseIpv4("127.0.0.1") != null);
    try t.expect(parseIpv4("10.0.3.2") != null);
    try t.expect(parseIpv4("256.0.0.1") == null);
    try t.expect(isValidSshUsername("root"));
    try t.expect(!isValidSshUsername("-oProxyCommand=evil"));
    try t.expect(isValidSshIp("10.0.3.2"));
    try t.expect(isValidSshIp("127.0.0.1"));
    try t.expect(isValidSshIp("localhost"));
    try t.expect(isValidSshIp("::1"));
    try t.expect(isValidSshIp("fe80::1"));
    // DSX-047: non-IP hex strings and malformed addresses must be rejected.
    try t.expect(!isValidSshIp("deadbeef"));
    try t.expect(!isValidSshIp("10.0.3.999"));
    try t.expect(!isValidSshIp(":::"));
    try t.expect(!isValidSshIp("-oProxyCommand=evil"));
    try t.expect(!isDropbearBinary("/usr/bin/openssh-ssh"));
    try t.expect(isDropbearBinary("/usr/local/bin/dbclient"));
}
