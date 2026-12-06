// Guest SSH Connectivity, Port Probing, and CLI Dispatch.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("api.zig");
const manifest = @import("manifest.zig");
const common = @import("common.zig");
const sysconfig = @import("sysconfig.zig");
const ssh_quote = @import("ssh/quote.zig");
const ssh_sync = @import("ssh/sync.zig");

pub const parseIpv4 = ssh_sync.parseIpv4;
pub const isSshPortOpen = ssh_sync.isSshPortOpen;
pub const isDropbearBinary = ssh_sync.isDropbearBinary;
pub const runSshCommand = ssh_sync.runSshCommand;
pub const execSsh = ssh_sync.execSsh;
pub const hasKnownHostEntry = ssh_quote.hasKnownHostEntry;
pub const quotePosixShellArg = ssh_quote.quotePosixShellArg;
pub const joinArgs = ssh_quote.joinArgs;

const MAX_SSH_TOKEN_LEN: usize = 64;
const MAX_KNOWN_HOSTS_BYTES: usize = 64 * 1024;

/// Removes any cached host key entry for `ip_addr` from
/// `/root/.ssh/known_hosts` when a child VM at `ip_addr` is reprovisioned.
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

/// Validates an SSH username to prevent option injection or shell metacharacter
/// attacks (`[A-Za-z0-9._-]`, non-empty, not starting with `-`).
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

/// Validates an SSH host IP literal (`[0-9a-fA-F.:]` or `"localhost"`,
/// non-empty, not starting with `-`).
pub fn isValidSshIp(ip: []const u8) bool {
    if (ip.len == 0 or ip.len > MAX_SSH_TOKEN_LEN or ip[0] == '-') {
        return false;
    }
    if (std.mem.eql(u8, ip, "localhost")) return true;
    for (ip) |c| {
        const ok = std.ascii.isHex(c) or c == '.' or c == ':';
        if (!ok) return false;
    }
    return true;
}

/// Holds the configured private key path; `MAX_PATH_LEN` is the Linux
/// PATH_MAX, so any path the kernel accepts fits.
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
    const sys_cfg = common.loadRuntimeSystemConfig();
    if (args.len == 0) {
        common.printFmt(
            \\Usage: {s} ssh [user@]<name|cid> [-- [command...]]
            \\       {s} ssh [--user <username>] <name|cid> [-- [command...]]
            \\
        , .{ exe_name, exe_name });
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
            common.printFmt(
                "Error: Unknown option '{s}'. " ++
                    "Usage: {s} ssh [user@]<name|cid> [-- [cmd...]]\n",
                .{ span, exe_name },
            );
            return;
        }
    }

    if (target_arg.len == 0) {
        common.printFmt(
            "Error: No target VM specified. " ++
                "Usage: {s} ssh [user@]<name|cid>\n",
            .{exe_name},
        );
        return;
    }

    var target_str: []const u8 = target_arg;
    if (std.mem.indexOfScalar(u8, target_arg, '@')) |at_idx| {
        username = target_arg[0..at_idx];
        target_str = target_arg[at_idx + 1 ..];
    }
    if (!isValidSshUsername(username)) {
        common.printStr("Error: Invalid SSH username.\n");
        return;
    }

    var resolved_cid: usize = common.parseCid(target_str) catch 0;
    var resolved_name: []const u8 = target_str;
    var resolved_ip: []const u8 = "";

    const SelfAlias = enum { root, self };
    const is_self = std.meta.stringToEnum(SelfAlias, target_str) != null or
        resolved_cid == 1;
    if (is_self) {
        resolved_cid = 1;
        resolved_name = "root";
        resolved_ip = "127.0.0.1";
    }

    if (common.readBinaryFile(
        common.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |content| {
        defer common.unmapBinaryFile(content);
        var iter = common.GuestRegistryIter.init(content);
        while (iter.next()) |e| {
            if (common.matchTarget(target_str, resolved_cid, e.cid, e.name)) {
                resolved_cid = e.cid;
                resolved_name = try allocator.dupe(u8, e.name);
                resolved_ip = try allocator.dupe(u8, e.ip);
                break;
            }
        }
    } else |_| {}

    if (resolved_ip.len == 0) {
        if (common.readBinaryFile(
            sys_cfg.systemManifestPath(),
            common.MAX_MANIFEST_SIZE,
        )) |content| {
            defer common.unmapBinaryFile(content);
            if (manifest.parseSystemManifest(allocator, content)) |sys_m_val| {
                var sys_m = sys_m_val;
                defer sys_m.deinit();
                if (sys_m.domains.get(target_str)) |dom| {
                    if (dom.ip.len > 0) {
                        resolved_ip = try allocator.dupe(u8, dom.ip);
                    }
                    if (dom.name.len > 0) {
                        resolved_name = try allocator.dupe(u8, dom.name);
                    }
                }
            } else |_| {}
        } else |_| {}
    }

    if (resolved_cid == 0 and resolved_ip.len > 0) {
        if (common.readBinaryFile(
            common.GUEST_REGISTRY_PATH,
            common.MAX_MANIFEST_SIZE,
        )) |reg_c| {
            defer common.unmapBinaryFile(reg_c);
            var iter = common.GuestRegistryIter.init(reg_c);
            while (iter.next()) |e| {
                if (std.mem.eql(u8, e.ip, resolved_ip)) {
                    resolved_cid = e.cid;
                    resolved_name = try allocator.dupe(u8, e.name);
                    break;
                }
            }
        } else |_| {}
        if (resolved_cid == 0 and
            std.mem.startsWith(u8, resolved_ip, sys_cfg.subnetPrefix()))
        {
            const suf = resolved_ip[sys_cfg.subnetPrefix().len..];
            const cand = std.fmt.parseInt(usize, suf, 10) catch 0;
            if (cand >= common.CID_FIRST_CHILD) resolved_cid = cand;
        }
    }

    if (resolved_ip.len == 0) {
        if (resolved_cid >= common.CID_FIRST_CHILD) {
            resolved_ip = try allocator.print(
                "{s}{d}",
                .{ sys_cfg.subnetPrefix(), resolved_cid },
            );
        } else if (is_self) {
            resolved_ip = "127.0.0.1";
        } else {
            common.printFmt(
                "Error: Guest '{s}' not found. " ++
                    "Use '{s} list' to view running guests.\n",
                .{ target_str, exe_name },
            );
            common.failExit();
            return;
        }
    }

    if (!isValidSshIp(resolved_ip)) {
        common.printStr("Error: Invalid guest IP address for SSH.\n");
        common.failExit();
        return;
    }
    const kh_status = ssh_quote.lookupKnownHostStatus(resolved_ip);
    if (kh_status == .read_error) {
        common.printStr(
            "Error: /root/.ssh/known_hosts unreadable or exceeds limit; " ++
                "refusing SSH.\n",
        );
        common.failExit();
        return;
    }
    if (!is_self and
        ssh_quote.isChildRoutedViaRouter(
            allocator,
            client,
            resolved_cid,
            resolved_ip,
            parseIpv4,
        ) and
        kh_status != .pinned)
    {
        common.printStr(
            "Error: Refusing unpinned SSH to router-chained VM without " ++
                "known_hosts entry.\n",
        );
        common.failExit();
        return;
    }
    if (!is_self and resolved_cid == 0 and
        !std.mem.eql(u8, resolved_ip, "127.0.0.1") and
        !std.mem.eql(u8, resolved_ip, "localhost") and
        kh_status != .pinned)
    {
        common.printStr(
            "Error: Refusing unpinned SSH to unverified non-registry host.\n",
        );
        common.failExit();
        return;
    }

    if (!is_self and !ssh_quote.enforceChildSshAccess(
        client,
        resolved_cid,
        resolved_name,
        target_str,
    )) {
        common.failExit();
        return;
    }

    const key_file = findPrivateKey();
    if (remote_cmd) |rc| {
        common.printFmt(
            "Connecting to guest '{s}' ({s}) as '{s}': {s}\n",
            .{ resolved_name, resolved_ip, username, rc },
        );
    } else {
        common.printFmt(
            "Connecting to guest '{s}' ({s}) as '{s}' via SSH...\n",
            .{ resolved_name, resolved_ip, username },
        );
    }

    execSsh(key_file, username, resolved_ip, remote_cmd) catch {
        common.failExit();
        return;
    };
}

test "ssh: parseIpv4, isValidSshUsername, and isValidSshIp validate inputs" {
    std.testing.refAllDecls(@This());
    _ = ssh_quote;
    _ = ssh_sync;
    try std.testing.expect(parseIpv4("127.0.0.1") != null);
    try std.testing.expect(parseIpv4("10.0.3.2") != null);
    try std.testing.expect(parseIpv4("256.0.0.1") == null);
    try std.testing.expect(isValidSshUsername("root"));
    try std.testing.expect(!isValidSshUsername("-oProxyCommand=evil"));
    try std.testing.expect(isValidSshIp("10.0.3.2"));
    try std.testing.expect(!isValidSshIp("-oProxyCommand=evil"));
    try std.testing.expect(!isDropbearBinary("/usr/bin/openssh-ssh"));
    try std.testing.expect(isDropbearBinary("/usr/local/bin/dbclient"));
}
