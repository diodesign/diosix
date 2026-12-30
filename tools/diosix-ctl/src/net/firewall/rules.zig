// Firewall Rule Builders: IPv6 Lockdown, Bidirectional Anti-Spoof, RFC1918
// Egress Deny & Immediate Conntrack / Priority-DROP Revocation (DSX-041).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");

const MAX_IPTABLES_FLUSH_TRIES: usize = 64;

pub const IP6TABLES_BINS = [_][:0]const u8{
    "/usr/local/sbin/ip6tables",
    "/usr/sbin/ip6tables",
    "/sbin/ip6tables",
};

pub const CONNTRACK_BINS = [_][:0]const u8{
    "/usr/local/sbin/conntrack",
    "/usr/sbin/conntrack",
    "/sbin/conntrack",
};

pub const IPV6_PROC_DIR: [*:0]const u8 = "/proc/sys/net/ipv6";
pub const IPV6_DIOSIX0_DIR: [*:0]const u8 =
    "/proc/sys/net/ipv6/conf/diosix0";
pub const IPV6_DIOSIX0_DISABLE_PATH: [*:0]const u8 =
    "/proc/sys/net/ipv6/conf/diosix0/disable_ipv6";

/// Non-public IPv4 CIDRs blocked from child WAN `FORWARD` egress leaving
/// `diosix0` (`DSX-041`) so WAN children cannot reach host LAN/IMDS/loopback.
pub const PRIVATE_EGRESS_DENY_CIDRS = [_][*:0]const u8{
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "127.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
};

pub const ExecHooks = struct {
    ctx: ?*anyopaque = null,
    run_fn: *const fn (?*anyopaque, [*:null]const ?[*:0]const u8) i32,
    exists_fn: *const fn (?*anyopaque, [*:0]const u8) bool,
    write_fn: *const fn (?*anyopaque, [*:0]const u8, []const u8) bool,

    pub fn system() ExecHooks {
        return .{
            .ctx = null,
            .run_fn = defaultRunSubprocess,
            .exists_fn = defaultPathExists,
            .write_fn = defaultWriteSysctl,
        };
    }

    pub fn run(self: ExecHooks, argv: [*:null]const ?[*:0]const u8) i32 {
        return self.run_fn(self.ctx, argv);
    }

    pub fn pathExists(self: ExecHooks, path: [*:0]const u8) bool {
        return self.exists_fn(self.ctx, path);
    }

    pub fn writeSysctl(
        self: ExecHooks,
        path: [*:0]const u8,
        data: []const u8,
    ) bool {
        return self.write_fn(self.ctx, path, data);
    }
};

fn defaultRunSubprocess(
    _: ?*anyopaque,
    argv: [*:null]const ?[*:0]const u8,
) i32 {
    return @intCast(common.runSubprocess(argv));
}

fn defaultPathExists(_: ?*anyopaque, path: [*:0]const u8) bool {
    return common.fileExistsPath(path);
}

fn defaultWriteSysctl(
    _: ?*anyopaque,
    path: [*:0]const u8,
    data: []const u8,
) bool {
    const fd_s: isize = @bitCast(linux.open(
        path,
        .{ .ACCMODE = .WRONLY, .NOFOLLOW = true, .CLOEXEC = true },
        0,
    ));
    if (fd_s < 0) return false;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    const w_s: isize = @bitCast(linux.write(fd, data.ptr, data.len));
    return w_s == @as(isize, @intCast(data.len));
}

fn resolveBinWithHooks(
    exec: ExecHooks,
    candidates: []const [:0]const u8,
) ?[:0]const u8 {
    for (candidates) |cand| {
        if (exec.pathExists(cand.ptr)) return cand;
    }
    return null;
}

fn ensureRuleAtTop(
    exec: ExecHooks,
    check_argv: [*:null]const ?[*:0]const u8,
    insert_argv: [*:null]const ?[*:0]const u8,
) bool {
    if (exec.run(check_argv) == 0) return true;
    return exec.run(insert_argv) == 0;
}

/// Locks down IPv6 on `diosix0` via `disable_ipv6=1` sysctl and default-DROP
/// `ip6tables` rules across INPUT, FORWARD, and OUTPUT (`DSX-041`).
pub fn applyIpv6Lockdown(exec: ExecHooks) !void {
    if (!exec.pathExists(IPV6_PROC_DIR)) return;
    if (exec.pathExists(IPV6_DIOSIX0_DIR)) {
        if (!exec.writeSysctl(IPV6_DIOSIX0_DISABLE_PATH, "1\n")) {
            return error.Ipv6SysctlFailed;
        }
    }
    const ip6t = resolveBinWithHooks(exec, &IP6TABLES_BINS) orelse
        return error.Ipv6FirewallRuleFailed;

    const specs = [_]struct { chain: [*:0]const u8, dir: [*:0]const u8 }{
        .{ .chain = "INPUT", .dir = "-i" },
        .{ .chain = "FORWARD", .dir = "-i" },
        .{ .chain = "FORWARD", .dir = "-o" },
        .{ .chain = "OUTPUT", .dir = "-o" },
    };
    for (specs) |sp| {
        const chk = [_:null]?[*:0]const u8{
            ip6t.ptr, "-C", sp.chain, sp.dir, "diosix0", "-j", "DROP", null,
        };
        const ins = [_:null]?[*:0]const u8{
            ip6t.ptr, "-I", sp.chain, "1", sp.dir, "diosix0", "-j", "DROP",
            null,
        };
        if (!ensureRuleAtTop(exec, &chk, &ins)) {
            return error.Ipv6FirewallRuleFailed;
        }
    }
}

/// Blocks child WAN `FORWARD` egress from `diosix0` toward host RFC1918,
/// CGNAT, link-local/IMDS, loopback, and multicast/reserved CIDRs (`DSX-041`).
pub fn applyPrivateEgressDeny(exec: ExecHooks, ipt_bin: [*:0]const u8) !void {
    for (PRIVATE_EGRESS_DENY_CIDRS) |cidr| {
        const chk = [_:null]?[*:0]const u8{
            ipt_bin, "-C", "FORWARD", "-i",   "diosix0", "!", "-o", "diosix0",
            "-d",    cidr, "-j",      "DROP", null,
        };
        const ins = [_:null]?[*:0]const u8{
            ipt_bin,   "-I", "FORWARD", "1",  "-i",   "diosix0", "!", "-o",
            "diosix0", "-d", cidr,      "-j", "DROP", null,
        };
        if (!ensureRuleAtTop(exec, &chk, &ins)) {
            return error.FirewallRuleFailed;
        }
    }
}

/// Enforces fail-closed bidirectional L2/L3 MAC-to-IP anti-spoofing on
/// `diosix0`: blocks both wrong-MAC-for-IP and (for non-router direct
/// children) wrong-IP-for-MAC (`DSX-041`).
pub fn applyMacAntiSpoofChain(
    exec: ExecHooks,
    ipt_bin: [*:0]const u8,
    chain: [*:0]const u8,
    z_ip: [*:0]const u8,
    z_mac: [*:0]const u8,
    insert_ip_to_mac: bool,
    insert_mac_to_ip: bool,
) !void {
    const del_ip = [_:null]?[*:0]const u8{
        ipt_bin, "-D",  chain, "-i",           "diosix0", "-s", z_ip,
        "-m",    "mac", "!",   "--mac-source", z_mac,     "-j", "DROP",
        null,
    };
    var tries: usize = 0;
    while (tries < MAX_IPTABLES_FLUSH_TRIES) : (tries += 1) {
        if (exec.run(&del_ip) != 0) break;
    }

    const del_mac = [_:null]?[*:0]const u8{
        ipt_bin,        "-D",  chain, "-i", "diosix0", "-m", "mac",
        "--mac-source", z_mac, "!",   "-s", z_ip,      "-j", "DROP",
        null,
    };
    tries = 0;
    while (tries < MAX_IPTABLES_FLUSH_TRIES) : (tries += 1) {
        if (exec.run(&del_mac) != 0) break;
    }

    if (insert_mac_to_ip) {
        const ins_mac = [_:null]?[*:0]const u8{
            ipt_bin, "-I",           chain, "1", "-i", "diosix0", "-m",
            "mac",   "--mac-source", z_mac, "!", "-s", z_ip,      "-j",
            "DROP",  null,
        };
        if (exec.run(&ins_mac) != 0) return error.AntiSpoofRuleFailed;
    }

    if (insert_ip_to_mac) {
        const ins_ip = [_:null]?[*:0]const u8{
            ipt_bin, "-I", chain, "1", "-i",           "diosix0", "-s",
            z_ip,    "-m", "mac", "!", "--mac-source", z_mac,     "-j",
            "DROP",  null,
        };
        if (exec.run(&ins_ip) != 0) return error.AntiSpoofRuleFailed;
    }
}

pub fn flushConntrack(exec: ExecHooks, z_ip: [*:0]const u8) void {
    if (resolveBinWithHooks(exec, &CONNTRACK_BINS)) |ct_bin| {
        const ct_src = [_:null]?[*:0]const u8{
            ct_bin.ptr, "-D", "-s", z_ip, null,
        };
        const ct_dst = [_:null]?[*:0]const u8{
            ct_bin.ptr, "-D", "-d", z_ip, null,
        };
        _ = exec.run(&ct_src);
        _ = exec.run(&ct_dst);
    }
}

/// Immediately severs active `ESTABLISHED,RELATED` sessions on WAN revocation
/// via priority `FORWARD` `DROP` rules AND `conntrack -D` flushing (`DSX-041`).
pub fn applyRevokeDropAndConntrack(
    exec: ExecHooks,
    ipt_bin: [*:0]const u8,
    z_ip: [*:0]const u8,
    z_subnet: [*:0]const u8,
    revoke_wan: bool,
) !void {
    const del_src = [_:null]?[*:0]const u8{
        ipt_bin, "-D",   "FORWARD", "-s", z_ip, "!", "-d", z_subnet,
        "-j",    "DROP", null,
    };
    const del_dst = [_:null]?[*:0]const u8{
        ipt_bin, "-D",   "FORWARD", "-d", z_ip, "!", "-s", z_subnet,
        "-j",    "DROP", null,
    };
    var tries: usize = 0;
    while (tries < MAX_IPTABLES_FLUSH_TRIES) : (tries += 1) {
        if (exec.run(&del_src) != 0) break;
    }
    tries = 0;
    while (tries < MAX_IPTABLES_FLUSH_TRIES) : (tries += 1) {
        if (exec.run(&del_dst) != 0) break;
    }
    if (!revoke_wan) return;

    const ins_src = [_:null]?[*:0]const u8{
        ipt_bin, "-I",   "FORWARD", "1", "-s", z_ip, "!", "-d", z_subnet,
        "-j",    "DROP", null,
    };
    const ins_dst = [_:null]?[*:0]const u8{
        ipt_bin, "-I",   "FORWARD", "1", "-d", z_ip, "!", "-s", z_subnet,
        "-j",    "DROP", null,
    };
    if (exec.run(&ins_src) != 0 or exec.run(&ins_dst) != 0) {
        return error.FirewallRuleFailed;
    }

    flushConntrack(exec, z_ip);
}

pub fn applyPermanentArpNeighbor(
    exec: ExecHooks,
    ip_bin: [*:0]const u8,
    z_ip: [*:0]const u8,
    z_mac: [*:0]const u8,
    direct_child: bool,
) !void {
    if (!direct_child) {
        const neigh_del = [_:null]?[*:0]const u8{
            ip_bin, "neigh", "del", z_ip, "dev", "diosix0", null,
        };
        _ = exec.run(&neigh_del);
        return;
    }
    const neigh_rep = [_:null]?[*:0]const u8{
        ip_bin, "neigh",   "replace", z_ip,        "lladdr", z_mac,
        "dev",  "diosix0", "nud",     "permanent", null,
    };
    if (exec.run(&neigh_rep) != 0) return error.ArpRuleFailed;
}

pub fn resolveIptablesBin() [:0]const u8 {
    return sysconfig.resolveFirstBin(&.{
        sysconfig.IPTABLES_LOCAL_BIN,
        sysconfig.IPTABLES_BIN,
        sysconfig.IPTABLES_SBIN,
    });
}

pub fn resolveIpBin() [:0]const u8 {
    return sysconfig.resolveFirstBin(&.{
        sysconfig.IP_LOCAL_BIN,
        sysconfig.IP_BIN,
        sysconfig.IP_FALLBACK_BIN,
    });
}

test "net/firewall/rules: DSX-041 IPv6, anti-spoof, RFC1918 & conntrack" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const Mock = struct {
        allocator: std.mem.Allocator,
        cmds: std.ArrayList([]u8) = .empty,
        fail_match: ?[]const u8 = null,
        sysctl_written: bool = false,

        fn deinit(self: *@This()) void {
            for (self.cmds.items) |c| self.allocator.free(c);
            self.cmds.deinit(self.allocator);
        }

        fn runFn(
            ctx_opt: ?*anyopaque,
            argv: [*:null]const ?[*:0]const u8,
        ) i32 {
            const self: *@This() = @ptrCast(@alignCast(ctx_opt.?));
            var buf: std.ArrayList(u8) = .empty;
            var i: usize = 0;
            while (argv[i]) |a| : (i += 1) {
                if (i > 0) buf.append(self.allocator, ' ') catch {};
                buf.appendSlice(self.allocator, std.mem.span(a)) catch {};
            }
            const line = buf.toOwnedSlice(self.allocator) catch return 1;
            self.cmds.append(self.allocator, line) catch {
                self.allocator.free(line);
                return 1;
            };
            // Simulate -C (not yet installed) and -D (no more rules to delete).
            if (std.mem.indexOf(u8, line, " -C ") != null) return 1;
            if (std.mem.indexOf(u8, line, " -D ") != null and
                std.mem.indexOf(u8, line, "conntrack") == null)
            {
                return 1;
            }
            if (self.fail_match) |fm| {
                if (std.mem.indexOf(u8, line, fm) != null) return 1;
            }
            return 0;
        }

        fn existsFn(_: ?*anyopaque, _: [*:0]const u8) bool {
            return true;
        }

        fn writeFn(
            ctx_opt: ?*anyopaque,
            path: [*:0]const u8,
            data: []const u8,
        ) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx_opt.?));
            if (std.mem.eql(
                u8,
                std.mem.span(path),
                std.mem.span(IPV6_DIOSIX0_DISABLE_PATH),
            ) and std.mem.eql(u8, data, "1\n")) {
                self.sysctl_written = true;
                return true;
            }
            return false;
        }

        fn hasCmd(self: *const @This(), needle: []const u8) bool {
            for (self.cmds.items) |c| {
                if (std.mem.indexOf(u8, c, needle) != null) return true;
            }
            return false;
        }
    };

    var m = Mock{ .allocator = t.allocator };
    defer m.deinit();
    const hooks = ExecHooks{
        .ctx = &m,
        .run_fn = Mock.runFn,
        .exists_fn = Mock.existsFn,
        .write_fn = Mock.writeFn,
    };

    try applyIpv6Lockdown(hooks);
    try t.expect(m.sysctl_written);
    try t.expect(m.hasCmd("ip6tables -I INPUT 1 -i diosix0 -j DROP"));
    try t.expect(m.hasCmd("ip6tables -I FORWARD 1 -i diosix0 -j DROP"));
    try t.expect(m.hasCmd("ip6tables -I FORWARD 1 -o diosix0 -j DROP"));
    try t.expect(m.hasCmd("ip6tables -I OUTPUT 1 -o diosix0 -j DROP"));

    try applyPrivateEgressDeny(hooks, "iptables");
    try t.expect(
        m.hasCmd("FORWARD 1 -i diosix0 ! -o diosix0 -d 192.168.0.0/16 -j DROP"),
    );
    try t.expect(
        m.hasCmd("FORWARD 1 -i diosix0 ! -o diosix0 -d 169.254.0.0/16 -j DROP"),
    );

    try applyMacAntiSpoofChain(
        hooks,
        "iptables",
        "INPUT",
        "10.0.3.2",
        "02:00:00:00:00:02",
        true,
        true,
    );
    try t.expect(
        m.hasCmd("--mac-source 02:00:00:00:00:02 ! -s 10.0.3.2 -j DROP"),
    );
    try t.expect(
        m.hasCmd("-s 10.0.3.2 -m mac ! --mac-source 02:00:00:00:00:02 -j DROP"),
    );

    try applyRevokeDropAndConntrack(
        hooks,
        "iptables",
        "10.0.3.2",
        "10.0.3.0/24",
        true,
    );
    try t.expect(m.hasCmd("FORWARD 1 -s 10.0.3.2 ! -d 10.0.3.0/24 -j DROP"));
    try t.expect(m.hasCmd("FORWARD 1 -d 10.0.3.2 ! -s 10.0.3.0/24 -j DROP"));
    try t.expect(m.hasCmd("conntrack -D -s 10.0.3.2"));
    try t.expect(m.hasCmd("conntrack -D -d 10.0.3.2"));

    // Anti-spoof & permanent ARP MUST fail closed on subprocess error.
    m.fail_match = "--mac-source";
    try t.expectError(
        error.AntiSpoofRuleFailed,
        applyMacAntiSpoofChain(
            hooks,
            "iptables",
            "FORWARD",
            "10.0.3.2",
            "02:00:00:00:00:02",
            true,
            true,
        ),
    );
    m.fail_match = "neigh replace";
    try t.expectError(
        error.ArpRuleFailed,
        applyPermanentArpNeighbor(
            hooks,
            "ip",
            "10.0.3.2",
            "02:00:00:00:00:02",
            true,
        ),
    );
}
