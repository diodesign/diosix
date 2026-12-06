// Diosix Host Firewall (`iptables`), Routing Table, and Manifest Net Sync.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const manifest = @import("../manifest.zig");
const net = @import("../net.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");

const CID_FIRST_CHILD = common.CID_FIRST_CHILD;
const NetMode = net.NetMode;

const MAX_IPTABLES_FLUSH_TRIES: usize = 64;

fn applyMacAntiSpoofChain(
    ipt_bin: [*:0]const u8,
    chain: [*:0]const u8,
    z_ip: [*:0]const u8,
    z_mac: [*:0]const u8,
    insert: bool,
) void {
    const del_argv = [_:null]?[*:0]const u8{
        ipt_bin, "-D",  chain, "-i",           "diosix0", "-s", z_ip,
        "-m",    "mac", "!",   "--mac-source", z_mac,     "-j", "DROP",
        null,
    };
    var tries: usize = 0;
    while (tries < MAX_IPTABLES_FLUSH_TRIES) : (tries += 1) {
        if (common.runSubprocess(&del_argv) != 0) break;
    }
    if (!insert) return;
    const ins_argv = [_:null]?[*:0]const u8{
        ipt_bin, "-I",  chain, "1",            "-i",  "diosix0", "-s",   z_ip,
        "-m",    "mac", "!",   "--mac-source", z_mac, "-j",      "DROP", null,
    };
    _ = common.runSubprocess(&ins_argv);
}

pub fn applyHostFirewall(
    cid: usize,
    ip_str: []const u8,
    mode: NetMode,
    upstream_cid: usize,
) !void {
    if (@import("builtin").is_test) return;
    if (ip_str.len > 0 and ssh.parseIpv4(ip_str) == null) {
        return error.InvalidIpAddress;
    }
    const allocator = std.heap.page_allocator;
    const sys_cfg = common.loadRuntimeSystemConfig();
    const prefix = sys_cfg.subnetPrefix();
    const z_ip = if (ip_str.len > 0)
        try allocator.printSentinel("{s}", .{ip_str}, 0)
    else
        try allocator.printSentinel("{s}{d}", .{ prefix, cid }, 0);
    defer allocator.free(z_ip);
    const z_subnet = try allocator.printSentinel("{s}0/24", .{prefix}, 0);
    defer allocator.free(z_subnet);

    const ipt_bin = sysconfig.resolveFirstBin(&.{
        sysconfig.IPTABLES_LOCAL_BIN,
        sysconfig.IPTABLES_BIN,
        sysconfig.IPTABLES_SBIN,
    });

    const del_argv = [_:null]?[*:0]const u8{
        ipt_bin.ptr, "-D", "FORWARD",    "-s", z_ip.ptr,
        "!",         "-d", z_subnet.ptr, "-j", "ACCEPT",
        null,
    };
    var tries: usize = 0;
    while (tries < MAX_IPTABLES_FLUSH_TRIES) : (tries += 1) {
        if (common.runSubprocess(&del_argv) != 0) break;
    }
    if ((mode == .wan or mode == .router) and upstream_cid == 0) {
        const ins_argv = [_:null]?[*:0]const u8{
            ipt_bin.ptr, "-A", "FORWARD",    "-s", z_ip.ptr,
            "!",         "-d", z_subnet.ptr, "-j", "ACCEPT",
            null,
        };
        if (common.runSubprocess(&ins_argv) != 0) {
            return error.FirewallRuleFailed;
        }
    }
    const ip_bin = sysconfig.resolveFirstBin(&.{
        sysconfig.IP_LOCAL_BIN,
        sysconfig.IP_BIN,
        sysconfig.IP_FALLBACK_BIN,
    });
    const rt_del = [_:null]?[*:0]const u8{
        ip_bin.ptr, "route", "del", z_ip.ptr, "dev", "diosix0", null,
    };
    _ = common.runSubprocess(&rt_del);
    if (mode != .none and upstream_cid >= CID_FIRST_CHILD) {
        const z_gw = try allocator.printSentinel(
            "{s}{d}",
            .{ prefix, upstream_cid },
            0,
        );
        defer allocator.free(z_gw);
        const rt_add = [_:null]?[*:0]const u8{
            ip_bin.ptr, "route", "replace", z_ip.ptr, "via",
            z_gw.ptr,   "dev",   "diosix0", null,
        };
        if (common.runSubprocess(&rt_add) != 0) {
            return error.RouteRuleFailed;
        }
    }
    if (cid >= CID_FIRST_CHILD and cid <= 65535) {
        const hi: u8 = @intCast((cid >> 8) & 0xff);
        const lo: u8 = @intCast(cid & 0xff);
        const z_mac = try allocator.printSentinel(
            "02:00:00:00:{x:0>2}:{x:0>2}",
            .{ hi, lo },
            0,
        );
        defer allocator.free(z_mac);
        const direct_child = mode != .none and upstream_cid < CID_FIRST_CHILD;
        applyMacAntiSpoofChain(
            ipt_bin.ptr,
            "INPUT",
            z_ip.ptr,
            z_mac.ptr,
            direct_child,
        );
        applyMacAntiSpoofChain(
            ipt_bin.ptr,
            "FORWARD",
            z_ip.ptr,
            z_mac.ptr,
            direct_child,
        );
        if (!direct_child) {
            const neigh_del = [_:null]?[*:0]const u8{
                ip_bin.ptr, "neigh", "del", z_ip.ptr, "dev", "diosix0", null,
            };
            _ = common.runSubprocess(&neigh_del);
        } else {
            const neigh_rep = [_:null]?[*:0]const u8{
                ip_bin.ptr, "neigh", "replace", z_ip.ptr, "lladdr",
                z_mac.ptr,  "dev",   "diosix0", "nud",    "permanent",
                null,
            };
            _ = common.runSubprocess(&neigh_rep);
        }
    }
}

pub fn updateManifestNetHeaders(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cid: usize,
    ip_str: []const u8,
    mode: NetMode,
    upstream_cid: usize,
) !void {
    if (ip_str.len > 0 and ssh.parseIpv4(ip_str) == null) {
        return error.InvalidIpAddress;
    }
    const sys_cfg = common.loadRuntimeSystemConfig();
    const prefix = sys_cfg.subnetPrefix();
    const gw_cid: usize =
        if (upstream_cid >= CID_FIRST_CHILD) upstream_cid else 1;
    const fallback_ip = if (ip_str.len == 0)
        try allocator.print("{s}{d}", .{ prefix, cid })
    else
        null;
    defer if (fallback_ip) |fip| allocator.free(fip);
    const eff_ip = if (ip_str.len > 0) ip_str else fallback_ip.?;
    const gw_str = try allocator.print("{s}{d}", .{ prefix, gw_cid });
    defer allocator.free(gw_str);
    const up_str = try allocator.print("{d}", .{upstream_cid});
    defer allocator.free(up_str);

    try manifest.upsertManifestHeaders(allocator, client, cid, &.{
        .{ .prefix = "# diosix-net-mode:", .value = mode.asStr() },
        .{ .prefix = "# diosix-net-ip:", .value = eff_ip },
        .{ .prefix = "# diosix-net-gateway:", .value = gw_str },
        .{ .prefix = "# diosix-net-upstream-cid:", .value = up_str },
    });
}

const UP_IF_FINDER =
    "PATH=/usr/local/sbin:/usr/local/bin:$PATH; " ++
    "IF=\"\"; for nif in /sys/class/net/*; do " ++
    "[ -r \"$nif/address\" ] || continue; n=$(basename \"$nif\"); " ++
    "[ \"$n\" = lo ] || [ \"$n\" = diosix0 ] && continue; " ++
    "case \"$(cat \"$nif/address\" 2>/dev/null)\" in " ++
    "02:00:00:00:*) IF=$n; break ;; esac; done; " ++
    "[ -n \"$IF\" ] || IF=diosix0; ";

const ROUTE_CONVERGE_DELAY_NS: isize = 120_000_000;
const ROUTE_CONVERGE_POLL_NS: isize = 100_000_000;
const ROUTE_CONVERGE_ATTEMPTS: usize = 6;

pub fn formatLiveRouteCommand(
    allocator: std.mem.Allocator,
    prefix: []const u8,
    prev_upstream_cid: usize,
    upstream_cid: usize,
    detached: bool,
) ![]u8 {
    var inner: std.ArrayList(u8) = .empty;
    defer inner.deinit(allocator);
    if (prev_upstream_cid >= CID_FIRST_CHILD and
        prev_upstream_cid != upstream_cid)
    {
        const del_prev = try allocator.print(
            "ip route del {s}{d} dev $IF 2>/dev/null || true; ",
            .{ prefix, prev_upstream_cid },
        );
        defer allocator.free(del_prev);
        try inner.appendSlice(allocator, del_prev);
    }
    if (upstream_cid >= CID_FIRST_CHILD) {
        const set_rtr = try allocator.print(
            "ip route add {s}{d} dev $IF 2>/dev/null || true; " ++
                "ip route del {s}1 dev $IF 2>/dev/null || true; " ++
                "ip route replace {s}0/24 via {s}{d} dev $IF " ++
                "2>/dev/null || true; " ++
                "ip route replace default via {s}{d} dev $IF " ++
                "2>/dev/null || true",
            .{
                prefix,
                upstream_cid,
                prefix,
                prefix,
                prefix,
                upstream_cid,
                prefix,
                upstream_cid,
            },
        );
        defer allocator.free(set_rtr);
        try inner.appendSlice(allocator, set_rtr);
    } else {
        const set_root = try allocator.print(
            "ip route replace {s}0/24 dev $IF 2>/dev/null || true; " ++
                "ip route add {s}1 dev $IF 2>/dev/null || true; " ++
                "ip route replace default via {s}1 dev $IF " ++
                "2>/dev/null || true",
            .{ prefix, prefix, prefix },
        );
        defer allocator.free(set_root);
        try inner.appendSlice(allocator, set_root);
    }
    if (detached) {
        return allocator.print(
            "nohup sh -c 'sleep 0.1 2>/dev/null || sleep 1; " ++
                UP_IF_FINDER ++ "{s}' >/dev/null 2>&1 </dev/null &",
            .{inner.items},
        );
    }
    return allocator.print(UP_IF_FINDER ++ "{s}", .{inner.items});
}

pub fn runGuestRouteSsh(
    allocator: std.mem.Allocator,
    ip_str: []const u8,
    prev_upstream_cid: usize,
    upstream_cid: usize,
    detached: bool,
) bool {
    if (@import("builtin").is_test or ip_str.len == 0) return false;
    if (!ssh.isValidSshIp(ip_str) or !ssh.hasKnownHostEntry(ip_str)) {
        return false;
    }
    if (!ssh.isSshPortOpen(ip_str)) return false;

    const sys_cfg = common.loadRuntimeSystemConfig();
    const prefix = sys_cfg.subnetPrefix();
    const cmd_str = formatLiveRouteCommand(
        allocator,
        prefix,
        prev_upstream_cid,
        upstream_cid,
        detached,
    ) catch return false;
    defer allocator.free(cmd_str);

    const cmd_z = allocator.dupeSentinel(u8, cmd_str, 0) catch return false;
    defer allocator.free(cmd_z);
    const dest_z = allocator.printSentinel("root@{s}", .{ip_str}, 0) catch {
        return false;
    };
    defer allocator.free(dest_z);
    const key_z: ?[:0]const u8 = if (ssh.findPrivateKey()) |kp|
        allocator.dupeSentinel(u8, kp, 0) catch return false
    else
        null;
    defer if (key_z) |kz| allocator.free(kz);

    return ssh.runSshCommand(key_z, dest_z, cmd_z, true) == 0;
}

pub fn waitRouteConverged(ip_str: []const u8) void {
    if (@import("builtin").is_test or !ssh.hasKnownHostEntry(ip_str)) return;
    var req = linux.timespec{ .sec = 0, .nsec = ROUTE_CONVERGE_DELAY_NS };
    var rem: linux.timespec = undefined;
    _ = linux.nanosleep(&req, &rem);

    var attempt: usize = 0;
    while (attempt < ROUTE_CONVERGE_ATTEMPTS) : (attempt += 1) {
        if (ssh.isSshPortOpen(ip_str)) return;
        req = .{ .sec = 0, .nsec = ROUTE_CONVERGE_POLL_NS };
        _ = linux.nanosleep(&req, &rem);
    }
}

pub fn transitionGuestRoute(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cid: usize,
    ip_str: []const u8,
    mode: NetMode,
    prev_upstream_cid: usize,
    upstream_cid: usize,
) !void {
    const pre_sent = if (prev_upstream_cid != upstream_cid)
        runGuestRouteSsh(
            allocator,
            ip_str,
            prev_upstream_cid,
            upstream_cid,
            true,
        )
    else
        false;
    const flags: u64 = if (mode == .none) api.NetPolicyFlags.ISOLATED else 0;
    try client.setNetPolicy(cid, flags, upstream_cid);
    try applyHostFirewall(cid, ip_str, mode, upstream_cid);
    if (pre_sent) {
        waitRouteConverged(ip_str);
    } else if (prev_upstream_cid != upstream_cid and mode != .none) {
        _ = runGuestRouteSsh(
            allocator,
            ip_str,
            prev_upstream_cid,
            upstream_cid,
            false,
        );
    }
}

pub fn applyVmNetConfig(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cid: usize,
    ip_str: []const u8,
    mode: NetMode,
    upstream_cid: usize,
) !void {
    const flags: u64 = if (mode == .none) api.NetPolicyFlags.ISOLATED else 0;
    try client.setNetPolicy(cid, flags, upstream_cid);
    try applyHostFirewall(cid, ip_str, mode, upstream_cid);
    try updateManifestNetHeaders(
        allocator,
        client,
        cid,
        ip_str,
        mode,
        upstream_cid,
    );
}

test "net/firewall: live route command replaces /32 host route cleanly" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const alloc = testing.allocator;

    const c_rtr = try formatLiveRouteCommand(alloc, "10.0.3.", 0, 3, true);
    defer alloc.free(c_rtr);
    try testing.expect(std.mem.startsWith(u8, c_rtr, "nohup sh -c '"));
    try testing.expect(
        std.mem.indexOf(u8, c_rtr, "ip route del 10.0.3.1 dev $IF") != null,
    );
    try testing.expect(
        std.mem.indexOf(
            u8,
            c_rtr,
            "ip route replace 10.0.3.0/24 via 10.0.3.3 dev $IF",
        ) != null,
    );
    const first_q = std.mem.indexOfScalar(u8, c_rtr, '\'').?;
    const last_q = std.mem.lastIndexOfScalar(u8, c_rtr, '\'').?;
    try testing.expect(
        std.mem.indexOfScalar(u8, c_rtr[first_q + 1 .. last_q], '\'') == null,
    );

    const c_hop = try formatLiveRouteCommand(alloc, "10.0.3.", 3, 4, false);
    defer alloc.free(c_hop);
    try testing.expect(
        std.mem.indexOf(u8, c_hop, "ip route del 10.0.3.3 dev $IF") != null,
    );
    try testing.expect(
        std.mem.indexOf(u8, c_hop, "ip route add 10.0.3.4 dev $IF") != null,
    );

    const c_root = try formatLiveRouteCommand(alloc, "10.0.3.", 4, 0, false);
    defer alloc.free(c_root);
    try testing.expect(
        std.mem.indexOf(u8, c_root, "ip route del 10.0.3.4 dev $IF") != null,
    );
    try testing.expect(
        std.mem.indexOf(u8, c_root, "ip route replace 10.0.3.0/24 dev $IF") !=
            null,
    );
    try testing.expect(
        std.mem.indexOf(u8, c_root, "ip route add 10.0.3.1 dev $IF") != null,
    );
}
