// Diosix Host Firewall (`iptables`), Routing Table, and Manifest Net Sync.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const manifest = @import("../manifest.zig");
const net = @import("../net.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");

const CID_FIRST_CHILD = common.CID_FIRST_CHILD;
const NetMode = net.NetMode;

const MAX_IPTABLES_FLUSH_TRIES: usize = 64;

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
        sysconfig.IPTABLES_BIN,
        sysconfig.IPTABLES_SBIN,
        sysconfig.IPTABLES_LOCAL_BIN,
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
            ipt_bin.ptr, "-I", "FORWARD",    "1",  "-s",     z_ip.ptr,
            "!",         "-d", z_subnet.ptr, "-j", "ACCEPT", null,
        };
        if (common.runSubprocess(&ins_argv) != 0) {
            return error.FirewallRuleFailed;
        }
    }
    const ip_bin = sysconfig.resolveFirstBin(&.{
        sysconfig.IP_BIN,
        sysconfig.IP_FALLBACK_BIN,
        sysconfig.IP_LOCAL_BIN,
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
        if (mode == .none or upstream_cid >= CID_FIRST_CHILD) {
            const neigh_del = [_:null]?[*:0]const u8{
                ip_bin.ptr, "neigh", "del", z_ip.ptr, "dev", "diosix0", null,
            };
            _ = common.runSubprocess(&neigh_del);
        } else {
            const hi: u8 = @intCast((cid >> 8) & 0xff);
            const lo: u8 = @intCast(cid & 0xff);
            const z_mac = try allocator.printSentinel(
                "02:00:00:00:{x:0>2}:{x:0>2}",
                .{ hi, lo },
                0,
            );
            defer allocator.free(z_mac);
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

pub fn updateLiveGuestRoute(
    allocator: std.mem.Allocator,
    ip_str: []const u8,
    upstream_cid: usize,
) void {
    if (@import("builtin").is_test or ip_str.len == 0) return;
    if (upstream_cid >= CID_FIRST_CHILD and !ssh.hasKnownHostEntry(ip_str)) {
        return;
    }
    const sys_cfg = common.loadRuntimeSystemConfig();
    const prefix = sys_cfg.subnetPrefix();
    const cmd_str = if (upstream_cid >= CID_FIRST_CHILD)
        allocator.print(
            "IF=eth0; ip link show eth0 >/dev/null 2>&1 || IF=diosix0; " ++
                "ip route add {s}{d} dev $IF 2>/dev/null; " ++
                "ip route replace {s}0/24 via {s}{d} dev $IF; " ++
                "ip route replace default via {s}{d} dev $IF",
            .{
                prefix,
                upstream_cid,
                prefix,
                prefix,
                upstream_cid,
                prefix,
                upstream_cid,
            },
        ) catch return
    else
        allocator.print(
            "IF=eth0; ip link show eth0 >/dev/null 2>&1 || IF=diosix0; " ++
                "ip route replace {s}0/24 dev $IF 2>/dev/null; " ++
                "ip route replace default via {s}1 dev $IF",
            .{ prefix, prefix },
        ) catch return;
    defer allocator.free(cmd_str);
    ssh.execSsh(ssh.findPrivateKey(), "root", ip_str, cmd_str) catch {};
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

test "net/firewall: declarations compile cleanly" {
    std.testing.refAllDecls(@This());
}
