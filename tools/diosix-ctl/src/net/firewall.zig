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
const sysconfig_parser = @import("../sysconfig/parser.zig");
const vsock_ctrl = @import("../agent/vsock_ctrl.zig");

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
    if (!sysconfig_parser.isValidSubnetPrefix(prefix)) {
        return error.InvalidSubnetPrefix;
    }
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
    if (!sysconfig_parser.isValidSubnetPrefix(prefix)) {
        return error.InvalidSubnetPrefix;
    }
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

pub const RouteSyncOrder = enum {
    skip,
    before_policy,
    after_policy,
};

/// Determines whether live `route_sync` vsock RPC runs before or after
/// `setNetPolicy` so M-mode `routeVsockPacket` does not drop packets when
/// `child.net_upstream_cid != 0` (DSX-016).
pub fn planRouteSyncOrder(
    mode: NetMode,
    prev_upstream_cid: usize,
    upstream_cid: usize,
) RouteSyncOrder {
    if (mode == .none or prev_upstream_cid == upstream_cid) return .skip;
    return if (upstream_cid >= CID_FIRST_CHILD)
        .before_policy
    else
        .after_policy;
}

pub fn executeRouteTransition(
    ctx: anytype,
    mode: NetMode,
    prev_upstream_cid: usize,
    upstream_cid: usize,
) !void {
    const order = planRouteSyncOrder(mode, prev_upstream_cid, upstream_cid);
    if (order == .before_policy) ctx.sendRouteSync();
    try ctx.applyNetPolicy();
    try ctx.applyFirewall();
    if (order == .after_policy) ctx.sendRouteSync();
}

/// Transitions a child VM's M-mode route policy, host firewall rules, and
/// live in-guest route via typed non-shell VirtIO-vsock RPC (no child SSH).
pub fn transitionGuestRoute(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cid: usize,
    ip_str: []const u8,
    mode: NetMode,
    prev_upstream_cid: usize,
    upstream_cid: usize,
) !void {
    const sys_cfg = common.loadRuntimeSystemConfig();
    const prefix = sys_cfg.subnetPrefix();
    if (!sysconfig_parser.isValidSubnetPrefix(prefix)) {
        return error.InvalidSubnetPrefix;
    }
    const flags: u64 = if (mode == .none) api.NetPolicyFlags.ISOLATED else 0;
    const Ctx = struct {
        allocator: std.mem.Allocator,
        client: *api.DiosixClient,
        cid: usize,
        ip_str: []const u8,
        mode: NetMode,
        prefix: []const u8,
        flags: u64,
        prev_upstream_cid: usize,
        upstream_cid: usize,

        fn sendRouteSync(self: @This()) void {
            _ = vsock_ctrl.sendRouteSyncRpc(
                self.allocator,
                self.cid,
                self.prefix,
                self.prev_upstream_cid,
                self.upstream_cid,
            );
        }

        fn applyNetPolicy(self: @This()) !void {
            try self.client.setNetPolicy(
                self.cid,
                self.flags,
                self.upstream_cid,
            );
        }

        fn applyFirewall(self: @This()) !void {
            try applyHostFirewall(
                self.cid,
                self.ip_str,
                self.mode,
                self.upstream_cid,
            );
        }
    };
    try executeRouteTransition(Ctx{
        .allocator = allocator,
        .client = client,
        .cid = cid,
        .ip_str = ip_str,
        .mode = mode,
        .prefix = prefix,
        .flags = flags,
        .prev_upstream_cid = prev_upstream_cid,
        .upstream_cid = upstream_cid,
    }, mode, prev_upstream_cid, upstream_cid);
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

test "net/firewall: subnet validation & DSX-016 route_sync ordering" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    try testing.expect(sysconfig_parser.isValidSubnetPrefix("10.0.3."));
    try testing.expect(!sysconfig_parser.isValidSubnetPrefix("10.0.3.';id;'"));
    try testing.expect(!sysconfig_parser.isValidSubnetPrefix("10.0.3.;"));

    // DSX-016: moving 0 -> router (>=2) sends route_sync BEFORE setNetPolicy;
    // moving router -> 0 sends route_sync AFTER setNetPolicy.
    try testing.expectEqual(
        RouteSyncOrder.before_policy,
        planRouteSyncOrder(.local, 0, 2),
    );
    try testing.expectEqual(
        RouteSyncOrder.after_policy,
        planRouteSyncOrder(.local, 2, 0),
    );
    try testing.expectEqual(
        RouteSyncOrder.skip,
        planRouteSyncOrder(.none, 0, 2),
    );
    try testing.expectEqual(
        RouteSyncOrder.skip,
        planRouteSyncOrder(.local, 2, 2),
    );

    const Step = enum { route_sync, net_policy, firewall };
    const Recorder = struct {
        log: [3]Step = undefined,
        len: usize = 0,
        fn sendRouteSync(self: *@This()) void {
            self.log[self.len] = .route_sync;
            self.len += 1;
        }
        fn applyNetPolicy(self: *@This()) !void {
            self.log[self.len] = .net_policy;
            self.len += 1;
        }
        fn applyFirewall(self: *@This()) !void {
            self.log[self.len] = .firewall;
            self.len += 1;
        }
    };

    var to_rtr = Recorder{};
    try executeRouteTransition(&to_rtr, .local, 0, 2);
    try testing.expectEqualSlices(
        Step,
        &.{ .route_sync, .net_policy, .firewall },
        to_rtr.log[0..to_rtr.len],
    );

    var to_direct = Recorder{};
    try executeRouteTransition(&to_direct, .local, 2, 0);
    try testing.expectEqualSlices(
        Step,
        &.{ .net_policy, .firewall, .route_sync },
        to_direct.log[0..to_direct.len],
    );

    var isolated = Recorder{};
    try executeRouteTransition(&isolated, .none, 0, 2);
    try testing.expectEqualSlices(
        Step,
        &.{ .net_policy, .firewall },
        isolated.log[0..isolated.len],
    );
}
