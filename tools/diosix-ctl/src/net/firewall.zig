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
const decoy_policy = @import("../tripwire/decoy/policy.zig");
const vsock_ctrl = @import("../agent/vsock_ctrl.zig");
pub const rules = @import("firewall/rules.zig");

const CID_FIRST_CHILD = common.CID_FIRST_CHILD;
const NetMode = net.NetMode;

const MAX_IPTABLES_FLUSH_TRIES: usize = 64;

pub fn applyHostFirewallWithExec(
    exec: rules.ExecHooks,
    cid: usize,
    ip_str: []const u8,
    mode: NetMode,
    upstream_cid: usize,
) !void {
    if (ip_str.len > 0 and ssh.parseIpv4(ip_str) == null) {
        return error.InvalidIpAddress;
    }
    if (ip_str.len == 0 and (cid == 0 or cid > 254)) {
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

    const ipt_bin = rules.resolveIptablesBin();
    try rules.applyIpv6Lockdown(exec);
    try rules.applyPrivateEgressDeny(exec, ipt_bin.ptr);

    const del_argv = [_:null]?[*:0]const u8{
        ipt_bin.ptr, "-D", "FORWARD",    "-s", z_ip.ptr,
        "!",         "-d", z_subnet.ptr, "-j", "ACCEPT",
        null,
    };
    var tries: usize = 0;
    while (tries < MAX_IPTABLES_FLUSH_TRIES) : (tries += 1) {
        if (exec.run(&del_argv) != 0) break;
    }
    const grant_wan = (mode == .wan or mode == .router) and upstream_cid == 0;
    // GAP-064: on teardown/isolation (.none), delete stale FORWARD DROP rules
    // and flush conntrack without leaving leaked DROP rules behind.
    const install_drop = (mode != .none) and !grant_wan;
    try rules.applyRevokeDropAndConntrack(
        exec,
        ipt_bin.ptr,
        z_ip.ptr,
        z_subnet.ptr,
        install_drop,
    );
    if (mode == .none) rules.flushConntrack(exec, z_ip.ptr);
    if (grant_wan) {
        const ins_argv = [_:null]?[*:0]const u8{
            ipt_bin.ptr, "-A", "FORWARD",    "-s", z_ip.ptr,
            "!",         "-d", z_subnet.ptr, "-j", "ACCEPT",
            null,
        };
        if (exec.run(&ins_argv) != 0) {
            return error.FirewallRuleFailed;
        }
    }

    const ip_bin = rules.resolveIpBin();
    const rt_del = [_:null]?[*:0]const u8{
        ip_bin.ptr, "route", "del", z_ip.ptr, "dev", "diosix0", null,
    };
    _ = exec.run(&rt_del);
    if (mode != .none and upstream_cid >= CID_FIRST_CHILD) {
        if (upstream_cid > 254) return error.InvalidIpAddress;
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
        if (exec.run(&rt_add) != 0) {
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
        const bind_mac_to_ip = direct_child and mode != .router;
        try rules.applyMacAntiSpoofChain(
            exec,
            ipt_bin.ptr,
            "INPUT",
            z_ip.ptr,
            z_mac.ptr,
            direct_child,
            bind_mac_to_ip,
        );
        try rules.applyMacAntiSpoofChain(
            exec,
            ipt_bin.ptr,
            "FORWARD",
            z_ip.ptr,
            z_mac.ptr,
            direct_child,
            bind_mac_to_ip,
        );
        try rules.applyPermanentArpNeighbor(
            exec,
            ip_bin.ptr,
            z_ip.ptr,
            z_mac.ptr,
            direct_child,
        );
    }
}

pub fn applyHostFirewall(
    cid: usize,
    ip_str: []const u8,
    mode: NetMode,
    upstream_cid: usize,
) !void {
    if (@import("builtin").is_test) return;
    return applyHostFirewallWithExec(
        rules.ExecHooks.system(),
        cid,
        ip_str,
        mode,
        upstream_cid,
    );
}

pub fn resolveGatewayPortsHeader(
    mode: NetMode,
    upstream_cid: usize,
    decoys_path: []const u8,
) ?[]const u8 {
    if (mode == .none) return null;
    if (upstream_cid >= CID_FIRST_CHILD and
        decoy_policy.isRegisteredDecoyAtPath(decoys_path, upstream_cid))
    {
        return "53,67,2222,6379,8080,8081,8088,8485";
    }
    return "53,67,8080,8081,8485";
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
    if (ip_str.len == 0 and (cid == 0 or cid > 254)) {
        return error.InvalidIpAddress;
    }
    const sys_cfg = common.loadRuntimeSystemConfig();
    const prefix = sys_cfg.subnetPrefix();
    if (!sysconfig_parser.isValidSubnetPrefix(prefix)) {
        return error.InvalidSubnetPrefix;
    }
    const gw_cid: usize =
        if (upstream_cid >= CID_FIRST_CHILD) upstream_cid else 1;
    if (gw_cid > 254) return error.InvalidIpAddress;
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

    const gw_ports = resolveGatewayPortsHeader(
        mode,
        upstream_cid,
        sysconfig.TRIPWIRE_DECOYS_PATH,
    );
    try manifest.upsertManifestHeaders(allocator, client, cid, &.{
        .{ .prefix = "# diosix-net-mode:", .value = mode.asStr() },
        .{ .prefix = "# diosix-net-ip:", .value = eff_ip },
        .{ .prefix = "# diosix-net-gateway:", .value = gw_str },
        .{ .prefix = "# diosix-net-upstream-cid:", .value = up_str },
        .{ .prefix = "# diosix-net-gw-ports:", .value = gw_ports },
    });
}

pub const RouteSyncOrder = enum {
    skip,
    before_policy,
    after_policy,
};

/// Determines whether live `route_sync` ctrl RPC runs before or after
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
                self.client,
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
    _ = rules;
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

    // GAP-064: reject cid > 254 for default IPv4; .none cleans up FORWARD DROP
    // without inserting new leaked DROP rules while still flushing conntrack.
    const MockFw = struct {
        saw_ins_drop: bool = false,
        saw_del_drop: bool = false,
        saw_ct: bool = false,
        fn runFn(
            ctx_opt: ?*anyopaque,
            argv: [*:null]const ?[*:0]const u8,
        ) i32 {
            const self: *@This() = @ptrCast(@alignCast(ctx_opt.?));
            var has_fwd = false;
            var has_drop = false;
            var is_ins = false;
            var is_del = false;
            var is_ip = false;
            var is_ct = false;
            var i: usize = 0;
            while (argv[i]) |a| : (i += 1) {
                const s = std.mem.span(a);
                if (std.mem.eql(u8, s, "FORWARD")) has_fwd = true;
                if (std.mem.eql(u8, s, "DROP")) has_drop = true;
                if (std.mem.eql(u8, s, "-I")) is_ins = true;
                if (std.mem.eql(u8, s, "-D")) is_del = true;
                if (std.mem.eql(u8, s, "10.0.3.2")) is_ip = true;
                if (std.mem.indexOf(u8, s, "conntrack") != null) is_ct = true;
                if (std.mem.eql(u8, s, "-C")) return 0;
            }
            if (is_ct) self.saw_ct = true;
            if (has_fwd and has_drop and is_ip and is_ins) {
                self.saw_ins_drop = true;
            }
            if (has_fwd and has_drop and is_ip and is_del) {
                self.saw_del_drop = true;
                return 1;
            }
            if (is_del and !is_ct) return 1;
            return 0;
        }
        fn existsFn(_: ?*anyopaque, p: [*:0]const u8) bool {
            return std.mem.indexOf(u8, std.mem.span(p), "conntrack") != null;
        }
        fn writeFn(_: ?*anyopaque, _: [*:0]const u8, _: []const u8) bool {
            return true;
        }
    };
    var mf = MockFw{};
    const hooks = rules.ExecHooks{
        .ctx = &mf,
        .run_fn = MockFw.runFn,
        .exists_fn = MockFw.existsFn,
        .write_fn = MockFw.writeFn,
    };
    try testing.expectError(
        error.InvalidIpAddress,
        applyHostFirewallWithExec(hooks, 255, "", .none, 0),
    );
    try applyHostFirewallWithExec(hooks, 2, "10.0.3.2", .none, 0);
    try testing.expect(mf.saw_del_drop);
    try testing.expect(!mf.saw_ins_drop);
    try testing.expect(mf.saw_ct);
    try applyHostFirewallWithExec(hooks, 256, "10.0.3.50", .none, 0);

    // Chained decoy routers expose decoy trap ports only when registered.
    const tmp_dec = "/tmp/diosix-fw-decoy-test.tab";
    defer _ = std.os.linux.unlink(tmp_dec);
    try common.writeFile(tmp_dec, "7 decoy-gw\n");
    try testing.expectEqualStrings(
        "53,67,8080,8081,8485",
        resolveGatewayPortsHeader(.local, 0, tmp_dec).?,
    );
    try testing.expectEqualStrings(
        "53,67,2222,6379,8080,8081,8088,8485",
        resolveGatewayPortsHeader(.local, 7, tmp_dec).?,
    );
    try testing.expectEqualStrings(
        "53,67,8080,8081,8485",
        resolveGatewayPortsHeader(.local, 8, tmp_dec).?,
    );
    try testing.expect(resolveGatewayPortsHeader(.none, 7, tmp_dec) == null);
}
