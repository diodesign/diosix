// Diosix Hypervisor Guest Management CLI — Network Security (dsx net).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("api.zig");
const common = @import("common.zig");
const manifest = @import("manifest.zig");
pub const firewall = @import("net/firewall.zig");
pub const policy = @import("net/policy.zig");
pub const http = @import("net/http.zig");

pub const applyHostFirewall = firewall.applyHostFirewall;
pub const updateManifestNetHeaders = firewall.updateManifestNetHeaders;
pub const transitionGuestRoute = firewall.transitionGuestRoute;
pub const applyVmNetConfig = firewall.applyVmNetConfig;

pub const NetMode = policy.NetMode;
pub const parseNetMode = policy.parseNetMode;
pub const inferDomainNetMode = policy.inferDomainNetMode;
pub const NetPolicyState = policy.NetPolicyState;
pub const extractManifestNetPolicy = policy.extractManifestNetPolicy;
pub const resolveUpstreamCid = policy.resolveUpstreamCid;

const CID_FIRST_CHILD = common.CID_FIRST_CHILD;
const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const GUEST_REGISTRY_PATH = common.GUEST_REGISTRY_PATH;
const printStr = common.printStr;
const printFmt = common.printFmt;
const printApiError = common.printApiError;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;
const matchTarget = common.matchTarget;

const ResolvedGuest = struct {
    cid: usize,
    name: []u8,
    ip: []u8,

    fn deinit(self: ResolvedGuest, allocator: std.mem.Allocator) void {
        allocator.free(self.name);
        allocator.free(self.ip);
    }
};

fn resolveGuestTarget(
    allocator: std.mem.Allocator,
    target_str: []const u8,
) ?ResolvedGuest {
    const parsed_cid = std.fmt.parseInt(usize, target_str, 10) catch 0;
    if (readBinaryFile(GUEST_REGISTRY_PATH, MAX_MANIFEST_SIZE)) |content| {
        defer unmapBinaryFile(content);
        var iter = common.GuestRegistryIter.init(content);
        while (iter.next()) |entry| {
            if (matchTarget(target_str, parsed_cid, entry.cid, entry.name)) {
                const n = allocator.dupe(u8, entry.name) catch return null;
                errdefer allocator.free(n);
                const sys_cfg = common.loadRuntimeSystemConfig();
                const ip = if (entry.ip.len > 0)
                    allocator.dupe(u8, entry.ip) catch return null
                else if (entry.cid <= 254)
                    allocator.print(
                        "{s}{d}",
                        .{ sys_cfg.subnetPrefix(), entry.cid },
                    ) catch return null
                else
                    return null;
                return .{ .cid = entry.cid, .name = n, .ip = ip };
            }
        }
    } else |_| {}
    if (parsed_cid >= CID_FIRST_CHILD and parsed_cid <= 254) {
        const sys_cfg = common.loadRuntimeSystemConfig();
        const n = allocator.dupe(u8, target_str) catch return null;
        errdefer allocator.free(n);
        const ip = allocator.print(
            "{s}{d}",
            .{ sys_cfg.subnetPrefix(), parsed_cid },
        ) catch return null;
        return .{ .cid = parsed_cid, .name = n, .ip = ip };
    }
    return null;
}

const NetSubcmd = enum {
    status,
    list,
    grant,
    allow,
    revoke,
    deny,
    isolate,
    route,
    help,
    @"--help",
    @"-h",
};

fn printNetUsage() void {
    const exe = common.getExeName();
    printFmt(
        \\Usage:
        \\  {s} net status                         Show VM network policies
        \\  {s} net grant <vm|cid> [wan|router]    Grant WAN or router role
        \\  {s} net revoke <vm|cid>                Revoke WAN (local-only)
        \\  {s} net isolate <vm|cid>               Air-gap VM in M-mode
        \\  {s} net route <vm|cid> --via <vm|root> Route VM via router VM
        \\
    , .{ exe, exe, exe, exe, exe });
}

fn cmdNetStatus(client: *api.DiosixClient) void {
    const allocator = std.heap.page_allocator;
    const m_buf = allocator.alloc(u8, MAX_MANIFEST_SIZE) catch {
        return failStr("Error: Out of memory reading network status.\n");
    };
    defer allocator.free(m_buf);

    printStr(
        "CID   Name             IP            Mode      " ++
            "Upstream Gateway    WAN Egress\n" ++
            "----------------------------------------------" ++
            "--------------------------------\n",
    );

    const sys_cfg = common.loadRuntimeSystemConfig();
    const prefix = sys_cfg.subnetPrefix();
    var count: usize = 0;
    if (readBinaryFile(GUEST_REGISTRY_PATH, MAX_MANIFEST_SIZE)) |content| {
        defer unmapBinaryFile(content);
        var iter = common.GuestRegistryIter.init(content);
        while (iter.next()) |entry| {
            const m_len = client.getManifest(entry.cid, m_buf) catch 0;
            const pol = extractManifestNetPolicy(m_buf[0..m_len]);
            const via_rtr = pol.upstream_cid >= CID_FIRST_CHILD;
            var gw_owned: ?[]u8 = null;
            defer if (gw_owned) |g| allocator.free(g);
            const gw_str: []const u8 = if (pol.mode == .none)
                "-"
            else if (via_rtr) blk: {
                gw_owned = allocator.print(
                    "CID {d} ({s}{d})",
                    .{ pol.upstream_cid, prefix, pol.upstream_cid },
                ) catch null;
                break :blk gw_owned orelse "router";
            } else blk: {
                gw_owned = allocator.print("parent ({s}1)", .{prefix}) catch
                    null;
                break :blk gw_owned orelse "parent";
            };
            const wan_str: []const u8 = switch (pol.mode) {
                .none => "denied (air-gap)",
                .local => if (via_rtr) "via router" else "denied (local)",
                .wan => if (via_rtr) "via router" else "allowed (NAT)",
                .router => "allowed (router)",
            };
            printFmt(
                "{d:<5} {s:<16} {s:<13} {s:<9} {s:<19} {s}\n",
                .{
                    entry.cid,        entry.name, entry.ip,
                    pol.mode.asStr(), gw_str,     wan_str,
                },
            );
            count += 1;
        }
    } else |_| {}
    if (count == 0) printStr("No child VMs running.\n");
}

fn failStr(msg: []const u8) void {
    printStr(msg);
    common.failExit();
}

fn failApi(ctx: []const u8, err: anyerror) void {
    printApiError(ctx, err);
    common.failExit();
}

fn checkNoExtraArgs(extra: []const [*:0]const u8) bool {
    for (extra) |a| {
        const s = std.mem.span(a);
        if (std.mem.startsWith(u8, s, "-")) {
            printFmt("Error: Unknown option '{s}'.\n", .{s});
        } else {
            printFmt("Error: Unexpected argument '{s}'.\n", .{s});
        }
        common.failExit();
        return false;
    }
    return true;
}

pub fn cmdNet(client: *api.DiosixClient, args: []const [*:0]const u8) !void {
    const allocator = std.heap.page_allocator;
    if (args.len == 0) return cmdNetStatus(client);
    const sub_raw = std.mem.span(args[0]);
    const sub = std.meta.stringToEnum(NetSubcmd, sub_raw) orelse {
        printFmt("Error: Unknown net subcommand '{s}'.\n", .{sub_raw});
        printNetUsage();
        return common.failExit();
    };
    if (sub == .status or sub == .list) {
        if (!checkNoExtraArgs(args[1..])) return;
        return cmdNetStatus(client);
    }
    if (sub == .help or sub == .@"--help" or sub == .@"-h") {
        return printNetUsage();
    }
    if (args.len < 2 or (sub == .route and args.len < 3)) {
        printNetUsage();
        return common.failExit();
    }
    const target_str = std.mem.span(args[1]);
    if (std.mem.startsWith(u8, target_str, "-")) {
        printFmt("Error: Unknown option '{s}'.\n", .{target_str});
        return common.failExit();
    }
    const guest = resolveGuestTarget(allocator, target_str) orelse {
        printFmt("Error: Unknown child VM '{s}'.\n", .{target_str});
        return common.failExit();
    };
    defer guest.deinit(allocator);
    const m_buf = allocator.alloc(u8, MAX_MANIFEST_SIZE) catch
        return failStr("Error: Out of memory.\n");
    defer allocator.free(m_buf);
    const m_len = client.getManifest(guest.cid, m_buf) catch 0;
    const cur = extractManifestNetPolicy(m_buf[0..m_len]);

    if (sub == .route) {
        const via_str = policy.parseRouteViaArg(args[2..]) catch |e| {
            return switch (e) {
                error.MissingViaTarget, error.MissingViaValue => failStr(
                    "Error: --via requires an active router VM or 'parent'.\n",
                ),
                error.UnknownOption => failStr(
                    "Error: Unknown option for 'net route'.\n",
                ),
                error.UnexpectedArgument => failStr(
                    "Error: Unexpected extra argument for 'net route'.\n",
                ),
            };
        };
        const up_cid = resolveUpstreamCid(via_str) orelse {
            printFmt(
                "Error: '{s}' is not an active router VM (or 'parent').\n",
                .{via_str},
            );
            return common.failExit();
        };
        if (up_cid >= CID_FIRST_CHILD and
            !policy.isActiveRouterVmAtPath(GUEST_REGISTRY_PATH, up_cid))
        {
            printFmt(
                "Error: Target CID {d} is not an active router VM.\n",
                .{up_cid},
            );
            return common.failExit();
        }
        if (up_cid == guest.cid) {
            return failStr("Error: Cannot route a VM through itself.\n");
        }
        if (cur.mode == .none) {
            return failStr(
                "Error: VM is air-gapped (none); grant local or wan first.\n",
            );
        }
        const eff_mode = cur.mode;
        transitionGuestRoute(
            allocator,
            client,
            guest.cid,
            guest.ip,
            eff_mode,
            cur.upstream_cid,
            up_cid,
        ) catch |e| {
            return failApi("Configure VM upstream route", e);
        };
        updateManifestNetHeaders(
            allocator,
            client,
            guest.cid,
            guest.ip,
            eff_mode,
            up_cid,
        ) catch |e| {
            if (e != error.PermissionDenied) {
                return failApi("Update VM net manifest", e);
            }
        };
        common.updateGuestNetModeInRegistry(
            allocator,
            guest.cid,
            eff_mode.asStr(),
            up_cid,
        );
        const sys_cfg = common.loadRuntimeSystemConfig();
        const prefix = sys_cfg.subnetPrefix();
        if (up_cid == 0) {
            printFmt(
                "✓ Routed '{s}' (CID {d}) via parent ({s}1).\n",
                .{ guest.name, guest.cid, prefix },
            );
        } else {
            printFmt(
                "✓ Routed '{s}' (CID {d}) via CID {d} ({s}{d}).\n",
                .{ guest.name, guest.cid, up_cid, prefix, up_cid },
            );
        }
        return;
    }
    const mode: NetMode = if (sub == .isolate) blk: {
        if (!checkNoExtraArgs(args[2..])) return;
        break :blk .none;
    } else if (sub == .revoke or sub == .deny) blk: {
        if (!checkNoExtraArgs(args[2..])) return;
        break :blk .local;
    } else blk: {
        if (args.len > 3) {
            if (!checkNoExtraArgs(args[3..])) return;
        }
        const m_str = if (args.len >= 3) std.mem.span(args[2]) else "wan";
        if (std.mem.startsWith(u8, m_str, "-")) {
            printFmt("Error: Unknown option '{s}'.\n", .{m_str});
            return common.failExit();
        }
        break :blk parseNetMode(m_str) orelse {
            printFmt("Error: Invalid mode '{s}'.\n", .{m_str});
            return common.failExit();
        };
    };
    if (sub == .grant or sub == .allow) {
        // GAP-061: fail closed on getInfo(CID_SELF) error (never skip ceiling).
        const si = client.getInfo(common.CID_SELF) catch |e| {
            return failApi("Query VM network ceiling", e);
        };
        if (si.has_parent != 0) {
            const self_mbuf = try allocator.alloc(u8, MAX_MANIFEST_SIZE);
            defer allocator.free(self_mbuf);
            const s_pol = if (client.getManifest(
                common.CID_SELF,
                self_mbuf,
            )) |s_len|
                extractManifestNetPolicy(self_mbuf[0..s_len])
            else |_|
                NetPolicyState{ .mode = .none };
            if (!policy.isModeWithinSelfCeiling(s_pol.mode, mode)) {
                return failStr(
                    "Error: Mode exceeds this VM's network ceiling.\n",
                );
            }
        }
    }
    const up_cid: usize =
        if (sub == .grant or sub == .allow) cur.upstream_cid else 0;
    transitionGuestRoute(
        allocator,
        client,
        guest.cid,
        guest.ip,
        mode,
        cur.upstream_cid,
        up_cid,
    ) catch |e| {
        return failApi("Set VM network policy", e);
    };
    updateManifestNetHeaders(
        allocator,
        client,
        guest.cid,
        guest.ip,
        mode,
        up_cid,
    ) catch |e| {
        if (e != error.PermissionDenied) {
            return failApi("Update VM net manifest", e);
        }
    };
    common.updateGuestNetModeInRegistry(
        allocator,
        guest.cid,
        mode.asStr(),
        up_cid,
    );
    printFmt(
        "✓ Network policy for '{s}' (CID {d}, {s}) set to '{s}'.\n",
        .{ guest.name, guest.cid, guest.ip, mode.asStr() },
    );
}

test "net: parseNetMode, inferDomainNetMode, and extractManifestNetPolicy" {
    std.testing.refAllDecls(@This());
    _ = firewall;
    _ = policy;
    _ = http;
    const testing = std.testing;

    try testing.expectEqual(NetMode.none, parseNetMode("none").?);
    try testing.expectEqual(NetMode.none, parseNetMode("isolated").?);
    try testing.expectEqual(NetMode.local, parseNetMode("local").?);
    try testing.expectEqual(NetMode.wan, parseNetMode("wan").?);
    try testing.expectEqual(NetMode.router, parseNetMode("router").?);
    try testing.expect(parseNetMode("unknown") == null);

    var vault_dom = manifest.DomainSpec.init("vault-domain");
    defer vault_dom.deinit(testing.allocator);
    try testing.expectEqual(NetMode.none, inferDomainNetMode(vault_dom));

    var cfg_dom = manifest.DomainSpec.init("config-domain");
    defer cfg_dom.deinit(testing.allocator);
    try testing.expectEqual(NetMode.local, inferDomainNetMode(cfg_dom));

    const sample_manifest =
        \\# diosix-net-mode: wan
        \\# diosix-net-gateway: 10.0.3.2
        \\# diosix-net-upstream-cid: 2
        \\[vm]
        \\name = "app"
    ;
    const pol = extractManifestNetPolicy(sample_manifest);
    try testing.expectEqual(NetMode.wan, pol.mode);
    try testing.expectEqual(@as(usize, 2), pol.upstream_cid);
}
