// DNS Caller Identity Attribution & Child External-Net Policy Lookup.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const registry = @import("../../registry.zig");
const sysconfig = @import("../../sysconfig.zig");

pub const CallerIdentity = struct {
    cid: usize,
    via_router_eth0: bool,
};

/// Resolves a router-chained child CID from `eth0` ARP via the M-mode-enforced
/// synthetic `02:00:00:00:hi:lo` MAC (supporting custom child IPs & CID>=256).
pub fn resolveRouterEth0ArpCid(
    arp_raw: []const u8,
    peer_ip: []const u8,
) ?usize {
    var lines = std.mem.splitScalar(u8, arp_raw, '\n');
    _ = lines.next();
    while (lines.next()) |line_raw| {
        const line = common.trimWhitespace(line_raw);
        if (line.len == 0) continue;
        var it = std.mem.tokenizeAny(u8, line, " \t");
        const ip = it.next() orelse continue;
        if (!std.mem.eql(u8, ip, peer_ip)) continue;
        _ = it.next() orelse continue;
        const flags_s = it.next() orelse continue;
        const flags = std.fmt.parseInt(u32, flags_s, 0) catch continue;
        if (flags == 0) continue;
        const mac = it.next() orelse continue;
        _ = it.next() orelse continue;
        const dev = it.next() orelse continue;
        if (!std.mem.eql(u8, dev, "eth0") or mac.len != 17) continue;
        if (!std.ascii.eqlIgnoreCase(mac[0..12], "02:00:00:00:")) continue;
        if (mac[14] != ':') continue;
        const hi = std.fmt.parseInt(u8, mac[12..14], 16) catch continue;
        const lo = std.fmt.parseInt(u8, mac[15..17], 16) catch continue;
        const cid = (@as(usize, hi) << 8) | lo;
        if (cid >= common.CID_FIRST_CHILD) return cid;
    }
    return null;
}

pub fn resolveDnsCaller(
    has_parent: bool,
    is_router: bool,
    peer_addr_be: u32,
) ?CallerIdentity {
    var ip_buf: [16]u8 = undefined;
    const ip_s = net_http.formatIpv4(peer_addr_be, &ip_buf);
    const lo = CallerIdentity{ .cid = 0, .via_router_eth0 = false };
    if (std.mem.eql(u8, ip_s, "127.0.0.1")) return lo;
    if (!builtin.is_test) {
        if (net_http.resolvePeerChildCid(peer_addr_be)) |cid| {
            return .{ .cid = cid, .via_router_eth0 = false };
        }
        // Only child router VMs accept downstream DNS traffic on eth0.
        if (has_parent and is_router) {
            if (common.readBinaryFile(
                sysconfig.PROC_NET_ARP_PATH,
                65536,
            )) |arp| {
                defer common.unmapBinaryFile(arp);
                if (resolveRouterEth0ArpCid(arp, ip_s)) |cid| {
                    return .{ .cid = cid, .via_router_eth0 = true };
                }
            } else |_| {}
        }
    }
    return null;
}

pub fn lookupChildAllowExternalNet(reg_path: []const u8, cid: usize) bool {
    const reg = common.readBinaryFile(reg_path, common.MAX_MANIFEST_SIZE) catch
        return false;
    defer common.unmapBinaryFile(reg);
    var it = registry.GuestRegistryIter.init(reg);
    while (it.next()) |e| {
        if (e.cid != cid) continue;
        return std.mem.eql(u8, e.net_mode, "wan") or
            std.mem.eql(u8, e.net_mode, "router");
    }
    return false;
}

test "dns/report/caller: custom-IP & CID>=256 router eth0 ARP attribution" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const arp =
        \\IP address HW type Flags HW address Mask Device
        \\10.0.3.50 0x1 0x2 02:00:00:00:00:03 * eth0
        \\10.0.3.77 0x1 0x2 02:00:00:00:01:02 * eth0
        \\10.0.3.90 0x1 0x0 02:00:00:00:00:04 * eth0
        \\10.0.3.91 0x1 0x2 52:54:00:12:34:56 * eth0
        \\10.0.3.92 0x1 0x2 02:00:00:00:00:05 * diosix0
    ;
    try t.expectEqual(
        @as(?usize, 3),
        resolveRouterEth0ArpCid(arp, "10.0.3.50"),
    );
    try t.expectEqual(
        @as(?usize, 258),
        resolveRouterEth0ArpCid(arp, "10.0.3.77"),
    );
    try t.expectEqual(
        @as(?usize, null),
        resolveRouterEth0ArpCid(arp, "10.0.3.90"),
    );
    try t.expectEqual(
        @as(?usize, null),
        resolveRouterEth0ArpCid(arp, "10.0.3.91"),
    );
    try t.expectEqual(
        @as(?usize, null),
        resolveRouterEth0ArpCid(arp, "10.0.3.92"),
    );
}
