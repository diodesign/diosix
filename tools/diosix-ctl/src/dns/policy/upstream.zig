// DNS Upstream Resolver Parsing & Anti-Loop Safety Checks.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");

pub const UpstreamAddr = struct {
    ip_be: u32,
    port: u16,
};

pub fn parseIpPortSpec(spec: []const u8) ?UpstreamAddr {
    const t = common.trimWhitespace(spec);
    if (t.len == 0) return null;
    if (std.mem.lastIndexOfScalar(u8, t, ':')) |c| {
        const ip = ssh.parseIpv4(t[0..c]) orelse return null;
        const port = std.fmt.parseInt(u16, t[c + 1 ..], 10) catch return null;
        if (port == 0) return null;
        return .{ .ip_be = ip, .port = port };
    }
    const ip = ssh.parseIpv4(t) orelse return null;
    return .{ .ip_be = ip, .port = sysconfig.DEFAULT_DNS_PORT };
}

pub fn isSafeUpstreamIp(
    ip_be: u32,
    bind_ip_be: u32,
    self_br_ip: ?u32,
    self_eth_ip: ?u32,
    bind_port: u16,
    up_port: u16,
    allow_loopback_diff_port: bool,
) bool {
    const b: [4]u8 = @bitCast(ip_be);
    if (ip_be == 0 or b[0] >= 224) return false;
    if (b[0] == 169 and b[1] == 254) return false;
    if (b[0] == 127) {
        if (!allow_loopback_diff_port or up_port == bind_port) return false;
    }
    if (up_port == bind_port) {
        if (bind_ip_be != 0 and ip_be == bind_ip_be) return false;
        if (self_br_ip) |br| if (ip_be == br) return false;
        if (self_eth_ip) |eth| if (ip_be == eth) return false;
    }
    return true;
}

pub fn pickUpstreamFromResolv(
    resolv_raw: []const u8,
    self_br_ip: ?u32,
    self_eth_ip: ?u32,
) ?UpstreamAddr {
    var lines = std.mem.splitScalar(u8, resolv_raw, '\n');
    while (lines.next()) |line_raw| {
        const line = common.stripTomlComment(line_raw);
        if (!std.mem.startsWith(u8, line, "nameserver")) continue;
        const ip_s = common.trimWhitespace(line["nameserver".len..]);
        if (std.mem.indexOfScalar(u8, ip_s, ':') != null) continue;
        const ip_be = ssh.parseIpv4(ip_s) orelse continue;
        if (!isSafeUpstreamIp(
            ip_be,
            0,
            self_br_ip,
            self_eth_ip,
            sysconfig.DEFAULT_DNS_PORT,
            sysconfig.DEFAULT_DNS_PORT,
            false,
        )) {
            continue;
        }
        return .{ .ip_be = ip_be, .port = sysconfig.DEFAULT_DNS_PORT };
    }
    return null;
}

pub fn resolveUpstreamAddrForBindSpec(
    upstream_spec: []const u8,
    bind_ip_be: u32,
    bind_port: u16,
) UpstreamAddr {
    const br_ip = net_http.peer.queryIfaceIpv4("diosix0");
    const eth_ip = net_http.peer.queryIfaceIpv4("eth0");
    if (parseIpPortSpec(upstream_spec)) |u| {
        if (isSafeUpstreamIp(
            u.ip_be,
            bind_ip_be,
            br_ip,
            eth_ip,
            bind_port,
            u.port,
            true,
        )) {
            return u;
        }
        return .{ .ip_be = 0, .port = 0 };
    }
    if (common.readBinaryFile(sysconfig.RESOLV_CONF_PATH, 4096)) |raw| {
        defer common.unmapBinaryFile(raw);
        if (pickUpstreamFromResolv(raw, br_ip, eth_ip)) |u| {
            if (isSafeUpstreamIp(
                u.ip_be,
                bind_ip_be,
                br_ip,
                eth_ip,
                bind_port,
                u.port,
                false,
            )) {
                return u;
            }
        }
    } else |_| {}
    const fb = ssh.parseIpv4("10.0.2.3") orelse 0;
    if (isSafeUpstreamIp(fb, bind_ip_be, br_ip, eth_ip, bind_port, 53, false)) {
        return .{ .ip_be = fb, .port = sysconfig.DEFAULT_DNS_PORT };
    }
    return .{ .ip_be = 0, .port = 0 };
}

test "dns/policy/upstream: blocks self-loop & IMDS upstreams" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const bind_ip: u32 = @bitCast([4]u8{ 10, 0, 3, 1 });
    try t.expectEqual(
        @as(u32, 0),
        resolveUpstreamAddrForBindSpec("10.0.3.1:53", bind_ip, 53).ip_be,
    );
    try t.expectEqual(
        @as(u32, 0),
        resolveUpstreamAddrForBindSpec("169.254.169.254:53", bind_ip, 53).ip_be,
    );
}
