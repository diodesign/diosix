// SIEM SSRF Address Predicates: Canonical IPv4, IPv4/IPv6 Target Blocking.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../../common.zig");
const ssh = @import("../../../ssh.zig");

fn isHexPrefixed(seg: []const u8) bool {
    if (seg.len < 3) return false;
    if (seg[0] != '0' or (seg[1] != 'x' and seg[1] != 'X')) return false;
    for (seg[2..]) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return true;
}

fn isAllDigits(seg: []const u8) bool {
    if (seg.len == 0) return false;
    for (seg) |c| {
        if (!std.ascii.isDigit(c)) return false;
    }
    return true;
}

/// Returns true for non-canonical IPv4 forms accepted by `curl`/`openssl`
/// (`2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`, `0x7f.0.0.1`).
pub fn isNonCanonicalIpv4(host: []const u8) bool {
    if (host.len == 0) return false;
    if (isHexPrefixed(host) or isAllDigits(host)) return true;

    var parts: usize = 0;
    var all_num_like = true;
    var has_oct_or_hex = false;
    var last_num_like = false;
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |seg| {
        parts += 1;
        const hex = isHexPrefixed(seg);
        const dig = isAllDigits(seg);
        const num_like = hex or dig;
        last_num_like = num_like;
        if (!num_like) {
            all_num_like = false;
        } else if (hex or (seg.len > 1 and seg[0] == '0')) {
            has_oct_or_hex = true;
        }
    }
    if (all_num_like) {
        if (parts != 4 or has_oct_or_hex) return true;
        return ssh.parseIpv4(host) == null;
    }
    // RFC 1123/3986 TLDs are never numeric or hex literals.
    return last_num_like;
}

pub fn isBlockedIpv4WithBridge(
    ip_be: u32,
    allow_insecure: bool,
    bridge_gw_be: ?u32,
) bool {
    const b: [4]u8 = @bitCast(ip_be);
    if (b[0] == 0 or b[0] >= 224) return true;
    if (b[0] == 169 and b[1] == 254) return true;
    if (b[0] == 10 and b[1] == 0 and b[2] == 3) return true;
    if (b[0] == 127 and !allow_insecure) return true;
    if (bridge_gw_be) |gw_be| {
        const gb: [4]u8 = @bitCast(gw_be);
        if (b[0] == gb[0] and b[1] == gb[1] and b[2] == gb[2]) return true;
    }
    return false;
}

fn loadBridgeGwBe() ?u32 {
    const sys_cfg = common.loadRuntimeSystemConfig();
    var gw_buf: [32]u8 = undefined;
    const gw_s = std.fmt.bufPrint(&gw_buf, "{s}1", .{
        sys_cfg.subnetPrefix(),
    }) catch return null;
    return ssh.parseIpv4(gw_s);
}

pub fn isBlockedIpv4Target(ip_be: u32, allow_insecure: bool) bool {
    return isBlockedIpv4WithBridge(ip_be, allow_insecure, loadBridgeGwBe());
}

pub fn isBlockedSinkIpv6WithBridge(
    a: *const [16]u8,
    allow_insecure: bool,
    bridge_gw_be: ?u32,
) bool {
    const z10 = std.mem.allEqual(u8, a[0..10], 0);
    if (z10 and a[10] == 0xff and a[11] == 0xff) {
        return isBlockedIpv4WithBridge(
            @bitCast(a[12..16].*),
            allow_insecure,
            bridge_gw_be,
        );
    }
    if (std.mem.allEqual(u8, a[0..8], 0) and a[8] == 0xff and
        a[9] == 0xff and a[10] == 0 and a[11] == 0)
    {
        return isBlockedIpv4WithBridge(
            @bitCast(a[12..16].*),
            allow_insecure,
            bridge_gw_be,
        );
    }
    if (z10 and a[10] == 0 and a[11] == 0) {
        const lo = std.mem.allEqual(u8, a[12..15], 0) and a[15] == 1;
        return !(lo and allow_insecure);
    }
    if (a[0] == 0x00 and a[1] == 0x64 and a[2] == 0xff and a[3] == 0x9b) {
        if (std.mem.allEqual(u8, a[4..12], 0)) {
            return isBlockedIpv4WithBridge(
                @bitCast(a[12..16].*),
                allow_insecure,
                bridge_gw_be,
            );
        }
        if (a[4] == 0x00 and a[5] == 0x01) return true;
    }
    if (a[0] == 0x20 and a[1] == 0x02 and
        isBlockedIpv4WithBridge(
            @bitCast(a[2..6].*),
            allow_insecure,
            bridge_gw_be,
        )) return true;
    if (a[0] == 0xfe and (a[1] & 0x80) != 0) return true;
    if ((a[0] & 0xfe) == 0xfc or a[0] == 0xff) return true;
    return false;
}

pub fn isBlockedSinkIpv6(a: *const [16]u8, allow_insecure: bool) bool {
    return isBlockedSinkIpv6WithBridge(a, allow_insecure, loadBridgeGwBe());
}

pub fn formatIpv6Full(a: *const [16]u8, out: *[64]u8) []const u8 {
    var w: [8]u16 = undefined;
    for (0..8) |i| {
        w[i] = (@as(u16, a[i * 2]) << 8) | a[i * 2 + 1];
    }
    return std.fmt.bufPrint(
        out,
        "{x}:{x}:{x}:{x}:{x}:{x}:{x}:{x}",
        .{ w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7] },
    ) catch "";
}

test "tripwire/siem/ssrf/addr: blocks IMDS, bridge, & non-canonical IPv4" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isNonCanonicalIpv4("0x7f000001"));
    try t.expect(isNonCanonicalIpv4("0177.0.0.1"));
    try t.expect(!isNonCanonicalIpv4("198.51.100.1"));
    const imds: u32 = @bitCast([4]u8{ 169, 254, 169, 254 });
    try t.expect(isBlockedIpv4WithBridge(imds, true, null));
    const pub_ip: u32 = @bitCast([4]u8{ 198, 51, 100, 1 });
    try t.expect(!isBlockedIpv4WithBridge(pub_ip, false, null));
}
