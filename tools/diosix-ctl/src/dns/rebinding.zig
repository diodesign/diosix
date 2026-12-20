// DNS Rebinding & Upstream Answer Inspection Filter (DSX-042).
//
// Rejects upstream A/AAAA answers resolving to private, loopback, link-local
// (IMDS 169.254.169.254), RFC1918, CGNAT, bridge, or ULA addresses, and
// blocks CNAME chains targeting canary, internal, or unallowed domains.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const packet = @import("packet.zig");
const policy = @import("policy.zig");

pub const ReplyVerdict = enum {
    clean,
    rebinding_blocked,
    canary_cname,
    cname_policy_denied,
    malformed,
};

fn readU16Be(buf: []const u8, off: usize) u16 {
    return (@as(u16, buf[off]) << 8) | @as(u16, buf[off + 1]);
}

/// Returns true if `ip_be` is non-public (unspecified, loopback, link-local /
/// IMDS, RFC1918 private, CGNAT, multicast, or reserved).
pub fn isBlockedRebindIpv4(ip_be: u32) bool {
    const b: [4]u8 = @bitCast(ip_be);
    if (b[0] == 0) return true; // 0.0.0.0/8
    if (b[0] == 10) return true; // 10.0.0.0/8 (RFC1918 + diosix0 bridge)
    if (b[0] == 127) return true; // 127.0.0.0/8 (loopback)
    if (b[0] == 169 and b[1] == 254) return true; // 169.254.0.0/16 (IMDS)
    if (b[0] == 172 and (b[1] >= 16 and b[1] <= 31)) return true; // RFC1918
    if (b[0] == 192 and b[1] == 168) return true; // 192.168.0.0/16
    if (b[0] == 100 and (b[1] >= 64 and b[1] <= 127)) return true; // CGNAT
    if (b[0] >= 224) return true; // multicast & reserved
    return false;
}

/// Returns true if an IPv6 address is unspecified, loopback, link-local, ULA,
/// multicast, or IPv4-mapped/NAT64 wrapping a blocked IPv4 address.
pub fn isBlockedRebindIpv6(addr: *const [16]u8) bool {
    var all_zero_15 = true;
    for (addr[0..15]) |b| {
        if (b != 0) {
            all_zero_15 = false;
            break;
        }
    }
    if (all_zero_15 and (addr[15] == 0 or addr[15] == 1)) return true;
    if (addr[0] == 0xfe and (addr[1] & 0xc0) == 0x80) return true; // fe80::/10
    if ((addr[0] & 0xfe) == 0xfc) return true; // fc00::/7 (ULA)
    if (addr[0] == 0xff) return true; // ff00::/8 (multicast)

    // ::ffff:0:0/96 IPv4-mapped IPv6
    const is_v4_mapped = std.mem.allEqual(u8, addr[0..10], 0) and
        addr[10] == 0xff and addr[11] == 0xff;
    if (is_v4_mapped) {
        var ip_be: u32 = 0;
        @memcpy(std.mem.asBytes(&ip_be), addr[12..16]);
        return isBlockedRebindIpv4(ip_be);
    }

    // 64:ff9b::/96 NAT64 well-known prefix
    const is_nat64 = addr[0] == 0x00 and addr[1] == 0x64 and
        addr[2] == 0xff and addr[3] == 0x9b and
        std.mem.allEqual(u8, addr[4..12], 0);
    if (is_nat64) {
        var ip_be: u32 = 0;
        @memcpy(std.mem.asBytes(&ip_be), addr[12..16]);
        return isBlockedRebindIpv4(ip_be);
    }
    return false;
}

fn isInternalDomainName(name: []const u8) bool {
    const t = std.mem.trim(u8, name, ".");
    return std.ascii.eqlIgnoreCase(t, "localhost") or
        std.ascii.endsWithIgnoreCase(t, ".localhost") or
        std.ascii.endsWithIgnoreCase(t, ".local") or
        std.ascii.endsWithIgnoreCase(t, ".internal") or
        std.ascii.endsWithIgnoreCase(t, ".arpa");
}

fn cnameAllowedByCsv(target: []const u8, allow_csv: []const u8) bool {
    if (allow_csv.len == 0 or std.mem.eql(u8, allow_csv, "*")) return true;
    if (std.ascii.eqlIgnoreCase(allow_csv, "none")) return false;
    var it = std.mem.splitScalar(u8, allow_csv, ',');
    while (it.next()) |tok| {
        if (policy.domainMatchesRule(target, tok)) return true;
    }
    return false;
}

/// Validates every RR in an upstream DNS reply against DNS rebinding and
/// canary/allowlist CNAME hijacking (`DSX-042`).
pub fn inspectUpstreamReply(
    reply: []const u8,
    caller_cid: usize,
    allow_csv: []const u8,
    cfg: *const policy.DnsConfig,
    canaries_path: []const u8,
) ReplyVerdict {
    if (reply.len < packet.HEADER_LEN) return .malformed;
    const qdcount = readU16Be(reply, 4);
    const ancount = readU16Be(reply, 6);
    const nscount = readU16Be(reply, 8);
    const arcount = readU16Be(reply, 10);

    var off: usize = packet.HEADER_LEN;
    var nb: [256]u8 = undefined;
    var qi: usize = 0;
    while (qi < qdcount) : (qi += 1) {
        const dn = packet.decodeName(reply, off, &nb) catch return .malformed;
        if (dn.next_off + 4 > reply.len) return .malformed;
        off = dn.next_off + 4;
    }

    const total_rr: usize = @as(usize, ancount) + @as(usize, nscount) +
        @as(usize, arcount);
    var ri: usize = 0;
    while (ri < total_rr) : (ri += 1) {
        const rn = packet.decodeName(reply, off, &nb) catch return .malformed;
        if (rn.next_off + 10 > reply.len) return .malformed;
        const rtype = readU16Be(reply, rn.next_off);
        const rclass = readU16Be(reply, rn.next_off + 2);
        const rlen: usize = readU16Be(reply, rn.next_off + 8);
        const rdata_off = rn.next_off + 10;
        if (rdata_off + rlen > reply.len) return .malformed;

        if (rclass == 1 and rtype == @backingInt(packet.QType.a)) {
            if (rlen != 4) return .malformed;
            var ip_be: u32 = 0;
            @memcpy(std.mem.asBytes(&ip_be), reply[rdata_off .. rdata_off + 4]);
            if (isBlockedRebindIpv4(ip_be)) return .rebinding_blocked;
        } else if (rclass == 1 and rtype == @backingInt(packet.QType.aaaa)) {
            if (rlen != 16) return .malformed;
            var ip6: [16]u8 = undefined;
            @memcpy(&ip6, reply[rdata_off .. rdata_off + 16]);
            if (isBlockedRebindIpv6(&ip6)) return .rebinding_blocked;
        } else if (rclass == 1 and rtype == @backingInt(packet.QType.cname)) {
            var cname_buf: [256]u8 = undefined;
            const cn = packet.decodeName(reply, rdata_off, &cname_buf) catch
                return .malformed;
            const target = cname_buf[0..cn.len];
            if (policy.matchesCanaryDomain(target, cfg, canaries_path)) {
                return .canary_cname;
            }
            if (isInternalDomainName(target)) return .rebinding_blocked;
            if (caller_cid >= common.CID_FIRST_CHILD and
                !cnameAllowedByCsv(target, allow_csv))
            {
                return .cname_policy_denied;
            }
        }
        off = rdata_off + rlen;
    }
    return .clean;
}

test "dns/rebinding: DSX-042 blocks IMDS, loopback, RFC1918, ULA & CNAME" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const cfg = policy.DnsConfig{};
    const no_can = "/tmp/diosix-dns-rebind-no-can.txt";

    try t.expect(isBlockedRebindIpv4(@bitCast([4]u8{ 169, 254, 169, 254 })));
    try t.expect(isBlockedRebindIpv4(@bitCast([4]u8{ 127, 0, 0, 1 })));
    try t.expect(isBlockedRebindIpv4(@bitCast([4]u8{ 10, 0, 3, 1 })));
    try t.expect(isBlockedRebindIpv4(@bitCast([4]u8{ 192, 168, 1, 10 })));
    try t.expect(isBlockedRebindIpv4(@bitCast([4]u8{ 172, 16, 0, 1 })));
    try t.expect(isBlockedRebindIpv4(@bitCast([4]u8{ 100, 64, 0, 1 })));
    try t.expect(!isBlockedRebindIpv4(@bitCast([4]u8{ 198, 51, 100, 42 })));
    try t.expect(!isBlockedRebindIpv4(@bitCast([4]u8{ 93, 184, 216, 34 })));

    const v6_lo = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const v6_imds = [16]u8{
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 169, 254, 169, 254,
    };
    const v6_pub = [16]u8{
        0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01,
        0,    0,    0,    0,    0,    0,    0,    1,
    };
    try t.expect(isBlockedRebindIpv6(&v6_lo));
    try t.expect(isBlockedRebindIpv6(&v6_imds));
    try t.expect(!isBlockedRebindIpv6(&v6_pub));

    var qbuf: [256]u8 = undefined;
    var rbuf: [512]u8 = undefined;
    var nbuf: [256]u8 = undefined;
    const qp = try packet.buildQueryPacket(1, "rebind.example.com", 1, &qbuf);
    const pq = try packet.parseQuery(qp, &nbuf);

    const bad_rep = try packet.buildAReply(
        qp,
        pq,
        @bitCast([4]u8{ 169, 254, 169, 254 }),
        60,
        &rbuf,
    );
    try t.expectEqual(
        ReplyVerdict.rebinding_blocked,
        inspectUpstreamReply(bad_rep, 2, "example.com", &cfg, no_can),
    );

    const good_rep = try packet.buildAReply(
        qp,
        pq,
        @bitCast([4]u8{ 198, 51, 100, 42 }),
        60,
        &rbuf,
    );
    try t.expectEqual(
        ReplyVerdict.clean,
        inspectUpstreamReply(good_rep, 2, "example.com", &cfg, no_can),
    );
}
