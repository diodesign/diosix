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

const RTYPE_DNAME: u16 = 39;
const RTYPE_SVCB: u16 = 64;
const RTYPE_HTTPS: u16 = 65;
const SVCB_PARAM_IPV4HINT: u16 = 4;
const SVCB_PARAM_IPV6HINT: u16 = 6;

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

/// Returns true if an IPv6 address is non-public, tunnelled, or wraps a
/// blocked IPv4 address (IPv4-compat, SIIT, NAT64, site-local, 6to4, Teredo).
pub fn isBlockedRebindIpv6(addr: *const [16]u8) bool {
    // ::/96 covers ::, ::1, and deprecated IPv4-compatible ::a.b.c.d/96.
    if (std.mem.allEqual(u8, addr[0..12], 0)) return true;
    if (addr[0] == 0xfe and (addr[1] & 0xc0) == 0x80) return true; // fe80::/10
    if (addr[0] == 0xfe and (addr[1] & 0xc0) == 0xc0) return true; // fec0::/10
    if ((addr[0] & 0xfe) == 0xfc) return true; // fc00::/7 (ULA)
    if (addr[0] == 0xff) return true; // ff00::/8 (multicast)
    if (addr[0] == 0x20 and addr[1] == 0x02) return true; // 2002::/16 (6to4)
    // 2001:0000::/32 (Teredo)
    if (addr[0] == 0x20 and addr[1] == 0x01 and
        addr[2] == 0x00 and addr[3] == 0x00)
    {
        return true;
    }
    // ::ffff:0:0:0/96 (SIIT RFC 2765 IPv4-translated)
    if (std.mem.allEqual(u8, addr[0..8], 0) and
        addr[8] == 0xff and addr[9] == 0xff and
        addr[10] == 0x00 and addr[11] == 0x00)
    {
        return true;
    }
    // 64:ff9b:1::/48 (RFC 8215 local NAT64)
    if (addr[0] == 0x00 and addr[1] == 0x64 and
        addr[2] == 0xff and addr[3] == 0x9b and
        addr[4] == 0x00 and addr[5] == 0x01)
    {
        return true;
    }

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

fn inspectTargetDomain(
    target: []const u8,
    caller_cid: usize,
    allow_csv: []const u8,
    cfg: *const policy.DnsConfig,
    canaries_path: []const u8,
) ReplyVerdict {
    if (policy.matchesCanaryDomain(target, cfg, canaries_path)) {
        return .canary_cname;
    }
    if (isInternalDomainName(target)) return .rebinding_blocked;
    if (caller_cid >= common.CID_FIRST_CHILD and
        !cnameAllowedByCsv(target, allow_csv))
    {
        return .cname_policy_denied;
    }
    return .clean;
}

fn inspectSvcbRdata(
    reply: []const u8,
    rdata_off: usize,
    rlen: usize,
    caller_cid: usize,
    allow_csv: []const u8,
    cfg: *const policy.DnsConfig,
    canaries_path: []const u8,
) ReplyVerdict {
    if (rlen < 3) return .malformed;
    const rdata_end = rdata_off + rlen;
    var tbuf: [256]u8 = undefined;
    const tn = packet.decodeName(
        reply[0..rdata_end],
        rdata_off + 2,
        &tbuf,
    ) catch return .malformed;
    if (tn.next_off > rdata_end) return .malformed;
    if (tn.len > 0) {
        const tv = inspectTargetDomain(
            tbuf[0..tn.len],
            caller_cid,
            allow_csv,
            cfg,
            canaries_path,
        );
        if (tv != .clean) return tv;
    }

    var p_off = tn.next_off;
    while (p_off < rdata_end) {
        if (p_off + 4 > rdata_end) return .malformed;
        const pkey = readU16Be(reply, p_off);
        const plen: usize = readU16Be(reply, p_off + 2);
        const voff = p_off + 4;
        if (voff + plen > rdata_end) return .malformed;

        if (pkey == SVCB_PARAM_IPV4HINT) {
            if (plen == 0 or (plen % 4) != 0) return .malformed;
            var k: usize = 0;
            while (k < plen) : (k += 4) {
                var ip_be: u32 = 0;
                @memcpy(
                    std.mem.asBytes(&ip_be),
                    reply[voff + k .. voff + k + 4],
                );
                if (isBlockedRebindIpv4(ip_be)) return .rebinding_blocked;
            }
        } else if (pkey == SVCB_PARAM_IPV6HINT) {
            if (plen == 0 or (plen % 16) != 0) return .malformed;
            var k: usize = 0;
            while (k < plen) : (k += 16) {
                var ip6: [16]u8 = undefined;
                @memcpy(&ip6, reply[voff + k .. voff + k + 16]);
                if (isBlockedRebindIpv6(&ip6)) return .rebinding_blocked;
            }
        }
        p_off = voff + plen;
    }
    return .clean;
}

/// Validates every RR in an upstream DNS reply against DNS rebinding and
/// canary/allowlist CNAME/DNAME/SVCB/HTTPS hijacking (`DSX-042`).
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
        } else if (rclass == 1 and
            (rtype == @backingInt(packet.QType.cname) or rtype == RTYPE_DNAME))
        {
            var cname_buf: [256]u8 = undefined;
            const cn = packet.decodeName(reply, rdata_off, &cname_buf) catch
                return .malformed;
            const tv = inspectTargetDomain(
                cname_buf[0..cn.len],
                caller_cid,
                allow_csv,
                cfg,
                canaries_path,
            );
            if (tv != .clean) return tv;
        } else if (rclass == 1 and
            (rtype == RTYPE_SVCB or rtype == RTYPE_HTTPS))
        {
            const sv = inspectSvcbRdata(
                reply,
                rdata_off,
                rlen,
                caller_cid,
                allow_csv,
                cfg,
                canaries_path,
            );
            if (sv != .clean) return sv;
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

    // GAP-062: IPv4-compat, SIIT, RFC 8215 NAT64, fec0::/10, 6to4, Teredo.
    const v6_compat = [16]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 3, 1 };
    const v6_siit = [16]u8{
        0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 169, 254, 169, 254,
    };
    const v6_nat64_loc = [16]u8{
        0x00, 0x64, 0xff, 0x9b, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1,
    };
    const v6_siteloc = [16]u8{
        0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    };
    const v6_6to4 = [16]u8{
        0x20, 0x02, 169, 254, 169, 254, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    };
    const v6_teredo = [16]u8{
        0x20, 0x01, 0x00, 0x00, 0x41, 0x36, 0xe3, 0x78,
        0,    0,    0,    0,    0,    0,    0,    1,
    };
    try t.expect(isBlockedRebindIpv6(&v6_compat));
    try t.expect(isBlockedRebindIpv6(&v6_siit));
    try t.expect(isBlockedRebindIpv6(&v6_nat64_loc));
    try t.expect(isBlockedRebindIpv6(&v6_siteloc));
    try t.expect(isBlockedRebindIpv6(&v6_6to4));
    try t.expect(isBlockedRebindIpv6(&v6_teredo));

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

    // GAP-062: DNAME targeting canary/internal/unallowed domain is caught.
    const dname_rdata = [_]u8{
        4, 'e', 'v', 'i', 'l', 3, 'o', 'r', 'g', 0,
    };
    const dname_pkt = buildSingleRrReply(
        qp,
        RTYPE_DNAME,
        &dname_rdata,
        &rbuf,
    );
    try t.expectEqual(
        ReplyVerdict.cname_policy_denied,
        inspectUpstreamReply(dname_pkt, 2, "example.com", &cfg, no_can),
    );

    // GAP-062: HTTPS RR with IMDS ipv4hint is blocked; public hint passes.
    const https_bad = [_]u8{
        0, 1, 0, // prio=1, target="."
        0, 4, 0, 4, 169, 254, 169, 254, // ipv4hint=169.254.169.254
    };
    const https_bad_pkt = buildSingleRrReply(
        qp,
        RTYPE_HTTPS,
        &https_bad,
        &rbuf,
    );
    try t.expectEqual(
        ReplyVerdict.rebinding_blocked,
        inspectUpstreamReply(https_bad_pkt, 2, "example.com", &cfg, no_can),
    );

    const https_v6_bad = [_]u8{
        0, 1, 0, // prio=1, target="."
        0,    6,    0,  16, // ipv6hint=2002:: (6to4)
        0x20, 0x02, 10, 0,
        3,    1,    0,  0,
        0,    0,    0,  0,
        0,    0,    0,  1,
    };
    const https_v6_pkt = buildSingleRrReply(
        qp,
        RTYPE_SVCB,
        &https_v6_bad,
        &rbuf,
    );
    try t.expectEqual(
        ReplyVerdict.rebinding_blocked,
        inspectUpstreamReply(https_v6_pkt, 2, "example.com", &cfg, no_can),
    );

    const https_ok = [_]u8{
        0, 1, 0, // prio=1, target="."
        0, 4, 0, 4, 198, 51, 100, 42, // ipv4hint=198.51.100.42
    };
    const https_ok_pkt = buildSingleRrReply(qp, RTYPE_HTTPS, &https_ok, &rbuf);
    try t.expectEqual(
        ReplyVerdict.clean,
        inspectUpstreamReply(https_ok_pkt, 2, "example.com", &cfg, no_can),
    );
}

fn buildSingleRrReply(
    qp: []const u8,
    rtype: u16,
    rdata: []const u8,
    out: []u8,
) []const u8 {
    @memcpy(out[0..qp.len], qp);
    out[2] = 0x81;
    out[3] = 0x80;
    out[7] = 1; // ANCOUNT = 1
    var off = qp.len;
    out[off] = 0xc0;
    out[off + 1] = 0x0c;
    out[off + 2] = @truncate(rtype >> 8);
    out[off + 3] = @truncate(rtype & 0xff);
    out[off + 4] = 0;
    out[off + 5] = 1; // IN
    @memset(out[off + 6 .. off + 10], 0);
    out[off + 9] = 60;
    const rl: u16 = @intCast(rdata.len);
    out[off + 10] = @truncate(rl >> 8);
    out[off + 11] = @truncate(rl & 0xff);
    off += 12;
    @memcpy(out[off .. off + rdata.len], rdata);
    return out[0 .. off + rdata.len];
}
