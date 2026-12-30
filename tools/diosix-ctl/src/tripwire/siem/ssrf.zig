// SIEM SSRF Defense: Canonical Host Validation, A/AAAA Resolution & IP Pinning.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const models_validate = @import("../../agent/admin/models/validate.zig");
const common = @import("../../common.zig");
const dns_packet = @import("../../dns/packet.zig");
const dns_policy = @import("../../dns/policy.zig");
const dns_transport = @import("../../dns/transport.zig");
const net_http = @import("../../net/http.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
pub const addr = @import("ssrf/addr.zig");

pub const isNonCanonicalIpv4 = addr.isNonCanonicalIpv4;
pub const isBlockedIpv4WithBridge = addr.isBlockedIpv4WithBridge;
pub const isBlockedIpv4Target = addr.isBlockedIpv4Target;
pub const isBlockedSinkIpv6WithBridge = addr.isBlockedSinkIpv6WithBridge;
pub const isBlockedSinkIpv6 = addr.isBlockedSinkIpv6;
const formatIpv6Full = addr.formatIpv6Full;

const MAX_DNS_IPS: usize = 8;

pub const PinnedHost = struct {
    is_ipv6: bool = false,
    is_ip_literal: bool = false,
    ipv4_be: u32 = 0,
    ipv6_bytes: [16]u8 = @splat(0),
    ip_buf: [64]u8 = @splat(0),
    ip_len: usize = 0,
    verify_host_buf: [256]u8 = @splat(0),
    verify_host_len: usize = 0,

    pub fn ipStr(self: *const PinnedHost) []const u8 {
        return self.ip_buf[0..self.ip_len];
    }

    pub fn verifyHost(self: *const PinnedHost) []const u8 {
        return self.verify_host_buf[0..self.verify_host_len];
    }
};

fn parseHostsEntries(
    hosts_raw: []const u8,
    host: []const u8,
    out_v4: *[MAX_DNS_IPS]u32,
    n_v4: *usize,
    out_v6: *[MAX_DNS_IPS][16]u8,
    n_v6: *usize,
) void {
    var lines = std.mem.splitScalar(u8, hosts_raw, '\n');
    while (lines.next()) |raw_l| {
        const line = common.stripTomlComment(raw_l);
        if (line.len == 0) continue;
        var tok = std.mem.tokenizeAny(u8, line, " \t\r");
        const ip_tok = tok.next() orelse continue;
        var matched = false;
        while (tok.next()) |alias| {
            const norm_a = std.mem.trimEnd(u8, alias, ".");
            if (std.ascii.eqlIgnoreCase(norm_a, host)) {
                matched = true;
                break;
            }
        }
        if (!matched) continue;
        if (ssh.parseIpv4(ip_tok)) |v4| {
            if (n_v4.* < MAX_DNS_IPS) {
                out_v4[n_v4.*] = v4;
                n_v4.* += 1;
            }
        } else if (models_validate.parseIpv6Bytes(ip_tok)) |v6| {
            if (n_v6.* < MAX_DNS_IPS) {
                out_v6[n_v6.*] = v6;
                n_v6.* += 1;
            }
        }
    }
}

fn readU16Be(pkt: []const u8, off: usize) u16 {
    return (@as(u16, pkt[off]) << 8) | pkt[off + 1];
}

pub fn extractDnsReplyIps(
    pkt: []const u8,
    out_v4: *[MAX_DNS_IPS]u32,
    n_v4: *usize,
    out_v6: *[MAX_DNS_IPS][16]u8,
    n_v6: *usize,
) !void {
    if (pkt.len < dns_packet.HEADER_LEN) return error.TruncatedPacket;
    const flags = readU16Be(pkt, 2);
    if ((flags & 0x8000) == 0) return error.NotDnsReply;
    const qdcount = readU16Be(pkt, 4);
    const ancount = readU16Be(pkt, 6);

    var off: usize = dns_packet.HEADER_LEN;
    var nb: [256]u8 = undefined;
    for (0..qdcount) |_| {
        const dn = try dns_packet.decodeName(pkt, off, &nb);
        if (dn.next_off + 4 > pkt.len) return error.TruncatedPacket;
        off = dn.next_off + 4;
    }
    for (0..ancount) |_| {
        const an = try dns_packet.decodeName(pkt, off, &nb);
        if (an.next_off + 10 > pkt.len) return error.TruncatedPacket;
        const rtype = readU16Be(pkt, an.next_off);
        const rclass = readU16Be(pkt, an.next_off + 2);
        const rlen: usize = readU16Be(pkt, an.next_off + 8);
        const rdata = an.next_off + 10;
        if (rdata + rlen > pkt.len) return error.TruncatedPacket;
        if (rclass == 1 and rtype == @backingInt(dns_packet.QType.a) and
            rlen == 4 and n_v4.* < MAX_DNS_IPS)
        {
            var ip_be: u32 = 0;
            @memcpy(std.mem.asBytes(&ip_be), pkt[rdata .. rdata + 4]);
            out_v4[n_v4.*] = ip_be;
            n_v4.* += 1;
        } else if (rclass == 1 and
            rtype == @backingInt(dns_packet.QType.aaaa) and
            rlen == 16 and n_v6.* < MAX_DNS_IPS)
        {
            @memcpy(&out_v6[n_v6.*], pkt[rdata .. rdata + 16]);
            n_v6.* += 1;
        }
        off = rdata + rlen;
    }
}

fn queryDnsTypeIps(
    host: []const u8,
    qtype: dns_packet.QType,
    upstream: dns_policy.UpstreamAddr,
    out_v4: *[MAX_DNS_IPS]u32,
    n_v4: *usize,
    out_v6: *[MAX_DNS_IPS][16]u8,
    n_v6: *usize,
) void {
    const pq = dns_packet.ParsedQuery{
        .id = 0x51e0,
        .flags = 0x0100,
        .qname = host,
        .qtype = @backingInt(qtype),
        .qclass = 1,
        .question_end = 0,
    };
    var rep_buf: [dns_packet.MAX_UDP_PACKET]u8 = undefined;
    const rep = dns_transport.forwardUdpQuery(pq, upstream, &rep_buf) orelse
        return;
    extractDnsReplyIps(rep, out_v4, n_v4, out_v6, n_v6) catch {};
}

fn pickResolvConfNameserver() ?dns_policy.UpstreamAddr {
    const raw = common.readBinaryFile(sysconfig.RESOLV_CONF_PATH, 4096) catch
        return null;
    defer common.unmapBinaryFile(raw);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = common.stripTomlComment(line_raw);
        if (!std.mem.startsWith(u8, line, "nameserver")) continue;
        const ip_s = common.trimWhitespace(line["nameserver".len..]);
        if (std.mem.indexOfScalar(u8, ip_s, ':') != null) continue;
        const ip_be = ssh.parseIpv4(ip_s) orelse continue;
        return .{ .ip_be = ip_be, .port = sysconfig.DEFAULT_DNS_PORT };
    }
    return null;
}

fn pinIpv4(verify_host: []const u8, ip_be: u32, is_lit: bool) PinnedHost {
    var out = PinnedHost{
        .is_ipv6 = false,
        .is_ip_literal = is_lit,
        .ipv4_be = ip_be,
    };
    var ip_tmp: [16]u8 = undefined;
    const ip_s = net_http.formatIpv4(ip_be, &ip_tmp);
    common.setFixedBuf(&out.ip_buf, &out.ip_len, ip_s);
    common.setFixedBuf(&out.verify_host_buf, &out.verify_host_len, verify_host);
    return out;
}

fn pinIpv6(
    verify_host: []const u8,
    ip6: *const [16]u8,
    is_lit: bool,
) PinnedHost {
    var out = PinnedHost{
        .is_ipv6 = true,
        .is_ip_literal = is_lit,
        .ipv6_bytes = ip6.*,
    };
    var ip_tmp: [64]u8 = undefined;
    const ip_s = formatIpv6Full(ip6, &ip_tmp);
    common.setFixedBuf(&out.ip_buf, &out.ip_len, ip_s);
    common.setFixedBuf(&out.verify_host_buf, &out.verify_host_len, verify_host);
    return out;
}

/// Validates a SIEM sink host against SSRF (stripping trailing `.`, rejecting
/// non-canonical IPv4, resolving `/etc/hosts` and DNS A/AAAA, and checking all
/// returned IPs) and returns a pinned IP target for outbound connections.
pub fn resolveAndValidateSinkHostWith(
    host: []const u8,
    allow_insecure: bool,
    hosts_path: []const u8,
    upstream_override: ?dns_policy.UpstreamAddr,
) !PinnedHost {
    if (host.len == 0 or host.len > 253 or net_http.hasControlOrCrlf(host)) {
        return error.InvalidSinkUrl;
    }
    if (host[0] == '[' or std.mem.indexOfScalar(u8, host, ':') != null) {
        const bare: []const u8 = if (host[0] == '[') blk: {
            if (host.len < 3 or host[host.len - 1] != ']') {
                return error.InvalidSinkUrl;
            }
            break :blk host[1 .. host.len - 1];
        } else host;
        const ip6 = models_validate.parseIpv6Bytes(bare) orelse
            return error.SinkSsrfBlocked;
        if (isBlockedSinkIpv6(&ip6, allow_insecure)) {
            return error.SinkSsrfBlocked;
        }
        return pinIpv6(bare, &ip6, true);
    }

    const norm = if (host[host.len - 1] == '.')
        host[0 .. host.len - 1]
    else
        host;
    if (norm.len == 0 or norm[0] == '-' or norm[0] == '.' or
        norm[norm.len - 1] == '.')
    {
        return error.InvalidSinkUrl;
    }
    if (std.ascii.eqlIgnoreCase(norm, "localhost")) {
        if (!allow_insecure) return error.SinkSsrfBlocked;
        return pinIpv4(norm, @bitCast([4]u8{ 127, 0, 0, 1 }), false);
    }
    if (isNonCanonicalIpv4(norm)) return error.SinkSsrfBlocked;
    if (ssh.parseIpv4(norm)) |ip_be| {
        if (isBlockedIpv4Target(ip_be, allow_insecure)) {
            return error.SinkSsrfBlocked;
        }
        return pinIpv4(norm, ip_be, true);
    }

    var v4s: [MAX_DNS_IPS]u32 = undefined;
    var n_v4: usize = 0;
    var v6s: [MAX_DNS_IPS][16]u8 = undefined;
    var n_v6: usize = 0;

    if (common.readBinaryFile(hosts_path, 65536)) |hosts_raw| {
        defer common.unmapBinaryFile(hosts_raw);
        parseHostsEntries(hosts_raw, norm, &v4s, &n_v4, &v6s, &n_v6);
    } else |_| {}

    if (n_v4 == 0 and n_v6 == 0) {
        const up = upstream_override orelse pickResolvConfNameserver() orelse
            return error.SinkHostUnresolved;
        queryDnsTypeIps(norm, .a, up, &v4s, &n_v4, &v6s, &n_v6);
        queryDnsTypeIps(norm, .aaaa, up, &v4s, &n_v4, &v6s, &n_v6);
    }
    if (n_v4 == 0 and n_v6 == 0) return error.SinkHostUnresolved;

    for (v4s[0..n_v4]) |ip_be| {
        if (isBlockedIpv4Target(ip_be, allow_insecure)) {
            return error.SinkSsrfBlocked;
        }
    }
    for (v6s[0..n_v6]) |*ip6| {
        if (isBlockedSinkIpv6(ip6, allow_insecure)) {
            return error.SinkSsrfBlocked;
        }
    }
    if (n_v4 > 0) return pinIpv4(norm, v4s[0], false);
    return pinIpv6(norm, &v6s[0], false);
}

pub fn resolveAndValidateSinkHost(
    host: []const u8,
    allow_insecure: bool,
) !PinnedHost {
    return resolveAndValidateSinkHostWith(
        host,
        allow_insecure,
        sysconfig.ETC_HOSTS_PATH,
        null,
    );
}

test "tripwire/siem/ssrf: trailing dot, obscure IPv4, hosts & DNS A/AAAA" {
    _ = addr;
    std.testing.refAllDecls(@This());
    const t = std.testing;

    // GAP-084: trailing dot on localhost and non-canonical IPv4 blocked.
    const bad_hosts = [_][]const u8{
        "localhost.",       "LOCALHOST.", "2130706433", "0x7f000001",
        "0177.0.0.1",       "127.1",      "127.0.1",    "0x7f.0.0.1",
        "169.254.169.254.",
    };
    const res_fn = resolveAndValidateSinkHostWith;
    for (bad_hosts) |bad| {
        try t.expectError(
            error.SinkSsrfBlocked,
            res_fn(bad, false, "/x", null),
        );
    }
    const ok_lo = try res_fn("localhost.", true, "/x", null);
    try t.expectEqualStrings("127.0.0.1", ok_lo.ipStr());
    try t.expectEqualStrings("localhost", ok_lo.verifyHost());

    // /etc/hosts with one public IP + one IMDS IP MUST fail closed.
    const hp = "/tmp/dsx-siem-ssrf-hosts.txt";
    _ = linux.unlink(hp);
    defer _ = linux.unlink(hp);
    try common.writePrivateFile(
        hp,
        "198.51.100.20 mixed.siem.test\n169.254.169.254 mixed.siem.test\n" ++
            "198.51.100.30 good.siem.test\n",
    );
    try t.expectError(
        error.SinkSsrfBlocked,
        resolveAndValidateSinkHostWith("mixed.siem.test.", false, hp, null),
    );
    const ok_h = try resolveAndValidateSinkHostWith(
        "good.siem.test.",
        false,
        hp,
        null,
    );
    try t.expectEqualStrings("198.51.100.30", ok_h.ipStr());
    try t.expectEqualStrings("good.siem.test", ok_h.verifyHost());

    // Mock local UDP DNS responder: verify A/AAAA resolution & SSRF rejection.
    const lo_be: u32 = @bitCast([4]u8{ 127, 0, 0, 1 });
    const ufd = try dns_transport.bindUdpOnAddr(0, lo_be, null);
    defer _ = linux.close(ufd);
    var sa: linux.sockaddr.in = undefined;
    var slen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    try t.expectEqual(
        @as(isize, 0),
        @as(isize, @bitCast(linux.getsockname(ufd, @ptrCast(&sa), &slen))),
    );
    const up = dns_policy.UpstreamAddr{
        .ip_be = lo_be,
        .port = std.mem.bigToNative(u16, sa.port),
    };

    const thr = try std.Thread.spawn(.{}, struct {
        fn serve(fd: i32) void {
            for (0..4) |_| {
                var pfd = [1]linux.pollfd{.{
                    .fd = fd,
                    .events = linux.POLL.IN,
                    .revents = 0,
                }};
                const pr: isize = @bitCast(linux.poll(&pfd, 1, 2000));
                if (pr <= 0) return;
                var qbuf: [512]u8 = undefined;
                var psa: linux.sockaddr.in = undefined;
                var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
                const rn: isize = @bitCast(linux.recvfrom(
                    fd,
                    &qbuf,
                    qbuf.len,
                    0,
                    @ptrCast(&psa),
                    &plen,
                ));
                if (rn <= 0) continue;
                const q = qbuf[0..@intCast(rn)];
                var nbuf: [256]u8 = undefined;
                const pq = dns_packet.parseQuery(q, &nbuf) catch continue;
                var rbuf: [512]u8 = undefined;
                const rep = if (pq.qtype == 1) blk: {
                    const ip: u32 = if (std.mem.eql(u8, pq.qname, "evil.test"))
                        @bitCast([4]u8{ 169, 254, 169, 254 })
                    else
                        @bitCast([4]u8{ 198, 51, 100, 77 });
                    break :blk dns_packet.buildAReply(q, pq, ip, 60, &rbuf);
                } else dns_packet.buildStatusReply(q, pq, .noerror, &rbuf);
                const w = rep catch continue;
                _ = linux.sendto(fd, w.ptr, w.len, 0, @ptrCast(&psa), plen);
            }
        }
    }.serve, .{ufd});

    const r1 = res_fn("evil.test", false, "/x", up);
    try t.expectError(error.SinkSsrfBlocked, r1);
    const pin = try res_fn("ok.test.", false, "/x", up);
    thr.join();
    try t.expectEqualStrings("198.51.100.77", pin.ipStr());
    try t.expectEqualStrings("ok.test", pin.verifyHost());
    try t.expect(!pin.is_ip_literal);
}
