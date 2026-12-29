// Bounded RFC 1035 DNS Wire Packet Parser, Validator & Builder.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const HEADER_LEN: usize = 12;
pub const MAX_NAME_LEN: usize = 253;
pub const MAX_LABEL_LEN: usize = 63;
pub const MAX_PTR_JUMPS: usize = 8;
pub const MAX_UDP_PACKET: usize = 4096;

pub const Rcode = enum(u4) {
    noerror = 0,
    formerr = 1,
    servfail = 2,
    nxdomain = 3,
    notimp = 4,
    refused = 5,
};

pub const QType = enum(u16) {
    a = 1,
    ns = 2,
    cname = 5,
    soa = 6,
    null_rr = 10,
    ptr = 12,
    mx = 15,
    txt = 16,
    aaaa = 28,
    srv = 33,
    any = 255,
};

pub const ParsedQuery = struct {
    id: u16,
    flags: u16,
    qname: []const u8,
    qtype: u16,
    qclass: u16,
    question_end: usize,
    has_edns: bool = false,
};

fn isValidLabelChar(ch: u8) bool {
    return std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_';
}

pub const DecodedName = struct {
    len: usize,
    next_off: usize,
};

pub const ReplySummary = struct {
    id: u16,
    rcode: u8,
    ancount: u16,
    has_a: bool,
    a_ipv4_be: u32,
};

pub fn rcodeName(code: u8) []const u8 {
    return switch (code) {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        else => "UNKNOWN",
    };
}

fn readU16Be(buf: []const u8, off: usize) u16 {
    return (@as(u16, buf[off]) << 8) | @as(u16, buf[off + 1]);
}

fn writeU16Be(buf: []u8, off: usize, v: u16) void {
    buf[off] = @truncate(v >> 8);
    buf[off + 1] = @truncate(v & 0xff);
}

fn writeU32Be(buf: []u8, off: usize, v: u32) void {
    buf[off] = @truncate(v >> 24);
    buf[off + 1] = @truncate((v >> 16) & 0xff);
    buf[off + 2] = @truncate((v >> 8) & 0xff);
    buf[off + 3] = @truncate(v & 0xff);
}

pub fn decodeName(
    pkt: []const u8,
    start_off: usize,
    name_buf: *[256]u8,
) !DecodedName {
    if (start_off >= pkt.len) return error.TruncatedPacket;
    var cur = start_off;
    var ptr_limit = pkt.len;
    var out_len: usize = 0;
    var jumps: usize = 0;
    var after_name: ?usize = null;

    while (true) {
        if (cur >= pkt.len) return error.TruncatedPacket;
        const b = pkt[cur];
        if (b == 0) {
            if (after_name == null) after_name = cur + 1;
            break;
        }
        if ((b & 0xc0) == 0xc0) {
            if (cur + 1 >= pkt.len) return error.TruncatedPacket;
            const ptr: usize = (@as(usize, b & 0x3f) << 8) |
                @as(usize, pkt[cur + 1]);
            // Enforce strictly decreasing jump targets (blocks loops & bombs).
            const bound: usize = @min(cur, ptr_limit);
            if (ptr >= bound or ptr < HEADER_LEN) return error.PointerLoop;
            if (jumps >= MAX_PTR_JUMPS) return error.TooManyPointers;
            if (after_name == null) after_name = cur + 2;
            ptr_limit = ptr;
            cur = ptr;
            jumps += 1;
            continue;
        }
        if ((b & 0xc0) != 0) return error.InvalidLabelTag;
        const llen: usize = b;
        if (llen > MAX_LABEL_LEN) return error.LabelTooLong;
        if (cur + 1 + llen >= pkt.len) return error.TruncatedPacket;

        if (out_len > 0) {
            if (out_len + 1 > MAX_NAME_LEN) return error.NameTooLong;
            name_buf[out_len] = '.';
            out_len += 1;
        }
        if (out_len + llen > MAX_NAME_LEN) return error.NameTooLong;
        for (pkt[cur + 1 .. cur + 1 + llen]) |ch| {
            if (!isValidLabelChar(ch)) return error.InvalidLabelChar;
            name_buf[out_len] = std.ascii.toLower(ch);
            out_len += 1;
        }
        cur += 1 + llen;
    }

    return .{
        .len = out_len,
        .next_off = after_name orelse cur,
    };
}

pub fn parseQuery(pkt: []const u8, name_buf: *[256]u8) !ParsedQuery {
    if (pkt.len < HEADER_LEN) return error.TruncatedPacket;
    const id = readU16Be(pkt, 0);
    const flags = readU16Be(pkt, 2);
    const qdcount = readU16Be(pkt, 4);
    const ancount = readU16Be(pkt, 6);
    const nscount = readU16Be(pkt, 8);
    const arcount = readU16Be(pkt, 10);
    if ((flags & 0xf80f) != 0 or qdcount != 1 or
        ancount != 0 or nscount != 0 or arcount > 1)
    {
        return error.NotDnsQuery;
    }

    const dn = try decodeName(pkt, HEADER_LEN, name_buf);
    if (dn.len == 0) return error.InvalidDomainName;
    if (dn.next_off + 4 > pkt.len) return error.TruncatedPacket;
    const qtype = readU16Be(pkt, dn.next_off);
    const qclass = readU16Be(pkt, dn.next_off + 2);
    if (qclass != 1) return error.UnsupportedQueryClass;
    const q_end = dn.next_off + 4;
    if (arcount == 0) {
        if (q_end != pkt.len) return error.TrailingData;
    } else {
        // Require a single empty root EDNS0 OPT record (RFC 6891).
        if (q_end + 11 != pkt.len) return error.InvalidEdnsOpt;
        if (pkt[q_end] != 0 or readU16Be(pkt, q_end + 1) != 41 or
            readU16Be(pkt, q_end + 9) != 0)
        {
            return error.InvalidEdnsOpt;
        }
    }
    return .{
        .id = id,
        .flags = flags,
        .qname = name_buf[0..dn.len],
        .qtype = qtype,
        .qclass = qclass,
        .question_end = q_end,
        .has_edns = (arcount == 1),
    };
}

pub fn buildFormErrReply(pkt: []const u8, out: []u8) ![]const u8 {
    if (out.len < HEADER_LEN) return error.BufferTooSmall;
    @memset(out[0..HEADER_LEN], 0);
    if (pkt.len >= 2) {
        out[0] = pkt[0];
        out[1] = pkt[1];
    }
    const rd: u16 = if (pkt.len >= 4) (readU16Be(pkt, 2) & 0x0100) else 0;
    const fl: u16 = 0x8000 | 0x0080 | rd |
        @as(u16, @backingInt(Rcode.formerr));
    writeU16Be(out, 2, fl);
    return out[0..HEADER_LEN];
}

pub fn buildStatusReply(
    query_pkt: []const u8,
    q: ParsedQuery,
    rcode: Rcode,
    out: []u8,
) ![]const u8 {
    if (q.question_end > out.len or q.question_end < HEADER_LEN) {
        return error.BufferTooSmall;
    }
    const q_len = q.question_end - HEADER_LEN;
    writeU16Be(out, 0, q.id);
    const rd: u16 = q.flags & 0x0100;
    const fl: u16 = 0x8000 | 0x0080 | rd | @as(u16, @backingInt(rcode));
    writeU16Be(out, 2, fl);
    writeU16Be(out, 4, 1);
    writeU16Be(out, 6, 0);
    writeU16Be(out, 8, 0);
    writeU16Be(out, 10, 0);
    @memcpy(
        out[HEADER_LEN .. HEADER_LEN + q_len],
        query_pkt[HEADER_LEN..q.question_end],
    );
    return out[0 .. HEADER_LEN + q_len];
}

pub fn buildAReply(
    query_pkt: []const u8,
    q: ParsedQuery,
    ipv4_be: u32,
    ttl: u32,
    out: []u8,
) ![]const u8 {
    const q_total = q.question_end;
    const total = q_total + 16;
    if (total > out.len or q_total < HEADER_LEN) return error.BufferTooSmall;
    _ = try buildStatusReply(query_pkt, q, .noerror, out);
    writeU16Be(out, 6, 1);
    writeU16Be(out, q_total, 0xc00c);
    writeU16Be(out, q_total + 2, @backingInt(QType.a));
    writeU16Be(out, q_total + 4, 1);
    writeU32Be(out, q_total + 6, ttl);
    writeU16Be(out, q_total + 10, 4);
    @memcpy(out[q_total + 12 .. q_total + 16], std.mem.asBytes(&ipv4_be));
    return out[0..total];
}

pub fn buildQueryPacket(
    id: u16,
    qname_raw: []const u8,
    qtype: u16,
    out: []u8,
) ![]const u8 {
    if (out.len < HEADER_LEN + 6) return error.BufferTooSmall;
    const trimmed = std.mem.trim(u8, qname_raw, ".");
    if (trimmed.len == 0 or trimmed.len > MAX_NAME_LEN) {
        return error.InvalidDomainName;
    }
    @memset(out[0..HEADER_LEN], 0);
    writeU16Be(out, 0, id);
    writeU16Be(out, 2, 0x0100);
    writeU16Be(out, 4, 1);

    var off: usize = HEADER_LEN;
    var it = std.mem.splitScalar(u8, trimmed, '.');
    while (it.next()) |lbl| {
        if (lbl.len == 0 or lbl.len > MAX_LABEL_LEN) {
            return error.InvalidDomainName;
        }
        if (off + 1 + lbl.len + 5 > out.len) return error.BufferTooSmall;
        out[off] = @truncate(lbl.len);
        off += 1;
        for (lbl) |c| {
            if (!isValidLabelChar(c)) return error.InvalidDomainName;
            out[off] = std.ascii.toLower(c);
            off += 1;
        }
    }
    out[off] = 0;
    off += 1;
    writeU16Be(out, off, qtype);
    writeU16Be(out, off + 2, 1);
    return out[0 .. off + 4];
}

pub fn parseReplySummary(pkt: []const u8) !ReplySummary {
    if (pkt.len < HEADER_LEN) return error.TruncatedPacket;
    const id = readU16Be(pkt, 0);
    const flags = readU16Be(pkt, 2);
    const qdcount = readU16Be(pkt, 4);
    const ancount = readU16Be(pkt, 6);
    if ((flags & 0x8000) == 0) return error.NotDnsReply;

    var off: usize = HEADER_LEN;
    var nb: [256]u8 = undefined;
    var qi: usize = 0;
    while (qi < qdcount) : (qi += 1) {
        const dn = try decodeName(pkt, off, &nb);
        if (dn.next_off + 4 > pkt.len) return error.TruncatedPacket;
        off = dn.next_off + 4;
    }

    var has_a = false;
    var a_ip: u32 = 0;
    var ai: usize = 0;
    while (ai < ancount) : (ai += 1) {
        const an = try decodeName(pkt, off, &nb);
        if (an.next_off + 10 > pkt.len) return error.TruncatedPacket;
        const rtype = readU16Be(pkt, an.next_off);
        const rclass = readU16Be(pkt, an.next_off + 2);
        const rlen: usize = readU16Be(pkt, an.next_off + 8);
        const rdata_off = an.next_off + 10;
        if (rdata_off + rlen > pkt.len) return error.TruncatedPacket;
        if (rclass == 1 and rtype == @backingInt(QType.a) and
            rlen == 4 and !has_a)
        {
            has_a = true;
            const host_ip = (@as(u32, pkt[rdata_off]) << 24) |
                (@as(u32, pkt[rdata_off + 1]) << 16) |
                (@as(u32, pkt[rdata_off + 2]) << 8) |
                @as(u32, pkt[rdata_off + 3]);
            a_ip = std.mem.nativeToBig(u32, host_ip);
        }
        off = rdata_off + rlen;
    }

    return .{
        .id = id,
        .rcode = @truncate(flags & 0x0f),
        .ancount = ancount,
        .has_a = has_a,
        .a_ipv4_be = a_ip,
    };
}

pub fn verifyUpstreamReplyMatchesQuery(
    reply: []const u8,
    expected_id: u16,
    pq: ParsedQuery,
) bool {
    if (reply.len < HEADER_LEN) return false;
    if (readU16Be(reply, 0) != expected_id) return false;
    if ((readU16Be(reply, 2) & 0x8000) == 0) return false;
    if (readU16Be(reply, 4) != 1) return false;
    var nb: [256]u8 = undefined;
    const dn = decodeName(reply, HEADER_LEN, &nb) catch return false;
    if (dn.next_off + 4 > reply.len) return false;
    if (!std.ascii.eqlIgnoreCase(nb[0..dn.len], pq.qname)) return false;
    if (readU16Be(reply, dn.next_off) != pq.qtype) return false;
    return readU16Be(reply, dn.next_off + 2) == pq.qclass;
}

pub fn truncateUdpReplyInPlace(pkt: []u8) usize {
    if (pkt.len < HEADER_LEN) return pkt.len;
    writeU16Be(pkt, 2, readU16Be(pkt, 2) | 0x0200);
    writeU16Be(pkt, 6, 0);
    writeU16Be(pkt, 8, 0);
    writeU16Be(pkt, 10, 0);
    var nb: [256]u8 = undefined;
    const max_len: usize = @min(@as(usize, 512), pkt.len);
    if (readU16Be(pkt, 4) >= 1) {
        if (decodeName(pkt, HEADER_LEN, &nb)) |dn| {
            if (dn.next_off + 4 <= max_len) {
                writeU16Be(pkt, 4, 1);
                return dn.next_off + 4;
            }
        } else |_| {}
    }
    writeU16Be(pkt, 4, 0);
    return HEADER_LEN;
}

test "dns/packet: round-trip build parse and reject pointer loops" {
    var qbuf: [512]u8 = undefined;
    const qpkt = try buildQueryPacket(
        0x1234,
        "DL-CDN.AlpineLinux.org",
        1,
        &qbuf,
    );
    var nbuf: [256]u8 = undefined;
    const pq = try parseQuery(qpkt, &nbuf);
    try std.testing.expectEqual(@as(u16, 0x1234), pq.id);
    try std.testing.expectEqualStrings("dl-cdn.alpinelinux.org", pq.qname);
    try std.testing.expectEqual(@as(u16, 1), pq.qtype);

    var rbuf: [512]u8 = undefined;
    const ip_be: u32 = @bitCast([4]u8{ 198, 51, 100, 42 });
    const resp = try buildAReply(qpkt, pq, ip_be, 60, &rbuf);
    const sum = try parseReplySummary(resp);
    try std.testing.expectEqual(@as(u16, 0x1234), sum.id);
    try std.testing.expectEqual(@as(u8, 0), sum.rcode);
    try std.testing.expect(sum.has_a);
    try std.testing.expectEqual(ip_be, sum.a_ipv4_be);

    const ref_resp = try buildStatusReply(qpkt, pq, .refused, &rbuf);
    const rsum = try parseReplySummary(ref_resp);
    try std.testing.expectEqual(@as(u8, 5), rsum.rcode);

    // Compression pointer loop / self-reference must be rejected cleanly.
    var bad_pkt = [_]u8{
        0xaa, 0xbb, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c, 0x00, 0x01,
        0x00, 0x01,
    };
    try std.testing.expectError(
        error.PointerLoop,
        parseQuery(&bad_pkt, &nbuf),
    );

    // Reject multi-question, OPCODE != 0, trailing bytes, and invalid OPT.
    var multi_q: [512]u8 = undefined;
    const mq_len = qpkt.len;
    @memcpy(multi_q[0..mq_len], qpkt);
    writeU16Be(&multi_q, 4, 2);
    try std.testing.expectError(
        error.NotDnsQuery,
        parseQuery(multi_q[0..mq_len], &nbuf),
    );
    var trail_q: [512]u8 = undefined;
    @memcpy(trail_q[0..mq_len], qpkt);
    trail_q[mq_len] = 'X';
    try std.testing.expectError(
        error.TrailingData,
        parseQuery(trail_q[0 .. mq_len + 1], &nbuf),
    );
    var edns_q: [512]u8 = undefined;
    @memcpy(edns_q[0..mq_len], qpkt);
    writeU16Be(&edns_q, 10, 1);
    @memset(edns_q[mq_len .. mq_len + 11], 0);
    writeU16Be(&edns_q, mq_len + 1, 41);
    writeU16Be(&edns_q, mq_len + 3, 1232);
    const pq_edns = try parseQuery(edns_q[0 .. mq_len + 11], &nbuf);
    try std.testing.expect(pq_edns.has_edns);

    try std.testing.expect(verifyUpstreamReplyMatchesQuery(resp, 0x1234, pq));
    try std.testing.expect(!verifyUpstreamReplyMatchesQuery(resp, 0x9999, pq));
    var big_rep: [600]u8 = @splat(0);
    @memcpy(big_rep[0..resp.len], resp);
    const trunc_len = truncateUdpReplyInPlace(&big_rep);
    try std.testing.expect(trunc_len <= 512);
    try std.testing.expect((readU16Be(&big_rep, 2) & 0x0200) != 0);
    std.testing.refAllDecls(@This());
}
