// Formal verification proofs for RFC 1035 DNS wire packet parser & validator.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const packet = ctl.dns.packet;

pub const panic = ziguard.panic;

pub export fn proof_decode_name_bounds_and_pointers() void {
    // 12-byte header + up to 6-byte symbolic name body: covers multi-label
    // names, valid backward pointers, pointer loops, bad tags, and truncation.
    var pkt: [packet.HEADER_LEN + 6]u8 = @splat(0);
    pkt[packet.HEADER_LEN..].* = ziguard.any([6]u8);
    const pkt_len = ziguard.anyRange(usize, 0, pkt.len);
    const start_off = ziguard.anyRange(usize, packet.HEADER_LEN, pkt.len);

    var name_buf: [256]u8 = undefined;
    const res = packet.decodeName(pkt[0..pkt_len], start_off, &name_buf);

    var ok = false;
    var err_loop = false;
    var err_tag = false;
    var err_trunc = false;
    if (res) |dn| {
        ok = true;
        ziguard.assert(
            dn.len <= packet.MAX_NAME_LEN,
            "INV-DNS-004: decoded QNAME length bounded by MAX_NAME_LEN",
        );
        ziguard.assert(
            dn.next_off <= pkt_len,
            "INV-DNS-004: decoded next_off stays within packet length",
        );
        for (name_buf[0..dn.len]) |ch| {
            const valid_ch = std.ascii.isLower(ch) or std.ascii.isDigit(ch) or
                ch == '-' or ch == '_' or ch == '.';
            ziguard.assert(
                valid_ch,
                "INV-DNS-004: decoded QNAME contains only safe lowercase chars",
            );
        }
    } else |err| {
        err_loop = err == error.PointerLoop;
        err_tag = err == error.InvalidLabelTag;
        err_trunc = err == error.TruncatedPacket;
    }

    ziguard.cover(ok and start_off == packet.HEADER_LEN);
    ziguard.cover(ok and start_off > packet.HEADER_LEN);
    ziguard.cover(err_loop);
    ziguard.cover(err_tag);
    ziguard.cover(err_trunc);
}

pub export fn proof_parse_query_strict_validation() void {
    // 12-byte symbolic header + 8-byte symbolic question section
    // (enough for `\x01a\x00` + qtype(2) + qclass(2) + 1 trailing byte).
    var pkt: [packet.HEADER_LEN + 8]u8 = undefined;
    pkt[0..packet.HEADER_LEN].* = ziguard.any([packet.HEADER_LEN]u8);
    pkt[packet.HEADER_LEN..].* = ziguard.any([8]u8);
    const pkt_len = ziguard.anyRange(usize, 0, pkt.len);

    var name_buf: [256]u8 = undefined;
    const res = packet.parseQuery(pkt[0..pkt_len], &name_buf);

    var ok = false;
    var err_not_q = false;
    var err_loop = false;
    var err_trail = false;
    if (res) |pq| {
        ok = true;
        ziguard.assert(
            pq.qname.len > 0 and pq.qname.len <= packet.MAX_NAME_LEN,
            "INV-DNS-004: parsed query has non-empty bounded QNAME",
        );
        ziguard.assert(
            pq.qclass == 1,
            "INV-DNS-004: parsed query enforces IN class (1)",
        );
        ziguard.assert(
            (pq.flags & 0xf80f) == 0,
            "INV-DNS-004: parsed query enforces QR=0, OPCODE=0, RCODE=0",
        );
        ziguard.assert(
            pq.question_end >= packet.HEADER_LEN and
                pq.question_end <= pkt_len,
            "INV-DNS-004: question_end lies within packet bounds",
        );
        if (!pq.has_edns) {
            ziguard.assert(
                pq.question_end == pkt_len,
                "INV-DNS-004: non-EDNS query rejects trailing bytes",
            );
        }
    } else |err| {
        err_not_q = err == error.NotDnsQuery;
        err_loop = err == error.PointerLoop;
        err_trail = err == error.TrailingData;
    }

    ziguard.cover(ok);
    ziguard.cover(err_not_q);
    ziguard.cover(err_loop);
    ziguard.cover(err_trail);
}

pub export fn proof_parse_reply_summary_bounds() void {
    // 12-byte header + 15-byte answer RR (root name + 10B RR hdr + 4B RDATA).
    var pkt: [packet.HEADER_LEN + 15]u8 = @splat(0);
    pkt[0..4].* = ziguard.any([4]u8);
    pkt[5] = 0;
    pkt[7] = ziguard.anyRange(u8, 0, 1);
    // Answer RR at offset 12: root name (0x00) + symbolic type/class/ttl/len.
    pkt[12] = 0;
    pkt[14] = ziguard.anyRange(u8, 0, 2);
    pkt[16] = ziguard.anyRange(u8, 0, 2);
    pkt[22] = ziguard.anyRange(u8, 0, 6);
    pkt[23..27].* = ziguard.any([4]u8);
    const pkt_len = ziguard.anyRange(usize, 0, pkt.len);

    const res = packet.parseReplySummary(pkt[0..pkt_len]);

    var ok_with_a = false;
    var ok_no_a = false;
    var err_not_rep = false;
    var err_trunc = false;
    if (res) |sum| {
        ziguard.assert(
            sum.rcode <= 15,
            "INV-DNS-004: reply summary rcode bounded to 4-bit field",
        );
        ziguard.assert(
            (pkt[2] & 0x80) != 0,
            "INV-DNS-004: accepted reply has QR response bit set",
        );
        if (sum.has_a) {
            ziguard.assert(
                sum.ancount >= 1,
                "INV-DNS-004: has_a requires at least one answer RR",
            );
            ok_with_a = true;
        } else {
            ok_no_a = true;
        }
    } else |err| {
        err_not_rep = err == error.NotDnsReply;
        err_trunc = err == error.TruncatedPacket;
    }

    ziguard.cover(ok_with_a);
    ziguard.cover(ok_no_a);
    ziguard.cover(err_not_rep);
    ziguard.cover(err_trunc);
}
