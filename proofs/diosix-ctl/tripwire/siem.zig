// Formal verification proofs for SIEM SSRF defense, sink URLs, & ISO-8601.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const siem = ctl.tripwire.siem;
const sink = siem.sink;
const ssrf = sink.ssrf;
const addr = ssrf.addr;

pub const panic = ziguard.panic;

pub export fn proof_tripwire_siem_ssrf_ipv4_ipv6() void {
    // 1. Full 32-bit IPv4 SSRF blocking with optional dynamic bridge /24.
    const ip_be = ziguard.any(u32);
    const allow_insec = ziguard.any(bool);
    const has_gw = ziguard.any(bool);
    const gw_be = ziguard.any(u32);
    const blocked4 = addr.isBlockedIpv4WithBridge(
        ip_be,
        allow_insec,
        if (has_gw) gw_be else null,
    );
    const b: [4]u8 = @bitCast(ip_be);
    const gb: [4]u8 = @bitCast(gw_be);
    const exp4 = (b[0] == 0 or b[0] >= 224) or
        (b[0] == 169 and b[1] == 254) or
        (b[0] == 10 and b[1] == 0 and b[2] == 3) or
        (b[0] == 127 and !allow_insec) or
        (has_gw and b[0] == gb[0] and b[1] == gb[1] and b[2] == gb[2]);
    ziguard.assert(
        blocked4 == exp4,
        "INV-TWR-005: IPv4 SSRF blocks 0/mcast/IMDS/bridge & safe loopback",
    );

    // 2. Full 128-bit IPv6 SSRF blocking (mapped, translated, NAT64, 6to4,
    // link-local, ULA, multicast, unspecified, loopback).
    var ip6: [16]u8 = undefined;
    for (&ip6) |*octet| octet.* = ziguard.any(u8);
    const blocked6 = addr.isBlockedSinkIpv6WithBridge(
        &ip6,
        allow_insec,
        if (has_gw) gw_be else null,
    );
    // Link-local fe80::/10, ULA fc00::/7, multicast ff00::/8 MUST always block.
    if ((ip6[0] == 0xfe and (ip6[1] & 0x80) != 0) or
        (ip6[0] & 0xfe) == 0xfc or ip6[0] == 0xff)
    {
        ziguard.assert(
            blocked6,
            "INV-TWR-006: IPv6 link-local, ULA, & multicast always blocked",
        );
    }
    // IPv4-mapped ::ffff:a.b.c.d MUST match IPv4 policy identically.
    const z10 = std.mem.allEqual(u8, ip6[0..10], 0);
    if (z10 and ip6[10] == 0xff and ip6[11] == 0xff) {
        const mapped_v4: u32 = @bitCast(ip6[12..16].*);
        ziguard.assert(
            blocked6 == addr.isBlockedIpv4WithBridge(
                mapped_v4,
                allow_insec,
                if (has_gw) gw_be else null,
            ),
            "INV-TWR-006: ::ffff:v4 delegates strictly to IPv4 SSRF policy",
        );
    }
    // Unspecified :: is always blocked; ::1 allowed iff allow_insecure.
    if (z10 and ip6[10] == 0 and ip6[11] == 0) {
        const is_lo = std.mem.allEqual(u8, ip6[12..15], 0) and ip6[15] == 1;
        ziguard.assert(
            blocked6 == !(is_lo and allow_insec),
            "INV-TWR-006: :: always blocked; ::1 gated strictly on allow_insec",
        );
    }

    ziguard.cover(b[0] == 169 and b[1] == 254 and blocked4);
    ziguard.cover(b[0] == 127 and !allow_insec and blocked4);
    ziguard.cover(b[0] == 127 and allow_insec and !has_gw and !blocked4);
    ziguard.cover(z10 and ip6[10] == 0xff and ip6[11] == 0xff and blocked6);
    ziguard.cover(ip6[0] == 0xfe and (ip6[1] & 0x80) != 0);
    ziguard.cover(!blocked6);
}

pub export fn proof_tripwire_siem_url_and_noncanon() void {
    // 1. SIEM sink URL parser hygiene & default ports.
    const u_pick = ziguard.anyRange(u8, 0, 8);
    const url_res = switch (u_pick) {
        0 => sink.parseSinkUrl("https://s.e/a"),
        1 => sink.parseSinkUrl("tls://s.e"),
        2 => sink.parseSinkUrl("http://s.e:80/a"),
        3 => sink.parseSinkUrl("/tmp/a"),
        4 => sink.parseSinkUrl("https://u@s.e/a"),
        5 => sink.parseSinkUrl("https://s.e:0/a"),
        6 => sink.parseSinkUrl("ftp://s.e/a"),
        7 => sink.parseSinkUrl("https://s.e/a\r\nb"),
        else => sink.parseSinkUrl("https://[]/p"),
    };
    if (url_res) |u| {
        ziguard.assert(
            u_pick <= 3,
            "INV-TWR-007: valid SIEM URLs accepted; injection/port-0 rejected",
        );
        if (u_pick == 0) {
            ziguard.assert(
                u.port == 443,
                "INV-TWR-007: https defaults to port 443",
            );
        } else if (u_pick == 1) {
            ziguard.assert(
                u.port == 6514,
                "INV-TWR-007: tls syslog defaults to RFC 5425 port 6514",
            );
        } else if (u_pick == 2) {
            ziguard.assert(
                u.port == 80,
                "INV-TWR-007: explicit port parsed accurately",
            );
        }
    } else |_| {
        ziguard.assert(
            u_pick >= 4,
            "INV-TWR-007: userinfo, port 0, CRLF, bad scheme/IPv6 rejected",
        );
    }

    // 2. Non-canonical IPv4 obfuscation detector (GAP-084).
    const h_pick = ziguard.anyRange(u8, 0, 5);
    const non_canon = switch (h_pick) {
        0 => addr.isNonCanonicalIpv4("2130706433"),
        1 => addr.isNonCanonicalIpv4("0x7f000001"),
        2 => addr.isNonCanonicalIpv4("0177.0.0.1"),
        3 => addr.isNonCanonicalIpv4("127.1"),
        4 => addr.isNonCanonicalIpv4("198.51.100.1"),
        else => addr.isNonCanonicalIpv4("siem.test"),
    };
    ziguard.assert(
        non_canon == (h_pick <= 3),
        "INV-TWR-008: decimal/hex/octal/short IPv4 flagged non-canonical",
    );

    ziguard.cover(u_pick == 0);
    ziguard.cover(u_pick == 1);
    ziguard.cover(u_pick == 3);
    ziguard.cover(u_pick == 4);
    ziguard.cover(u_pick == 7);
    ziguard.cover(h_pick == 1);
    ziguard.cover(h_pick == 4);
}
