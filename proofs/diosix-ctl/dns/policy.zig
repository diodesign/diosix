// Formal verification proofs for DNS upstream anti-loop and domain policy.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const policy = ctl.dns.policy;

pub const panic = ziguard.panic;

pub export fn proof_is_safe_upstream_ip() void {
    const ip_be = ziguard.any(u32);
    const bind_ip_be = ziguard.any(u32);
    const self_br_ip = ziguard.any(?u32);
    const self_eth_ip = ziguard.any(?u32);
    const bind_port = ziguard.any(u16);
    const up_port = ziguard.any(u16);
    const allow_lo = ziguard.any(bool);

    const safe = policy.isSafeUpstreamIp(
        ip_be,
        bind_ip_be,
        self_br_ip,
        self_eth_ip,
        bind_port,
        up_port,
        allow_lo,
    );
    const oct: [4]u8 = @bitCast(ip_be);

    if (safe) {
        ziguard.assert(ip_be != 0, "INV-DNS-001: rejects 0.0.0.0");
        ziguard.assert(
            oct[0] < 224,
            "INV-DNS-001: rejects multicast and reserved >= 224.0.0.0",
        );
        ziguard.assert(
            !(oct[0] == 169 and oct[1] == 254),
            "INV-DNS-001: rejects link-local and IMDS 169.254.0.0/16",
        );
        if (oct[0] == 127) {
            ziguard.assert(
                allow_lo and up_port != bind_port,
                "INV-DNS-001: rejects disallowed or same-port loopback",
            );
        }
        if (up_port == bind_port) {
            if (bind_ip_be != 0) {
                ziguard.assert(
                    ip_be != bind_ip_be,
                    "INV-DNS-001: rejects self-bind loop on same port",
                );
            }
            if (self_br_ip) |br| {
                ziguard.assert(
                    ip_be != br,
                    "INV-DNS-001: rejects self-bridge loop on same port",
                );
            }
            if (self_eth_ip) |eth| {
                ziguard.assert(
                    ip_be != eth,
                    "INV-DNS-001: rejects self-eth loop on same port",
                );
            }
        }
    }

    ziguard.cover(safe and oct[0] != 127);
    ziguard.cover(safe and oct[0] == 127);
    ziguard.cover(!safe and oct[0] == 169 and oct[1] == 254);
    ziguard.cover(!safe and oct[0] == 127);
    ziguard.cover(!safe and up_port == bind_port and ip_be == bind_ip_be and
        bind_ip_be != 0);
}

pub export fn proof_domain_wildcard_and_empty_fail_closed() void {
    var qbuf: [4]u8 = undefined;
    const qname = ziguard.anySlice(&qbuf);
    const kind = ziguard.anyRange(u8, 0, 3);
    const rule: []const u8 = switch (kind) {
        0 => "*",
        1 => " * ",
        2 => "",
        else => "...",
    };

    const matched = policy.domainMatchesRule(qname, rule);
    ziguard.assert(
        !matched,
        "INV-DNS-002: DSX-042 wildcard and empty rules fail closed",
    );

    ziguard.cover(kind == 0 and qname.len > 0);
    ziguard.cover(kind == 1 and qname.len > 0);
    ziguard.cover(kind == 2);
    ziguard.cover(kind == 3);
}

pub export fn proof_domain_label_boundary() void {
    // Prefix + "a.b" proves label boundaries without suffix spoofing.
    const prefix_ch = ziguard.any(u8);
    const use_wild = ziguard.any(bool);
    const rule: []const u8 = if (use_wild) "*.a.b" else "a.b";
    const qname = [_]u8{ 'x', prefix_ch, 'a', '.', 'b' };

    const matched = policy.domainMatchesRule(&qname, rule);
    ziguard.assert(
        matched == (prefix_ch == '.'),
        "INV-DNS-002: subdomain match requires strict label dot boundary",
    );

    ziguard.cover(matched and !use_wild);
    ziguard.cover(matched and use_wild);
    ziguard.cover(!matched and prefix_ch == '-');
    ziguard.cover(!matched and prefix_ch == 'a');
}

pub export fn proof_domain_symbolic_pair() void {
    var qbuf: [4]u8 = undefined;
    var rbuf: [3]u8 = undefined;
    const qname = ziguard.anySlice(&qbuf);
    const rule = ziguard.anySlice(&rbuf);

    const matched = policy.domainMatchesRule(qname, rule);
    if (matched) {
        ziguard.assert(
            qname.len > 0 and rule.len > 0,
            "INV-DNS-002: empty qname or rule never matches",
        );
        ziguard.assert(
            !std.mem.eql(u8, rule, "*"),
            "INV-DNS-002: bare wildcard rule never matches",
        );
    }

    ziguard.cover(matched);
    ziguard.cover(!matched and std.mem.eql(u8, rule, "*"));
    ziguard.cover(!matched and qname.len == 0);
}
