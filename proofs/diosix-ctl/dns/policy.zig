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

pub export fn proof_select_child_rule_fail_closed() void {
    const cid = ziguard.any(usize);
    const state_pick = ziguard.anyRange(u8, 0, 2);
    const read_state: policy.RuleReadState = switch (state_pick) {
        0 => .ok,
        1 => .not_found,
        else => .io_error,
    };
    const exact_pick = ziguard.anyRange(u8, 0, 3);
    const exact: ?[]const u8 = switch (exact_pick) {
        0 => null,
        1 => "a.b",
        2 => "none",
        else => "12345",
    };
    const wild_pick = ziguard.anyRange(u8, 0, 3);
    const wild: ?[]const u8 = switch (wild_pick) {
        0 => null,
        1 => "c.d",
        2 => "*",
        else => "67890",
    };
    const def_pick = ziguard.anyRange(u8, 0, 2);
    const def: []const u8 = switch (def_pick) {
        0 => "",
        1 => "e.f",
        else => "abcde",
    };
    const max_len: usize = 4;

    const sel = policy.selectChildRule(
        cid,
        read_state,
        exact,
        wild,
        def,
        max_len,
    );
    const is_none = sel.len == 4 and sel[0] == 'n' and sel[1] == 'o' and
        sel[2] == 'n' and sel[3] == 'e';
    const is_wild = sel.len == 1 and sel[0] == '*';

    if (read_state == .io_error) {
        ziguard.assert(
            is_none,
            "INV-DNS-003: policy read error always fails closed to none",
        );
    } else if (read_state == .ok and exact != null) {
        const e = exact.?;
        if (e.len > max_len) {
            ziguard.assert(
                is_none,
                "INV-DNS-003: oversized exact rule fails closed to none",
            );
        } else {
            ziguard.assert(
                sel.ptr == e.ptr and sel.len == e.len,
                "INV-DNS-003: valid exact CID rule beats wildcard and default",
            );
        }
    } else if (read_state == .ok and wild != null) {
        const w = wild.?;
        if (w.len > max_len) {
            ziguard.assert(
                is_none,
                "INV-DNS-003: oversized wildcard rule fails closed to none",
            );
        } else {
            ziguard.assert(
                sel.ptr == w.ptr and sel.len == w.len,
                "INV-DNS-003: valid wildcard rule beats default",
            );
        }
    } else if (def.len > 0) {
        if (def.len > max_len) {
            ziguard.assert(
                is_none,
                "INV-DNS-003: oversized default rule fails closed to none",
            );
        } else {
            ziguard.assert(
                sel.ptr == def.ptr and sel.len == def.len,
                "INV-DNS-003: default rule applies when no file rule matches",
            );
        }
    } else if (cid < ctl.common.CID_FIRST_CHILD) {
        ziguard.assert(
            is_wild,
            "INV-DNS-003: host/parent loopback falls back to wildcard",
        );
    } else {
        ziguard.assert(
            is_none,
            "INV-DNS-003: unknown child CID fails closed to none",
        );
    }

    ziguard.cover(read_state == .io_error);
    ziguard.cover(read_state == .ok and exact_pick == 1 and wild_pick == 1);
    ziguard.cover(read_state == .ok and exact_pick == 3);
    ziguard.cover(read_state == .ok and exact_pick == 0 and wild_pick == 1);
    ziguard.cover(read_state == .not_found and def_pick == 0 and
        cid >= ctl.common.CID_FIRST_CHILD);
    ziguard.cover(read_state == .not_found and def_pick == 0 and
        cid < ctl.common.CID_FIRST_CHILD);
}

pub export fn proof_evaluate_domain_rule_special_fail_closed() void {
    const cid = ziguard.any(usize);
    const allow_ext = ziguard.any(bool);
    const csv_pick = ziguard.anyRange(u8, 0, 2);

    const out = switch (csv_pick) {
        0 => policy.evaluateDomainRule(cid, "*", "a.b", allow_ext),
        1 => policy.evaluateDomainRule(cid, "none", "a.b", allow_ext),
        else => policy.evaluateDomainRule(cid, "NONE", "a.b", allow_ext),
    };
    if (out == .allowed) {
        ziguard.assert(
            allow_ext,
            "INV-DNS-003: external net disabled never allows DNS resolution",
        );
        ziguard.assert(
            csv_pick == 0,
            "INV-DNS-003: explicit none rule never allows DNS resolution",
        );
        ziguard.assert(
            cid < ctl.common.CID_FIRST_CHILD,
            "INV-DNS-003: wildcard rule never allows child VM resolution",
        );
    }

    ziguard.cover(out == .allowed and cid < ctl.common.CID_FIRST_CHILD);
    ziguard.cover(out == .denied_explicit and
        cid >= ctl.common.CID_FIRST_CHILD and csv_pick == 0);
    ziguard.cover(out == .denied_silent and !allow_ext);
    ziguard.cover(out == .denied_explicit and csv_pick == 2 and allow_ext);
}

pub export fn proof_evaluate_domain_rule_csv_allowlist() void {
    const cid = ziguard.any(usize);
    const allow_ext = ziguard.any(bool);
    const q_pick = ziguard.anyRange(u8, 0, 2);
    const qname: []const u8 = switch (q_pick) {
        0 => "a.b",
        1 => "x.a.b",
        else => "c.d",
    };

    const out = policy.evaluateDomainRule(cid, "a.b", qname, allow_ext);
    if (out == .allowed) {
        ziguard.assert(
            allow_ext,
            "INV-DNS-003: external net disabled never allows CSV domain",
        );
        ziguard.assert(
            q_pick == 0 or q_pick == 1,
            "INV-DNS-003: non-matching domain never allowed by CSV rule",
        );
    } else {
        ziguard.assert(
            !allow_ext or q_pick == 2,
            "INV-DNS-003: matching domain with external net is allowed",
        );
    }

    ziguard.cover(out == .allowed and q_pick == 0);
    ziguard.cover(out == .allowed and q_pick == 1);
    ziguard.cover(out == .denied_explicit and !allow_ext);
    ziguard.cover(out == .denied_explicit and q_pick == 2 and allow_ext);
}
