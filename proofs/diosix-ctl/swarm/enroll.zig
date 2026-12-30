// Formal verification proofs for swarm peer enrollment & failover allowlists.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const swarm = ctl.swarm;
const enroll = swarm.enroll;
const failover = swarm.failover;
const pack = failover.pack;
const anchor = failover.cmd.anchor;

pub const panic = ziguard.panic;

pub export fn proof_swarm_endpoint_and_ip_policy() void {
    const ip_be = ziguard.any(u32);
    const allowed = enroll.isAllowedPeerIp(ip_be);
    const h: u32 = std.mem.bigToNative(u32, ip_be);
    const a: u32 = (h >> 24) & 0xff;
    const b: u32 = (h >> 16) & 0xff;

    const blocked = (h == 0) or
        (a == 127) or
        (a >= 224) or
        (a == 10 and b == 255) or
        (a == 169 and b == 254);
    ziguard.assert(
        allowed == !blocked,
        "INV-SWM-005: peer IP policy blocks 0/loopback/mcast/bridge/IMDS",
    );

    // Canonical lowercase hex enforcement (DSX-012): uppercase & junk fail.
    var hex_buf: [4]u8 = undefined;
    var all_lower_hex = true;
    for (&hex_buf) |*c| {
        c.* = ziguard.any(u8);
        const is_lh = (c.* >= '0' and c.* <= '9') or
            (c.* >= 'a' and c.* <= 'f');
        if (!is_lh) all_lower_hex = false;
    }
    const len_pick = ziguard.anyRange(usize, 0, 4);
    const hex_ok = enroll.isValidHexOfLen(hex_buf[0..len_pick], 4);
    ziguard.assert(
        hex_ok == (len_pick == 4 and all_lower_hex),
        "INV-SWM-006: isValidHexOfLen enforces exact length & lowercase hex",
    );

    // Endpoint parser rejects port 0, multi-colon, and blocked peer IPs.
    const ep_pick = ziguard.anyRange(u8, 0, 6);
    const parsed = switch (ep_pick) {
        0 => enroll.parseEndpointIpv4Port("10.0.2.1:84"),
        1 => enroll.parseEndpointIpv4Port("127.0.0.1:8"),
        2 => enroll.parseEndpointIpv4Port("10.255.0.1:8"),
        3 => enroll.parseEndpointIpv4Port("169.254.1.1:8"),
        4 => enroll.parseEndpointIpv4Port("10.0.2.1:0"),
        5 => enroll.parseEndpointIpv4Port("10.0.2.1:8:1"),
        else => enroll.parseEndpointIpv4Port("0.0.0.0:8"),
    };
    if (ep_pick == 0) {
        ziguard.assert(
            parsed != null and parsed.?.port == 84 and
                enroll.isAllowedPeerIp(parsed.?.ip_be),
            "INV-SWM-005: valid LAN peer endpoint parses with allowed IP",
        );
    } else {
        ziguard.assert(
            parsed == null,
            "INV-SWM-005: blocked IP, port 0, or malformed endpoint rejected",
        );
    }

    ziguard.cover(allowed);
    ziguard.cover(a == 127);
    ziguard.cover(a == 10 and b == 255);
    ziguard.cover(a == 169 and b == 254);
    ziguard.cover(a >= 224);
    ziguard.cover(hex_ok);
    ziguard.cover(!hex_ok and len_pick == 4);
    ziguard.cover(ep_pick == 0);
    ziguard.cover(ep_pick != 0);
}

pub export fn proof_swarm_failover_allowlist_and_anchor() void {
    // 1. Canonical bundle subpath allowlist vs forbidden paths (concrete
    // literals per branch so CBMC avoids symbolic-pointer explosion).
    const sub_pick = ziguard.anyRange(u8, 0, 5);
    const sub_ok = switch (sub_pick) {
        0 => pack.isAllowedBundleSubPath("RULES.md"),
        1 => pack.isAllowedBundleSubPath("swarm.toml"),
        2 => pack.isAllowedBundleSubPath("charter.sig"),
        3 => pack.isAllowedBundleSubPath("../a"),
        4 => pack.isAllowedBundleSubPath("ROGUE.txt"),
        else => pack.isAllowedBundleSubPath("/etc/passwd"),
    };
    ziguard.assert(
        sub_ok == (sub_pick <= 1),
        "INV-SWM-007: bundle subpath allows canonical files & blocks escape",
    );

    // 2. Replicated state allowlist & file mode enforcement.
    const p_pick = ziguard.anyRange(u8, 0, 3);
    const sp = switch (p_pick) {
        0 => pack.findAllowedSpec("keys/llm.secret"),
        1 => pack.findAllowedSpec("diosix.toml"),
        2 => pack.findAllowedSpec("keys/bogus.key"),
        else => pack.findAllowedSpec("../etc/shadow"),
    };
    if (p_pick == 0) {
        ziguard.assert(
            sp != null and sp.?.mode == 0o600,
            "INV-SWM-008: secret key files replicate strictly with mode 0600",
        );
    } else if (p_pick == 1) {
        ziguard.assert(
            sp != null and sp.?.mode == 0o644,
            "INV-SWM-008: config files replicate with mode 0644",
        );
    } else {
        ziguard.assert(
            sp == null,
            "INV-SWM-008: path traversal & unallowlisted files rejected",
        );
    }

    // 3. Trust anchor boundary & co-location checks (DSX-007) with symbolic
    // character right after directory prefix "/v/d".
    var a_buf = [6]u8{ '/', 'v', '/', 'd', ziguard.any(u8), 'x' };
    const a_len = ziguard.anyRange(usize, 4, 6);
    const under = anchor.isPathUnderDir(a_buf[0..a_len], "/v/d/");
    const exp_under = (a_len == 4) or (a_buf[4] == '/');
    ziguard.assert(
        under == exp_under,
        "INV-SWM-009: isPathUnderDir requires exact match or '/' separator",
    );
    const coloc = if (p_pick == 0)
        anchor.isCoLocatedPath("/a/b/c.pqc", "/a/b/r.pub")
    else
        anchor.isCoLocatedPath("/a/b/c.pqc", "/e/d/r.pub");
    ziguard.assert(
        coloc == (p_pick == 0),
        "INV-SWM-009: isCoLocatedPath flags same-dir bundle and root.pub",
    );

    ziguard.cover(sub_ok);
    ziguard.cover(!sub_ok);
    ziguard.cover(p_pick == 0);
    ziguard.cover(p_pick == 1);
    ziguard.cover(p_pick == 3);
    ziguard.cover(under and a_len == 6);
    ziguard.cover(!under and a_len == 6);
}
