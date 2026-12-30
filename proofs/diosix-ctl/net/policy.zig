// Formal verification proofs for network policy ceilings, UID roles, & HTTP.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const net = ctl.net;
const policy = net.policy;
const http = net.http;
const unix = http.peer.unix;

pub const panic = ziguard.panic;

fn modeRank(m: policy.NetMode) u8 {
    return switch (m) {
        .none => 0,
        .local => 1,
        .wan => 2,
        .router => 2,
    };
}

pub export fn proof_net_policy_ceiling_and_modes() void {
    const p_pick = ziguard.anyRange(u8, 0, 3);
    const c_pick = ziguard.anyRange(u8, 0, 3);
    const p_mode: policy.NetMode = switch (p_pick) {
        0 => .none,
        1 => .local,
        2 => .wan,
        else => .router,
    };
    const c_mode: policy.NetMode = switch (c_pick) {
        0 => .none,
        1 => .local,
        2 => .wan,
        else => .router,
    };

    const allowed = policy.isModeWithinSelfCeiling(p_mode, c_mode);
    ziguard.assert(
        allowed == (modeRank(c_mode) <= modeRank(p_mode)),
        "INV-NET-001: isModeWithinSelfCeiling enforces strict monotonic rank",
    );

    const a_pick = ziguard.anyRange(u8, 0, 5);
    const parsed_a = switch (a_pick) {
        0 => policy.parseNetMode("isolated"),
        1 => policy.parseNetMode("airgap"),
        2 => policy.parseNetMode("local"),
        3 => policy.parseNetMode("wan"),
        4 => policy.parseNetMode("router"),
        else => policy.parseNetMode("bogus"),
    };
    switch (a_pick) {
        0, 1 => ziguard.assert(
            parsed_a != null and parsed_a.? == .none,
            "INV-NET-001: isolated/airgap aliases map to NetMode.none",
        ),
        2 => ziguard.assert(
            parsed_a != null and parsed_a.? == .local,
            "INV-NET-001: local parses to NetMode.local",
        ),
        3 => ziguard.assert(
            parsed_a != null and parsed_a.? == .wan,
            "INV-NET-001: wan parses to NetMode.wan",
        ),
        4 => ziguard.assert(
            parsed_a != null and parsed_a.? == .router,
            "INV-NET-001: router parses to NetMode.router",
        ),
        else => ziguard.assert(
            parsed_a == null,
            "INV-NET-001: unrecognized network mode fails closed to null",
        ),
    }

    const uid = ziguard.any(u32);
    const role = unix.classifyLocalUid(uid);
    if (uid == 0) {
        ziguard.assert(
            role == .root_parent,
            "INV-NET-001: UID 0 maps exclusively to root_parent",
        );
    } else if (uid == unix.AGENT_UID) {
        ziguard.assert(
            role == .local_agent,
            "INV-NET-001: AGENT_UID maps exclusively to local_agent",
        );
    } else {
        ziguard.assert(
            role == .denied,
            "INV-NET-001: every other UID fails closed to denied",
        );
    }

    ziguard.cover(p_mode == .none and c_mode == .wan);
    ziguard.cover(p_mode == .local and c_mode == .local);
    ziguard.cover(uid == 0 and a_pick == 0);
    ziguard.cover(uid == unix.AGENT_UID and a_pick == 4);
    ziguard.cover(uid == 65534 and a_pick == 5);
}

pub export fn proof_net_http_tokens() void {
    var mbuf: [3]u8 = undefined;
    const m_s = ziguard.anySlice(&mbuf);
    const m_ok = http.isValidHttpMethod(m_s);
    var bad_m = false;
    for (m_s) |c| {
        if (!std.ascii.isUpper(c) and c != '-' and c != '_') bad_m = true;
    }
    ziguard.assert(
        m_ok == (m_s.len > 0 and !bad_m),
        "INV-NET-002: HTTP method accepts iff non-empty [A-Z_-]",
    );

    var cbuf: [3]u8 = undefined;
    const c_s = ziguard.anySlice(&cbuf);
    const has_ctl = http.hasControlOrCrlf(c_s);
    const has_ws = http.hasControlOrWhitespace(c_s);
    var any_ctl = false;
    var any_sp = false;
    for (c_s) |c| {
        if (c < 0x20 or c == 0x7f) any_ctl = true;
        if (c == 0x20) any_sp = true;
    }
    ziguard.assert(
        has_ctl == any_ctl and has_ws == (any_ctl or any_sp),
        "INV-NET-002: CRLF/control and whitespace detectors are exact",
    );

    ziguard.cover(m_ok and !has_ws);
    ziguard.cover(!m_ok and has_ctl);
    ziguard.cover(has_ws and !has_ctl);
    ziguard.cover(m_s.len == 0);
}

pub export fn proof_net_http_request_buf() void {
    const r_pick = ziguard.anyRange(u8, 0, 3);
    var ok_buf = "GET /a?k=1 HTTP/1.1\r\n\r\nhi".*;
    var v2_buf = "GET /a HTTP/2.0\r\n\r\n".*;
    var ctl_buf = "GET /\x01 HTTP/1.1\r\n\r\n".*;
    var tr_buf = "POST /a HTTP/1.1\r\n\r\na".*;
    const req_res = switch (r_pick) {
        0 => http.parseHttpRequestBuffer(&ok_buf, 19, 2),
        1 => http.parseHttpRequestBuffer(&v2_buf, 15, 0),
        2 => http.parseHttpRequestBuffer(&ctl_buf, 16, 0),
        else => http.parseHttpRequestBuffer(&tr_buf, 16, 2),
    };
    if (req_res) |req| {
        ziguard.assert(
            r_pick == 0 and
                std.mem.eql(u8, req.method, "GET") and
                std.mem.eql(u8, req.path, "/a") and
                std.mem.eql(u8, req.query, "k=1") and
                std.mem.eql(u8, req.body, "hi"),
            "INV-NET-002: valid HTTP/1.1 request splits method/path/query/body",
        );
    } else |err| {
        ziguard.assert(
            r_pick >= 1,
            "INV-NET-002: valid HTTP/1.1 request never fails parsing",
        );
        if (r_pick == 3) {
            ziguard.assert(
                err == error.TruncatedHttpBody,
                "INV-NET-002: short body fails TruncatedHttpBody",
            );
        } else {
            ziguard.assert(
                err == error.InvalidHttpRequest,
                "INV-NET-002: HTTP/2.0 and control-char target fail closed",
            );
        }
    }

    const s_pick = ziguard.anyRange(u8, 0, 3);
    const st_res = switch (s_pick) {
        0 => http.parseHttpStatusLine("HTTP/1.1 200 OK"),
        1 => http.parseHttpStatusLine("HTTP/1.0 599 X"),
        2 => http.parseHttpStatusLine("HTTP/1.1 099 X"),
        else => http.parseHttpStatusLine("HTTP/2.0 200 OK"),
    };
    if (st_res) |code| {
        ziguard.assert(
            (s_pick == 0 and code == 200) or (s_pick == 1 and code == 599),
            "INV-NET-002: valid HTTP/1.x status lines decode exact code",
        );
    } else |_| {
        ziguard.assert(
            s_pick >= 2,
            "INV-NET-002: out-of-range status and HTTP/2.0 fail closed",
        );
    }

    ziguard.cover(r_pick == 0 and s_pick == 0);
    ziguard.cover(r_pick == 1 and s_pick == 1);
    ziguard.cover(r_pick == 2 and s_pick == 2);
    ziguard.cover(r_pick == 3 and s_pick == 3);
}
