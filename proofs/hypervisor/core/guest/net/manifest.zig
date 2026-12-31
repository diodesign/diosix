// Formal verification proofs for manifest network policy parsers
// (`hypervisor/core/guest/net/policy.zig`, INV-NET-010).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const guest = hv.guest;
const policy = hv.guest_net_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

fn isWs(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\r';
}

fn trimWs(raw: []const u8) []const u8 {
    var s: usize = 0;
    while (s < raw.len and isWs(raw[s])) : (s += 1) {}
    var e: usize = raw.len;
    while (e > s and isWs(raw[e - 1])) : (e -= 1) {}
    return raw[s..e];
}

fn pickWsByte(sel: u8) u8 {
    return switch (sel) {
        0 => ' ',
        1 => '\t',
        else => '\r',
    };
}

fn copyLit(dst: []u8, comptime off: usize, comptime lit: []const u8) void {
    inline for (lit, 0..) |ch, i| {
        dst[off + i] = ch;
    }
}

fn writeOctet3(buf: *[18]u8, comptime off: usize) u16 {
    const d0: u16 = ziguard.anyRange(u8, 0, 9);
    const d1: u16 = ziguard.anyRange(u8, 0, 9);
    const d2: u16 = ziguard.anyRange(u8, 0, 9);
    buf[off] = @intCast('0' + d0);
    buf[off + 1] = @intCast('0' + d1);
    buf[off + 2] = @intCast('0' + d2);
    return d0 * 100 + d1 * 10 + d2;
}

pub export fn proof_net_manifest_ipv4_parser() void {
    const case = ziguard.anyRange(u8, 0, 2);
    if (case == 0) {
        // Constant-offset 3-digit octets covering 0..999 on ALL 4 octets,
        // optional leading/trailing whitespace, and structural fault modes.
        var buf: [18]u8 = @splat(0);
        buf[0] = pickWsByte(ziguard.anyRange(u8, 0, 2));
        const o0 = writeOctet3(&buf, 1);
        buf[4] = '.';
        const o1 = writeOctet3(&buf, 5);
        buf[8] = '.';
        const o2 = writeOctet3(&buf, 9);
        buf[12] = '.';
        const o3 = writeOctet3(&buf, 13);

        const start: usize = if (ziguard.any(bool)) 0 else 1;
        const fault = ziguard.anyRange(u8, 0, 4);
        var end: usize = 16;
        if (fault == 0) {
            if (ziguard.any(bool)) {
                buf[16] = pickWsByte(ziguard.anyRange(u8, 0, 2));
                end = 17;
            }
        } else if (fault == 1) {
            end = 12;
        } else if (fault == 2) {
            buf[16] = '.';
            buf[17] = '0' + ziguard.anyRange(u8, 0, 9);
            end = 18;
        } else if (fault == 3) {
            const bad_oct = ziguard.anyRange(u8, 0, 3);
            const bad_c = ziguard.any(u8);
            const ok_ch = (bad_c >= '0' and bad_c <= '9') or
                bad_c == '.' or isWs(bad_c);
            const ch: u8 = if (ok_ch) 'x' else bad_c;
            switch (bad_oct) {
                0 => buf[2] = ch,
                1 => buf[6] = ch,
                2 => buf[10] = ch,
                else => buf[14] = ch,
            }
        } else {
            const gc = ziguard.any(u8);
            buf[16] = if (isWs(gc) or (gc >= '0' and gc <= '9')) '!' else gc;
            end = 17;
        }

        const ip_res = policy.parseIpv4Be(buf[start..end]);
        const in_range = o0 <= 255 and o1 <= 255 and o2 <= 255 and o3 <= 255;
        if (fault == 0 and in_range) {
            const exp: u32 = (@as(u32, o0) << 24) |
                (@as(u32, o1) << 16) |
                (@as(u32, o2) << 8) |
                @as(u32, o3);
            ziguard.assert(
                ip_res != null and ip_res.? == exp,
                "INV-NET-010: valid 4-octet IPv4 decodes exact big-endian u32",
            );
        } else {
            ziguard.assert(
                ip_res == null,
                "INV-NET-010: overflow (>255) or malformed IPv4 returns null",
            );
        }
        ziguard.cover(fault == 0 and in_range);
        ziguard.cover(fault == 0 and o0 > 255);
        ziguard.cover(fault == 0 and o3 > 255);
        ziguard.cover(fault == 1);
        ziguard.cover(fault == 2);
        ziguard.cover(fault == 3);
        ziguard.cover(fault == 4);
    } else if (case == 1) {
        // 1-digit & 2-digit octets plus overlong 4-digit octet rejection.
        if (ziguard.any(bool)) {
            const a: u8 = ziguard.anyRange(u8, 0, 9);
            const b0: u8 = ziguard.anyRange(u8, 0, 9);
            const b1: u8 = ziguard.anyRange(u8, 0, 9);
            const c: u8 = ziguard.anyRange(u8, 0, 9);
            const d0: u8 = ziguard.anyRange(u8, 0, 9);
            const d1: u8 = ziguard.anyRange(u8, 0, 9);
            const s = [9]u8{
                '0' + a,  '.',
                '0' + b0, '0' + b1,
                '.',      '0' + c,
                '.',      '0' + d0,
                '0' + d1,
            };
            const bv: u32 = @as(u32, b0) * 10 + b1;
            const dv: u32 = @as(u32, d0) * 10 + d1;
            const exp: u32 = (@as(u32, a) << 24) | (bv << 16) |
                (@as(u32, c) << 8) | dv;
            ziguard.assert(
                policy.parseIpv4Be(&s) == @as(?u32, exp),
                "INV-NET-010: 1- and 2-digit octets decode exact big-endian",
            );
        } else {
            const s = [10]u8{
                '0' + ziguard.anyRange(u8, 0, 9),
                '0' + ziguard.anyRange(u8, 0, 9),
                '0' + ziguard.anyRange(u8, 0, 9),
                '0' + ziguard.anyRange(u8, 0, 9),
                '.',
                '0',
                '.',
                '0',
                '.',
                '1',
            };
            ziguard.assert(
                policy.parseIpv4Be(&s) == null,
                "INV-NET-010: 4-digit octet fails closed even with zeros",
            );
        }
    } else {
        // Completely unconstrained arbitrary symbolic slice safety & soundness.
        var raw: [9]u8 = undefined;
        const s = ziguard.anySlice(&raw);
        const ip_res = policy.parseIpv4Be(s);
        if (ip_res != null) {
            var dots: usize = 0;
            for (trimWs(s)) |c| {
                if (c == '.') dots += 1;
                ziguard.assert(
                    c == '.' or (c >= '0' and c <= '9'),
                    "INV-NET-010: accepted IPv4 contains only digits and dots",
                );
            }
            ziguard.assert(
                dots == 3,
                "INV-NET-010: accepted IPv4 has exactly 3 dot separators",
            );
        }
        ziguard.cover(ip_res != null);
        ziguard.cover(ip_res == null);
    }
}

pub export fn proof_net_manifest_ports_parser() void {
    // 1. Symbolic 5-digit decimal port (0..99999) covering u16 overflow
    //    (65536..99999) and zero-port exclusion (deleting `acc > 65535`
    //    produces a CBMC counterexample).
    if (ziguard.any(bool)) {
        var parsed_ports: [1]u16 = @splat(0);
        var buf: [5]u8 = @splat(0);
        var val: u32 = 0;
        inline for (0..5) |i| {
            const dig: u32 = ziguard.anyRange(u8, 0, 9);
            buf[i] = @intCast('0' + dig);
            val = (val << 3) + (val << 1) + dig;
        }
        const p_cnt = policy.parseGwPorts(&buf, &parsed_ports);
        if (val == 0 or val > 65535) {
            ziguard.assert(
                p_cnt == 0,
                "INV-NET-010: parseGwPorts rejects port 0 and > 65535 overflow",
            );
        } else {
            ziguard.assert(
                p_cnt == 1 and parsed_ports[0] == @as(u16, @intCast(val)),
                "INV-NET-010: parseGwPorts decodes exact u16 port in 1..65535",
            );
        }
        ziguard.cover(val == 0);
        ziguard.cover(val > 65535);
        ziguard.cover(val >= 1 and val <= 65535);
    } else {
        // 2. Small capacity `out: [2]u16` with 3 symbolic ports ("d0,d1,d2"):
        //    reaches > out.len capacity truncation so deleting `count < len`
        //    triggers an immediate OOB CBMC counterexample.
        var parsed_ports: [2]u16 = @splat(0);
        const d0 = ziguard.anyRange(u8, 0, 9);
        const d1 = ziguard.anyRange(u8, 0, 9);
        const d2 = ziguard.anyRange(u8, 0, 9);
        const buf = [5]u8{ '0' + d0, ',', '0' + d1, ',', '0' + d2 };
        var exp_ports: [2]u16 = @splat(0);
        var exp_cnt: usize = 0;
        var total_nz: usize = 0;
        const ds = [3]u16{ d0, d1, d2 };
        inline for (ds) |p| {
            if (p != 0) {
                total_nz += 1;
                if (exp_cnt < parsed_ports.len) {
                    exp_ports[exp_cnt] = p;
                    exp_cnt += 1;
                }
            }
        }
        const p_cnt = policy.parseGwPorts(&buf, &parsed_ports);
        ziguard.assert(
            p_cnt == exp_cnt and p_cnt <= parsed_ports.len,
            "INV-NET-010: parseGwPorts truncates cleanly at out.len capacity",
        );
        inline for (0..2) |i| {
            if (i < p_cnt) {
                ziguard.assert(
                    parsed_ports[i] == exp_ports[i] and parsed_ports[i] != 0,
                    "INV-NET-010: parseGwPorts preserves non-zero port order",
                );
            }
        }
        ziguard.cover(total_nz > parsed_ports.len);
        ziguard.cover(total_nz == 0);
        ziguard.cover(total_nz == 1);
    }
}

pub export fn proof_net_manifest_ports_arbitrary() void {
    // Completely unconstrained symbolic slice safety & non-zero invariant.
    var parsed_ports: [2]u16 = @splat(0);
    var port_str: [4]u8 = undefined;
    const p_cnt = policy.parseGwPorts(
        ziguard.anySlice(&port_str),
        &parsed_ports,
    );
    ziguard.assert(
        p_cnt <= parsed_ports.len,
        "INV-NET-010: parseGwPorts output count never exceeds capacity",
    );
    inline for (0..2) |i| {
        if (i < p_cnt) {
            ziguard.assert(
                parsed_ports[i] != 0,
                "INV-NET-010: parseGwPorts never emits zero port",
            );
        }
    }
    ziguard.cover(p_cnt == 2);
    ziguard.cover(p_cnt == 0);
}

pub export fn proof_net_manifest_ip_directives() void {
    // Symbolic CRLF/LF/tab manifest lines for # diosix-net-ip: and
    // # diosix-net-gateway:, including valid & malformed inputs leaving 0.
    var line: [34]u8 = @splat(0);
    line[0] = if (ziguard.any(bool)) '\t' else ' ';
    var out = policy.ManifestNetPolicy{};

    if (ziguard.any(bool)) {
        copyLit(&line, 1, "# diosix-net-ip:");
        const d0: u16 = ziguard.anyRange(u8, 0, 9);
        const d1: u16 = ziguard.anyRange(u8, 0, 9);
        const d2: u16 = ziguard.anyRange(u8, 0, 9);
        const o0: u16 = d0 * 100 + d1 * 10 + d2;
        const o1: u8 = ziguard.anyRange(u8, 0, 9);
        const o2: u8 = ziguard.anyRange(u8, 0, 9);
        const o3: u8 = ziguard.anyRange(u8, 0, 9);
        const corrupt = ziguard.any(bool);
        line[17] = if (ziguard.any(bool)) ' ' else '\t';
        line[18] = @intCast('0' + d0);
        line[19] = @intCast('0' + d1);
        line[20] = @intCast('0' + d2);
        line[21] = '.';
        line[22] = '0' + o1;
        line[23] = '.';
        line[24] = '0' + o2;
        line[25] = '.';
        line[26] = if (corrupt) 'x' else '0' + o3;
        line[27] = if (ziguard.any(bool)) '\r' else ' ';
        const end: usize = if (ziguard.any(bool)) 28 else 27;
        policy.parseNetPolicyLine(&out, line[0..end]);
        const exp_ip: u32 = if (!corrupt and o0 <= 255)
            (@as(u32, o0) << 24) | (@as(u32, o1) << 16) |
                (@as(u32, o2) << 8) | @as(u32, o3)
        else
            0;
        ziguard.assert(
            out.assigned_ip == exp_ip and out.gateway_ip == 0 and
                !out.is_router and out.gw_port_count == 0,
            "INV-NET-010: manifest IP directive matches exact IPv4 spec",
        );
        ziguard.cover(out.assigned_ip != 0);
        ziguard.cover((corrupt or o0 > 255) and out.assigned_ip == 0);
    } else {
        copyLit(&line, 1, "# diosix-net-gateway:");
        const d0: u16 = ziguard.anyRange(u8, 0, 9);
        const d1: u16 = ziguard.anyRange(u8, 0, 9);
        const d2: u16 = ziguard.anyRange(u8, 0, 9);
        const o0: u16 = d0 * 100 + d1 * 10 + d2;
        const o1: u8 = ziguard.anyRange(u8, 0, 9);
        const o2: u8 = ziguard.anyRange(u8, 0, 9);
        const o3: u8 = ziguard.anyRange(u8, 0, 9);
        const corrupt = ziguard.any(bool);
        line[22] = if (ziguard.any(bool)) ' ' else '\t';
        line[23] = @intCast('0' + d0);
        line[24] = @intCast('0' + d1);
        line[25] = @intCast('0' + d2);
        line[26] = '.';
        line[27] = '0' + o1;
        line[28] = '.';
        line[29] = '0' + o2;
        line[30] = '.';
        line[31] = if (corrupt) 'x' else '0' + o3;
        line[32] = if (ziguard.any(bool)) '\r' else ' ';
        const end: usize = if (ziguard.any(bool)) 33 else 32;
        policy.parseNetPolicyLine(&out, line[0..end]);
        const exp_gw: u32 = if (!corrupt and o0 <= 255)
            (@as(u32, o0) << 24) | (@as(u32, o1) << 16) |
                (@as(u32, o2) << 8) | @as(u32, o3)
        else
            0;
        ziguard.assert(
            out.gateway_ip == exp_gw and out.assigned_ip == 0 and
                !out.is_router and out.gw_port_count == 0,
            "INV-NET-010: manifest gateway directive matches IPv4 spec",
        );
        ziguard.cover(out.gateway_ip != 0);
        ziguard.cover((corrupt or o0 > 255) and out.gateway_ip == 0);
    }
}

pub export fn proof_net_manifest_directives() void {
    // Unconstrained symbolic mode value (up to 11 bytes, '\n' -> ' ') with
    // leading tab/space & trailing '\r': exact "router" equality rejects
    // adversarial suffixes like "router_evil".
    var line: [31]u8 = @splat(0);
    line[0] = if (ziguard.any(bool)) '\t' else ' ';
    copyLit(&line, 1, "# diosix-net-mode:");
    inline for (19..30) |i| {
        const c = ziguard.any(u8);
        line[i] = if (c == '\n') ' ' else c;
    }
    const vlen = ziguard.anyRange(usize, 0, 11);
    const m = trimWs(line[19 .. 19 + vlen]);
    const exp_router = std.mem.eql(u8, m, "router");
    var out = policy.ManifestNetPolicy{};
    policy.parseNetPolicyLine(&out, line[0 .. 19 + vlen]);
    ziguard.assert(
        out.is_router == exp_router and out.assigned_ip == 0 and
            out.gateway_ip == 0 and out.gw_port_count == 0,
        "INV-NET-010: router mode requires exact 'router' match",
    );
    ziguard.cover(out.is_router);
    ziguard.cover(!out.is_router and m.len > 6 and
        std.mem.startsWith(u8, m, "router"));
}

fn mockLineCounter(res: *policy.ManifestNetPolicy, line: []const u8) void {
    // Count lines in assigned_ip, total non-'\n' bytes in gateway_ip, and
    // verify no delivered line ever contains an unsplit '\n'.
    res.assigned_ip += 1;
    res.gateway_ip += @intCast(line.len);
    for (line) |ch| {
        ziguard.assert(
            ch != '\n',
            "INV-NET-010: manifest line splitter never leaves '\\n' in line",
        );
    }
    const t = trimWs(line);
    if (std.mem.eql(u8, t, "R")) res.is_router = true;
}

pub export fn proof_net_manifest_multiline() void {
    // Unconstrained symbolic multi-line splitting across arbitrary '\n',
    // '\r\n', '\t', empty lines, and trailing-newline edge cases.
    var raw: [5]u8 = undefined;
    const s = ziguard.anySlice(&raw);
    var nl_cnt: u32 = 0;
    for (s) |ch| {
        if (ch == '\n') nl_cnt += 1;
    }
    const split_res = policy.parseNetPolicyLinesWith(mockLineCounter, s);
    ziguard.assert(
        split_res.assigned_ip == nl_cnt + 1 and
            split_res.gateway_ip == @as(u32, @intCast(s.len)) - nl_cnt,
        "INV-NET-010: line splitter delivers exact nl+1 lines & every byte",
    );
    ziguard.cover(nl_cnt >= 2 and split_res.is_router);
    ziguard.cover(nl_cnt == 0 and s.len > 0);
}

pub export fn proof_net_manifest_e2e() void {
    // Direct end-to-end parseNetPolicyFromManifest call across CRLF/LF.
    const sel = ziguard.any(bool);
    const d = if (sel)
        policy.parseNetPolicyFromManifest(
            "# c\r\n\t# diosix-net-mode: router\r\n",
        )
    else
        policy.parseNetPolicyFromManifest(
            "# c\n# diosix-net-mode: router_evil\n",
        );
    ziguard.assert(
        d.is_router == sel and d.assigned_ip == 0 and d.gateway_ip == 0 and
            d.gw_port_count == 0,
        "INV-NET-010: parseNetPolicyFromManifest handles CRLF & rejects spoof",
    );
    ziguard.cover(sel and d.is_router);
    ziguard.cover(!sel and !d.is_router);
}

pub export fn proof_net_manifest_ports_directive() void {
    // Fixed-length symbolic # diosix-net-gw-ports: line exercising zero-port
    // exclusion, multi-port order, leading tab, and trailing '\r'.
    var line: [28]u8 = @splat(0);
    line[0] = '\t';
    copyLit(&line, 1, "# diosix-net-gw-ports:");
    const d0 = ziguard.anyRange(u8, 0, 9);
    const d1 = ziguard.anyRange(u8, 0, 9);
    line[23] = ' ';
    line[24] = '0' + d0;
    line[25] = ',';
    line[26] = '0' + d1;
    line[27] = '\r';
    var exp_ports: [2]u16 = @splat(0);
    var exp_cnt: usize = 0;
    if (d0 != 0) {
        exp_ports[exp_cnt] = d0;
        exp_cnt += 1;
    }
    if (d1 != 0) {
        exp_ports[exp_cnt] = d1;
        exp_cnt += 1;
    }
    var out = policy.ManifestNetPolicy{};
    policy.parseNetPolicyLine(&out, &line);
    ziguard.assert(
        out.gw_port_count == exp_cnt and
            out.gw_port_count <= guest.MAX_ALLOWED_GW_PORTS and
            out.assigned_ip == 0 and out.gateway_ip == 0 and !out.is_router,
        "INV-NET-010: manifest gw-ports enforces count & zero filter",
    );
    inline for (0..2) |i| {
        if (i < out.gw_port_count) {
            ziguard.assert(
                out.gw_ports[i] == exp_ports[i] and out.gw_ports[i] != 0,
                "INV-NET-010: manifest gw-ports preserves non-zero ports",
            );
        }
    }
    ziguard.cover(out.gw_port_count == 2);
    ziguard.cover(out.gw_port_count == 1);
    ziguard.cover(out.gw_port_count == 0);
}
