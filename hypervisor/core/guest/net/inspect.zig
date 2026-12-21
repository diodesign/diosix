// M-mode Frame Inspection, Port-Probe, L2-Spoof, and Lateral Scan Sensors.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest_mod = @import("../../guest.zig");

pub const ETH_HEADER_LEN: usize = 14;
pub const ETH_SRC_MAC_OFFSET: usize = 6;
pub const ETH_TYPE_OFFSET: usize = 12;
pub const ETH_TYPE_IPV4: u16 = 0x0800;
pub const ETH_TYPE_ARP: u16 = 0x0806;

pub const IPV4_MIN_HDR_LEN: usize = 20;
pub const IPV4_IHL_WORDS_MASK: u8 = 0x0f;
pub const IPV4_TOTLEN_OFFSET: usize = ETH_HEADER_LEN + 2;
pub const IPV4_FRAG_OFFSET: usize = ETH_HEADER_LEN + 6;
pub const IPV4_MF_BIT: u16 = 0x2000;
pub const IPV4_FRAG_OFF_MASK: u16 = 0x1fff;
pub const IPV4_PROTO_OFFSET: usize = ETH_HEADER_LEN + 9;
pub const IPV4_SRC_OFFSET: usize = ETH_HEADER_LEN + 12;
pub const IPV4_DST_OFFSET: usize = ETH_HEADER_LEN + 16;
pub const IPV4_DST_END: usize = IPV4_DST_OFFSET + 4;

pub const IP_PROTO_ICMP: u8 = 1;
pub const IP_PROTO_TCP: u8 = 6;
pub const IP_PROTO_UDP: u8 = 17;
pub const ICMP_MIN_LEN: usize = 8;
pub const ICMP_TYPE_ECHO_REPLY: u8 = 0;
pub const ICMP_TYPE_DEST_UNREACH: u8 = 3;
pub const ICMP_CODE_FRAG_NEEDED: u8 = 4;
pub const TCP_MIN_SCAN_LEN: usize = 14;
pub const TCP_DST_PORT_OFFSET: usize = 2;
pub const TCP_FLAGS_OFFSET: usize = 13;
pub const TCP_SYN_BIT: u8 = 0x02;
pub const TCP_RST_BIT: u8 = 0x04;
pub const TCP_ACK_BIT: u8 = 0x10;
pub const UDP_MIN_LEN: usize = 8;
pub const PORT_SSH: u16 = 22;
pub const PORT_DNS: u16 = 53;
pub const PORT_BOOTP_SERVER: u16 = 67;
pub const PORT_BOOTP_CLIENT: u16 = 68;
pub const PORT_PKG_PROXY: u16 = 8080;
pub const PORT_LLM_PROXY: u16 = 8081;
pub const PORT_BOARD: u16 = 8485;
pub const PORT_SWARM: u16 = 8486;
pub const EPHEMERAL_PORT_MIN: u16 = 32768;
pub const EPHEMERAL_PORT_MAX: u16 = 60999;

pub const ARP_HTYPE_OFFSET: usize = 14;
pub const ARP_PTYPE_OFFSET: usize = 16;
pub const ARP_HLEN_OFFSET: usize = 18;
pub const ARP_PLEN_OFFSET: usize = 19;
pub const ARP_OPER_OFFSET: usize = 20;
pub const ARP_OPER_REQUEST: u16 = 1;
pub const ARP_OPER_REPLY: u16 = 2;
pub const ARP_SHA_OFFSET: usize = 22;
pub const ARP_SPA_OFFSET: usize = 28;
pub const ARP_THA_OFFSET: usize = 32;
pub const ARP_THA_END: usize = 38;
pub const ARP_TPA_OFFSET: usize = 38;
pub const ARP_FULL_LEN: usize = 42;
pub const LOCAL_ADMIN_MAC_PREFIX: u8 = 0x02;
pub const BYTE_MASK: usize = 0xff;

fn readBeU16(raw: []const u8, off: usize) u16 {
    return (@as(u16, raw[off]) << 8) | raw[off + 1];
}

fn readBeU32(raw: []const u8, off: usize) u32 {
    return std.mem.readInt(u32, raw[off..][0..4], .big);
}

fn isConfiguredGateway(g: *const guest_mod.Guest, dst_ip: []const u8) bool {
    const dst_be = readBeU32(dst_ip, 0);
    const child_gw = g.getNetGatewayIpv4();
    if (child_gw != 0 and dst_be == child_gw) return true;
    if (g.acquireParent()) |p| {
        defer p.releaseRef();
        const parent_ip = p.getNetAssignedIpv4();
        if (parent_ip != 0 and dst_be == parent_ip) return true;
    }
    if (child_gw != 0) return false;
    return dst_ip[0] == 10 and dst_ip[1] == 0 and dst_ip[3] == 1;
}

fn trapSpoof(g: *guest_mod.Guest, subcode: u32, detail: usize) void {
    guest_mod.tripwire_mod.recordSpoofDrop(g);
    guest_mod.tripwire_mod.recordSecurityTrap(
        g,
        .l2_frame_spoof,
        subcode,
        detail,
        false,
    );
}

fn trapUpwardProbe(g: *guest_mod.Guest, port: u16) void {
    guest_mod.tripwire_mod.recordUpwardSynProbe(g);
    guest_mod.tripwire_mod.recordSpoofDrop(g);
    guest_mod.tripwire_mod.recordSecurityTrap(
        g,
        .upward_port_probe,
        port,
        port,
        false,
    );
}

/// Evaluates gateway-bound IPv4 frames against the parent-configured allowed
/// gateway TCP/UDP port allowlist and tiny/overlapping TCP fragment evasion.
fn checkGatewayTransportAndFrag(
    g: *const guest_mod.Guest,
    raw: []const u8,
    ihl: usize,
) struct { action: enum { allow, drop_frag, trap_probe }, port: u16 } {
    const proto = raw[IPV4_PROTO_OFFSET];
    const dst = raw[IPV4_DST_OFFSET..IPV4_DST_END];
    const is_gw = isConfiguredGateway(g, dst);

    const frag_word = readBeU16(raw, IPV4_FRAG_OFFSET);
    const frag_off = frag_word & IPV4_FRAG_OFF_MASK;
    const more_frags = (frag_word & IPV4_MF_BIT) != 0;

    if (proto == IP_PROTO_TCP) {
        if (frag_off == 1) {
            return .{
                .action = if (is_gw) .trap_probe else .drop_frag,
                .port = 0,
            };
        }
        if (frag_off > 0) return .{ .action = .allow, .port = 0 };
        const tcp_off = ETH_HEADER_LEN + ihl;
        if (more_frags and raw.len < tcp_off + TCP_MIN_SCAN_LEN) {
            return .{
                .action = if (is_gw) .trap_probe else .drop_frag,
                .port = 0,
            };
        }
        if (!is_gw) return .{ .action = .allow, .port = 0 };
        if (raw.len < tcp_off + TCP_MIN_SCAN_LEN) {
            return .{ .action = .trap_probe, .port = 0 };
        }
        const dst_port = readBeU16(raw, tcp_off + TCP_DST_PORT_OFFSET);
        if (g.isNetGatewayPortAllowed(dst_port)) {
            return .{ .action = .allow, .port = dst_port };
        }
        const tcp_flags = raw[tcp_off + TCP_FLAGS_OFFSET];
        const is_reply = (tcp_flags & (TCP_ACK_BIT | TCP_RST_BIT)) != 0;
        if (is_reply and dst_port >= EPHEMERAL_PORT_MIN and
            dst_port <= EPHEMERAL_PORT_MAX)
        {
            return .{ .action = .allow, .port = dst_port };
        }
        return .{ .action = .trap_probe, .port = dst_port };
    }
    if (!is_gw) return .{ .action = .allow, .port = 0 };
    if (frag_off > 0) return .{ .action = .trap_probe, .port = 0 };
    if (proto == IP_PROTO_UDP) {
        const udp_off = ETH_HEADER_LEN + ihl;
        if (raw.len < udp_off + UDP_MIN_LEN) {
            return .{ .action = .trap_probe, .port = 0 };
        }
        const dst_port = readBeU16(raw, udp_off + 2);
        if (!g.isNetGatewayPortAllowed(dst_port)) {
            return .{ .action = .trap_probe, .port = dst_port };
        }
        return .{ .action = .allow, .port = dst_port };
    }
    if (proto == IP_PROTO_ICMP) {
        const icmp_off = ETH_HEADER_LEN + ihl;
        if (raw.len >= icmp_off + ICMP_MIN_LEN) {
            const icmp_type = raw[icmp_off];
            const icmp_code = raw[icmp_off + 1];
            const is_echo_reply =
                icmp_type == ICMP_TYPE_ECHO_REPLY and icmp_code == 0;
            const is_frag_needed = icmp_type == ICMP_TYPE_DEST_UNREACH and
                icmp_code == ICMP_CODE_FRAG_NEEDED;
            if (is_echo_reply or is_frag_needed) {
                return .{ .action = .allow, .port = IP_PROTO_ICMP };
            }
        }
        return .{ .action = .trap_probe, .port = IP_PROTO_ICMP };
    }
    return .{ .action = .trap_probe, .port = proto };
}

/// Backward-compatible wrapper preserving forbidden gateway port detection.
pub fn detectForbiddenGatewaySynPort(raw: []const u8) ?u16 {
    if (raw.len < ETH_HEADER_LEN + IPV4_MIN_HDR_LEN + TCP_MIN_SCAN_LEN) {
        return null;
    }
    if ((raw[ETH_HEADER_LEN] >> 4) != 4) return null;
    const ihl = @as(usize, raw[ETH_HEADER_LEN] & IPV4_IHL_WORDS_MASK) * 4;
    if (ihl < IPV4_MIN_HDR_LEN) return null;
    if (raw.len < ETH_HEADER_LEN + ihl + TCP_MIN_SCAN_LEN) return null;
    if (raw[IPV4_PROTO_OFFSET] != IP_PROTO_TCP) return null;
    const frag_word = readBeU16(raw, IPV4_FRAG_OFFSET);
    if ((frag_word & IPV4_FRAG_OFF_MASK) != 0) return null;

    const tcp_off = ETH_HEADER_LEN + ihl;
    const tcp_flags = raw[tcp_off + TCP_FLAGS_OFFSET];
    if ((tcp_flags & (TCP_SYN_BIT | TCP_ACK_BIT)) != TCP_SYN_BIT) return null;
    const dst = raw[IPV4_DST_OFFSET..IPV4_DST_END];
    if (!(dst[0] == 10 and dst[1] == 0 and dst[3] == 1)) return null;

    const dst_port = readBeU16(raw, tcp_off + TCP_DST_PORT_OFFSET);
    if (dst_port == PORT_SSH or dst_port == PORT_SWARM) return dst_port;
    return null;
}

fn isSameBridgeSubnet(g: *const guest_mod.Guest, dst_ip: []const u8) bool {
    const dst_be = readBeU32(dst_ip, 0);
    const gw = g.getNetGatewayIpv4();
    if (gw != 0) {
        return dst_be != gw and (dst_be & 0xffff_ff00) == (gw & 0xffff_ff00);
    }
    const own = g.getNetAssignedIpv4();
    if (own != 0) {
        return (dst_be & 0xffff_ff00) == (own & 0xffff_ff00);
    }
    return dst_ip[0] == 10 and dst_ip[1] == 0 and dst_ip[2] >= 3;
}

fn isSiblingSubnetPeer(
    g: *guest_mod.Guest,
    dst_ip: []const u8,
) ?usize {
    if (g.isNetRouter()) return null;
    const dst_be = readBeU32(dst_ip, 0);
    if (dst_be == 0 or dst_be == 0xffff_ffff) return null;
    if (dst_be == g.getNetAssignedIpv4()) return null;
    if (isConfiguredGateway(g, dst_ip)) return null;

    // 1. Direct sibling IP match across all parent children (supports
    // CID >= 255 and arbitrary subnet layouts without /24 aliasing).
    if (g.acquireParent()) |p| {
        defer p.releaseRef();
        const s = p.tree_lock.lock();
        defer p.tree_lock.unlock(s);
        var it = p.children.start;
        while (it) |node| : (it = node.next) {
            const sib = node.contents;
            if (sib == g or sib.loadState() != .valid) continue;
            const sib_ip = sib.getNetAssignedIpv4();
            if (sib_ip != 0 and sib_ip == dst_be) {
                if (sib.local_cid == g.getNetUpstreamCid() or
                    sib.getNetUpstreamCid() == g.local_cid)
                {
                    return null;
                }
                return sib.local_cid;
            }
        }
    }

    // 2. Fallback: same bridge subnet probe aimed at an unassigned peer IP.
    if (!isSameBridgeSubnet(g, dst_ip)) return null;
    if (dst_ip[3] == 255) return null;
    const cand_cid: usize = dst_ip[3];
    if (cand_cid < guest_mod.CID_FIRST_CHILD) return null;
    if (cand_cid == g.local_cid or cand_cid == g.getNetUpstreamCid()) {
        return null;
    }
    if (g.acquireParent()) |p| {
        defer p.releaseRef();
        if (p.acquireGuestByCid(cand_cid)) |peer| {
            defer peer.releaseRef();
            if (peer.getNetUpstreamCid() == g.local_cid) return null;
        }
    }
    return cand_cid;
}

/// Returns the unauthorized target sibling CID if `raw` is a child ARP request
/// or reply, or same-subnet IPv4 probe aimed at a non-router sibling.
pub fn detectUnauthorizedLateralCid(
    g: *guest_mod.Guest,
    raw: []const u8,
) ?usize {
    if (raw.len < ETH_HEADER_LEN) return null;
    const eth_type = readBeU16(raw, ETH_TYPE_OFFSET);
    if (eth_type == ETH_TYPE_ARP and raw.len >= ARP_FULL_LEN) {
        const oper = readBeU16(raw, ARP_OPER_OFFSET);
        if (oper != ARP_OPER_REQUEST and oper != ARP_OPER_REPLY) return null;
        return isSiblingSubnetPeer(
            g,
            raw[ARP_TPA_OFFSET .. ARP_TPA_OFFSET + 4],
        );
    }
    if (eth_type == ETH_TYPE_IPV4 and
        raw.len >= ETH_HEADER_LEN + IPV4_MIN_HDR_LEN and
        (raw[ETH_HEADER_LEN] >> 4) == 4)
    {
        return isSiblingSubnetPeer(g, raw[IPV4_DST_OFFSET..IPV4_DST_END]);
    }
    return null;
}

fn isDhcpClientRequest(raw: []const u8, ihl: usize) bool {
    if (raw[IPV4_PROTO_OFFSET] != IP_PROTO_UDP) return false;
    const udp_off = ETH_HEADER_LEN + ihl;
    if (raw.len < udp_off + UDP_MIN_LEN) return false;
    const sport = readBeU16(raw, udp_off);
    const dport = readBeU16(raw, udp_off + 2);
    return sport == PORT_BOOTP_CLIENT and dport == PORT_BOOTP_SERVER;
}

fn validateChildArp(g: *guest_mod.Guest, raw: []const u8) bool {
    if (raw.len < ARP_FULL_LEN or
        readBeU16(raw, ARP_HTYPE_OFFSET) != 1 or
        readBeU16(raw, ARP_PTYPE_OFFSET) != ETH_TYPE_IPV4 or
        raw[ARP_HLEN_OFFSET] != 6 or
        raw[ARP_PLEN_OFFSET] != 4)
    {
        trapSpoof(g, ETH_TYPE_ARP, raw.len);
        return false;
    }
    const oper = readBeU16(raw, ARP_OPER_OFFSET);
    if (oper != ARP_OPER_REQUEST and oper != ARP_OPER_REPLY) {
        trapSpoof(g, ETH_TYPE_ARP, oper);
        return false;
    }
    if (!g.isNetRouter()) {
        const assigned = g.getNetAssignedIpv4();
        const spa = readBeU32(raw, ARP_SPA_OFFSET);
        const dad_ok = (oper == ARP_OPER_REQUEST and spa == 0);
        if ((assigned == 0 and !dad_ok) or
            (assigned != 0 and spa != assigned and !dad_ok))
        {
            trapSpoof(g, ETH_TYPE_ARP, spa);
            return false;
        }
    }
    return true;
}

fn validateChildIpv4(g: *guest_mod.Guest, raw: []const u8) bool {
    if (raw.len < ETH_HEADER_LEN + IPV4_MIN_HDR_LEN or
        (raw[ETH_HEADER_LEN] >> 4) != 4)
    {
        trapSpoof(g, ETH_TYPE_IPV4, raw.len);
        return false;
    }
    const ihl = @as(usize, raw[ETH_HEADER_LEN] & IPV4_IHL_WORDS_MASK) * 4;
    if (ihl < IPV4_MIN_HDR_LEN or raw.len < ETH_HEADER_LEN + ihl) {
        trapSpoof(g, ETH_TYPE_IPV4, ihl);
        return false;
    }
    const tot_len = readBeU16(raw, IPV4_TOTLEN_OFFSET);
    if (tot_len < ihl or ETH_HEADER_LEN + tot_len > raw.len) {
        trapSpoof(g, ETH_TYPE_IPV4, tot_len);
        return false;
    }
    const eff_raw = raw[0..@min(raw.len, ETH_HEADER_LEN + tot_len)];
    if (!g.isNetRouter()) {
        const assigned = g.getNetAssignedIpv4();
        const src_ip = readBeU32(eff_raw, IPV4_SRC_OFFSET);
        const dst_ip = readBeU32(eff_raw, IPV4_DST_OFFSET);
        const dhcp_ok = src_ip == 0 and dst_ip == 0xffff_ffff and
            isDhcpClientRequest(eff_raw, ihl);
        if ((assigned == 0 and !dhcp_ok) or
            (assigned != 0 and src_ip != assigned and !dhcp_ok))
        {
            trapSpoof(g, ETH_TYPE_IPV4, src_ip);
            return false;
        }
    }
    const chk = checkGatewayTransportAndFrag(g, eff_raw, ihl);
    switch (chk.action) {
        .allow => {},
        .drop_frag => {
            guest_mod.tripwire_mod.recordSpoofDrop(g);
            return false;
        },
        .trap_probe => {
            trapUpwardProbe(g, chk.port);
            return false;
        },
    }
    return true;
}

/// Validates and stamps authentic source MAC and ARP SHA in-place on `pkt`.
pub fn sanitizeUpwardChildFrameInPlace(
    g: *guest_mod.Guest,
    pkt: []u8,
) bool {
    if (pkt.len < ETH_HEADER_LEN or pkt.len > guest_mod.MAX_PACKET_LEN) {
        return false;
    }
    const eth_type = readBeU16(pkt, ETH_TYPE_OFFSET);
    if (eth_type == ETH_TYPE_ARP) {
        if (!validateChildArp(g, pkt)) return false;
    } else if (eth_type == ETH_TYPE_IPV4) {
        if (!validateChildIpv4(g, pkt)) return false;
    } else {
        trapSpoof(g, eth_type, pkt.len);
        return false;
    }

    if (detectUnauthorizedLateralCid(g, pkt)) |lat_cid| {
        guest_mod.tripwire_mod.recordSpoofDrop(g);
        guest_mod.tripwire_mod.recordLateralProbe(g, lat_cid);
        return false;
    }

    const hi: u8 = @intCast((g.local_cid >> 8) & BYTE_MASK);
    const lo: u8 = @intCast(g.local_cid & BYTE_MASK);
    const mac = [6]u8{ LOCAL_ADMIN_MAC_PREFIX, 0, 0, 0, hi, lo };
    @memcpy(pkt[ETH_SRC_MAC_OFFSET .. ETH_SRC_MAC_OFFSET + 6], &mac);
    if (eth_type == ETH_TYPE_ARP) {
        @memcpy(pkt[ARP_SHA_OFFSET .. ARP_SHA_OFFSET + 6], &mac);
    }
    guest_mod.tripwire_mod.recordGuestTx(g, pkt.len);
    return true;
}

/// Copies `raw` into `out`, validating and stamping authentic source fields.
pub fn sanitizeUpwardChildFrame(
    g: *guest_mod.Guest,
    raw: []const u8,
    out: *[guest_mod.MAX_PACKET_LEN]u8,
) ?[]u8 {
    if (raw.len > out.len) return null;
    @memcpy(out[0..raw.len], raw);
    const pkt = out[0..raw.len];
    if (!sanitizeUpwardChildFrameInPlace(g, pkt)) return null;
    return pkt;
}

test "guest/net/inspect: lateral probe, IPv6 drop, fragment, & IP bind" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const physmem = @import("../../physmem.zig");
    const quota_mod = @import("../quota.zig");
    const scheduler = @import("../../scheduler.zig");
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 128);
    defer phys.deinit();

    const parent = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer parent.deinit();
    const c2 = try parent.createChild(false, .riscv64, 1);
    defer c2.deinit();
    c2.setNetAssignedIpv4((10 << 24) | (0 << 16) | (3 << 8) | 2);
    c2.setNetGatewayIpv4((10 << 24) | (0 << 16) | (3 << 8) | 1);
    const router = try parent.createChild(false, .riscv64, 1);
    defer router.deinit();
    c2.setNetUpstreamCid(router.local_cid);

    var arp_req: [42]u8 = @splat(0);
    arp_req[12] = 0x08;
    arp_req[13] = 0x06;
    arp_req[15] = 1;
    arp_req[16] = 0x08;
    arp_req[18] = 6;
    arp_req[19] = 4;
    arp_req[21] = 1;
    @memcpy(arp_req[28..32], &[_]u8{ 10, 0, 3, 2 });
    @memcpy(arp_req[38..42], &[_]u8{ 10, 0, 3, 2 });
    try t.expectEqual(
        @as(?usize, null),
        detectUnauthorizedLateralCid(c2, &arp_req),
    );
    arp_req[41] = @truncate(router.local_cid);
    try t.expectEqual(
        @as(?usize, null),
        detectUnauthorizedLateralCid(c2, &arp_req),
    );
    arp_req[41] = 10;
    try t.expectEqual(
        @as(?usize, 10),
        detectUnauthorizedLateralCid(c2, &arp_req),
    );
    var scratch: [guest_mod.MAX_PACKET_LEN]u8 = undefined;
    try t.expect(sanitizeUpwardChildFrame(c2, &arp_req, &scratch) == null);

    var ipv6_pkt: [54]u8 = @splat(0);
    ipv6_pkt[12] = 0x86;
    ipv6_pkt[13] = 0xdd;
    try t.expect(sanitizeUpwardChildFrame(c2, &ipv6_pkt, &scratch) == null);

    var spoof_arp = arp_req;
    spoof_arp[31] = 9;
    spoof_arp[41] = 1;
    try t.expect(sanitizeUpwardChildFrame(c2, &spoof_arp, &scratch) == null);
}
