// Formal verification proofs for M-mode frame inspection header bounds,
// port-probe, MAC/IP spoof, and lateral-peer policy kernels
// (`hypervisor/core/guest/net/inspect/policy.zig`, INV-NET-001..004).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const guest = hv.guest;
const policy = hv.guest_net_inspect_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

fn specIsConfiguredGatewayBe(
    dst_be: u32,
    child_gw: u32,
    parent_ip: u32,
) bool {
    if (child_gw != 0 and dst_be == child_gw) return true;
    if (parent_ip != 0 and dst_be == parent_ip) return true;
    if (child_gw != 0) return false;
    return ((dst_be >> 24) & 0xff) == 10 and
        ((dst_be >> 16) & 0xff) == 0 and (dst_be & 0xff) == 1;
}

fn specIsSameBridgeSubnetBe(dst_be: u32, gw: u32, own_ip: u32) bool {
    if (gw != 0) {
        return dst_be != gw and (dst_be & 0xffff_ff00) == (gw & 0xffff_ff00);
    }
    if (own_ip != 0) {
        return (dst_be & 0xffff_ff00) == (own_ip & 0xffff_ff00);
    }
    return ((dst_be >> 24) & 0xff) == 10 and
        ((dst_be >> 16) & 0xff) == 0 and ((dst_be >> 8) & 0xff) >= 3;
}

fn specIsDhcpClientRequest(raw: []const u8, ihl: usize) bool {
    if (ihl < policy.IPV4_MIN_HDR_LEN or ihl > 60) return false;
    const udp_off = policy.ETH_HEADER_LEN + ihl;
    if (raw.len < udp_off + policy.UDP_MIN_LEN) return false;
    if (raw[policy.IPV4_PROTO_OFFSET] != policy.IP_PROTO_UDP) return false;
    const sport = (@as(u16, raw[udp_off]) << 8) | raw[udp_off + 1];
    const dport = (@as(u16, raw[udp_off + 2]) << 8) | raw[udp_off + 3];
    return sport == policy.PORT_BOOTP_CLIENT and
        dport == policy.PORT_BOOTP_SERVER;
}

fn specFallbackLateralCid(
    dst_be: u32,
    self_cid: usize,
    self_up: usize,
    child_gw: u32,
    own_ip: u32,
    peer_up_self: bool,
) ?usize {
    if (!specIsSameBridgeSubnetBe(dst_be, child_gw, own_ip)) return null;
    const last_oct: usize = @as(u8, @truncate(dst_be));
    if (last_oct == 255 or last_oct < guest.CID_FIRST_CHILD) return null;
    if (last_oct == self_cid or last_oct == self_up) return null;
    if (peer_up_self) return null;
    return last_oct;
}

fn specPortAllowed(
    ports: *const [guest.MAX_ALLOWED_GW_PORTS]u16,
    port_cnt: u8,
    dport: u16,
) bool {
    if (port_cnt == 0) {
        return dport == policy.PORT_DNS or
            dport == policy.PORT_BOOTP_SERVER or
            dport == policy.PORT_PKG_PROXY or
            dport == policy.PORT_LLM_PROXY or
            dport == policy.PORT_BOARD;
    }
    const n: usize = @min(port_cnt, guest.MAX_ALLOWED_GW_PORTS);
    for (0..n) |i| {
        if (ports[i] == dport) return true;
    }
    return false;
}

fn specGatewayAction(
    raw: []const u8,
    ihl: usize,
    is_gw: bool,
    ports: *const [guest.MAX_ALLOWED_GW_PORTS]u16,
    port_cnt: u8,
) policy.GatewayAction {
    if (ihl < policy.IPV4_MIN_HDR_LEN or ihl > 60 or
        raw.len < policy.ETH_HEADER_LEN + ihl)
    {
        return .trap_probe;
    }
    const proto = raw[policy.IPV4_PROTO_OFFSET];
    const frag_w = policy.readBeU16(raw, policy.IPV4_FRAG_OFFSET).?;
    const frag_off = frag_w & policy.IPV4_FRAG_OFF_MASK;
    const more_frags = (frag_w & policy.IPV4_MF_BIT) != 0;

    if (proto == policy.IP_PROTO_TCP) {
        if (frag_off == 1) return if (is_gw) .trap_probe else .drop_frag;
        if (frag_off > 0) return .allow;
        const tcp_off = policy.ETH_HEADER_LEN + ihl;
        if (more_frags and raw.len < tcp_off + policy.TCP_MIN_SCAN_LEN) {
            return if (is_gw) .trap_probe else .drop_frag;
        }
        if (!is_gw) return .allow;
        if (raw.len < tcp_off + policy.TCP_MIN_SCAN_LEN) return .trap_probe;
        const dport = policy.readBeU16(
            raw,
            tcp_off + policy.TCP_DST_PORT_OFFSET,
        ).?;
        if (specPortAllowed(ports, port_cnt, dport)) return .allow;
        const flags = raw[tcp_off + policy.TCP_FLAGS_OFFSET];
        const is_reply = (flags & (policy.TCP_ACK_BIT | policy.TCP_RST_BIT)) !=
            0;
        if (is_reply and dport >= policy.EPHEMERAL_PORT_MIN and
            dport <= policy.EPHEMERAL_PORT_MAX)
        {
            return .allow;
        }
        return .trap_probe;
    }
    if (!is_gw) return .allow;
    if (frag_off > 0) return .trap_probe;
    if (proto == policy.IP_PROTO_UDP) {
        const udp_off = policy.ETH_HEADER_LEN + ihl;
        if (raw.len < udp_off + policy.UDP_MIN_LEN) return .trap_probe;
        const dport = policy.readBeU16(raw, udp_off + 2).?;
        return if (specPortAllowed(ports, port_cnt, dport))
            .allow
        else
            .trap_probe;
    }
    if (proto == policy.IP_PROTO_ICMP) {
        const icmp_off = policy.ETH_HEADER_LEN + ihl;
        if (raw.len < icmp_off + policy.ICMP_MIN_LEN) return .trap_probe;
        const itype = raw[icmp_off];
        const icode = raw[icmp_off + 1];
        const ok = (itype == policy.ICMP_TYPE_ECHO_REPLY and icode == 0) or
            (itype == policy.ICMP_TYPE_DEST_UNREACH and
                icode == policy.ICMP_CODE_FRAG_NEEDED);
        return if (ok) .allow else .trap_probe;
    }
    return .trap_probe;
}

pub export fn proof_net_inspect_header_bounds_and_arp_ipv4_spoof() void {
    // 1. Symbolic truncated/arbitrary frames never OOB in readBeU16/32,
    // extractLateralTargetIpv4, validateChildArpFrame, or
    // validateChildIpv4Frame.
    var raw: [64]u8 = undefined;
    const slice = ziguard.anySlice(&raw);
    const len = slice.len;

    const off = ziguard.anyRange(usize, 0, raw.len + 4);
    const r16 = policy.readBeU16(slice, off);
    const r32 = policy.readBeU32(slice, off);
    ziguard.assert(
        (r16 != null) == (off <= len and len - off >= 2) and
            (r32 != null) == (off <= len and len - off >= 4),
        "INV-NET-001: big-endian readers enforce exact slice bounds",
    );

    const is_router = ziguard.any(bool);
    const assigned_ip = ziguard.any(u32);
    const child_gw = ziguard.any(u32);
    const parent_ip = ziguard.any(u32);
    var gw_ports: [guest.MAX_ALLOWED_GW_PORTS]u16 = undefined;
    for (&gw_ports) |*p| p.* = ziguard.any(u16);
    const gw_cnt: u8 = ziguard.anyRange(u8, 0, guest.MAX_ALLOWED_GW_PORTS + 2);

    const arp_v = policy.validateChildArpFrame(slice, is_router, assigned_ip);
    if (len < policy.ARP_FULL_LEN) {
        ziguard.assert(
            arp_v == .spoof,
            "INV-NET-001: truncated ARP frames fail closed as spoof",
        );
    } else if (arp_v == .allow) {
        const oper = policy.readBeU16(slice, policy.ARP_OPER_OFFSET).?;
        const spa = policy.readBeU32(slice, policy.ARP_SPA_OFFSET).?;
        const dad_ok = (oper == policy.ARP_OPER_REQUEST and spa == 0);
        ziguard.assert(
            policy.readBeU16(slice, policy.ARP_HTYPE_OFFSET).? == 1 and
                policy.readBeU16(slice, policy.ARP_PTYPE_OFFSET).? ==
                    policy.ETH_TYPE_IPV4 and
                slice[policy.ARP_HLEN_OFFSET] == 6 and
                slice[policy.ARP_PLEN_OFFSET] == 4 and
                (oper == policy.ARP_OPER_REQUEST or
                    oper == policy.ARP_OPER_REPLY) and
                (is_router or dad_ok or (assigned_ip != 0 and
                    spa == assigned_ip)),
            "INV-NET-002: allowed ARP enforces Ethernet/IPv4 & source IP bind",
        );
    }

    // Independent equivalence for gateway, bridge-subnet, & DHCP predicates.
    const sym_dst_ip = ziguard.any(u32);
    const sym_ihl = ziguard.anyRange(usize, 0, 64);
    ziguard.assert(
        policy.isConfiguredGatewayBe(sym_dst_ip, child_gw, parent_ip) ==
            specIsConfiguredGatewayBe(sym_dst_ip, child_gw, parent_ip),
        "INV-NET-003: isConfiguredGatewayBe matches child_gw/parent_ip/default",
    );
    ziguard.assert(
        policy.isSameBridgeSubnetBe(sym_dst_ip, child_gw, assigned_ip) ==
            specIsSameBridgeSubnetBe(sym_dst_ip, child_gw, assigned_ip),
        "INV-NET-004: isSameBridgeSubnetBe matches /24 subnet spec",
    );
    ziguard.assert(
        policy.isDhcpClientRequest(slice, sym_ihl) ==
            specIsDhcpClientRequest(slice, sym_ihl),
        "INV-NET-002: isDhcpClientRequest enforces UDP 68->67 bounds",
    );

    const ipv4_v = policy.validateChildIpv4Frame(
        slice,
        is_router,
        assigned_ip,
        child_gw,
        parent_ip,
        &gw_ports,
        &gw_cnt,
    );
    if (len < policy.ETH_HEADER_LEN + policy.IPV4_MIN_HDR_LEN or
        (slice[policy.ETH_HEADER_LEN] >> 4) != 4)
    {
        ziguard.assert(
            ipv4_v == .spoof,
            "INV-NET-001: truncated/non-v4 IPv4 frames fail closed as spoof",
        );
    } else {
        const ihl = @as(
            usize,
            slice[policy.ETH_HEADER_LEN] & policy.IPV4_IHL_WORDS_MASK,
        ) * 4;
        const tot_len = policy.readBeU16(slice, policy.IPV4_TOTLEN_OFFSET).?;
        const hdr_ok = ihl >= policy.IPV4_MIN_HDR_LEN and
            len >= policy.ETH_HEADER_LEN + ihl and
            tot_len >= ihl and
            policy.ETH_HEADER_LEN + @as(usize, tot_len) <= len;
        if (!hdr_ok) {
            ziguard.assert(
                ipv4_v == .spoof,
                "INV-NET-001: invalid IPv4 IHL/tot_len fails closed as spoof",
            );
        } else {
            const eff_raw =
                slice[0 .. policy.ETH_HEADER_LEN + @as(usize, tot_len)];
            const src_ip = policy.readBeU32(eff_raw, policy.IPV4_SRC_OFFSET).?;
            const dst_ip = policy.readBeU32(eff_raw, policy.IPV4_DST_OFFSET).?;
            const dhcp_ok = src_ip == 0 and dst_ip == 0xffff_ffff and
                specIsDhcpClientRequest(eff_raw, ihl);
            const src_ok = is_router or dhcp_ok or
                (assigned_ip != 0 and src_ip == assigned_ip);
            if (!src_ok) {
                ziguard.assert(
                    ipv4_v == .spoof,
                    "INV-NET-002: spoofed IPv4 source or non-DHCP fails closed",
                );
            } else {
                const exp_is_gw =
                    specIsConfiguredGatewayBe(dst_ip, child_gw, parent_ip);
                const exp_act = specGatewayAction(
                    eff_raw,
                    ihl,
                    exp_is_gw,
                    &gw_ports,
                    gw_cnt,
                );
                const match_act = switch (exp_act) {
                    .allow => ipv4_v == .allow,
                    .drop_frag => ipv4_v == .drop_frag,
                    .trap_probe => ipv4_v == .trap_probe,
                };
                ziguard.assert(
                    match_act,
                    "INV-NET-003: validateChildIpv4Frame matches gw+DHCP spec",
                );
            }
        }
    }

    // Exact extractLateralTargetIpv4 equivalence (ARP TPA, IPv4 dst_ip, OOB).
    const lat_ip = policy.extractLateralTargetIpv4(slice);
    const exp_lat: ?u32 = blk: {
        if (len < policy.ETH_HEADER_LEN) break :blk null;
        const et = policy.readBeU16(slice, policy.ETH_TYPE_OFFSET).?;
        if (et == policy.ETH_TYPE_ARP and len >= policy.ARP_FULL_LEN) {
            const oper = policy.readBeU16(slice, policy.ARP_OPER_OFFSET).?;
            if (oper == policy.ARP_OPER_REQUEST or
                oper == policy.ARP_OPER_REPLY)
            {
                break :blk policy.readBeU32(slice, policy.ARP_TPA_OFFSET);
            }
            break :blk null;
        }
        if (et == policy.ETH_TYPE_IPV4 and
            len >= policy.ETH_HEADER_LEN + policy.IPV4_MIN_HDR_LEN and
            (slice[policy.ETH_HEADER_LEN] >> 4) == 4)
        {
            break :blk policy.readBeU32(slice, policy.IPV4_DST_OFFSET);
        }
        break :blk null;
    };
    ziguard.assert(
        lat_ip == exp_lat,
        "INV-NET-001: extractLateralTargetIpv4 returns exact ARP TPA/IPv4 dst",
    );

    // 2. MAC derivation is locally administered unicast (02:00:00:00:hi:lo).
    const cid = ziguard.any(usize);
    const mac = policy.deriveGuestMac(cid);
    ziguard.assert(
        mac[0] == policy.LOCAL_ADMIN_MAC_PREFIX and (mac[0] & 1) == 0 and
            mac[1] == 0 and mac[2] == 0 and mac[3] == 0 and
            mac[4] == @as(u8, @intCast((cid >> 8) & 0xff)) and
            mac[5] == @as(u8, @intCast(cid & 0xff)),
        "INV-NET-002: deriveGuestMac produces canonical local unicast MAC",
    );

    ziguard.cover(len < policy.ETH_HEADER_LEN);
    ziguard.cover(arp_v == .allow and !is_router);
    ziguard.cover(arp_v == .spoof and len >= policy.ARP_FULL_LEN);
    ziguard.cover(ipv4_v == .allow and !is_router);
    ziguard.cover(ipv4_v == .trap_probe);
    ziguard.cover(ipv4_v == .drop_frag);
    ziguard.cover(lat_ip != null and len >= policy.ARP_FULL_LEN and
        policy.readBeU16(slice, policy.ETH_TYPE_OFFSET).? ==
            policy.ETH_TYPE_ARP and
        lat_ip.? != policy.readBeU32(slice, policy.ARP_SPA_OFFSET).?);
    ziguard.cover(lat_ip != null and len >= policy.ETH_HEADER_LEN and
        policy.readBeU16(slice, policy.ETH_TYPE_OFFSET).? ==
            policy.ETH_TYPE_IPV4);
}

pub export fn proof_net_inspect_gateway_transport_and_lateral_policy() void {
    // 1. Exact gateway transport & tiny/overlapping TCP fragment equivalence
    // with fully symbolic allowed ports (including 0 default & > max clamp).
    var pkt: [64]u8 = undefined;
    const pkt_slice = ziguard.anySlice(&pkt);
    const pkt_len = pkt_slice.len;
    const ihl = ziguard.anyRange(usize, 0, 64);
    const is_gw = ziguard.any(bool);
    var ports: [guest.MAX_ALLOWED_GW_PORTS]u16 = undefined;
    for (&ports) |*p| p.* = ziguard.any(u16);
    const port_cnt: u8 = ziguard.anyRange(
        u8,
        0,
        guest.MAX_ALLOWED_GW_PORTS + 4,
    );

    const chk = policy.checkGatewayTransportAndFrag(
        pkt_slice,
        ihl,
        is_gw,
        &ports,
        &port_cnt,
    );
    const exp_act = specGatewayAction(
        pkt_slice,
        ihl,
        is_gw,
        &ports,
        port_cnt,
    );
    ziguard.assert(
        chk.action == exp_act,
        "INV-NET-003: checkGatewayTransportAndFrag matches full firewall spec",
    );

    // 2. Direct sibling classification & bridge-subnet fallback policy.
    const is_same = ziguard.any(bool);
    const sib_valid = ziguard.any(bool);
    const sib_ip = ziguard.any(u32);
    const dst_be = ziguard.any(u32);
    const self_cid = ziguard.anyRange(usize, 2, 512);
    const self_up = ziguard.anyRange(usize, 0, 512);
    const sib_cid = ziguard.anyRange(usize, 2, 512);
    const sib_up = ziguard.anyRange(usize, 0, 512);

    const dm = policy.classifyDirectSiblingEntry(
        is_same,
        sib_valid,
        sib_ip,
        dst_be,
        self_cid,
        self_up,
        sib_cid,
        sib_up,
    );
    if (!is_same and sib_valid and sib_ip != 0 and sib_ip == dst_be) {
        if (sib_cid == self_up or sib_up == self_cid) {
            ziguard.assert(
                dm == .allowed_edge,
                "INV-NET-004: configured router/child edge is permitted",
            );
        } else {
            ziguard.assert(
                dm == .unauthorized and dm.unauthorized == sib_cid,
                "INV-NET-004: non-edge sibling IP match flags lateral probe",
            );
        }
    } else {
        ziguard.assert(
            dm == .none,
            "INV-NET-004: non-matching or invalid sibling returns none",
        );
    }

    const child_gw = ziguard.any(u32);
    const own_ip = ziguard.any(u32);
    const peer_up_self = ziguard.any(bool);
    ziguard.assert(
        policy.isSameBridgeSubnetBe(dst_be, child_gw, own_ip) ==
            specIsSameBridgeSubnetBe(dst_be, child_gw, own_ip),
        "INV-NET-004: isSameBridgeSubnetBe matches independent subnet spec",
    );
    const fb = policy.classifyFallbackLateralCid(
        dst_be,
        self_cid,
        self_up,
        child_gw,
        own_ip,
        peer_up_self,
    );
    const exp_fb = specFallbackLateralCid(
        dst_be,
        self_cid,
        self_up,
        child_gw,
        own_ip,
        peer_up_self,
    );
    ziguard.assert(
        fb == exp_fb,
        "INV-NET-004: fallback lateral CID exact both-direction equivalence",
    );

    const valid_hdr = ihl >= policy.IPV4_MIN_HDR_LEN and ihl <= 60 and
        pkt_len >= policy.ETH_HEADER_LEN + ihl;
    const proto = if (valid_hdr) pkt[policy.IPV4_PROTO_OFFSET] else 0;
    ziguard.cover(valid_hdr and is_gw and proto == policy.IP_PROTO_TCP and
        chk.action == .allow);
    ziguard.cover(valid_hdr and is_gw and proto == policy.IP_PROTO_TCP and
        chk.action == .trap_probe);
    ziguard.cover(valid_hdr and is_gw and proto == policy.IP_PROTO_UDP and
        chk.action == .allow);
    ziguard.cover(valid_hdr and is_gw and proto == policy.IP_PROTO_UDP and
        chk.action == .trap_probe);
    ziguard.cover(valid_hdr and is_gw and proto == policy.IP_PROTO_ICMP and
        chk.action == .allow);
    ziguard.cover(valid_hdr and is_gw and proto == policy.IP_PROTO_ICMP and
        chk.action == .trap_probe);
    ziguard.cover(chk.action == .drop_frag and !is_gw);
    ziguard.cover(port_cnt == 0 and is_gw and chk.action == .allow);
    ziguard.cover(port_cnt > guest.MAX_ALLOWED_GW_PORTS and is_gw and
        chk.action == .allow);
    ziguard.cover(dm == .allowed_edge);
    ziguard.cover(dm == .unauthorized);
    ziguard.cover(fb != null);
}
