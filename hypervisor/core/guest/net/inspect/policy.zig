// Pure packet-header parsing, gateway transport allowlist, anti-spoof, and
// lateral-peer classification kernels for M-mode frame inspection.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest_mod = @import("../../../guest.zig");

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

pub const GatewayAction = enum { allow, drop_frag, trap_probe };

pub const GatewayCheck = struct {
    action: GatewayAction,
    port: u16,
};

pub const FrameVerdict = union(enum) {
    allow,
    spoof: struct { subcode: u32, detail: usize },
    drop_frag,
    trap_probe: u16,
};

pub const DirectSiblingMatch = union(enum) {
    none,
    allowed_edge,
    unauthorized: usize,
};

/// Derives the deterministic locally-administered Diosix L2 MAC for `cid`.
pub fn deriveGuestMac(cid: usize) [6]u8 {
    const hi: u8 = @intCast((cid >> 8) & BYTE_MASK);
    const lo: u8 = @intCast(cid & BYTE_MASK);
    return .{ LOCAL_ADMIN_MAC_PREFIX, 0, 0, 0, hi, lo };
}

pub fn readBeU16(raw: []const u8, off: usize) ?u16 {
    if (off > raw.len or raw.len - off < 2) return null;
    return (@as(u16, raw[off]) << 8) | raw[off + 1];
}

pub fn readBeU32(raw: []const u8, off: usize) ?u32 {
    if (off > raw.len or raw.len - off < 4) return null;
    return std.mem.readInt(u32, raw[off..][0..4], .big);
}

pub fn isConfiguredGatewayBe(
    dst_be: u32,
    child_gw: u32,
    parent_ip: u32,
) bool {
    if (child_gw != 0 and dst_be == child_gw) return true;
    if (parent_ip != 0 and dst_be == parent_ip) return true;
    if (child_gw != 0) return false;
    const b0: u8 = @truncate(dst_be >> 24);
    const b1: u8 = @truncate(dst_be >> 16);
    const b3: u8 = @truncate(dst_be);
    return b0 == 10 and b1 == 0 and b3 == 1;
}

pub fn isSameBridgeSubnetBe(dst_be: u32, gw: u32, own_ip: u32) bool {
    if (gw != 0) {
        return dst_be != gw and (dst_be & 0xffff_ff00) == (gw & 0xffff_ff00);
    }
    if (own_ip != 0) {
        return (dst_be & 0xffff_ff00) == (own_ip & 0xffff_ff00);
    }
    const b0: u8 = @truncate(dst_be >> 24);
    const b1: u8 = @truncate(dst_be >> 16);
    const b2: u8 = @truncate(dst_be >> 8);
    return b0 == 10 and b1 == 0 and b2 >= 3;
}

pub fn isDhcpClientRequest(raw: []const u8, ihl: usize) bool {
    if (ihl < IPV4_MIN_HDR_LEN or ihl > 60) return false;
    if (raw.len < ETH_HEADER_LEN + ihl) return false;
    if (raw[IPV4_PROTO_OFFSET] != IP_PROTO_UDP) return false;
    const udp_off = ETH_HEADER_LEN + ihl;
    if (raw.len < udp_off + UDP_MIN_LEN) return false;
    const sport = readBeU16(raw, udp_off) orelse return false;
    const dport = readBeU16(raw, udp_off + 2) orelse return false;
    return sport == PORT_BOOTP_CLIENT and dport == PORT_BOOTP_SERVER;
}

/// Evaluates gateway-bound IPv4 frames against the parent-configured allowed
/// gateway TCP/UDP port allowlist and tiny/overlapping TCP fragment evasion.
pub fn checkGatewayTransportAndFrag(
    raw: []const u8,
    ihl: usize,
    is_gw: bool,
    allowed_ports: *const [guest_mod.MAX_ALLOWED_GW_PORTS]u16,
    allowed_count: *const u8,
) GatewayCheck {
    if (ihl < IPV4_MIN_HDR_LEN or ihl > 60 or raw.len < ETH_HEADER_LEN + ihl) {
        return .{ .action = .trap_probe, .port = 0 };
    }
    const proto = raw[IPV4_PROTO_OFFSET];
    const frag_word = readBeU16(raw, IPV4_FRAG_OFFSET) orelse {
        return .{ .action = .trap_probe, .port = 0 };
    };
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
        const dst_port = readBeU16(raw, tcp_off + TCP_DST_PORT_OFFSET) orelse {
            return .{ .action = .trap_probe, .port = 0 };
        };
        if (guest_mod.isGatewayPortAllowedRaw(
            allowed_ports,
            allowed_count,
            dst_port,
        )) {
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
        const dst_port = readBeU16(raw, udp_off + 2) orelse {
            return .{ .action = .trap_probe, .port = 0 };
        };
        if (!guest_mod.isGatewayPortAllowedRaw(
            allowed_ports,
            allowed_count,
            dst_port,
        )) {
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

pub fn validateChildArpFrame(
    raw: []const u8,
    is_router: bool,
    assigned_ip: u32,
) FrameVerdict {
    if (raw.len < ARP_FULL_LEN) {
        return .{ .spoof = .{ .subcode = ETH_TYPE_ARP, .detail = raw.len } };
    }
    const htype = readBeU16(raw, ARP_HTYPE_OFFSET) orelse 0;
    const ptype = readBeU16(raw, ARP_PTYPE_OFFSET) orelse 0;
    if (htype != 1 or ptype != ETH_TYPE_IPV4 or
        raw[ARP_HLEN_OFFSET] != 6 or raw[ARP_PLEN_OFFSET] != 4)
    {
        return .{ .spoof = .{ .subcode = ETH_TYPE_ARP, .detail = raw.len } };
    }
    const oper = readBeU16(raw, ARP_OPER_OFFSET) orelse 0;
    if (oper != ARP_OPER_REQUEST and oper != ARP_OPER_REPLY) {
        return .{ .spoof = .{ .subcode = ETH_TYPE_ARP, .detail = oper } };
    }
    if (!is_router) {
        const spa = readBeU32(raw, ARP_SPA_OFFSET) orelse 0;
        const dad_ok = (oper == ARP_OPER_REQUEST and spa == 0);
        if ((assigned_ip == 0 and !dad_ok) or
            (assigned_ip != 0 and spa != assigned_ip and !dad_ok))
        {
            return .{ .spoof = .{ .subcode = ETH_TYPE_ARP, .detail = spa } };
        }
    }
    return .allow;
}

pub fn validateChildIpv4Frame(
    raw: []const u8,
    is_router: bool,
    assigned_ip: u32,
    child_gw: u32,
    parent_ip: u32,
    allowed_ports: *const [guest_mod.MAX_ALLOWED_GW_PORTS]u16,
    allowed_count: *const u8,
) FrameVerdict {
    if (raw.len < ETH_HEADER_LEN + IPV4_MIN_HDR_LEN or
        (raw[ETH_HEADER_LEN] >> 4) != 4)
    {
        return .{ .spoof = .{ .subcode = ETH_TYPE_IPV4, .detail = raw.len } };
    }
    const ihl = @as(usize, raw[ETH_HEADER_LEN] & IPV4_IHL_WORDS_MASK) * 4;
    if (ihl < IPV4_MIN_HDR_LEN or raw.len < ETH_HEADER_LEN + ihl) {
        return .{ .spoof = .{ .subcode = ETH_TYPE_IPV4, .detail = ihl } };
    }
    const tot_len = readBeU16(raw, IPV4_TOTLEN_OFFSET) orelse 0;
    if (tot_len < ihl or ETH_HEADER_LEN + @as(usize, tot_len) > raw.len) {
        return .{ .spoof = .{ .subcode = ETH_TYPE_IPV4, .detail = tot_len } };
    }
    const eff_len = @min(raw.len, ETH_HEADER_LEN + @as(usize, tot_len));
    const eff_raw = raw[0..eff_len];
    const dst_ip = readBeU32(eff_raw, IPV4_DST_OFFSET) orelse 0;
    if (!is_router) {
        const src_ip = readBeU32(eff_raw, IPV4_SRC_OFFSET) orelse 0;
        const dhcp_ok = src_ip == 0 and dst_ip == 0xffff_ffff and
            isDhcpClientRequest(eff_raw, ihl);
        if ((assigned_ip == 0 and !dhcp_ok) or
            (assigned_ip != 0 and src_ip != assigned_ip and !dhcp_ok))
        {
            return .{
                .spoof = .{ .subcode = ETH_TYPE_IPV4, .detail = src_ip },
            };
        }
    }
    const is_gw = isConfiguredGatewayBe(dst_ip, child_gw, parent_ip);
    const chk = checkGatewayTransportAndFrag(
        eff_raw,
        ihl,
        is_gw,
        allowed_ports,
        allowed_count,
    );
    return switch (chk.action) {
        .allow => .allow,
        .drop_frag => .drop_frag,
        .trap_probe => .{ .trap_probe = chk.port },
    };
}

/// Extracts the target IPv4 address (big-endian u32) from an ARP Request/Reply
/// or IPv4 frame without risking out-of-bounds reads on truncated frames.
pub fn extractLateralTargetIpv4(raw: []const u8) ?u32 {
    if (raw.len < ETH_HEADER_LEN) return null;
    const eth_type = readBeU16(raw, ETH_TYPE_OFFSET) orelse return null;
    if (eth_type == ETH_TYPE_ARP and raw.len >= ARP_FULL_LEN) {
        const oper = readBeU16(raw, ARP_OPER_OFFSET) orelse return null;
        if (oper != ARP_OPER_REQUEST and oper != ARP_OPER_REPLY) return null;
        return readBeU32(raw, ARP_TPA_OFFSET);
    }
    if (eth_type == ETH_TYPE_IPV4 and
        raw.len >= ETH_HEADER_LEN + IPV4_MIN_HDR_LEN and
        (raw[ETH_HEADER_LEN] >> 4) == 4)
    {
        return readBeU32(raw, IPV4_DST_OFFSET);
    }
    return null;
}

/// Classifies one sibling table entry against a target IPv4 address.
pub fn classifyDirectSiblingEntry(
    is_same_guest: bool,
    sib_valid: bool,
    sib_ip: u32,
    dst_be: u32,
    self_local_cid: usize,
    self_upstream_cid: usize,
    sib_local_cid: usize,
    sib_upstream_cid: usize,
) DirectSiblingMatch {
    if (is_same_guest or !sib_valid or sib_ip == 0 or sib_ip != dst_be) {
        return .none;
    }
    if (sib_local_cid == self_upstream_cid or
        sib_upstream_cid == self_local_cid)
    {
        return .allowed_edge;
    }
    return .{ .unauthorized = sib_local_cid };
}

/// Fallback bridge-subnet heuristic for probes targeting an unassigned peer IP.
pub fn classifyFallbackLateralCid(
    dst_be: u32,
    self_local_cid: usize,
    self_upstream_cid: usize,
    child_gw: u32,
    own_ip: u32,
    peer_upstream_is_self: bool,
) ?usize {
    if (!isSameBridgeSubnetBe(dst_be, child_gw, own_ip)) return null;
    const last_oct: u8 = @truncate(dst_be);
    if (last_oct == 255) return null;
    const cand_cid: usize = last_oct;
    if (cand_cid < guest_mod.CID_FIRST_CHILD) return null;
    if (cand_cid == self_local_cid or cand_cid == self_upstream_cid) {
        return null;
    }
    if (peer_upstream_is_self) return null;
    return cand_cid;
}
