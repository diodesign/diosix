// M-mode Frame Inspection, Port-Probe, L2-Spoof, and Lateral Scan Sensors.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest_mod = @import("../../guest.zig");
pub const policy = @import("inspect/policy.zig");

pub const ETH_HEADER_LEN = policy.ETH_HEADER_LEN;
pub const ETH_SRC_MAC_OFFSET = policy.ETH_SRC_MAC_OFFSET;
pub const ETH_TYPE_OFFSET = policy.ETH_TYPE_OFFSET;
pub const ETH_TYPE_IPV4 = policy.ETH_TYPE_IPV4;
pub const ETH_TYPE_ARP = policy.ETH_TYPE_ARP;

pub const IPV4_MIN_HDR_LEN = policy.IPV4_MIN_HDR_LEN;
pub const IPV4_IHL_WORDS_MASK = policy.IPV4_IHL_WORDS_MASK;
pub const IPV4_TOTLEN_OFFSET = policy.IPV4_TOTLEN_OFFSET;
pub const IPV4_FRAG_OFFSET = policy.IPV4_FRAG_OFFSET;
pub const IPV4_MF_BIT = policy.IPV4_MF_BIT;
pub const IPV4_FRAG_OFF_MASK = policy.IPV4_FRAG_OFF_MASK;
pub const IPV4_PROTO_OFFSET = policy.IPV4_PROTO_OFFSET;
pub const IPV4_SRC_OFFSET = policy.IPV4_SRC_OFFSET;
pub const IPV4_DST_OFFSET = policy.IPV4_DST_OFFSET;
pub const IPV4_DST_END = policy.IPV4_DST_END;

pub const IP_PROTO_ICMP = policy.IP_PROTO_ICMP;
pub const IP_PROTO_TCP = policy.IP_PROTO_TCP;
pub const IP_PROTO_UDP = policy.IP_PROTO_UDP;
pub const ICMP_MIN_LEN = policy.ICMP_MIN_LEN;
pub const ICMP_TYPE_ECHO_REPLY = policy.ICMP_TYPE_ECHO_REPLY;
pub const ICMP_TYPE_DEST_UNREACH = policy.ICMP_TYPE_DEST_UNREACH;
pub const ICMP_CODE_FRAG_NEEDED = policy.ICMP_CODE_FRAG_NEEDED;
pub const TCP_MIN_SCAN_LEN = policy.TCP_MIN_SCAN_LEN;
pub const TCP_DST_PORT_OFFSET = policy.TCP_DST_PORT_OFFSET;
pub const TCP_FLAGS_OFFSET = policy.TCP_FLAGS_OFFSET;
pub const TCP_SYN_BIT = policy.TCP_SYN_BIT;
pub const TCP_RST_BIT = policy.TCP_RST_BIT;
pub const TCP_ACK_BIT = policy.TCP_ACK_BIT;
pub const UDP_MIN_LEN = policy.UDP_MIN_LEN;
pub const PORT_SSH = policy.PORT_SSH;
pub const PORT_DNS = policy.PORT_DNS;
pub const PORT_BOOTP_SERVER = policy.PORT_BOOTP_SERVER;
pub const PORT_BOOTP_CLIENT = policy.PORT_BOOTP_CLIENT;
pub const PORT_PKG_PROXY = policy.PORT_PKG_PROXY;
pub const PORT_LLM_PROXY = policy.PORT_LLM_PROXY;
pub const PORT_BOARD = policy.PORT_BOARD;
pub const PORT_SWARM = policy.PORT_SWARM;
pub const EPHEMERAL_PORT_MIN = policy.EPHEMERAL_PORT_MIN;
pub const EPHEMERAL_PORT_MAX = policy.EPHEMERAL_PORT_MAX;

pub const ARP_HTYPE_OFFSET = policy.ARP_HTYPE_OFFSET;
pub const ARP_PTYPE_OFFSET = policy.ARP_PTYPE_OFFSET;
pub const ARP_HLEN_OFFSET = policy.ARP_HLEN_OFFSET;
pub const ARP_PLEN_OFFSET = policy.ARP_PLEN_OFFSET;
pub const ARP_OPER_OFFSET = policy.ARP_OPER_OFFSET;
pub const ARP_OPER_REQUEST = policy.ARP_OPER_REQUEST;
pub const ARP_OPER_REPLY = policy.ARP_OPER_REPLY;
pub const ARP_SHA_OFFSET = policy.ARP_SHA_OFFSET;
pub const ARP_SPA_OFFSET = policy.ARP_SPA_OFFSET;
pub const ARP_THA_OFFSET = policy.ARP_THA_OFFSET;
pub const ARP_THA_END = policy.ARP_THA_END;
pub const ARP_TPA_OFFSET = policy.ARP_TPA_OFFSET;
pub const ARP_FULL_LEN = policy.ARP_FULL_LEN;
pub const LOCAL_ADMIN_MAC_PREFIX = policy.LOCAL_ADMIN_MAC_PREFIX;
pub const BYTE_MASK = policy.BYTE_MASK;

/// Stamps authentic L2 source MAC (and ARP SHA when ARP) in place.
pub fn stampAuthenticSourceMac(pkt: []u8, local_cid: usize) bool {
    if (pkt.len < ETH_HEADER_LEN) return false;
    const mac = policy.deriveGuestMac(local_cid);
    for (0..6) |i| pkt[ETH_SRC_MAC_OFFSET + i] = mac[i];
    const eth_type = policy.readBeU16(pkt, ETH_TYPE_OFFSET) orelse return false;
    if (eth_type == ETH_TYPE_ARP) {
        if (pkt.len < ARP_FULL_LEN) return false;
        for (0..6) |i| pkt[ARP_SHA_OFFSET + i] = mac[i];
    }
    return true;
}

/// Core lateral-scan detector: extracts ARP/IPv4 target IP and checks direct
/// siblings first, then falls back to bridge-subnet peer detection.
pub fn detectUnauthorizedLateralCidWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    raw: []const u8,
) ?usize {
    const dst_be = policy.extractLateralTargetIpv4(raw) orelse return null;
    if (Ops.isRouter(ctx)) return null;
    if (dst_be == 0 or dst_be == 0xffff_ffff) return null;
    const own_ip = Ops.assignedIp(ctx);
    if (dst_be == own_ip) return null;
    const child_gw = Ops.childGw(ctx);
    const parent_ip = Ops.parentIp(ctx);
    if (policy.isConfiguredGatewayBe(dst_be, child_gw, parent_ip)) return null;

    switch (Ops.findDirectSiblingByIp(ctx, dst_be)) {
        .allowed_edge => return null,
        .unauthorized => |cid| return cid,
        .none => {},
    }

    if (!policy.isSameBridgeSubnetBe(dst_be, child_gw, own_ip)) return null;
    const last_oct: u8 = @truncate(dst_be);
    if (last_oct == 255) return null;
    const cand_cid: usize = last_oct;
    const self_cid = Ops.localCid(ctx);
    const self_up = Ops.upstreamCid(ctx);
    if (cand_cid < guest_mod.CID_FIRST_CHILD or cand_cid == self_cid or
        cand_cid == self_up)
    {
        return null;
    }
    const peer_up_self = Ops.peerUpstreamIsSelf(ctx, cand_cid);
    return policy.classifyFallbackLateralCid(
        dst_be,
        self_cid,
        self_up,
        child_gw,
        own_ip,
        peer_up_self,
    );
}

/// Core upward frame sanitizer: fail-closed EtherType/ARP/IPv4/gateway-port
/// validation, lateral-probe blocking, and unspoofable L2/ARP MAC stamping.
pub fn sanitizeUpwardChildFrameWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    pkt: []u8,
) bool {
    if (pkt.len < ETH_HEADER_LEN or pkt.len > guest_mod.MAX_PACKET_LEN) {
        return false;
    }
    const eth_type = policy.readBeU16(pkt, ETH_TYPE_OFFSET) orelse return false;
    const verdict: policy.FrameVerdict = if (eth_type == ETH_TYPE_ARP)
        policy.validateChildArpFrame(
            pkt,
            Ops.isRouter(ctx),
            Ops.assignedIp(ctx),
        )
    else if (eth_type == ETH_TYPE_IPV4)
        policy.validateChildIpv4Frame(
            pkt,
            Ops.isRouter(ctx),
            Ops.assignedIp(ctx),
            Ops.childGw(ctx),
            Ops.parentIp(ctx),
            Ops.allowedPortsPtr(ctx),
            Ops.allowedPortCountPtr(ctx),
        )
    else
        .{ .spoof = .{ .subcode = eth_type, .detail = pkt.len } };

    switch (verdict) {
        .allow => {},
        .spoof => |sp| {
            Ops.trapSpoof(ctx, sp.subcode, sp.detail);
            return false;
        },
        .drop_frag => {
            Ops.recordSpoofDrop(ctx);
            return false;
        },
        .trap_probe => |port| {
            Ops.trapUpwardProbe(ctx, port);
            return false;
        },
    }

    if (detectUnauthorizedLateralCidWith(Ops, ctx, pkt)) |lat_cid| {
        Ops.recordSpoofDrop(ctx);
        Ops.recordLateralProbe(ctx, lat_cid);
        return false;
    }

    if (!stampAuthenticSourceMac(pkt, Ops.localCid(ctx))) return false;
    Ops.recordTx(ctx, pkt.len);
    return true;
}

const GuestInspectOps = struct {
    pub const Ctx = *guest_mod.Guest;

    pub fn isRouter(g: Ctx) bool {
        return g.isNetRouter();
    }
    pub fn assignedIp(g: Ctx) u32 {
        return g.getNetAssignedIpv4();
    }
    pub fn childGw(g: Ctx) u32 {
        return g.getNetGatewayIpv4();
    }
    pub fn parentIp(g: Ctx) u32 {
        if (g.acquireParent()) |p| {
            defer p.releaseRef();
            return p.getNetAssignedIpv4();
        }
        return 0;
    }
    pub fn localCid(g: Ctx) usize {
        return g.local_cid;
    }
    pub fn upstreamCid(g: Ctx) usize {
        return g.getNetUpstreamCid();
    }
    pub fn allowedPortsPtr(
        g: Ctx,
    ) *const [guest_mod.MAX_ALLOWED_GW_PORTS]u16 {
        return &g.net_allowed_gw_ports;
    }
    pub fn allowedPortCountPtr(g: Ctx) *const u8 {
        return &g.net_allowed_gw_port_count;
    }
    pub fn findDirectSiblingByIp(
        g: Ctx,
        dst_be: u32,
    ) policy.DirectSiblingMatch {
        const p = g.acquireParent() orelse return .none;
        defer p.releaseRef();
        const s = p.tree_lock.lock();
        defer p.tree_lock.unlock(s);
        const self_up = g.getNetUpstreamCid();
        var it = p.children.start;
        while (it) |node| : (it = node.next) {
            const sib = node.contents;
            const res = policy.classifyDirectSiblingEntry(
                sib == g,
                sib.loadState() == .valid,
                sib.getNetAssignedIpv4(),
                dst_be,
                g.local_cid,
                self_up,
                sib.local_cid,
                sib.getNetUpstreamCid(),
            );
            if (res != .none) return res;
        }
        return .none;
    }
    pub fn peerUpstreamIsSelf(g: Ctx, cand_cid: usize) bool {
        const p = g.acquireParent() orelse return false;
        defer p.releaseRef();
        const peer = p.acquireGuestByCid(cand_cid) orelse return false;
        defer peer.releaseRef();
        return peer.getNetUpstreamCid() == g.local_cid;
    }
    pub fn trapSpoof(g: Ctx, subcode: u32, detail: usize) void {
        guest_mod.tripwire_mod.recordSpoofDrop(g);
        guest_mod.tripwire_mod.recordSecurityTrap(
            g,
            .l2_frame_spoof,
            subcode,
            detail,
            false,
        );
    }
    pub fn trapUpwardProbe(g: Ctx, port: u16) void {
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
    pub fn recordSpoofDrop(g: Ctx) void {
        guest_mod.tripwire_mod.recordSpoofDrop(g);
    }
    pub fn recordLateralProbe(g: Ctx, lat_cid: usize) void {
        guest_mod.tripwire_mod.recordLateralProbe(g, lat_cid);
    }
    pub fn recordTx(g: Ctx, byte_len: usize) void {
        guest_mod.tripwire_mod.recordGuestTx(g, byte_len);
    }
};

/// Returns the unauthorized target sibling CID if `raw` is a child ARP request
/// or reply, or same-subnet IPv4 probe aimed at a non-router sibling.
pub fn detectUnauthorizedLateralCid(
    g: *guest_mod.Guest,
    raw: []const u8,
) ?usize {
    return detectUnauthorizedLateralCidWith(GuestInspectOps, g, raw);
}

/// Validates and stamps authentic source MAC and ARP SHA in-place on `pkt`.
pub fn sanitizeUpwardChildFrameInPlace(
    g: *guest_mod.Guest,
    pkt: []u8,
) bool {
    return sanitizeUpwardChildFrameWith(GuestInspectOps, g, pkt);
}

test "guest/net/inspect: lateral probe, IPv6 drop, fragment, & IP bind" {
    _ = policy;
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
    var arp_copy = arp_req;
    try t.expect(!sanitizeUpwardChildFrameInPlace(c2, &arp_copy));

    var ipv6_pkt: [54]u8 = @splat(0);
    ipv6_pkt[12] = 0x86;
    ipv6_pkt[13] = 0xdd;
    try t.expect(!sanitizeUpwardChildFrameInPlace(c2, &ipv6_pkt));

    var spoof_arp = arp_req;
    spoof_arp[31] = 9;
    spoof_arp[41] = 1;
    try t.expect(!sanitizeUpwardChildFrameInPlace(c2, &spoof_arp));
}
