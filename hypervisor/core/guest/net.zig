// M-mode Hierarchical L2 Ethernet Switch Routing for Guest VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const emulation = @import("emulation");
const guest_mod = @import("../guest.zig");
const pcore = @import("../pcore.zig");
const sbi_core = @import("../sbi.zig");
const sbi = @import("interface").sbi;
pub const inspect = @import("net/inspect.zig");

pub const ETH_HEADER_LEN = inspect.ETH_HEADER_LEN;
pub const VIRTIO_NET_IRQ: u32 = 5;
const ETH_TYPE_OFFSET = inspect.ETH_TYPE_OFFSET;
const ETH_TYPE_ARP = inspect.ETH_TYPE_ARP;
const IP_PROTO_TCP = inspect.IP_PROTO_TCP;
const PORT_SSH = inspect.PORT_SSH;
const PORT_LLM_PROXY = inspect.PORT_LLM_PROXY;
const TCP_SYN_BIT = inspect.TCP_SYN_BIT;
const ARP_THA_OFFSET = inspect.ARP_THA_OFFSET;
const ARP_THA_END = inspect.ARP_THA_END;
const LOCAL_ADMIN_MAC_PREFIX = inspect.LOCAL_ADMIN_MAC_PREFIX;
const BYTE_MASK = inspect.BYTE_MASK;

pub const NetPort = enum { downstream_switch, upstream_nic };

pub fn deliverToChildUpstream(
    target: *guest_mod.Guest,
    frame: []const u8,
) void {
    const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
    if (frame.len < ETH_HEADER_LEN or frame.len > guest_mod.MAX_PACKET_LEN) {
        return;
    }
    if (target.net_dev.isRxReady()) {
        const rx = target.net_dev.deliverRxFrameNotify(frame);
        if (rx.delivered) {
            guest_mod.tripwire_mod.recordGuestRx(target, frame.len);
        }
        if (rx.delivered and rx.notify) {
            target.pic.setPending(VIRTIO_NET_IRQ);
            var it = target.vcores.start;
            while (it) |node| : (it = node.next) {
                const vc = node.contents;
                if (vc.exec_path == .native) {
                    _ = @atomicRmw(
                        usize,
                        &vc.getNativeMachine().hvip,
                        .Or,
                        riscv.HVIP.VSEIP,
                        .acq_rel,
                    );
                    if (!builtin.is_test) {
                        if (vc.getRunningCpu()) |cpu| {
                            pcore.sendIpiToCpu(cpu);
                        }
                    }
                }
            }
            target.wakeBlockedVcores();
        }
        return;
    }
    var scratch: [guest_mod.MAX_PACKET_LEN]u8 = undefined;
    @memcpy(scratch[0..frame.len], frame);
    const hi: u8 = @intCast((target.local_cid >> 8) & BYTE_MASK);
    const lo: u8 = @intCast(target.local_cid & BYTE_MASK);
    const cid_self_lo: u8 = @intCast(guest_mod.CID_SELF & BYTE_MASK);
    const target_mac = [6]u8{ LOCAL_ADMIN_MAC_PREFIX, 0, 0, 0, hi, lo };
    const self_mac = [6]u8{
        LOCAL_ADMIN_MAC_PREFIX,
        0,
        0,
        0,
        0,
        cid_self_lo,
    };
    if (std.mem.eql(u8, scratch[0..6], &target_mac)) {
        @memcpy(scratch[0..6], &self_mac);
    }
    const eth_type = (@as(u16, scratch[ETH_TYPE_OFFSET]) << 8) |
        scratch[ETH_TYPE_OFFSET + 1];
    if (eth_type == ETH_TYPE_ARP and frame.len >= ARP_THA_END and
        std.mem.eql(u8, scratch[ARP_THA_OFFSET..ARP_THA_END], &target_mac))
    {
        @memcpy(scratch[ARP_THA_OFFSET..ARP_THA_END], &self_mac);
    }
    guest_mod.tripwire_mod.recordGuestRx(target, frame.len);
    sbi_core.deliverToQueue(target, &target.net_rx, scratch[0..frame.len]);
}

pub fn deliverToParentDownstream(
    parent: *guest_mod.Guest,
    frame: []const u8,
) void {
    sbi_core.deliverToQueue(parent, &parent.net_rx, frame);
}

pub fn routeEthernetFrameOnPort(
    g: *guest_mod.Guest,
    pkt_buf: []u8,
    dest_cid: usize,
    port: NetPort,
) bool {
    if (pkt_buf.len < ETH_HEADER_LEN or
        pkt_buf.len > guest_mod.MAX_PACKET_LEN)
    {
        return false;
    }
    if (g.isNetIsolated()) return false;
    const cmod = guest_mod.containment_mod;
    if (cmod.effectiveContainmentMode(g) == .jail) return false;

    const self_upstream = g.getNetUpstreamCid();
    const allow_up = (port == .upstream_nic) or !g.net_dev.isRxReady();
    if (dest_cid == 0) {
        if (g.hasParent() and allow_up) {
            if (!inspect.sanitizeUpwardChildFrameInPlace(g, pkt_buf)) {
                return false;
            }
        }
        if (port == .downstream_switch) {
            const s = g.tree_lock.lock();
            defer g.tree_lock.unlock(s);
            var it = g.children.start;
            while (it) |node| : (it = node.next) {
                const ch = node.contents;
                if (ch.loadState() == .valid and !ch.isNetIsolated() and
                    ch.getNetUpstreamCid() == 0 and
                    cmod.effectiveContainmentMode(ch) != .jail)
                {
                    deliverToChildUpstream(ch, pkt_buf);
                }
            }
        }
        if (allow_up) {
            if (g.acquireParent()) |p| {
                defer p.releaseRef();
                if (self_upstream == 0 and !p.isNetIsolated() and
                    cmod.effectiveContainmentMode(p) != .jail)
                {
                    deliverToParentDownstream(p, pkt_buf);
                }
                const ps = p.tree_lock.lock();
                defer p.tree_lock.unlock(ps);
                var pit = p.children.start;
                while (pit) |node| : (pit = node.next) {
                    const sib = node.contents;
                    if (sib != g and sib.loadState() == .valid and
                        !sib.isNetIsolated() and
                        cmod.effectiveContainmentMode(sib) != .jail and
                        (sib.local_cid == self_upstream or
                            sib.getNetUpstreamCid() == g.local_cid))
                    {
                        deliverToChildUpstream(sib, pkt_buf);
                    }
                }
            }
        }
        return true;
    } else if (dest_cid == guest_mod.CID_SELF and g.hasParent() and allow_up) {
        if (self_upstream != 0) return false;
        if (!inspect.sanitizeUpwardChildFrameInPlace(g, pkt_buf)) return false;
        if (g.acquireParent()) |p| {
            defer p.releaseRef();
            if (!p.isNetIsolated() and
                cmod.effectiveContainmentMode(p) != .jail)
            {
                deliverToParentDownstream(p, pkt_buf);
            }
        }
        return true;
    } else if (dest_cid >= guest_mod.CID_FIRST_CHILD) {
        if (port == .downstream_switch) {
            if (g.acquireGuestByCid(dest_cid)) |target| {
                defer target.releaseRef();
                const ok = !target.isNetIsolated() and
                    target.getNetUpstreamCid() == 0 and
                    cmod.effectiveContainmentMode(target) != .jail;
                if (!ok) return false;
                deliverToChildUpstream(target, pkt_buf);
                return true;
            }
        }
        if (allow_up) {
            if (g.acquireParent()) |p| {
                defer p.releaseRef();
                if (p.acquireGuestByCid(dest_cid)) |target| {
                    defer target.releaseRef();
                    const allowed = target != g and !target.isNetIsolated() and
                        cmod.effectiveContainmentMode(target) != .jail and
                        (dest_cid == self_upstream or
                            target.getNetUpstreamCid() == g.local_cid);
                    if (!allowed) {
                        if (dest_cid != g.local_cid and !g.isNetRouter()) {
                            guest_mod.tripwire_mod.recordSpoofDrop(g);
                            guest_mod.tripwire_mod.recordLateralProbe(
                                g,
                                dest_cid,
                            );
                        }
                        return false;
                    }
                    if (!inspect.sanitizeUpwardChildFrameInPlace(g, pkt_buf)) {
                        return false;
                    }
                    deliverToChildUpstream(target, pkt_buf);
                    return true;
                } else if (dest_cid != g.local_cid and
                    dest_cid != self_upstream and !g.isNetRouter())
                {
                    guest_mod.tripwire_mod.recordSpoofDrop(g);
                    guest_mod.tripwire_mod.recordLateralProbe(g, dest_cid);
                }
            }
        }
    }
    return false;
}

pub fn routeEthernetFrame(
    g: *guest_mod.Guest,
    pkt_buf: []u8,
    dest_cid: usize,
) bool {
    return routeEthernetFrameOnPort(g, pkt_buf, dest_cid, .downstream_switch);
}

pub fn onVirtioNetTx(ctx: *anyopaque, frame: []const u8) void {
    const g: *guest_mod.Guest = @ptrCast(@alignCast(ctx));
    if (frame.len < ETH_HEADER_LEN or frame.len > guest_mod.MAX_PACKET_LEN) {
        return;
    }
    var scratch: [guest_mod.MAX_PACKET_LEN]u8 = undefined;
    @memcpy(scratch[0..frame.len], frame);
    var dst_cid: usize = 0;
    if (frame.len >= ETH_HEADER_LEN and (frame[0] & 1) == 0 and
        frame[0] == LOCAL_ADMIN_MAC_PREFIX and
        frame[1] == 0 and frame[2] == 0 and frame[3] == 0)
    {
        dst_cid = (@as(usize, frame[4]) << 8) | frame[5];
    }
    _ = routeEthernetFrameOnPort(
        g,
        scratch[0..frame.len],
        dst_cid,
        .upstream_nic,
    );
}

/// Validates and delivers VirtIO-vsock packets on direct parent-child edges.
pub fn routeVsockPacket(
    src_dev: *emulation.VirtioVsock,
    hdr: *const emulation.VirtioVsockHdr,
    payload: []const u8,
) bool {
    const mem = src_dev.mem orelse return false;
    const g: *guest_mod.Guest = @ptrCast(@alignCast(mem.ctx));
    if (g.isNetIsolated()) return false;
    const cmod = guest_mod.containment_mod;
    if (cmod.effectiveContainmentMode(g) == .jail) return false;

    const self_upstream = g.getNetUpstreamCid();
    const dst: usize = std.math.cast(usize, hdr.dst_cid) orelse return false;
    var target_ref: ?*guest_mod.Guest = null;
    defer if (target_ref) |tr| tr.releaseRef();
    var auth_src_cid: u64 = g.local_cid;

    if (dst == sbi.CID_PARENT or (dst == sbi.CID_SELF and g.hasParent())) {
        if (self_upstream != 0) return false;
        target_ref = g.acquireParent();
    } else if (dst >= sbi.CID_FIRST_CHILD) {
        if (g.acquireGuestByCid(dst)) |child| {
            if (child.getNetUpstreamCid() != 0) {
                child.releaseRef();
                return false;
            }
            target_ref = child;
            auth_src_cid = sbi.CID_PARENT;
        }
    }
    const tgt = target_ref orelse return false;
    if (tgt.isNetIsolated() or cmod.effectiveContainmentMode(tgt) == .jail) {
        return false;
    }
    var authentic_hdr = hdr.*;
    authentic_hdr.src_cid = auth_src_cid;
    authentic_hdr.len = @truncate(payload.len);
    return tgt.vsock.deliverRxPacket(&authentic_hdr, payload);
}

test "guest/net: jail isolation, MAC/ARP stamp, IPv6 drop, & probes" {
    _ = inspect;
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const physmem = @import("../physmem.zig");
    const quota_mod = @import("quota.zig");
    const scheduler = @import("../scheduler.zig");
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(testing.allocator, 256);
    defer phys.deinit();

    const parent = try guest_mod.createGuest(
        testing.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer parent.deinit();
    const child = try parent.createChild(false, .riscv64, 1);
    defer child.deinit();

    var arp: [42]u8 = @splat(0);
    @memset(arp[0..6], 0xff);
    @memcpy(arp[6..12], &[_]u8{ 0x06, 0x11, 0x22, 0x33, 0x44, 0x55 });
    arp[12] = 0x08;
    arp[13] = 0x06;
    arp[15] = 1;
    arp[16] = 0x08;
    arp[18] = 6;
    arp[19] = 4;
    arp[21] = 1;
    @memcpy(arp[22..28], &[_]u8{ 0x06, 0xaa, 0xbb, 0xcc, 0xdd, 0xee });
    try testing.expect(routeEthernetFrame(child, &arp, 0));

    var rx: [64]u8 = @splat(0);
    const n = parent.net_rx.pop(&rx) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 42), n);
    try testing.expectEqual(@as(u8, 0x02), rx[6]);
    try testing.expectEqual(@as(u8, @truncate(child.local_cid)), rx[11]);
    try testing.expectEqualSlices(u8, rx[6..12], rx[22..28]);

    var vlan: [32]u8 = @splat(0);
    vlan[12] = 0x81;
    vlan[13] = 0x00;
    try testing.expect(!routeEthernetFrame(child, &vlan, 0));
    var runt: [13]u8 = @splat(0);
    try testing.expect(!routeEthernetFrame(parent, &runt, child.local_cid));
    onVirtioNetTx(parent, &runt);
    try testing.expectEqual(@as(usize, 0), child.net_rx.getCount());

    var hdr = emulation.VirtioVsockHdr{
        .src_cid = 999,
        .dst_cid = child.local_cid,
        .src_port = 100,
        .dst_port = 200,
        .len = 2,
        .type = 1,
        .op = 5,
        .flags = 0,
        .buf_alloc = 4096,
        .fwd_cnt = 0,
    };
    const peer = try parent.createChild(false, .riscv64, 1);
    defer peer.deinit();
    child.setNetUpstreamCid(peer.local_cid);
    hdr.dst_cid = peer.local_cid;
    try testing.expect(!routeVsockPacket(&child.vsock, &hdr, "no"));

    child.setNetUpstreamCid(0);
    hdr.dst_cid = sbi.CID_PARENT;
    _ = routeVsockPacket(&child.vsock, &hdr, "up");
    hdr.dst_cid = child.local_cid;
    _ = routeVsockPacket(&parent.vsock, &hdr, "dn");

    const chi: u8 = @intCast((child.local_cid >> 8) & BYTE_MASK);
    const clo: u8 = @intCast(child.local_cid & BYTE_MASK);
    const ch_mac = [_]u8{ LOCAL_ADMIN_MAC_PREFIX, 0, 0, 0, chi, clo };
    const self_lo: u8 = @intCast(guest_mod.CID_SELF & BYTE_MASK);
    const self_mac = [_]u8{ LOCAL_ADMIN_MAC_PREFIX, 0, 0, 0, 0, self_lo };
    var uni_arp: [42]u8 = @splat(0);
    @memcpy(uni_arp[0..6], &ch_mac);
    @memcpy(uni_arp[6..12], &self_mac);
    uni_arp[12] = 0x08;
    uni_arp[13] = 0x06;
    uni_arp[15] = 1;
    uni_arp[16] = 0x08;
    uni_arp[18] = 6;
    uni_arp[19] = 4;
    uni_arp[21] = 1;
    @memcpy(uni_arp[ARP_THA_OFFSET..ARP_THA_END], &ch_mac);
    deliverToChildUpstream(child, &uni_arp);
    const un = child.net_rx.pop(&rx) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 42), un);
    try testing.expectEqualSlices(u8, &self_mac, rx[0..6]);
    try testing.expectEqualSlices(
        u8,
        &self_mac,
        rx[ARP_THA_OFFSET..ARP_THA_END],
    );

    @memset(uni_arp[0..6], 0xff);
    deliverToChildUpstream(child, &uni_arp);
    const bn = child.net_rx.pop(&rx) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 42), bn);
    try testing.expectEqualSlices(
        u8,
        &[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
        rx[0..6],
    );

    var syn_pkt: [54]u8 = @splat(0);
    syn_pkt[12] = 0x08;
    syn_pkt[13] = 0x00;
    syn_pkt[14] = 0x45;
    syn_pkt[23] = IP_PROTO_TCP;
    @memcpy(syn_pkt[26..30], &[_]u8{ 10, 0, 3, 2 });
    @memcpy(syn_pkt[30..34], &[_]u8{ 10, 0, 3, 1 });
    syn_pkt[36] = 0;
    syn_pkt[37] = PORT_SSH;
    syn_pkt[47] = TCP_SYN_BIT;
    try testing.expect(!routeEthernetFrame(child, &syn_pkt, 0));
    try testing.expectEqual(
        @as(u16, 2),
        guest_mod.tripwire_mod.loadSecurityTrapCount(child),
    );
    syn_pkt[36] = @intCast(PORT_LLM_PROXY >> 8);
    syn_pkt[37] = @intCast(PORT_LLM_PROXY & 0xff);
    try testing.expect(routeEthernetFrame(child, &syn_pkt, 0));
    @memcpy(syn_pkt[30..34], &[_]u8{ 140, 82, 113, 4 });
    syn_pkt[36] = 0;
    syn_pkt[37] = PORT_SSH;
    try testing.expect(routeEthernetFrame(child, &syn_pkt, 0));

    // Jailed children are completely cut off from L2 upward and vsock.
    guest_mod.containment_mod.setGuestContainmentMode(child, .jail);
    try testing.expect(!routeEthernetFrame(child, &arp, 0));
    try testing.expect(!routeEthernetFrame(child, &syn_pkt, 0));
    hdr.dst_cid = sbi.CID_PARENT;
    try testing.expect(!routeVsockPacket(&child.vsock, &hdr, "no"));
    hdr.dst_cid = child.local_cid;
    try testing.expect(!routeVsockPacket(&parent.vsock, &hdr, "no"));
}
