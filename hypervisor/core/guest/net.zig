// M-mode Hierarchical L2 Ethernet Switch Routing for Guest VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const emulation = @import("emulation");
const guest_mod = @import("../guest.zig");
const sbi_core = @import("../sbi.zig");
const sbi = @import("interface").sbi;

pub const ETH_HEADER_LEN: usize = 14;
const ETH_SRC_MAC_OFFSET: usize = 6;
const ETH_TYPE_OFFSET: usize = 12;
const ETH_TYPE_ARP: u16 = 0x0806;
const ETH_TYPE_VLAN: u16 = 0x8100;
const ETH_TYPE_QINQ: u16 = 0x88a8;
const ETH_TYPE_QINQ_ALT: u16 = 0x9100;
const ARP_MIN_LEN: usize = 28;
const ARP_HLEN_OFFSET: usize = 18;
const ARP_SHA_OFFSET: usize = 22;
const ARP_THA_OFFSET: usize = 32;
const ARP_THA_END: usize = 38;
const LOCAL_ADMIN_MAC_PREFIX: u8 = 0x02;
const BYTE_MASK: usize = 0xff;

pub const NetPort = enum { downstream_switch, upstream_nic };

/// Returns a child-originated Ethernet frame copy with authentic source MAC
/// and ARP sender hardware address stamped to `02:00:00:00:HI:LO`.
fn sanitizeUpwardChildFrame(
    g: *guest_mod.Guest,
    raw: []const u8,
    out: *[guest_mod.MAX_PACKET_LEN]u8,
) ?[]u8 {
    if (raw.len < ETH_HEADER_LEN or raw.len > out.len) return null;
    const eth_type = (@as(u16, raw[ETH_TYPE_OFFSET]) << 8) |
        raw[ETH_TYPE_OFFSET + 1];
    if (eth_type == ETH_TYPE_VLAN or eth_type == ETH_TYPE_QINQ or
        eth_type == ETH_TYPE_QINQ_ALT)
    {
        return null;
    }
    @memcpy(out[0..raw.len], raw);
    const hi: u8 = @intCast((g.local_cid >> 8) & BYTE_MASK);
    const lo: u8 = @intCast(g.local_cid & BYTE_MASK);
    const mac = [6]u8{ LOCAL_ADMIN_MAC_PREFIX, 0, 0, 0, hi, lo };
    @memcpy(out[ETH_SRC_MAC_OFFSET .. ETH_SRC_MAC_OFFSET + 6], &mac);
    if (eth_type == ETH_TYPE_ARP) {
        if (raw.len < ARP_MIN_LEN or raw[ARP_HLEN_OFFSET] != 6) return null;
        @memcpy(out[ARP_SHA_OFFSET .. ARP_SHA_OFFSET + 6], &mac);
    }
    return out[0..raw.len];
}

pub fn deliverToChildUpstream(
    target: *guest_mod.Guest,
    frame: []const u8,
) void {
    const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
    if (target.net_dev.isRxReady()) {
        const rx = target.net_dev.deliverRxFrameNotify(frame);
        if (rx.delivered and rx.notify) {
            target.pic.setPending(5);
            var it = target.vcores.start;
            while (it) |node| : (it = node.next) {
                const vc = node.contents;
                if (vc.exec_path == .native) {
                    vc.getNativeMachine().hvip |= riscv.HVIP.VSEIP;
                }
            }
            target.wakeBlockedVcores();
        }
        return;
    }
    if (frame.len < ETH_HEADER_LEN or frame.len > guest_mod.MAX_PACKET_LEN) {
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
    const is_jailed = guest_mod.containment_mod.effectiveContainmentMode(g) ==
        .jail;
    const self_upstream = g.getNetUpstreamCid();
    const allow_up = (port == .upstream_nic) or !g.net_dev.isRxReady();
    var up_scratch: [guest_mod.MAX_PACKET_LEN]u8 = undefined;
    if (is_jailed) {
        const up_ok = allow_up and (dest_cid == 0 or
            dest_cid == guest_mod.CID_SELF);
        if (!up_ok or self_upstream != 0) return false;
        const p = g.parent orelse return false;
        if (p.isNetIsolated()) return false;
        const up_pkt = sanitizeUpwardChildFrame(g, pkt_buf, &up_scratch) orelse
            return false;
        deliverToParentDownstream(p, up_pkt);
        return true;
    }
    if (dest_cid == 0) {
        const cmod = guest_mod.containment_mod;
        if (port == .downstream_switch) {
            const s = g.tree_lock.lock();
            var it = g.children.start;
            while (it) |node| : (it = node.next) {
                const ch = node.contents;
                if (!ch.isNetIsolated() and ch.getNetUpstreamCid() == 0 and
                    cmod.effectiveContainmentMode(ch) != .jail)
                {
                    deliverToChildUpstream(ch, pkt_buf);
                }
            }
            g.tree_lock.unlock(s);
        }
        if (allow_up) if (g.parent) |p| {
            const up_pkt = sanitizeUpwardChildFrame(
                g,
                pkt_buf,
                &up_scratch,
            ) orelse return false;
            if (self_upstream == 0 and !p.isNetIsolated()) {
                deliverToParentDownstream(p, up_pkt);
            }
            const ps = p.tree_lock.lock();
            var pit = p.children.start;
            while (pit) |node| : (pit = node.next) {
                const sib = node.contents;
                if (sib != g and !sib.isNetIsolated() and
                    cmod.effectiveContainmentMode(sib) != .jail and
                    (sib.local_cid == self_upstream or
                        sib.getNetUpstreamCid() == g.local_cid))
                {
                    deliverToChildUpstream(sib, up_pkt);
                }
            }
            p.tree_lock.unlock(ps);
        };
        return true;
    } else if (dest_cid == guest_mod.CID_SELF and g.hasParent() and allow_up) {
        if (self_upstream != 0) return false;
        const up_pkt = sanitizeUpwardChildFrame(
            g,
            pkt_buf,
            &up_scratch,
        ) orelse return false;
        if (g.parent) |p| {
            if (!p.isNetIsolated()) deliverToParentDownstream(p, up_pkt);
        }
        return true;
    } else if (dest_cid >= guest_mod.CID_FIRST_CHILD) {
        const cmod = guest_mod.containment_mod;
        if (port == .downstream_switch) {
            if (g.getGuestByCid(dest_cid)) |target| {
                const ok = !target.isNetIsolated() and
                    target.getNetUpstreamCid() == 0 and
                    cmod.effectiveContainmentMode(target) != .jail;
                if (!ok) return false;
                deliverToChildUpstream(target, pkt_buf);
                return true;
            }
        }
        if (allow_up) if (g.parent) |p| {
            if (p.getGuestByCid(dest_cid)) |target| {
                const allowed = target != g and !target.isNetIsolated() and
                    cmod.effectiveContainmentMode(target) != .jail and
                    (dest_cid == self_upstream or
                        target.getNetUpstreamCid() == g.local_cid);
                if (!allowed) return false;
                const up_pkt = sanitizeUpwardChildFrame(
                    g,
                    pkt_buf,
                    &up_scratch,
                ) orelse return false;
                deliverToChildUpstream(target, up_pkt);
                return true;
            }
        };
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
    const jailed = cmod.effectiveContainmentMode(g) == .jail;
    const self_upstream = g.getNetUpstreamCid();
    const dst: usize = std.math.cast(usize, hdr.dst_cid) orelse return false;
    var target: ?*guest_mod.Guest = null;
    var auth_src_cid: u64 = g.local_cid;
    if (dst == sbi.CID_PARENT or (dst == sbi.CID_SELF and g.hasParent())) {
        if (self_upstream != 0) return false;
        target = g.parent;
    } else if (!jailed and dst >= sbi.CID_FIRST_CHILD) {
        if (g.getGuestByCid(dst)) |child| {
            if (child.getNetUpstreamCid() != 0) return false;
            target = child;
            auth_src_cid = sbi.CID_PARENT;
        }
    }
    const tgt = target orelse return false;
    if (tgt.isNetIsolated()) return false;
    var authentic_hdr = hdr.*;
    authentic_hdr.src_cid = auth_src_cid;
    authentic_hdr.len = @truncate(payload.len);
    return tgt.vsock.deliverRxPacket(&authentic_hdr, payload);
}

test "guest/net: stamps MAC and ARP SHA on NET_SEND and blocks 802.1Q" {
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

    // Spoofed ARP frame sent via SBI NET_SEND path (.downstream_switch).
    var arp: [42]u8 = @splat(0);
    @memset(arp[0..6], 0xff);
    @memcpy(arp[6..12], &[_]u8{ 0x06, 0x11, 0x22, 0x33, 0x44, 0x55 });
    arp[12] = 0x08;
    arp[13] = 0x06;
    arp[18] = 6;
    @memcpy(arp[22..28], &[_]u8{ 0x06, 0xaa, 0xbb, 0xcc, 0xdd, 0xee });
    try testing.expect(routeEthernetFrame(child, &arp, 0));

    var rx: [64]u8 = @splat(0);
    const n = parent.net_rx.pop(&rx) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 42), n);
    try testing.expectEqual(@as(u8, 0x02), rx[6]);
    try testing.expectEqual(@as(u8, @truncate(child.local_cid)), rx[11]);
    try testing.expectEqualSlices(u8, rx[6..12], rx[22..28]);

    // 802.1Q VLAN and sub-Ethernet runt frames are rejected.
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
    uni_arp[18] = 6;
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
}
