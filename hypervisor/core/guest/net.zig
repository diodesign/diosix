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
const ARP_THA_OFFSET = inspect.ARP_THA_OFFSET;
const ARP_THA_END = inspect.ARP_THA_END;
const LOCAL_ADMIN_MAC_PREFIX = inspect.LOCAL_ADMIN_MAC_PREFIX;
const BYTE_MASK = inspect.BYTE_MASK;

pub const NetPort = enum { downstream_switch, upstream_nic };
const BROADCAST_BATCH_CAP: usize = 64;

fn deliverBroadcastBatch(
    targets: []*guest_mod.Guest,
    pkt_buf: []const u8,
) void {
    for (targets) |t| {
        defer t.releaseRef();
        if (t.loadState() == .valid) deliverToChildUpstream(t, pkt_buf);
    }
}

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
            {
                const vs = target.vcores_lock.lock();
                defer target.vcores_lock.unlock(vs);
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
            var skip: usize = 0;
            while (true) {
                var batch: [BROADCAST_BATCH_CAP]*guest_mod.Guest = undefined;
                var cnt: usize = 0;
                var more = false;
                {
                    const s = g.tree_lock.lock();
                    defer g.tree_lock.unlock(s);
                    var it = g.children.start;
                    var seen: usize = 0;
                    while (it) |node| : (it = node.next) {
                        if (seen < skip) {
                            seen += 1;
                            continue;
                        }
                        seen += 1;
                        const ch = node.contents;
                        if (ch.loadState() == .valid and !ch.isNetIsolated() and
                            ch.getNetUpstreamCid() == 0 and
                            cmod.effectiveContainmentMode(ch) != .jail)
                        {
                            if (cnt == BROADCAST_BATCH_CAP) {
                                more = true;
                                break;
                            }
                            if (ch.tryAcquireRef()) {
                                batch[cnt] = ch;
                                cnt += 1;
                            }
                        }
                    }
                    skip = seen;
                }
                deliverBroadcastBatch(batch[0..cnt], pkt_buf);
                if (!more) break;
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
                var skip: usize = 0;
                while (true) {
                    var batch: [BROADCAST_BATCH_CAP]*guest_mod.Guest =
                        undefined;
                    var cnt: usize = 0;
                    var more = false;
                    {
                        const ps = p.tree_lock.lock();
                        defer p.tree_lock.unlock(ps);
                        var pit = p.children.start;
                        var seen: usize = 0;
                        while (pit) |node| : (pit = node.next) {
                            if (seen < skip) {
                                seen += 1;
                                continue;
                            }
                            seen += 1;
                            const sib = node.contents;
                            if (sib != g and sib.loadState() == .valid and
                                !sib.isNetIsolated() and
                                cmod.effectiveContainmentMode(sib) != .jail and
                                (sib.local_cid == self_upstream or
                                    sib.getNetUpstreamCid() == g.local_cid))
                            {
                                if (cnt == BROADCAST_BATCH_CAP) {
                                    more = true;
                                    break;
                                }
                                if (sib.tryAcquireRef()) {
                                    batch[cnt] = sib;
                                    cnt += 1;
                                }
                            }
                        }
                        skip = seen;
                    }
                    deliverBroadcastBatch(batch[0..cnt], pkt_buf);
                    if (!more) break;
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
    // DSX-075: Allow dst_cid == 0 broadcast ONLY for exact ff:ff:ff:ff:ff:ff.
    // Drop unrecognized unicast or non-broadcast multicast MACs rather than
    // falling back to broadcast delivery.
    var dst_cid: usize = 0;
    const is_bcast = std.mem.allEqual(u8, frame[0..6], 0xff);
    if (!is_bcast) {
        const is_diosix_mac = (frame[0] & 1) == 0 and
            frame[0] == LOCAL_ADMIN_MAC_PREFIX and
            frame[1] == 0 and frame[2] == 0 and frame[3] == 0;
        if (!is_diosix_mac) {
            guest_mod.tripwire_mod.recordSpoofDrop(g);
            return;
        }
        dst_cid = (@as(usize, frame[4]) << 8) | frame[5];
        if (dst_cid == 0) {
            guest_mod.tripwire_mod.recordSpoofDrop(g);
            return;
        }
    }
    var scratch: [guest_mod.MAX_PACKET_LEN]u8 = undefined;
    @memcpy(scratch[0..frame.len], frame);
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
    const delivered = tgt.vsock.deliverRxPacket(&authentic_hdr, payload);
    if (delivered) {
        const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
        tgt.pic.setPending(emulation.IRQ_VIRTIO_VSOCK);
        {
            const vs = tgt.vcores_lock.lock();
            defer tgt.vcores_lock.unlock(vs);
            var it = tgt.vcores.start;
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
        }
        tgt.wakeBlockedVcores();
    }
    return delivered;
}

fn parseIpv4Be(raw: []const u8) ?u32 {
    const s = std.mem.trim(u8, raw, " \t\r");
    var it = std.mem.splitScalar(u8, s, '.');
    var val: u32 = 0;
    for (0..4) |_| {
        const tok = it.next() orelse return null;
        const oct = std.fmt.parseInt(u8, tok, 10) catch return null;
        val = (val << 8) | oct;
    }
    if (it.next() != null) return null;
    return val;
}

fn parseGwPorts(
    raw: []const u8,
    out: *[guest_mod.MAX_ALLOWED_GW_PORTS]u16,
) usize {
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, raw, ',');
    while (it.next()) |tok| {
        if (count >= out.len) break;
        const s = std.mem.trim(u8, tok, " \t\r");
        if (s.len == 0) continue;
        const p = std.fmt.parseInt(u16, s, 10) catch continue;
        if (p != 0) {
            out[count] = p;
            count += 1;
        }
    }
    return count;
}

pub fn syncNetPolicyFromManifest(
    self: *guest_mod.Guest,
    data: []const u8,
) void {
    var net_ip: u32 = 0;
    var net_gw: u32 = 0;
    var net_router = false;
    var gw_ports: [guest_mod.MAX_ALLOWED_GW_PORTS]u16 = @splat(0);
    var gw_port_cnt: usize = 0;
    var it = std.mem.splitScalar(u8, data, '\n');
    while (it.next()) |line| {
        const t = std.mem.trim(u8, line, " \t\r");
        if (std.mem.startsWith(u8, t, "# diosix-net-ip:")) {
            if (parseIpv4Be(t["# diosix-net-ip:".len..])) |ip| net_ip = ip;
        } else if (std.mem.startsWith(u8, t, "# diosix-net-gateway:")) {
            if (parseIpv4Be(t["# diosix-net-gateway:".len..])) |gw| {
                net_gw = gw;
            }
        } else if (std.mem.startsWith(u8, t, "# diosix-net-mode:")) {
            const m = std.mem.trim(
                u8,
                t["# diosix-net-mode:".len..],
                " \t\r",
            );
            net_router = std.mem.eql(u8, m, "router");
        } else if (std.mem.startsWith(u8, t, "# diosix-net-gw-ports:")) {
            gw_port_cnt = parseGwPorts(
                t["# diosix-net-gw-ports:".len..],
                &gw_ports,
            );
        }
    }
    self.setNetAssignedIpv4(net_ip);
    self.setNetGatewayIpv4(net_gw);
    self.setNetRouter(net_router);
    self.setNetAllowedGatewayPorts(gw_ports[0..gw_port_cnt]);
}

test "guest/net module tests" {
    _ = inspect;
    _ = @import("net/tests.zig");
    std.testing.refAllDecls(@This());
}
