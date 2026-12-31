// Unit tests for M-mode hierarchical L2 Ethernet switch routing & SMP safety.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const emulation = @import("emulation");
const guest_mod = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const quota_mod = @import("../quota.zig");
const scheduler = @import("../../scheduler.zig");
const net = @import("../net.zig");
const inspect = @import("inspect.zig");
const sbi = @import("interface").sbi;

const IP_PROTO_TCP = inspect.IP_PROTO_TCP;
const PORT_SSH = inspect.PORT_SSH;
const PORT_LLM_PROXY = inspect.PORT_LLM_PROXY;
const TCP_SYN_BIT = inspect.TCP_SYN_BIT;
const ARP_THA_OFFSET = inspect.ARP_THA_OFFSET;
const ARP_THA_END = inspect.ARP_THA_END;
const LOCAL_ADMIN_MAC_PREFIX = inspect.LOCAL_ADMIN_MAC_PREFIX;
const BYTE_MASK = inspect.BYTE_MASK;

test "guest/net: jail isolation, MAC/ARP stamp, IPv6 drop, & probes" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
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
    try testing.expect(net.routeEthernetFrame(child, &arp, 0));

    var rx: [64]u8 = @splat(0);
    const n = parent.net_rx.pop(&rx) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 42), n);
    try testing.expectEqual(@as(u8, 0x02), rx[6]);
    try testing.expectEqual(@as(u8, @truncate(child.local_cid)), rx[11]);
    try testing.expectEqualSlices(u8, rx[6..12], rx[22..28]);

    var vlan: [32]u8 = @splat(0);
    vlan[12] = 0x81;
    vlan[13] = 0x00;
    try testing.expect(!net.routeEthernetFrame(child, &vlan, 0));
    var runt: [13]u8 = @splat(0);
    try testing.expect(!net.routeEthernetFrame(parent, &runt, child.local_cid));
    net.onVirtioNetTx(parent, &runt);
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
    try testing.expect(!net.routeVsockPacket(&child.vsock, &hdr, "no"));

    child.setNetUpstreamCid(0);
    hdr.dst_cid = sbi.CID_PARENT;
    _ = net.routeVsockPacket(&child.vsock, &hdr, "up");
    hdr.dst_cid = child.local_cid;
    _ = net.routeVsockPacket(&parent.vsock, &hdr, "dn");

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
    net.deliverToChildUpstream(child, &uni_arp);
    const un = child.net_rx.pop(&rx) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 42), un);
    try testing.expectEqualSlices(u8, &self_mac, rx[0..6]);
    try testing.expectEqualSlices(
        u8,
        &self_mac,
        rx[ARP_THA_OFFSET..ARP_THA_END],
    );

    @memset(uni_arp[0..6], 0xff);
    net.deliverToChildUpstream(child, &uni_arp);
    const bn = child.net_rx.pop(&rx) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 42), bn);
    try testing.expectEqualSlices(
        u8,
        &[_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff },
        rx[0..6],
    );

    var syn_pkt: [54]u8 = @splat(0);
    child.setNetAssignedIpv4((10 << 24) | (0 << 16) | (3 << 8) | 2);
    child.setNetGatewayIpv4((10 << 24) | (0 << 16) | (3 << 8) | 1);
    syn_pkt[12] = 0x08;
    syn_pkt[13] = 0x00;
    syn_pkt[14] = 0x45;
    syn_pkt[17] = 40;
    syn_pkt[23] = IP_PROTO_TCP;
    @memcpy(syn_pkt[26..30], &[_]u8{ 10, 0, 3, 2 });
    @memcpy(syn_pkt[30..34], &[_]u8{ 10, 0, 3, 1 });
    syn_pkt[36] = 0;
    syn_pkt[37] = PORT_SSH;
    syn_pkt[47] = TCP_SYN_BIT;
    try testing.expect(!net.routeEthernetFrame(child, &syn_pkt, 0));
    try testing.expectEqual(
        @as(u16, 2),
        guest_mod.tripwire_mod.loadSecurityTrapCount(child),
    );
    syn_pkt[36] = @intCast(PORT_LLM_PROXY >> 8);
    syn_pkt[37] = @intCast(PORT_LLM_PROXY & 0xff);
    try testing.expect(net.routeEthernetFrame(child, &syn_pkt, 0));
    @memcpy(syn_pkt[30..34], &[_]u8{ 140, 82, 113, 4 });
    syn_pkt[36] = 0;
    syn_pkt[37] = PORT_SSH;
    try testing.expect(net.routeEthernetFrame(child, &syn_pkt, 0));

    // Jailed children are completely cut off from L2 upward and vsock.
    guest_mod.containment_mod.setGuestContainmentMode(child, .jail);
    try testing.expect(!net.routeEthernetFrame(child, &arp, 0));
    try testing.expect(!net.routeEthernetFrame(child, &syn_pkt, 0));
    hdr.dst_cid = sbi.CID_PARENT;
    try testing.expect(!net.routeVsockPacket(&child.vsock, &hdr, "no"));
    hdr.dst_cid = child.local_cid;
    try testing.expect(!net.routeVsockPacket(&parent.vsock, &hdr, "no"));
}

test "DSX-029: SMP broadcast net delivery vs concurrent terminateWithCode" {
    const testing = std.testing;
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

    var iter: usize = 0;
    while (iter < 12) : (iter += 1) {
        const c1 = try parent.createChild(false, .riscv64, 1);
        const c2 = try parent.createChild(false, .riscv64, 1);
        defer c2.deinit();

        const Race = struct {
            go: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
            p: *guest_mod.Guest,
            victim: *guest_mod.Guest,
        };
        var race = Race{ .p = parent, .victim = c1 };
        const Broadcaster = struct {
            fn run(r: *Race) void {
                while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
                var frame: [42]u8 = @splat(0);
                @memset(frame[0..6], 0xff);
                frame[12] = 0x08;
                frame[13] = 0x06;
                for (0..16) |_| {
                    _ = net.routeEthernetFrameOnPort(
                        r.p,
                        &frame,
                        0,
                        .downstream_switch,
                    );
                }
            }
        };
        const Terminator = struct {
            fn run(r: *Race) void {
                while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
                r.victim.terminateWithCode(0);
                r.victim.deinit();
            }
        };
        const t1 = try std.Thread.spawn(.{}, Broadcaster.run, .{&race});
        const t2 = try std.Thread.spawn(.{}, Terminator.run, .{&race});
        race.go.store(true, .release);
        t1.join();
        t2.join();
        try testing.expect(c2.net_rx.getCount() > 0);
    }
}

test "DSX-075: ARP reply/unassigned IP, tot_len=0, CID>=255, MAC & ports" {
    const t = std.testing;
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 512);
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
    const child = try parent.createChild(false, .riscv64, 1);
    defer child.deinit();
    var scratch: [guest_mod.MAX_PACKET_LEN]u8 = undefined;
    const Helper = struct {
        fn check(
            g: *guest_mod.Guest,
            raw: []const u8,
            buf: *[guest_mod.MAX_PACKET_LEN]u8,
        ) bool {
            @memcpy(buf[0..raw.len], raw);
            return inspect.sanitizeUpwardChildFrameInPlace(g, buf[0..raw.len]);
        }
    };

    // 1. Unassigned IP (ipv4 == 0) fails closed for spoofed IPv4 & ARP reply.
    var ip_pkt: [54]u8 = @splat(0);
    ip_pkt[12] = 0x08;
    ip_pkt[13] = 0x00;
    ip_pkt[14] = 0x45;
    ip_pkt[17] = 40;
    ip_pkt[23] = IP_PROTO_TCP;
    @memcpy(ip_pkt[26..30], &[_]u8{ 10, 0, 3, 2 });
    @memcpy(ip_pkt[30..34], &[_]u8{ 140, 82, 113, 4 });
    try t.expect(!Helper.check(child, &ip_pkt, &scratch));

    var arp_reply: [42]u8 = @splat(0);
    arp_reply[12] = 0x08;
    arp_reply[13] = 0x06;
    arp_reply[15] = 1;
    arp_reply[16] = 0x08;
    arp_reply[18] = 6;
    arp_reply[19] = 4;
    arp_reply[21] = inspect.ARP_OPER_REPLY;
    @memcpy(arp_reply[28..32], &[_]u8{ 10, 0, 3, 2 });
    @memcpy(arp_reply[38..42], &[_]u8{ 10, 0, 3, 1 });
    try t.expect(!Helper.check(child, &arp_reply, &scratch));

    // Assign IPv4 & gateway to child; create sibling with CID >= 255.
    child.setNetAssignedIpv4((10 << 24) | (0 << 16) | (3 << 8) | 2);
    child.setNetGatewayIpv4((10 << 24) | (0 << 16) | (3 << 8) | 1);
    const big_sib = try parent.createChild(false, .riscv64, 1);
    defer big_sib.deinit();
    big_sib.local_cid = 300;
    big_sib.setNetAssignedIpv4((10 << 24) | (0 << 16) | (4 << 8) | 44);

    // 2. ARP_OPER_REPLY lateral probe to sibling (including CID >= 255) caught!
    @memcpy(arp_reply[38..42], &[_]u8{ 10, 0, 4, 44 });
    try t.expectEqual(
        @as(?usize, 300),
        inspect.detectUnauthorizedLateralCid(child, &arp_reply),
    );
    try t.expect(!Helper.check(child, &arp_reply, &scratch));

    // 3. tot_len == 0 and tot_len < ihl rejected unconditionally!
    var bad_tot = ip_pkt;
    bad_tot[17] = 0;
    try t.expect(!Helper.check(child, &bad_tot, &scratch));
    bad_tot[17] = 16;
    try t.expect(!Helper.check(child, &bad_tot, &scratch));

    // 4. Default gateway allowlist permits Diosix bridge ports (53/67/8080/
    // 8081/8485) and blocks non-allowlisted ports (22/2222/8486) including
    // non-SYN TCP FIN scans.
    var gw_pkt = ip_pkt;
    @memcpy(gw_pkt[30..34], &[_]u8{ 10, 0, 3, 1 });
    for ([_]u16{ 53, 8080, 8081, 8485 }) |allowed_p| {
        std.mem.writeInt(u16, gw_pkt[36..38], allowed_p, .big);
        gw_pkt[47] = TCP_SYN_BIT;
        try t.expect(Helper.check(child, &gw_pkt, &scratch));
    }
    std.mem.writeInt(u16, gw_pkt[36..38], 2222, .big);
    gw_pkt[47] = 0x01; // TCP FIN (no SYN!).
    try t.expect(!Helper.check(child, &gw_pkt, &scratch));

    // TCP replies (SYN-ACK / ACK) to ephemeral port 45000 are permitted, while
    // bare SYN/FIN scans to 45000 and ACK scans to :22 are trapped.
    std.mem.writeInt(u16, gw_pkt[36..38], 45000, .big);
    gw_pkt[47] = inspect.TCP_SYN_BIT | inspect.TCP_ACK_BIT;
    try t.expect(Helper.check(child, &gw_pkt, &scratch));
    gw_pkt[47] = inspect.TCP_ACK_BIT;
    try t.expect(Helper.check(child, &gw_pkt, &scratch));
    gw_pkt[47] = inspect.TCP_SYN_BIT;
    try t.expect(!Helper.check(child, &gw_pkt, &scratch));
    gw_pkt[47] = 0x01;
    try t.expect(!Helper.check(child, &gw_pkt, &scratch));
    std.mem.writeInt(u16, gw_pkt[36..38], PORT_SSH, .big);
    gw_pkt[47] = inspect.TCP_ACK_BIT;
    try t.expect(!Helper.check(child, &gw_pkt, &scratch));

    // Explicit parent allowlist overrides default (blocks 8080, permits
    // 53 and 8081).
    child.setNetAllowedGatewayPorts(&.{ 53, PORT_LLM_PROXY });
    std.mem.writeInt(u16, gw_pkt[36..38], inspect.PORT_DNS, .big);
    gw_pkt[47] = TCP_SYN_BIT;
    try t.expect(Helper.check(child, &gw_pkt, &scratch));
    std.mem.writeInt(u16, gw_pkt[36..38], inspect.PORT_PKG_PROXY, .big);
    try t.expect(!Helper.check(child, &gw_pkt, &scratch));
    std.mem.writeInt(u16, gw_pkt[36..38], PORT_SSH, .big);
    try t.expect(!Helper.check(child, &gw_pkt, &scratch));

    // ICMP: allow only Echo Reply (0/0) and Frag Needed (3/4); trap Echo Req.
    gw_pkt[23] = inspect.IP_PROTO_ICMP;
    gw_pkt[34] = 8; // Echo Request
    gw_pkt[35] = 0;
    try t.expect(!Helper.check(child, &gw_pkt, &scratch));
    gw_pkt[34] = inspect.ICMP_TYPE_ECHO_REPLY;
    gw_pkt[35] = 0;
    try t.expect(Helper.check(child, &gw_pkt, &scratch));
    gw_pkt[34] = inspect.ICMP_TYPE_DEST_UNREACH;
    gw_pkt[35] = inspect.ICMP_CODE_FRAG_NEEDED;
    try t.expect(Helper.check(child, &gw_pkt, &scratch));

    // 5. Unknown unicast MAC dropped instead of falling back to broadcast!
    guest_mod.containment_mod.setGuestContainmentMode(child, .normal);
    guest_mod.tripwire_mod.resetTripwireState(child);
    var unk_mac: [54]u8 = ip_pkt;
    @memcpy(unk_mac[0..6], &[_]u8{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff });
    const before_rx = parent.net_rx.getCount();
    net.onVirtioNetTx(child, &unk_mac);
    try t.expectEqual(before_rx, parent.net_rx.getCount());

    // Exact broadcast ff:ff:ff:ff:ff:ff still routes upward cleanly.
    @memset(unk_mac[0..6], 0xff);
    net.onVirtioNetTx(child, &unk_mac);
    try t.expectEqual(before_rx + 1, parent.net_rx.getCount());
}

test "GAP-114: strict parent-child-only VirtIO-vsock isolation" {
    const t = std.testing;
    const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 128);
    defer phys.deinit();
    const root = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const c1 = try root.createChild(false, .riscv64, 1);
    defer c1.deinit();
    const c2 = try root.createChild(false, .riscv64, 1);
    defer c2.deinit();
    const VirtqDesc = extern struct {
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    };
    const VIRTQ_DESC_F_WRITE: u16 = 2;
    const rx_gpa: usize = 0x8000_0000;
    const rw = sv39x4.PTEFlags.leaf_rw_user;
    for ([_]*guest_mod.Guest{ root, c1, c2 }) |g| {
        const pg = try physmem.allocPage();
        try g.space.map(rx_gpa, pg, physmem.PageSize, rw);
        physmem.decrementPageRef(pg);
        try g.space.writeGuestStruct(VirtqDesc, rx_gpa, .{
            .addr = rx_gpa + 0x400,
            .len = 256,
            .flags = VIRTQ_DESC_F_WRITE,
            .next = 0,
        });
        try g.space.writeGuestStruct(u16, rx_gpa + 0x102, 2);
        g.vsock.queues[0] = .{
            .num = 2,
            .ready = true,
            .desc_gpa = rx_gpa,
            .driver_gpa = rx_gpa + 0x100,
            .device_gpa = rx_gpa + 0x200,
        };
    }
    var hdr = emulation.VirtioVsockHdr{
        .src_cid = 999,
        .dst_cid = sbi.CID_PARENT,
        .src_port = 10,
        .dst_port = 20,
        .len = 2,
        .type = 1,
        .op = 5,
        .flags = 0,
        .buf_alloc = 4096,
        .fwd_cnt = 0,
    };
    try t.expect(net.routeVsockPacket(&c1.vsock, &hdr, "ok"));
    hdr.dst_cid = c1.local_cid;
    try t.expect(net.routeVsockPacket(&root.vsock, &hdr, "ok"));
    hdr.dst_cid = c2.local_cid;
    try t.expect(!net.routeVsockPacket(&c1.vsock, &hdr, "no"));
    c1.setNetUpstreamCid(c2.local_cid);
    try t.expect(!net.routeVsockPacket(&c1.vsock, &hdr, "no"));
    hdr.dst_cid = sbi.CID_PARENT;
    try t.expect(!net.routeVsockPacket(&c1.vsock, &hdr, "no"));
    hdr.dst_cid = c1.local_cid;
    try t.expect(!net.routeVsockPacket(&root.vsock, &hdr, "no"));
    try t.expect(!net.routeVsockPacket(&c2.vsock, &hdr, "no"));
}

test "guest/net: broadcast pagination >64 children drops zero guests" {
    const t = std.testing;
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 512);
    defer phys.deinit();
    const a = t.allocator;
    const mk = guest_mod.createGuest;
    const p = try mk(a, true, true, null, 0, 0, 0, .riscv64);
    defer p.deinit();
    var kids: [67]*guest_mod.Guest = undefined;
    var created: usize = 0;
    defer for (kids[0..created]) |k| k.deinit();
    for (&kids) |*slot| {
        slot.* = try mk(a, false, false, p, 0, 0, 0, .riscv64);
        created += 1;
    }
    var arp: [42]u8 = @splat(0);
    @memset(arp[0..6], 0xff);
    arp[12] = 0x08;
    arp[13] = 0x06;
    arp[15] = 1;
    arp[16] = 0x08;
    arp[18] = 6;
    arp[19] = 4;
    arp[21] = 1;
    try t.expect(net.routeEthernetFrameOnPort(p, &arp, 0, .downstream_switch));
    for (kids) |k| {
        try t.expectEqual(@as(usize, 1), k.net_rx.getCount());
        k.net_rx.clear();
    }
    kids[0].setNetRouter(true);
    for (kids[1..]) |k| k.setNetUpstreamCid(kids[0].local_cid);
    try t.expect(net.routeEthernetFrameOnPort(kids[0], &arp, 0, .upstream_nic));
    for (kids[1..]) |k| try t.expectEqual(@as(usize, 1), k.net_rx.getCount());
}
