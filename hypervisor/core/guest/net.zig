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
pub const policy = @import("net/policy.zig");

pub const ETH_HEADER_LEN = inspect.ETH_HEADER_LEN;
pub const VIRTIO_NET_IRQ: u32 = 5;
pub const NetPort = policy.NetPort;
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

fn notifyNativeVcores(target: *guest_mod.Guest, irq: u32) void {
    target.pic.setPending(irq);
    {
        const vs = target.vcores_lock.lock();
        defer target.vcores_lock.unlock(vs);
        var it = target.vcores.start;
        while (it) |node| : (it = node.next) {
            const vc = node.contents;
            if (vc.exec_path == .native) {
                vc.pending_vseip.store(true, .release);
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

pub fn deliverToChildUpstream(
    target: *guest_mod.Guest,
    frame: []const u8,
) void {
    if (!policy.isValidFrameLen(frame.len)) return;
    if (target.net_dev.isRxReady()) {
        const rx = target.net_dev.deliverRxFrameNotify(frame);
        if (rx.delivered) {
            guest_mod.tripwire_mod.recordGuestRx(target, frame.len);
        }
        if (rx.delivered and rx.notify) {
            notifyNativeVcores(target, VIRTIO_NET_IRQ);
        }
        return;
    }
    var scratch: [guest_mod.MAX_PACKET_LEN]u8 = undefined;
    @memcpy(scratch[0..frame.len], frame);
    if (!policy.rewriteChildDeliveryMacInPlace(
        scratch[0..frame.len],
        target.local_cid,
    )) return;
    guest_mod.tripwire_mod.recordGuestRx(target, frame.len);
    sbi_core.deliverToQueue(target, &target.net_rx, scratch[0..frame.len]);
}

pub fn deliverToParentDownstream(
    parent: *guest_mod.Guest,
    frame: []const u8,
) void {
    sbi_core.deliverToQueue(parent, &parent.net_rx, frame);
}

/// Core L2 virtual switch routing state machine enforcing isolation, jail
/// containment, upward frame sanitization, and router-edge sibling policy.
pub fn routeEthernetFrameWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    pkt_buf: []u8,
    dest_cid: usize,
    port: NetPort,
) bool {
    if (!policy.canEmitEthernetFrame(
        pkt_buf.len,
        Ops.isIsolated(ctx),
        Ops.effectiveMode(ctx),
    )) {
        return false;
    }
    const self_upstream = Ops.upstreamCid(ctx);
    const allow_up = policy.canRouteUpward(port, Ops.isNetDevRxReady(ctx));

    if (dest_cid == 0) {
        if (Ops.hasParent(ctx) and allow_up) {
            if (!Ops.sanitizeUpward(ctx, pkt_buf)) return false;
        }
        if (port == .downstream_switch) {
            Ops.deliverDownstreamBroadcast(ctx, pkt_buf);
        }
        if (allow_up) {
            Ops.deliverUpwardBroadcast(ctx, pkt_buf, self_upstream);
        }
        return true;
    }
    if (dest_cid == guest_mod.CID_SELF and Ops.hasParent(ctx) and allow_up) {
        if (self_upstream != 0) return false;
        if (!Ops.sanitizeUpward(ctx, pkt_buf)) return false;
        if (Ops.acquireParent(ctx)) |p| {
            defer Ops.releaseTarget(ctx, p);
            if (policy.canDeliverUpwardParent(
                self_upstream,
                Ops.targetIsolated(ctx, p),
                Ops.targetEffectiveMode(ctx, p),
            )) {
                Ops.deliverToParent(ctx, p, pkt_buf);
            }
        }
        return true;
    }
    if (dest_cid >= guest_mod.CID_FIRST_CHILD) {
        if (port == .downstream_switch) {
            if (Ops.acquireChildByCid(ctx, dest_cid)) |target| {
                defer Ops.releaseTarget(ctx, target);
                if (!policy.canDeliverDownstreamChild(
                    .valid,
                    Ops.targetIsolated(ctx, target),
                    Ops.targetUpstreamCid(ctx, target),
                    Ops.targetEffectiveMode(ctx, target),
                )) {
                    return false;
                }
                Ops.deliverToChild(ctx, target, pkt_buf);
                return true;
            }
        }
        if (allow_up) {
            if (Ops.acquireParent(ctx)) |p| {
                defer Ops.releaseTarget(ctx, p);
                if (Ops.acquireSiblingByCid(ctx, p, dest_cid)) |target| {
                    defer Ops.releaseTarget(ctx, target);
                    const allowed = policy.canDeliverUpwardSibling(
                        Ops.isSameGuest(ctx, target),
                        .valid,
                        Ops.targetIsolated(ctx, target),
                        Ops.targetEffectiveMode(ctx, target),
                        Ops.localCid(ctx),
                        self_upstream,
                        dest_cid,
                        Ops.targetUpstreamCid(ctx, target),
                    );
                    if (!allowed) {
                        if (policy.shouldTrapLateralUnicast(
                            dest_cid,
                            Ops.localCid(ctx),
                            self_upstream,
                            Ops.isRouter(ctx),
                            true,
                        )) {
                            Ops.trapLateralUnicast(ctx, dest_cid);
                        }
                        return false;
                    }
                    if (!Ops.sanitizeUpward(ctx, pkt_buf)) return false;
                    Ops.deliverToChild(ctx, target, pkt_buf);
                    return true;
                } else if (policy.shouldTrapLateralUnicast(
                    dest_cid,
                    Ops.localCid(ctx),
                    self_upstream,
                    Ops.isRouter(ctx),
                    false,
                )) {
                    Ops.trapLateralUnicast(ctx, dest_cid);
                }
            }
        }
    }
    return false;
}

const GuestNetOps = struct {
    pub const Ctx = *guest_mod.Guest;
    pub const Target = *guest_mod.Guest;

    pub fn isIsolated(g: Ctx) bool {
        return g.isNetIsolated();
    }
    pub fn effectiveMode(g: Ctx) sbi.ContainmentMode {
        return guest_mod.containment_mod.effectiveContainmentMode(g);
    }
    pub fn upstreamCid(g: Ctx) usize {
        return g.getNetUpstreamCid();
    }
    pub fn localCid(g: Ctx) usize {
        return g.local_cid;
    }
    pub fn isRouter(g: Ctx) bool {
        return g.isNetRouter();
    }
    pub fn hasParent(g: Ctx) bool {
        return g.hasParent();
    }
    pub fn isNetDevRxReady(g: Ctx) bool {
        return g.net_dev.isRxReady();
    }
    pub fn sanitizeUpward(g: Ctx, pkt: []u8) bool {
        return inspect.sanitizeUpwardChildFrameInPlace(g, pkt);
    }
    pub fn acquireParent(g: Ctx) ?Target {
        return g.acquireParent();
    }
    pub fn acquireChildByCid(g: Ctx, cid: usize) ?Target {
        return g.acquireGuestByCid(cid);
    }
    pub fn acquireSiblingByCid(_: Ctx, p: Target, cid: usize) ?Target {
        return p.acquireGuestByCid(cid);
    }
    pub fn releaseTarget(_: Ctx, t: Target) void {
        t.releaseRef();
    }
    pub fn isSameGuest(g: Ctx, t: Target) bool {
        return g == t;
    }
    pub fn targetIsolated(_: Ctx, t: Target) bool {
        return t.isNetIsolated();
    }
    pub fn targetUpstreamCid(_: Ctx, t: Target) usize {
        return t.getNetUpstreamCid();
    }
    pub fn targetEffectiveMode(_: Ctx, t: Target) sbi.ContainmentMode {
        return guest_mod.containment_mod.effectiveContainmentMode(t);
    }
    pub fn deliverToChild(_: Ctx, t: Target, pkt: []const u8) void {
        deliverToChildUpstream(t, pkt);
    }
    pub fn deliverToParent(_: Ctx, p: Target, pkt: []const u8) void {
        deliverToParentDownstream(p, pkt);
    }
    pub fn trapLateralUnicast(g: Ctx, dest_cid: usize) void {
        guest_mod.tripwire_mod.recordSpoofDrop(g);
        guest_mod.tripwire_mod.recordLateralProbe(g, dest_cid);
    }
    pub fn deliverDownstreamBroadcast(g: Ctx, pkt_buf: []const u8) void {
        const cmod = guest_mod.containment_mod;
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
                    const ch = node.contents;
                    if (policy.canDeliverDownstreamChild(
                        ch.loadState(),
                        ch.isNetIsolated(),
                        ch.getNetUpstreamCid(),
                        cmod.effectiveContainmentMode(ch),
                    )) {
                        if (cnt == BROADCAST_BATCH_CAP) {
                            more = true;
                            break;
                        }
                        if (ch.tryAcquireRef()) {
                            batch[cnt] = ch;
                            cnt += 1;
                        }
                    }
                    seen += 1;
                }
                skip = seen;
            }
            deliverBroadcastBatch(batch[0..cnt], pkt_buf);
            if (!more) break;
        }
    }
    pub fn deliverUpwardBroadcast(
        g: Ctx,
        pkt_buf: []const u8,
        self_upstream: usize,
    ) void {
        const cmod = guest_mod.containment_mod;
        const p = g.acquireParent() orelse return;
        defer p.releaseRef();
        if (policy.canDeliverUpwardParent(
            self_upstream,
            p.isNetIsolated(),
            cmod.effectiveContainmentMode(p),
        )) {
            deliverToParentDownstream(p, pkt_buf);
        }
        var skip: usize = 0;
        while (true) {
            var batch: [BROADCAST_BATCH_CAP]*guest_mod.Guest = undefined;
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
                    const sib = node.contents;
                    if (policy.canDeliverUpwardSibling(
                        sib == g,
                        sib.loadState(),
                        sib.isNetIsolated(),
                        cmod.effectiveContainmentMode(sib),
                        g.local_cid,
                        self_upstream,
                        sib.local_cid,
                        sib.getNetUpstreamCid(),
                    )) {
                        if (cnt == BROADCAST_BATCH_CAP) {
                            more = true;
                            break;
                        }
                        if (sib.tryAcquireRef()) {
                            batch[cnt] = sib;
                            cnt += 1;
                        }
                    }
                    seen += 1;
                }
                skip = seen;
            }
            deliverBroadcastBatch(batch[0..cnt], pkt_buf);
            if (!more) break;
        }
    }
};

pub fn routeEthernetFrameOnPort(
    g: *guest_mod.Guest,
    pkt_buf: []u8,
    dest_cid: usize,
    port: NetPort,
) bool {
    return routeEthernetFrameWith(GuestNetOps, g, pkt_buf, dest_cid, port);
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
    const dst_cid: usize = switch (policy.classifyVirtioNetTxDst(frame)) {
        .drop_silent => return,
        .drop_spoof => {
            guest_mod.tripwire_mod.recordSpoofDrop(g);
            return;
        },
        .route => |cid| cid,
    };
    var scratch: [guest_mod.MAX_PACKET_LEN]u8 = undefined;
    @memcpy(scratch[0..frame.len], frame);
    _ = routeEthernetFrameOnPort(
        g,
        scratch[0..frame.len],
        dst_cid,
        .upstream_nic,
    );
}

/// Core VirtIO-vsock router enforcing GAP-114 parent-child-only isolation,
/// containment, and unspoofable M-mode `src_cid` stamping.
pub fn routeVsockWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    hdr: *const emulation.VirtioVsockHdr,
    payload: []const u8,
) bool {
    const plan = policy.planVsockRoute(
        Ops.isIsolated(ctx),
        Ops.effectiveMode(ctx),
        Ops.hasParent(ctx),
        Ops.localCid(ctx),
        Ops.upstreamCid(ctx),
        hdr.dst_cid,
    );
    var target_ref: ?Ops.Target = null;
    defer if (target_ref) |tr| Ops.releaseTarget(ctx, tr);
    var auth_src_cid: u64 = 0;
    var is_child_target = false;

    switch (plan) {
        .reject => return false,
        .to_parent => |src_cid| {
            target_ref = Ops.acquireParent(ctx);
            auth_src_cid = src_cid;
        },
        .to_child => |tc| {
            target_ref = Ops.acquireChildByCid(ctx, tc.cid);
            auth_src_cid = tc.auth_src;
            is_child_target = true;
        },
    }
    const tgt = target_ref orelse return false;
    if (!policy.canDeliverVsockTarget(
        is_child_target,
        Ops.targetIsolated(ctx, tgt),
        Ops.targetEffectiveMode(ctx, tgt),
        Ops.targetUpstreamCid(ctx, tgt),
    )) {
        return false;
    }
    const authentic_hdr = policy.stampAuthenticVsockHdr(
        hdr,
        auth_src_cid,
        payload.len,
    ) orelse return false;
    return Ops.deliverVsock(ctx, tgt, &authentic_hdr, payload);
}

const GuestVsockOps = struct {
    pub const Ctx = *guest_mod.Guest;
    pub const Target = *guest_mod.Guest;

    pub const isIsolated = GuestNetOps.isIsolated;
    pub const effectiveMode = GuestNetOps.effectiveMode;
    pub const hasParent = GuestNetOps.hasParent;
    pub const localCid = GuestNetOps.localCid;
    pub const upstreamCid = GuestNetOps.upstreamCid;
    pub const acquireParent = GuestNetOps.acquireParent;
    pub const acquireChildByCid = GuestNetOps.acquireChildByCid;
    pub const releaseTarget = GuestNetOps.releaseTarget;
    pub const targetIsolated = GuestNetOps.targetIsolated;
    pub const targetEffectiveMode = GuestNetOps.targetEffectiveMode;
    pub const targetUpstreamCid = GuestNetOps.targetUpstreamCid;

    pub fn deliverVsock(
        _: Ctx,
        tgt: Target,
        hdr: *const emulation.VirtioVsockHdr,
        payload: []const u8,
    ) bool {
        const delivered = tgt.vsock.deliverRxPacket(hdr, payload);
        if (delivered) notifyNativeVcores(tgt, emulation.IRQ_VIRTIO_VSOCK);
        return delivered;
    }
};

/// Validates and delivers VirtIO-vsock packets on direct parent-child edges.
pub fn routeVsockPacket(
    src_dev: *emulation.VirtioVsock,
    hdr: *const emulation.VirtioVsockHdr,
    payload: []const u8,
) bool {
    const mem = src_dev.mem orelse return false;
    const g: *guest_mod.Guest = @ptrCast(@alignCast(mem.ctx));
    return routeVsockWith(GuestVsockOps, g, hdr, payload);
}

pub fn syncNetPolicyFromManifest(
    self: *guest_mod.Guest,
    data: []const u8,
) void {
    const parsed = policy.parseNetPolicyFromManifest(data);
    self.setNetAssignedIpv4(parsed.assigned_ip);
    self.setNetGatewayIpv4(parsed.gateway_ip);
    self.setNetRouter(parsed.is_router);
    self.setNetAllowedGatewayPorts(parsed.gw_ports[0..parsed.gw_port_count]);
}

test "guest/net module tests" {
    _ = inspect;
    _ = policy;
    _ = @import("net/tests.zig");
    std.testing.refAllDecls(@This());
}
