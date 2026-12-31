// Pure M-mode L2 virtual switch routing, MAC classification/rewrite, vsock
// isolation, and manifest network-policy parsing kernels.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const emulation = @import("emulation");
const guest_mod = @import("../../guest.zig");
const inspect = @import("inspect.zig");
const sbi = @import("interface").sbi;

pub const NetPort = enum { downstream_switch, upstream_nic };

pub const VirtioTxDst = union(enum) {
    drop_silent,
    drop_spoof,
    route: usize,
};

pub const VsockRoutePlan = union(enum) {
    reject,
    to_parent: u64,
    to_child: struct { cid: usize, auth_src: u64 },
};

pub const ManifestNetPolicy = struct {
    assigned_ip: u32 = 0,
    gateway_ip: u32 = 0,
    is_router: bool = false,
    gw_ports: [guest_mod.MAX_ALLOWED_GW_PORTS]u16 = @splat(0),
    gw_port_count: usize = 0,
};

pub fn isValidFrameLen(len: usize) bool {
    return len >= inspect.ETH_HEADER_LEN and len <= guest_mod.MAX_PACKET_LEN;
}

/// Returns true iff a guest with the given isolation and containment state may
/// emit an Ethernet frame of length `frame_len`.
pub fn canEmitEthernetFrame(
    frame_len: usize,
    is_isolated: bool,
    eff_mode: sbi.ContainmentMode,
) bool {
    return isValidFrameLen(frame_len) and !is_isolated and eff_mode != .jail;
}

pub fn canRouteUpward(port: NetPort, net_dev_rx_ready: bool) bool {
    return (port == .upstream_nic) or !net_dev_rx_ready;
}

/// Returns true iff a direct child may receive a frame from its parent's
/// downstream switch.
pub fn canDeliverDownstreamChild(
    child_state: guest_mod.GuestState,
    child_isolated: bool,
    child_upstream_cid: usize,
    child_eff_mode: sbi.ContainmentMode,
) bool {
    return child_state == .valid and !child_isolated and
        child_upstream_cid == 0 and child_eff_mode != .jail;
}

/// Returns true iff a child may deliver an upward frame directly to its parent.
pub fn canDeliverUpwardParent(
    self_upstream_cid: usize,
    parent_isolated: bool,
    parent_eff_mode: sbi.ContainmentMode,
) bool {
    return self_upstream_cid == 0 and !parent_isolated and
        parent_eff_mode != .jail;
}

/// Returns true iff a child may deliver a frame laterally to sibling `sib`.
/// Strictly blocks cross-branch leaks unless `sib` is `self`'s designated
/// upstream router or `self` is `sib`'s designated upstream router.
pub fn canDeliverUpwardSibling(
    is_same_guest: bool,
    sib_state: guest_mod.GuestState,
    sib_isolated: bool,
    sib_eff_mode: sbi.ContainmentMode,
    self_local_cid: usize,
    self_upstream_cid: usize,
    sib_local_cid: usize,
    sib_upstream_cid: usize,
) bool {
    if (is_same_guest or sib_state != .valid or sib_isolated or
        sib_eff_mode == .jail)
    {
        return false;
    }
    return sib_local_cid == self_upstream_cid or
        sib_upstream_cid == self_local_cid;
}

/// Returns true iff a rejected upward unicast should trigger spoof + lateral
/// probe tripwire counters.
pub fn shouldTrapLateralUnicast(
    dest_cid: usize,
    self_local_cid: usize,
    self_upstream_cid: usize,
    is_router: bool,
    target_exists: bool,
) bool {
    if (dest_cid == self_local_cid or is_router) return false;
    if (!target_exists and dest_cid == self_upstream_cid) return false;
    return true;
}

/// DSX-075: Classifies VirtIO-net TX destination MAC. Allows broadcast (`0`)
/// ONLY for exact `ff:ff:ff:ff:ff:ff`, and routes unicast ONLY for locally
/// administered Diosix MACs (`02:00:00:00:hi:lo`) with non-zero CID.
pub fn classifyVirtioNetTxDst(frame: []const u8) VirtioTxDst {
    if (!isValidFrameLen(frame.len)) return .drop_silent;
    if (std.mem.allEqual(u8, frame[0..6], 0xff)) return .{ .route = 0 };
    const is_diosix_mac = (frame[0] & 1) == 0 and
        frame[0] == inspect.LOCAL_ADMIN_MAC_PREFIX and
        frame[1] == 0 and frame[2] == 0 and frame[3] == 0;
    if (!is_diosix_mac) return .drop_spoof;
    const dst_cid = (@as(usize, frame[4]) << 8) | frame[5];
    if (dst_cid == 0) return .drop_spoof;
    return .{ .route = dst_cid };
}

/// Rewrites Ethernet destination MAC (and ARP THA when present) from the
/// parent-visible child MAC to `CID_SELF`'s MAC before SBI queue delivery.
pub fn rewriteChildDeliveryMacInPlace(
    frame: []u8,
    target_local_cid: usize,
) bool {
    if (!isValidFrameLen(frame.len)) return false;
    const target_mac = inspect.policy.deriveGuestMac(target_local_cid);
    const self_mac = inspect.policy.deriveGuestMac(guest_mod.CID_SELF);
    if (std.mem.eql(u8, frame[0..6], &target_mac)) {
        for (0..6) |i| frame[i] = self_mac[i];
    }
    const eth_type = inspect.policy.readBeU16(
        frame,
        inspect.ETH_TYPE_OFFSET,
    ) orelse return false;
    if (eth_type == inspect.ETH_TYPE_ARP and
        frame.len >= inspect.ARP_THA_END and
        std.mem.eql(
            u8,
            frame[inspect.ARP_THA_OFFSET..inspect.ARP_THA_END],
            &target_mac,
        ))
    {
        for (0..6) |i| frame[inspect.ARP_THA_OFFSET + i] = self_mac[i];
    }
    return true;
}

/// GAP-114: Strict parent-child-only VirtIO-vsock routing plan.
pub fn planVsockRoute(
    src_isolated: bool,
    src_eff_mode: sbi.ContainmentMode,
    src_has_parent: bool,
    src_local_cid: usize,
    src_upstream_cid: usize,
    dst_cid_u64: u64,
) VsockRoutePlan {
    if (src_isolated or src_eff_mode == .jail) return .reject;
    const dst = std.math.cast(usize, dst_cid_u64) orelse return .reject;
    if (dst == sbi.CID_PARENT or (dst == sbi.CID_SELF and src_has_parent)) {
        if (src_upstream_cid != 0) return .reject;
        return .{ .to_parent = @intCast(src_local_cid) };
    }
    if (dst >= sbi.CID_FIRST_CHILD) {
        return .{ .to_child = .{ .cid = dst, .auth_src = sbi.CID_PARENT } };
    }
    return .reject;
}

/// Returns true iff a resolved VirtIO-vsock target may receive a packet.
pub fn canDeliverVsockTarget(
    is_child_target: bool,
    tgt_isolated: bool,
    tgt_eff_mode: sbi.ContainmentMode,
    tgt_upstream_cid: usize,
) bool {
    if (tgt_isolated or tgt_eff_mode == .jail) return false;
    if (is_child_target and tgt_upstream_cid != 0) return false;
    return true;
}

/// Stamps an unspoofable M-mode `src_cid` and checked `u32` payload length.
pub fn stampAuthenticVsockHdr(
    hdr: *const emulation.VirtioVsockHdr,
    auth_src_cid: u64,
    payload_len: usize,
) ?emulation.VirtioVsockHdr {
    const len_u32 = std.math.cast(u32, payload_len) orelse return null;
    var out = hdr.*;
    out.src_cid = auth_src_cid;
    out.len = len_u32;
    return out;
}

fn parseDecU8(tok: []const u8) ?u8 {
    if (tok.len == 0 or tok.len > 3) return null;
    var acc: u16 = 0;
    for (0..3) |i| {
        if (i >= tok.len) break;
        const c = tok[i];
        if (c < '0' or c > '9') return null;
        acc = (acc << 3) + (acc << 1) + (c - '0');
        if (acc > 255) return null;
    }
    return @intCast(acc);
}

fn parseDecU16(tok: []const u8) ?u16 {
    if (tok.len == 0 or tok.len > 5) return null;
    var acc: u32 = 0;
    for (0..5) |i| {
        if (i >= tok.len) break;
        const c = tok[i];
        if (c < '0' or c > '9') return null;
        acc = (acc << 3) + (acc << 1) + (c - '0');
        if (acc > 65535) return null;
    }
    return @intCast(acc);
}

fn isAsciiWs(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\r';
}

fn trimAsciiWs(raw: []const u8) []const u8 {
    var start: usize = 0;
    while (start < raw.len and isAsciiWs(raw[start])) : (start += 1) {}
    var end: usize = raw.len;
    while (end > start and isAsciiWs(raw[end - 1])) : (end -= 1) {}
    return raw[start..end];
}

pub fn parseIpv4Be(raw: []const u8) ?u32 {
    const s = trimAsciiWs(raw);
    var pos: usize = 0;
    var val: u32 = 0;
    for (0..4) |part| {
        if (pos >= s.len) return null;
        var end = pos;
        for (0..4) |_| {
            if (end >= s.len or s[end] == '.') break;
            end += 1;
        }
        const oct = parseDecU8(s[pos..end]) orelse return null;
        val = (val << 8) | oct;
        if (part < 3) {
            if (end >= s.len or s[end] != '.') return null;
            pos = end + 1;
        } else {
            if (end != s.len) return null;
        }
    }
    return val;
}

pub fn parseGwPorts(
    raw: []const u8,
    out: []u16,
) usize {
    var count: usize = 0;
    var pos: usize = 0;
    while (pos <= raw.len and count < out.len) {
        var end = pos;
        while (end < raw.len and raw[end] != ',') : (end += 1) {}
        const s = trimAsciiWs(raw[pos..end]);
        if (s.len > 0) {
            if (parseDecU16(s)) |p| {
                if (p != 0) {
                    out[count] = p;
                    count += 1;
                }
            }
        }
        if (end >= raw.len) break;
        pos = end + 1;
    }
    return count;
}

fn stripPrefix(s: []const u8, comptime prefix: []const u8) ?[]const u8 {
    if (s.len < prefix.len) return null;
    inline for (prefix, 0..) |ch, i| {
        if (s[i] != ch) return null;
    }
    return s[prefix.len..];
}

pub fn parseNetPolicyLine(res: *ManifestNetPolicy, line: []const u8) void {
    const t = trimAsciiWs(line);
    if (stripPrefix(t, "# diosix-net-ip:")) |rest| {
        if (parseIpv4Be(rest)) |ip| res.assigned_ip = ip;
    } else if (stripPrefix(t, "# diosix-net-gateway:")) |rest| {
        if (parseIpv4Be(rest)) |gw| res.gateway_ip = gw;
    } else if (stripPrefix(t, "# diosix-net-mode:")) |rest| {
        const m = trimAsciiWs(rest);
        res.is_router = std.mem.eql(u8, m, "router");
    } else if (stripPrefix(t, "# diosix-net-gw-ports:")) |rest| {
        res.gw_port_count = parseGwPorts(rest, &res.gw_ports);
    }
}

pub fn parseNetPolicyLinesWith(
    comptime onLine: fn (*ManifestNetPolicy, []const u8) void,
    data: []const u8,
) ManifestNetPolicy {
    var res = ManifestNetPolicy{};
    var pos: usize = 0;
    while (pos <= data.len) {
        var end = pos;
        while (end < data.len and data[end] != '\n') : (end += 1) {}
        onLine(&res, data[pos..end]);
        if (end >= data.len) break;
        pos = end + 1;
    }
    return res;
}

pub fn parseNetPolicyFromManifest(data: []const u8) ManifestNetPolicy {
    return parseNetPolicyLinesWith(parseNetPolicyLine, data);
}
