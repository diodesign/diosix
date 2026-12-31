// Formal verification proofs for end-to-end upward frame sanitization,
// lateral probe detection, hot-path peer gating, and L2/ARP MAC stamping
// (`hypervisor/core/guest/net/inspect.zig`, INV-NET-005).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const guest = hv.guest;
const inspect = hv.guest_net_inspect;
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

fn specFallbackLateralCid(
    dst_be: u32,
    same_subnet: bool,
    self_cid: usize,
    self_up: usize,
    peer_up_self: bool,
) ?usize {
    if (!same_subnet) return null;
    const last_oct: usize = @as(u8, @truncate(dst_be));
    if (last_oct == 255 or last_oct < guest.CID_FIRST_CHILD) return null;
    if (last_oct == self_cid or last_oct == self_up) return null;
    if (peer_up_self) return null;
    return last_oct;
}

const MockInspectState = struct {
    is_router: bool,
    assigned_ip: u32,
    child_gw: u32,
    parent_ip: u32,
    local_cid: usize,
    upstream_cid: usize,
    allowed_ports: [guest.MAX_ALLOWED_GW_PORTS]u16 = @splat(0),
    allowed_port_count: u8 = 0,
    sib_match: policy.DirectSiblingMatch,
    peer_up_self: bool,
    expected_cand_cid: usize = 0,
    peer_up_calls: u32 = 0,
    spoof_traps: u32 = 0,
    probe_traps: u32 = 0,
    spoof_drops: u32 = 0,
    lateral_probes: u32 = 0,
    last_lateral_cid: usize = 0,
    tx_recorded: bool = false,
};

const MockInspectOps = struct {
    pub const Ctx = *MockInspectState;

    pub fn isRouter(s: Ctx) bool {
        return s.is_router;
    }
    pub fn assignedIp(s: Ctx) u32 {
        return s.assigned_ip;
    }
    pub fn childGw(s: Ctx) u32 {
        return s.child_gw;
    }
    pub fn parentIp(s: Ctx) u32 {
        return s.parent_ip;
    }
    pub fn localCid(s: Ctx) usize {
        return s.local_cid;
    }
    pub fn upstreamCid(s: Ctx) usize {
        return s.upstream_cid;
    }
    pub fn allowedPortsPtr(
        s: Ctx,
    ) *const [guest.MAX_ALLOWED_GW_PORTS]u16 {
        return &s.allowed_ports;
    }
    pub fn allowedPortCountPtr(s: Ctx) *const u8 {
        return &s.allowed_port_count;
    }
    pub fn findDirectSiblingByIp(
        s: Ctx,
        _: u32,
    ) policy.DirectSiblingMatch {
        return s.sib_match;
    }
    pub fn peerUpstreamIsSelf(s: Ctx, cand_cid: usize) bool {
        ziguard.assert(
            cand_cid == s.expected_cand_cid,
            "INV-NET-005: fallback peer lookup uses exact candidate CID",
        );
        s.peer_up_calls += 1;
        return s.peer_up_self;
    }
    pub fn trapSpoof(s: Ctx, _: u32, _: usize) void {
        s.spoof_traps += 1;
        s.spoof_drops += 1;
    }
    pub fn trapUpwardProbe(s: Ctx, _: u16) void {
        s.probe_traps += 1;
        s.spoof_drops += 1;
    }
    pub fn recordSpoofDrop(s: Ctx) void {
        s.spoof_drops += 1;
    }
    pub fn recordLateralProbe(s: Ctx, cid: usize) void {
        s.lateral_probes += 1;
        s.last_lateral_cid = cid;
    }
    pub fn recordTx(s: Ctx, _: usize) void {
        s.tx_recorded = true;
    }
};

pub export fn proof_net_inspect_sanitize_in_place_end_to_end() void {
    var pkt: [64]u8 = undefined;
    const pkt_slice = ziguard.anySlice(&pkt);
    const len = pkt_slice.len;

    const match_sel = ziguard.anyRange(u8, 0, 2);
    const unauth_cid = ziguard.anyRange(usize, 2, 1024);
    const sib_m: policy.DirectSiblingMatch = switch (match_sel) {
        0 => .none,
        1 => .allowed_edge,
        else => .{ .unauthorized = unauth_cid },
    };

    var ports: [guest.MAX_ALLOWED_GW_PORTS]u16 = undefined;
    for (&ports) |*p| p.* = ziguard.any(u16);
    var st = MockInspectState{
        .is_router = ziguard.any(bool),
        .assigned_ip = ziguard.any(u32),
        .child_gw = ziguard.any(u32),
        .parent_ip = ziguard.any(u32),
        .local_cid = ziguard.anyRange(usize, 2, 512),
        .upstream_cid = ziguard.anyRange(usize, 0, 512),
        .allowed_ports = ports,
        .allowed_port_count = ziguard.anyRange(
            u8,
            0,
            guest.MAX_ALLOWED_GW_PORTS + 2,
        ),
        .sib_match = sib_m,
        .peer_up_self = ziguard.any(bool),
    };

    // Snapshot pre-sanitization classification for exact end-to-end assertions.
    const pre_et = if (len >= policy.ETH_HEADER_LEN)
        policy.readBeU16(pkt[0..len], policy.ETH_TYPE_OFFSET)
    else
        null;
    const pre_verdict: ?policy.FrameVerdict = if (pre_et) |et| blk: {
        if (et == policy.ETH_TYPE_ARP) {
            break :blk policy.validateChildArpFrame(
                pkt[0..len],
                st.is_router,
                st.assigned_ip,
            );
        }
        if (et == policy.ETH_TYPE_IPV4) {
            break :blk policy.validateChildIpv4Frame(
                pkt[0..len],
                st.is_router,
                st.assigned_ip,
                st.child_gw,
                st.parent_ip,
                &st.allowed_ports,
                &st.allowed_port_count,
            );
        }
        break :blk .{ .spoof = .{ .subcode = et, .detail = len } };
    } else null;
    const pre_dst = policy.extractLateralTargetIpv4(pkt[0..len]);
    st.expected_cand_cid = if (pre_dst) |d| @as(u8, @truncate(d)) else 0;

    const ok = inspect.sanitizeUpwardChildFrameWith(
        MockInspectOps,
        &st,
        pkt[0..len],
    );
    const exp_mac = policy.deriveGuestMac(st.local_cid);

    if (ok) {
        const eth_type = pre_et.?;
        ziguard.assert(
            len >= policy.ETH_HEADER_LEN and
                (eth_type == policy.ETH_TYPE_ARP or
                    eth_type == policy.ETH_TYPE_IPV4) and
                std.mem.eql(
                    u8,
                    pkt[policy.ETH_SRC_MAC_OFFSET .. policy.ETH_SRC_MAC_OFFSET +
                        6],
                    &exp_mac,
                ) and
                st.tx_recorded and st.spoof_drops == 0 and
                st.lateral_probes == 0,
            "INV-NET-005: accepted frame stamps authentic L2 MAC & records TX",
        );
        if (eth_type == policy.ETH_TYPE_ARP) {
            ziguard.assert(
                len >= policy.ARP_FULL_LEN and
                    std.mem.eql(
                        u8,
                        pkt[policy.ARP_SHA_OFFSET .. policy.ARP_SHA_OFFSET + 6],
                        &exp_mac,
                    ),
                "INV-NET-005: accepted ARP frame stamps authentic ARP SHA",
            );
        }
    } else {
        ziguard.assert(
            !st.tx_recorded,
            "INV-NET-005: rejected upward frame never records TX",
        );
    }

    if (pre_verdict) |v| {
        switch (v) {
            .spoof => ziguard.assert(
                !ok and st.spoof_traps == 1,
                "INV-NET-005: ARP/IPv4/EtherType spoof always traps spoof",
            ),
            .drop_frag => ziguard.assert(
                !ok and st.spoof_drops == 1 and st.spoof_traps == 0,
                "INV-NET-005: non-gw tiny/offset-1 TCP frag drops cleanly",
            ),
            .trap_probe => ziguard.assert(
                !ok and st.probe_traps == 1,
                "INV-NET-005: disallowed gateway probe always traps probe",
            ),
            .allow => {
                const check_lat = !st.is_router and pre_dst != null and
                    pre_dst.? != 0 and pre_dst.? != 0xffff_ffff and
                    pre_dst.? != st.assigned_ip and
                    !specIsConfiguredGatewayBe(
                        pre_dst.?,
                        st.child_gw,
                        st.parent_ip,
                    );
                if (check_lat) {
                    if (match_sel == 2) {
                        ziguard.assert(
                            !ok and st.lateral_probes == 1 and
                                st.last_lateral_cid == unauth_cid,
                            "INV-NET-005: unauthorized direct sibling rejected",
                        );
                    } else if (match_sel == 1) {
                        ziguard.assert(
                            ok and st.lateral_probes == 0 and
                                st.peer_up_calls == 0,
                            "INV-NET-005: allowed edge passes without fallback",
                        );
                    } else {
                        const same_sub = specIsSameBridgeSubnetBe(
                            pre_dst.?,
                            st.child_gw,
                            st.assigned_ip,
                        );
                        const fb = specFallbackLateralCid(
                            pre_dst.?,
                            same_sub,
                            st.local_cid,
                            st.upstream_cid,
                            st.peer_up_self,
                        );
                        if (fb) |cid_hit| {
                            ziguard.assert(
                                !ok and st.lateral_probes == 1 and
                                    st.last_lateral_cid == cid_hit,
                                "INV-NET-005: fallback lateral CID rejected",
                            );
                        } else {
                            ziguard.assert(
                                ok and st.lateral_probes == 0,
                                "INV-NET-005: non-lateral frame passes",
                            );
                        }
                        if (!same_sub) {
                            ziguard.assert(
                                st.peer_up_calls == 0,
                                "INV-NET-005: external IP skips peer lookup",
                            );
                        }
                    }
                }
            },
        }
    }

    ziguard.cover(ok and pre_et == policy.ETH_TYPE_ARP);
    ziguard.cover(ok and pre_et == policy.ETH_TYPE_IPV4 and
        st.peer_up_calls == 0);
    ziguard.cover(!ok and st.lateral_probes == 1 and match_sel == 2 and
        unauth_cid >= 255);
    ziguard.cover(!ok and st.lateral_probes == 1 and match_sel == 0);
    ziguard.cover(!ok and st.probe_traps == 1);
    ziguard.cover(!ok and st.spoof_traps == 1 and
        pre_et == policy.ETH_TYPE_ARP);
    ziguard.cover(!ok and st.spoof_traps == 1 and
        pre_et == policy.ETH_TYPE_IPV4);
}
