// Formal verification proofs for M-mode hierarchical L2 virtual switch
// and VirtIO-vsock routing state machines (`hypervisor/core/guest/net.zig`,
// INV-NET-006..009).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const emulation = @import("emulation");
const sbi = @import("interface").sbi;
const hv = @import("hv");
const guest = hv.guest;
const net = hv.guest_net;
const inspect_policy = hv.guest_net_inspect_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockTarget = enum(u8) { parent, child, sibling };

const MockNetState = struct {
    is_isolated: bool,
    eff_mode: sbi.ContainmentMode,
    has_parent: bool,
    local_cid: usize = 3,
    upstream_cid: usize,
    is_router: bool,
    rx_ready: bool,
    sanitize_ok: bool,
    parent_isolated: bool,
    parent_mode: sbi.ContainmentMode,
    child_exists: bool,
    child_isolated: bool,
    child_upstream: usize,
    child_mode: sbi.ContainmentMode,
    sib_exists: bool,
    sib_is_self: bool,
    sib_isolated: bool,
    sib_upstream: usize,
    sib_mode: sbi.ContainmentMode,
    fail_vsock: bool,
    expected_dst_cid: usize = 0,
    live_refs: u32 = 0,
    down_bcast_cnt: u32 = 0,
    up_bcast_cnt: u32 = 0,
    to_parent_cnt: u32 = 0,
    to_child_cnt: u32 = 0,
    to_sibling_cnt: u32 = 0,
    lateral_traps: u32 = 0,
    vsock_called: bool = false,
    vsock_auth_src: u64 = 0,
    vsock_len: u32 = 0,
};

const MockNetOps = struct {
    pub const Ctx = *MockNetState;
    pub const Target = MockTarget;

    pub fn isIsolated(s: Ctx) bool {
        return s.is_isolated;
    }
    pub fn effectiveMode(s: Ctx) sbi.ContainmentMode {
        return s.eff_mode;
    }
    pub fn upstreamCid(s: Ctx) usize {
        return s.upstream_cid;
    }
    pub fn localCid(s: Ctx) usize {
        return s.local_cid;
    }
    pub fn isRouter(s: Ctx) bool {
        return s.is_router;
    }
    pub fn hasParent(s: Ctx) bool {
        return s.has_parent;
    }
    pub fn isNetDevRxReady(s: Ctx) bool {
        return s.rx_ready;
    }
    pub fn sanitizeUpward(s: Ctx, _: []u8) bool {
        return s.sanitize_ok;
    }
    pub fn acquireParent(s: Ctx) ?Target {
        if (!s.has_parent) return null;
        s.live_refs += 1;
        return .parent;
    }
    pub fn acquireChildByCid(s: Ctx, cid: usize) ?Target {
        ziguard.assert(
            cid == s.expected_dst_cid,
            "INV-NET-008: child lookup passes exact destination CID",
        );
        if (!s.child_exists) return null;
        s.live_refs += 1;
        return .child;
    }
    pub fn acquireSiblingByCid(s: Ctx, p: Target, cid: usize) ?Target {
        ziguard.assert(p == .parent, "INV-NET-008: sibling lookup uses parent");
        ziguard.assert(
            cid == s.expected_dst_cid,
            "INV-NET-008: sibling lookup passes exact destination CID",
        );
        if (!s.sib_exists) return null;
        s.live_refs += 1;
        return .sibling;
    }
    pub fn releaseTarget(s: Ctx, _: Target) void {
        ziguard.assert(s.live_refs > 0, "INV-NET-008: balanced ref release");
        s.live_refs -= 1;
    }
    pub fn isSameGuest(s: Ctx, t: Target) bool {
        return t == .sibling and s.sib_is_self;
    }
    pub fn targetIsolated(s: Ctx, t: Target) bool {
        return switch (t) {
            .parent => s.parent_isolated,
            .child => s.child_isolated,
            .sibling => s.sib_isolated,
        };
    }
    pub fn targetUpstreamCid(s: Ctx, t: Target) usize {
        return switch (t) {
            .parent => 0,
            .child => s.child_upstream,
            .sibling => s.sib_upstream,
        };
    }
    pub fn targetEffectiveMode(s: Ctx, t: Target) sbi.ContainmentMode {
        return switch (t) {
            .parent => s.parent_mode,
            .child => s.child_mode,
            .sibling => s.sib_mode,
        };
    }
    pub fn deliverToChild(s: Ctx, t: Target, _: []const u8) void {
        switch (t) {
            .child => s.to_child_cnt += 1,
            .sibling => s.to_sibling_cnt += 1,
            .parent => ziguard.assert(
                false,
                "INV-NET-008: deliverToChild never targets parent",
            ),
        }
    }
    pub fn deliverToParent(s: Ctx, _: Target, _: []const u8) void {
        s.to_parent_cnt += 1;
    }
    pub fn trapLateralUnicast(s: Ctx, _: usize) void {
        s.lateral_traps += 1;
    }
    pub fn deliverDownstreamBroadcast(s: Ctx, _: []const u8) void {
        s.down_bcast_cnt += 1;
    }
    pub fn deliverUpwardBroadcast(s: Ctx, _: []const u8, _: usize) void {
        s.up_bcast_cnt += 1;
    }
    pub fn deliverVsock(
        s: Ctx,
        _: Target,
        hdr: *const emulation.VirtioVsockHdr,
        _: []const u8,
    ) bool {
        s.vsock_called = true;
        s.vsock_auth_src = hdr.src_cid;
        s.vsock_len = hdr.len;
        return !s.fail_vsock;
    }
};

pub export fn proof_net_route_ethernet_and_vsock_state_machines() void {
    var st = MockNetState{
        .is_isolated = ziguard.any(bool),
        .eff_mode = ziguard.any(sbi.ContainmentMode),
        .has_parent = ziguard.any(bool),
        .upstream_cid = ziguard.anyRange(usize, 0, 5),
        .is_router = ziguard.any(bool),
        .rx_ready = ziguard.any(bool),
        .sanitize_ok = ziguard.any(bool),
        .parent_isolated = ziguard.any(bool),
        .parent_mode = ziguard.any(sbi.ContainmentMode),
        .child_exists = ziguard.any(bool),
        .child_isolated = ziguard.any(bool),
        .child_upstream = ziguard.anyRange(usize, 0, 5),
        .child_mode = ziguard.any(sbi.ContainmentMode),
        .sib_exists = ziguard.any(bool),
        .sib_is_self = ziguard.any(bool),
        .sib_isolated = ziguard.any(bool),
        .sib_upstream = ziguard.anyRange(usize, 0, 5),
        .sib_mode = ziguard.any(sbi.ContainmentMode),
        .fail_vsock = ziguard.any(bool),
    };

    var frame: [32]u8 = @splat(0);
    const frame_len = ziguard.anyRange(usize, 0, frame.len);
    const dest_cid = ziguard.anyRange(usize, 0, 5);
    const port = ziguard.any(net.NetPort);
    st.expected_dst_cid = dest_cid;

    const routed = net.routeEthernetFrameWith(
        MockNetOps,
        &st,
        frame[0..frame_len],
        dest_cid,
        port,
    );
    ziguard.assert(
        st.live_refs == 0,
        "INV-NET-008: routeEthernetFrameWith never leaks target refcounts",
    );

    const can_emit = frame_len >= inspect_policy.ETH_HEADER_LEN and
        frame_len <= guest.MAX_PACKET_LEN and !st.is_isolated and
        st.eff_mode != .jail;
    const allow_up = (port == .upstream_nic) or !st.rx_ready;
    const down_child_ok = !st.child_isolated and st.child_upstream == 0 and
        st.child_mode != .jail;
    const up_parent_ok = st.upstream_cid == 0 and !st.parent_isolated and
        st.parent_mode != .jail;
    const up_sib_ok = !st.sib_is_self and !st.sib_isolated and
        st.sib_mode != .jail and
        (dest_cid == st.upstream_cid or st.sib_upstream == st.local_cid);

    if (!can_emit) {
        ziguard.assert(
            !routed and st.down_bcast_cnt == 0 and st.up_bcast_cnt == 0 and
                st.to_parent_cnt == 0 and st.to_child_cnt == 0 and
                st.to_sibling_cnt == 0 and st.lateral_traps == 0,
            "INV-NET-006: blocked source delivers zero frames",
        );
    } else if (dest_cid == 0) {
        if (st.has_parent and allow_up and !st.sanitize_ok) {
            ziguard.assert(
                !routed and st.down_bcast_cnt == 0 and st.up_bcast_cnt == 0,
                "INV-NET-008: failed sanitize drops broadcast before delivery",
            );
        } else {
            ziguard.assert(
                routed and
                    (st.down_bcast_cnt == 1) == (port == .downstream_switch) and
                    (st.up_bcast_cnt == 1) == allow_up and
                    st.to_child_cnt == 0 and st.to_sibling_cnt == 0,
                "INV-NET-008: broadcast obeys exact port directionality",
            );
        }
    } else if (dest_cid == guest.CID_SELF) {
        if (st.has_parent and allow_up and st.upstream_cid == 0 and
            st.sanitize_ok)
        {
            ziguard.assert(
                routed and (st.to_parent_cnt == 1) == up_parent_ok,
                "INV-NET-008: parent unicast obeys isolation, jail, & sanitize",
            );
        } else {
            ziguard.assert(
                !routed and st.to_parent_cnt == 0,
                "INV-NET-008: invalid/routed/unsanitized parent unicast fails",
            );
        }
    } else if (port == .downstream_switch and st.child_exists) {
        ziguard.assert(
            routed == down_child_ok and
                (st.to_child_cnt == 1) == down_child_ok and
                st.to_sibling_cnt == 0 and st.lateral_traps == 0,
            "INV-NET-008: downstream child obeys canDeliverDownstreamChild",
        );
    } else if (allow_up and st.has_parent) {
        if (st.sib_exists) {
            if (up_sib_ok) {
                ziguard.assert(
                    routed == st.sanitize_ok and
                        (st.to_sibling_cnt == 1) == st.sanitize_ok and
                        st.to_child_cnt == 0 and st.lateral_traps == 0,
                    "INV-NET-008: allowed sibling requires sanitizeUpward",
                );
            } else {
                const exp_trap = dest_cid != st.local_cid and !st.is_router;
                ziguard.assert(
                    !routed and st.to_sibling_cnt == 0 and
                        st.to_child_cnt == 0 and
                        (st.lateral_traps == 1) == exp_trap,
                    "INV-NET-008: blocked sibling traps lateral probe",
                );
            }
        } else {
            const exp_trap = dest_cid != st.local_cid and !st.is_router and
                dest_cid != st.upstream_cid;
            ziguard.assert(
                !routed and st.to_sibling_cnt == 0 and st.to_child_cnt == 0 and
                    (st.lateral_traps == 1) == exp_trap,
                "INV-NET-008: missing sibling traps unauthorized lateral probe",
            );
        }
    } else {
        ziguard.assert(
            !routed and st.to_child_cnt == 0 and st.to_sibling_cnt == 0 and
                st.lateral_traps == 0,
            "INV-NET-008: unroutable unicast fails closed cleanly",
        );
    }

    // 2. VirtIO-vsock routing state machine with symbolic delivery failure.
    const vsock_dst_sel = ziguard.anyRange(u8, 0, 3);
    const vsock_dst: u64 = switch (vsock_dst_sel) {
        0 => sbi.CID_PARENT,
        1 => sbi.CID_SELF,
        2 => 4,
        else => 0xffff_ffff_ffff_ffff,
    };
    const hdr = emulation.VirtioVsockHdr{
        .src_cid = 9999,
        .dst_cid = vsock_dst,
        .src_port = 10,
        .dst_port = 20,
        .len = 0,
        .type = 1,
        .op = 5,
        .flags = 0,
        .buf_alloc = 4096,
        .fwd_cnt = 0,
    };
    const payload = [4]u8{ 1, 2, 3, 4 };
    st.expected_dst_cid = @intCast(vsock_dst);
    const vsock_ok = net.routeVsockWith(MockNetOps, &st, &hdr, &payload);
    ziguard.assert(
        st.live_refs == 0 and vsock_ok == (st.vsock_called and !st.fail_vsock),
        "INV-NET-009: routeVsockWith balances refs & propagates deliverVsock",
    );
    if (st.vsock_called) {
        ziguard.assert(
            !st.is_isolated and st.eff_mode != .jail and
                st.vsock_len == payload.len and
                (st.vsock_auth_src == st.local_cid or
                    st.vsock_auth_src == sbi.CID_PARENT),
            "INV-NET-009: delivered vsock stamps unspoofable M-mode src_cid",
        );
        if (vsock_dst == sbi.CID_PARENT or vsock_dst == sbi.CID_SELF) {
            ziguard.assert(
                st.has_parent and st.upstream_cid == 0 and
                    !st.parent_isolated and st.parent_mode != .jail and
                    st.vsock_auth_src == st.local_cid,
                "INV-NET-009: upward vsock enforces direct non-routed parent",
            );
        } else {
            ziguard.assert(
                st.child_exists and st.child_upstream == 0 and
                    !st.child_isolated and st.child_mode != .jail and
                    st.vsock_auth_src == sbi.CID_PARENT,
                "INV-NET-009: downward vsock enforces direct non-routed child",
            );
        }
    }

    ziguard.cover(routed and dest_cid == 0 and st.up_bcast_cnt == 1);
    ziguard.cover(routed and dest_cid == 0 and st.down_bcast_cnt == 1);
    ziguard.cover(routed and dest_cid == guest.CID_SELF and
        st.to_parent_cnt == 1);
    ziguard.cover(routed and st.to_child_cnt == 1);
    ziguard.cover(routed and st.to_sibling_cnt == 1);
    ziguard.cover(!routed and st.lateral_traps == 1 and st.sib_exists);
    ziguard.cover(!routed and st.lateral_traps == 1 and !st.sib_exists);
    ziguard.cover(vsock_ok and st.vsock_auth_src == st.local_cid);
    ziguard.cover(vsock_ok and st.vsock_auth_src == sbi.CID_PARENT);
    ziguard.cover(!vsock_ok and st.vsock_called and st.fail_vsock);
}
