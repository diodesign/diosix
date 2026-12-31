// Formal verification proofs for M-mode L2 virtual switch policy, MAC
// anti-spoofing, ARP-THA rewrite, containment predicates, and VirtIO-vsock
// planning (`hypervisor/core/guest/net/policy.zig`, INV-NET-006..009).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const emulation = @import("emulation");
const sbi = @import("interface").sbi;
const hv = @import("hv");
const guest = hv.guest;
const policy = hv.guest_net_policy;
const inspect_policy = hv.guest_net_inspect_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_net_policy_mac_tx_and_vsock() void {
    // 1. Frame length and source emit gate (isolated & jail fail closed).
    const flen = ziguard.any(usize);
    const iso = ziguard.any(bool);
    const mode = ziguard.any(sbi.ContainmentMode);
    const len_ok = flen >= inspect_policy.ETH_HEADER_LEN and
        flen <= guest.MAX_PACKET_LEN;
    ziguard.assert(
        policy.isValidFrameLen(flen) == len_ok,
        "INV-NET-006: isValidFrameLen enforces [14, MAX_PACKET_LEN]",
    );
    ziguard.assert(
        policy.canEmitEthernetFrame(flen, iso, mode) ==
            (len_ok and !iso and mode != .jail),
        "INV-NET-006: isolated or jailed guest can never emit L2 frames",
    );
    const port = ziguard.any(policy.NetPort);
    const rx_ready = ziguard.any(bool);
    ziguard.assert(
        policy.canRouteUpward(port, rx_ready) ==
            ((port == .upstream_nic) or !rx_ready),
        "INV-NET-006: upward route allowed iff upstream_nic or rx not ready",
    );

    // 2. DSX-075 VirtIO-net TX MAC classification (zero broadcast fallback).
    var tx_frame: [48]u8 = undefined;
    const tx_slice = ziguard.anySlice(&tx_frame);
    const tx_len = tx_slice.len;
    const tx_dst = policy.classifyVirtioNetTxDst(tx_slice);
    if (tx_len < inspect_policy.ETH_HEADER_LEN) {
        ziguard.assert(
            tx_dst == .drop_silent,
            "INV-NET-007: runt VirtIO-net TX drops silently",
        );
    } else {
        const is_bcast = std.mem.allEqual(u8, tx_frame[0..6], 0xff);
        const is_diosix =
            tx_frame[0] == inspect_policy.LOCAL_ADMIN_MAC_PREFIX and
            tx_frame[1] == 0 and tx_frame[2] == 0 and tx_frame[3] == 0;
        const cid16 = (@as(usize, tx_frame[4]) << 8) | tx_frame[5];
        if (is_bcast) {
            ziguard.assert(
                tx_dst == .route and tx_dst.route == 0,
                "INV-NET-007: exact ff:ff:ff:ff:ff:ff routes as broadcast 0",
            );
        } else if (is_diosix and cid16 != 0) {
            ziguard.assert(
                tx_dst == .route and tx_dst.route == cid16,
                "INV-NET-007: Diosix MAC extracts exact non-zero dest CID",
            );
        } else {
            ziguard.assert(
                tx_dst == .drop_spoof,
                "INV-NET-007: unrecognized/multicast/zero-CID MAC drops spoof",
            );
        }
    }

    // 3. Child delivery MAC & ARP-THA rewrite + non-matching preservation.
    var rx_frame = tx_frame;
    const orig_rx = rx_frame;
    const rx_len = ziguard.anyRange(usize, 0, rx_frame.len);
    const tgt_cid = ziguard.anyRange(usize, 2, 1024);
    const tgt_mac = inspect_policy.deriveGuestMac(tgt_cid);
    const self_mac = inspect_policy.deriveGuestMac(guest.CID_SELF);
    const tha_off = inspect_policy.ARP_THA_OFFSET;
    const tha_end = inspect_policy.ARP_THA_END;
    const matched_dst = rx_len >= inspect_policy.ETH_HEADER_LEN and
        std.mem.eql(u8, orig_rx[0..6], &tgt_mac);
    const matched_tha = rx_len >= tha_end and
        inspect_policy.readBeU16(
            orig_rx[0..rx_len],
            inspect_policy.ETH_TYPE_OFFSET,
        ) == inspect_policy.ETH_TYPE_ARP and
        std.mem.eql(u8, orig_rx[tha_off..tha_end], &tgt_mac);
    const rw_ok = policy.rewriteChildDeliveryMacInPlace(
        rx_frame[0..rx_len],
        tgt_cid,
    );
    ziguard.assert(
        rw_ok == policy.isValidFrameLen(rx_len),
        "INV-NET-007: rewriteChildDeliveryMacInPlace validates frame length",
    );
    if (rw_ok) {
        const exp_dst = if (matched_dst) &self_mac else orig_rx[0..6];
        ziguard.assert(
            std.mem.eql(u8, rx_frame[0..6], exp_dst),
            "INV-NET-007: matching dst MAC rewrites; non-matching preserved",
        );
        if (rx_len >= tha_end) {
            const exp_tha = if (matched_tha)
                &self_mac
            else
                orig_rx[tha_off..tha_end];
            ziguard.assert(
                std.mem.eql(u8, rx_frame[tha_off..tha_end], exp_tha),
                "INV-NET-007: matching ARP THA rewrites; non-matching intact",
            );
        }
    }

    // 4. Containment & cross-branch lateral isolation predicates.
    const cst = ziguard.any(guest.GuestState);
    const c_iso = ziguard.any(bool);
    const c_up = ziguard.anyRange(usize, 0, 16);
    const c_mode = ziguard.any(sbi.ContainmentMode);
    ziguard.assert(
        policy.canDeliverDownstreamChild(cst, c_iso, c_up, c_mode) ==
            (cst == .valid and !c_iso and c_up == 0 and c_mode != .jail),
        "INV-NET-008: downstream child requires valid, unjailed direct child",
    );

    const same = ziguard.any(bool);
    const self_cid = ziguard.anyRange(usize, 2, 16);
    const self_up = ziguard.anyRange(usize, 0, 16);
    const sib_cid = ziguard.anyRange(usize, 2, 16);
    const sib_up = ziguard.anyRange(usize, 0, 16);
    const sib_ok = policy.canDeliverUpwardSibling(
        same,
        cst,
        c_iso,
        c_mode,
        self_cid,
        self_up,
        sib_cid,
        sib_up,
    );
    ziguard.assert(
        sib_ok == (!same and cst == .valid and !c_iso and c_mode != .jail and
            (sib_cid == self_up or sib_up == self_cid)),
        "INV-NET-008: lateral sibling delivery requires exact router edge",
    );
    const p_iso = ziguard.any(bool);
    const p_mode = ziguard.any(sbi.ContainmentMode);
    ziguard.assert(
        policy.canDeliverUpwardParent(self_up, p_iso, p_mode) ==
            (self_up == 0 and !p_iso and p_mode != .jail),
        "INV-NET-008: upward parent requires direct unisolated unjailed parent",
    );
    const lat_dst = ziguard.anyRange(usize, 0, 16);
    const is_rtr = ziguard.any(bool);
    const tgt_exists = ziguard.any(bool);
    ziguard.assert(
        policy.shouldTrapLateralUnicast(
            lat_dst,
            self_cid,
            self_up,
            is_rtr,
            tgt_exists,
        ) == (lat_dst != self_cid and !is_rtr and
            (tgt_exists or lat_dst != self_up)),
        "INV-NET-008: lateral unicast trap enforces exact non-self/router spec",
    );
    const is_ch_tgt = ziguard.any(bool);
    ziguard.assert(
        policy.canDeliverVsockTarget(is_ch_tgt, c_iso, c_mode, c_up) ==
            (!c_iso and c_mode != .jail and (!is_ch_tgt or c_up == 0)),
        "INV-NET-009: vsock target blocks isolated, jailed, or routed child",
    );

    // 5. GAP-114 VirtIO-vsock plan & authentic header stamping.
    const has_p = ziguard.any(bool);
    const dst_u64 = ziguard.any(u64);
    const vplan = policy.planVsockRoute(
        iso,
        mode,
        has_p,
        self_cid,
        self_up,
        dst_u64,
    );
    const dst_opt = std.math.cast(usize, dst_u64);
    if (iso or mode == .jail or dst_opt == null) {
        ziguard.assert(
            vplan == .reject,
            "INV-NET-009: isolated, jailed, or overflow vsock fails closed",
        );
    } else {
        const dst = dst_opt.?;
        if (dst == sbi.CID_PARENT or (dst == sbi.CID_SELF and has_p)) {
            if (self_up != 0) {
                ziguard.assert(
                    vplan == .reject,
                    "INV-NET-009: routed guest upward vsock fails closed",
                );
            } else {
                ziguard.assert(
                    vplan == .to_parent and vplan.to_parent == self_cid,
                    "INV-NET-009: direct upward vsock stamps exact self_cid",
                );
            }
        } else if (dst >= sbi.CID_FIRST_CHILD) {
            ziguard.assert(
                vplan == .to_child and vplan.to_child.cid == dst and
                    vplan.to_child.auth_src == sbi.CID_PARENT,
                "INV-NET-009: child vsock targets dst & stamps CID_PARENT",
            );
        } else {
            ziguard.assert(
                vplan == .reject,
                "INV-NET-009: root CID_SELF vsock fails closed",
            );
        }
    }
    const raw_hdr = emulation.VirtioVsockHdr{
        .src_cid = ziguard.any(u64),
        .dst_cid = dst_u64,
        .src_port = ziguard.any(u32),
        .dst_port = ziguard.any(u32),
        .len = ziguard.any(u32),
        .type = 1,
        .op = 5,
        .flags = 0,
        .buf_alloc = 4096,
        .fwd_cnt = 0,
    };
    const plen = ziguard.any(usize);
    const auth_src = ziguard.any(u64);
    const stamped = policy.stampAuthenticVsockHdr(&raw_hdr, auth_src, plen);
    if (plen > std.math.maxInt(u32)) {
        ziguard.assert(
            stamped == null,
            "INV-NET-009: vsock payload > u32 max fails closed",
        );
    } else {
        ziguard.assert(
            stamped != null and stamped.?.src_cid == auth_src and
                stamped.?.len == @as(u32, @intCast(plen)),
            "INV-NET-009: stampAuthenticVsockHdr overwrites guest src_cid",
        );
    }

    ziguard.cover(tx_dst == .route and tx_dst.route == 0);
    ziguard.cover(tx_dst == .route and tx_dst.route != 0);
    ziguard.cover(tx_dst == .drop_spoof);
    ziguard.cover(rw_ok and matched_tha);
    ziguard.cover(rw_ok and !matched_dst and
        std.mem.allEqual(u8, orig_rx[0..6], 0xff));
    ziguard.cover(sib_ok);
    ziguard.cover(!sib_ok and !same and cst == .valid and !c_iso and
        c_mode != .jail);
    ziguard.cover(vplan == .to_parent);
    ziguard.cover(vplan == .to_child);
}
