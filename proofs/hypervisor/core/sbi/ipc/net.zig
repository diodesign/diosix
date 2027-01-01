// Formal verification proofs for `DIOSIX.SET_NET_POLICY` and `NET_SEND`
// (`hypervisor/core/sbi/ipc.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const ipc = hv.sbi_ipc;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockState = struct {
    containment_ok: bool = true,
    fail_copy: bool = false,
    target_exists: bool = false,
    is_direct_child: bool = false,
    caller_isolated: bool = false,
    is_steward: bool = false,
    is_standby: bool = false,
    is_conf: bool = false,
    vcore_started: bool = false,
    charter_sealed: bool = false,
    up_exists: bool = false,
    up_direct: bool = false,
    route_ok: bool = false,
    expected_fid: usize = 0,
    expected_arg: usize = 0,
    expected_target_cid: usize = 0,
    expected_norm_up: usize = 0,

    refs: i8 = 0,
    replied: bool = false,
    reply_err: isize = 0,
    violations: u8 = 0,
    viol_fid: usize = 0,
    enforced_fid: usize = 0,
    enforced_arg: usize = 0,
    net_iso_set: bool = false,
    net_iso_val: bool = false,
    net_up_set: bool = false,
    net_up_val: usize = 0,
    frame_copied: bool = false,
    frame_routed: bool = false,
    fwd_ptr: usize = 0,
    fwd_len: usize = 0,
    fwd_dest: usize = 0,
};

var st: MockState = .{};

const MockOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;
    pub const FrameBuf = struct { gpa: usize, len: usize };

    pub fn reply(_: u8, _: u8, err: isize, _: usize) void {
        st.replied = true;
        st.reply_err = err;
    }
    pub fn enforceDiosixCall(g: u8, fid: usize, a1: usize, arg: usize) bool {
        ziguard.assert(
            g == 1 and fid == st.expected_fid and a1 == 0 and
                arg == st.expected_arg,
            "INV-IPC-003: containment checks exact fid & arg on caller",
        );
        st.enforced_fid = fid;
        st.enforced_arg = arg;
        return st.containment_ok;
    }
    pub fn recordViolation(g: u8, fid: usize, cid: usize) void {
        ziguard.assert(
            g == 1 and cid == st.expected_target_cid,
            "INV-IPC-003: violation records exact target_cid on caller",
        );
        st.violations += 1;
        st.viol_fid = fid;
    }
    pub fn acquireGuestByCid(g: u8, cid: usize) ?u8 {
        ziguard.assert(g == 1, "INV-IPC-003: acquire on caller");
        if (st.refs == 1) {
            ziguard.assert(
                cid == st.expected_norm_up,
                "INV-IPC-003: second acquire receives exact norm_upstream",
            );
            if (!st.up_exists) return null;
            st.refs += 1;
            return 3;
        }
        ziguard.assert(
            cid == st.expected_target_cid,
            "INV-IPC-003: first acquire receives exact target_cid",
        );
        if (!st.target_exists) return null;
        st.refs += 1;
        return 2;
    }
    pub fn releaseRef(target: u8) void {
        ziguard.assert(
            (target == 2 or target == 3) and st.refs > 0,
            "INV-IPC-003: balanced ref release",
        );
        st.refs -= 1;
    }
    pub fn isDirectChild(parent: u8, child: u8) bool {
        ziguard.assert(parent == 1 and st.refs > 0, "INV-IPC-003: ref held");
        if (child == 3) return st.up_direct;
        ziguard.assert(child == 2, "INV-IPC-003: child handle");
        return st.is_direct_child;
    }
    pub fn isChildConfidentialLocked(child: u8) bool {
        ziguard.assert(child == 2 and st.refs > 0, "INV-IPC-003: ref held");
        return ipc.isChildConfidentialLockedFrom(
            st.is_steward,
            st.is_standby,
            st.is_conf,
            st.vcore_started,
            st.charter_sealed,
        );
    }
    pub fn isNetIsolated(g: u8) bool {
        ziguard.assert(g == 1, "INV-IPC-004: isolation check on caller");
        return st.caller_isolated;
    }
    pub fn setNetIsolated(child: u8, v: bool) void {
        ziguard.assert(child == 2 and st.refs == 1, "INV-IPC-003: child ref");
        st.net_iso_set = true;
        st.net_iso_val = v;
    }
    pub fn setNetUpstreamCid(child: u8, cid: usize) void {
        ziguard.assert(child == 2 and st.refs == 1, "INV-IPC-003: child ref");
        st.net_up_set = true;
        st.net_up_val = cid;
    }
    pub fn copyFrameFromGuest(
        g: u8,
        buf: *FrameBuf,
        a0: usize,
        len: usize,
    ) anyerror!void {
        ziguard.assert(g == 1, "INV-IPC-004: copyFrameFromGuest on caller");
        if (st.fail_copy) return error.Fault;
        buf.* = .{ .gpa = a0, .len = len };
        st.frame_copied = true;
        st.fwd_ptr = a0;
        st.fwd_len = len;
    }
    pub fn routeEthernetFrame(
        g: u8,
        buf: *FrameBuf,
        len: usize,
        dest_cid: usize,
    ) bool {
        ziguard.assert(
            g == 1 and st.frame_copied and buf.len == len,
            "INV-IPC-004: frame copied once before routing",
        );
        st.frame_routed = true;
        st.fwd_dest = dest_cid;
        return st.route_ok;
    }
};

pub export fn proof_ipc_net_policy_and_send() void {
    const cont_ok = ziguard.any(bool);
    const t_cid = ziguard.any(usize);
    const flags = ziguard.any(usize);
    const up_cid = ziguard.any(usize);
    const exists = ziguard.any(bool);
    const direct = ziguard.any(bool);
    const steward = ziguard.any(bool);
    const standby = ziguard.any(bool);
    const conf = ziguard.any(bool);
    const started = ziguard.any(bool);
    const sealed = ziguard.any(bool);
    const up_exists = ziguard.any(bool);
    const up_direct = ziguard.any(bool);

    const norm_up: usize = if (up_cid == guest.CID_SELF) 0 else up_cid;

    st = .{
        .containment_ok = cont_ok,
        .target_exists = exists,
        .is_direct_child = direct,
        .is_steward = steward,
        .is_standby = standby,
        .is_conf = conf,
        .vcore_started = started,
        .charter_sealed = sealed,
        .up_exists = up_exists,
        .up_direct = up_direct,
        .expected_fid = iface.DIOSIX.SET_NET_POLICY,
        .expected_arg = t_cid,
        .expected_target_cid = t_cid,
        .expected_norm_up = norm_up,
    };
    ipc.handleSetNetPolicyWith(MockOps, 1, 1, 1, t_cid, flags, up_cid);
    ziguard.assert(
        st.refs == 0 and st.replied,
        "INV-IPC-003: SET_NET_POLICY balances all refs and replies",
    );

    const locked_spec = ((steward or standby) and sealed) or (conf and started);
    const bad_flags = (flags & ~@as(usize, iface.NetPolicyFlags.ISOLATED)) != 0;
    if (!cont_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and !st.net_iso_set and
                st.enforced_fid == iface.DIOSIX.SET_NET_POLICY and
                st.enforced_arg == t_cid,
            "INV-IPC-003: containment denies SET_NET_POLICY",
        );
    } else if (t_cid < guest.CID_FIRST_CHILD or bad_flags or !exists) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and !st.net_iso_set,
            "INV-IPC-003: invalid CID/flags/missing child rejected",
        );
    } else if (!direct or locked_spec) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and !st.net_iso_set and
                st.violations == 1 and
                st.viol_fid == iface.DIOSIX.SET_NET_POLICY,
            "INV-IPC-003: non-direct or locked child denied and traps",
        );
    } else if (norm_up != 0 and
        (norm_up == t_cid or !up_exists or !up_direct))
    {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and !st.net_iso_set,
            "INV-IPC-003: self-loop or unknown/non-direct upstream rejected",
        );
    } else {
        const exp_iso = (flags & iface.NetPolicyFlags.ISOLATED) != 0;
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.net_iso_set and
                st.net_iso_val == exp_iso and st.net_up_set and
                st.net_up_val == norm_up,
            "INV-IPC-003: authorized SET_NET_POLICY updates isolation & up",
        );
    }

    const iso = ziguard.any(bool);
    const send_cont = ziguard.any(bool);
    const a0 = ziguard.any(usize);
    const a1 = ziguard.any(usize);
    const dest = ziguard.any(usize);
    const f_copy = ziguard.any(bool);
    const r_ok = ziguard.any(bool);

    st = .{
        .caller_isolated = iso,
        .containment_ok = send_cont,
        .fail_copy = f_copy,
        .route_ok = r_ok,
        .expected_fid = iface.DIOSIX.NET_SEND,
        .expected_arg = 0,
    };
    ipc.handleNetSendWith(MockOps, 1, 1, 1, a0, a1, dest);
    ziguard.assert(st.replied, "INV-IPC-004: NET_SEND always replies");
    const min_eth = guest.manifest_mod.net_mod.ETH_HEADER_LEN;
    const bad_pkt_len = a1 < min_eth or a1 > guest.MAX_PACKET_LEN;
    const pkt_ovf = std.math.add(usize, a0, a1) == error.Overflow;
    if (iso or !send_cont) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and !st.frame_copied and
                !st.frame_routed,
            "INV-IPC-004: isolated or containment-denied caller cannot send",
        );
    } else if (bad_pkt_len) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and !st.frame_copied and
                !st.frame_routed,
            "INV-IPC-004: runt or oversized frame rejected before copy",
        );
    } else if (pkt_ovf or f_copy) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and !st.frame_routed,
            "INV-IPC-004: overflow or copy fault never routes frame",
        );
    } else if (!r_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.frame_routed and
                st.fwd_ptr == a0 and st.fwd_len == a1 and st.fwd_dest == dest,
            "INV-IPC-004: denied route returns DENIED with exact args",
        );
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.frame_routed and
                st.fwd_ptr == a0 and st.fwd_len == a1 and st.fwd_dest == dest,
            "INV-IPC-004: authorized NET_SEND forwards exact frame & dest",
        );
    }

    ziguard.cover(!bad_flags and norm_up == 0 and up_cid == guest.CID_SELF and
        st.replied);
    ziguard.cover(bad_flags and cont_ok and t_cid >= guest.CID_FIRST_CHILD);
    ziguard.cover(!iso and send_cont and !bad_pkt_len and !pkt_ovf and
        !f_copy and r_ok);
    ziguard.cover(!iso and send_cont and !bad_pkt_len and pkt_ovf);
}
