// Formal verification proofs for `DIOSIX.CTRL_SEND` and `DIOSIX.CTRL_RECV`
// (`hypervisor/core/sbi/ctrl.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const ctrl = hv.sbi_ctrl;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockState = struct {
    containment_ok: bool = true,
    fail_copy: bool = false,
    fail_pop: bool = false,
    pop_ret: usize = 0,
    parent_exists: bool = true,
    parent_valid: bool = true,
    parent_jail: bool = false,
    caller_isolated: bool = false,
    caller_local_cid: u64 = 7,
    child_exists: bool = true,
    child_direct: bool = true,
    child_permitted: bool = true,
    push_ok: bool = true,
    expected_fid: usize = 0,
    expected_a0: usize = 0,
    expected_a2: usize = 0,

    refs: i8 = 0,
    violations: u8 = 0,
    viol_fid: usize = 0,
    copy_calls: u8 = 0,
    zero_calls: u8 = 0,
    zero_bytes: usize = 0,
    push_calls: u8 = 0,
    push_target: u8 = 0,
    push_src_cid: u64 = 0,
    push_len: usize = 0,
    wake_calls: u8 = 0,
    pop_calls: u8 = 0,
    pop_filter: usize = 0,
    pop_gpa: usize = 0,
    pop_max: usize = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var st: MockState = .{};

const MockCtrlOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn enforceDiosixCall(g: u8, fid: usize, a1: usize, arg: usize) bool {
        ziguard.assert(
            g == 1 and fid == st.expected_fid and a1 == 0 and
                arg == st.expected_a2,
            "INV-CTL-001: containment forwards exact fid & a2 on caller",
        );
        return st.containment_ok;
    }
    pub fn recordViolation(g: u8, fid: usize, cid: usize) void {
        ziguard.assert(
            g == 1 and fid == iface.DIOSIX.CTRL_SEND and cid == st.expected_a2,
            "INV-CTL-001: violation forwards CTRL_SEND & exact a2",
        );
        st.violations += 1;
        st.viol_fid = fid;
    }
    pub fn isGuestValid(g: u8) bool {
        ziguard.assert(g == 2 and st.refs == 1, "INV-CTL-001: parent ref");
        return st.parent_valid;
    }
    pub fn isNetIsolated(g: u8) bool {
        ziguard.assert(g == 1, "INV-CTL-001: caller isolation check");
        return st.caller_isolated;
    }
    pub fn localCid(g: u8) u64 {
        ziguard.assert(g == 1, "INV-CTL-001: caller localCid");
        return st.caller_local_cid;
    }
    pub fn effectiveContainmentMode(target: u8) iface.ContainmentMode {
        ziguard.assert(target == 2 and st.refs == 1, "INV-CTL-001: parent");
        return if (st.parent_jail) .jail else .normal;
    }
    pub fn isDirectChild(p: u8, c: u8) bool {
        ziguard.assert(p == 1 and c == 3 and st.refs == 1, "INV-CTL-001: ref");
        return st.child_direct;
    }
    pub fn isChildCtrlPermitted(c: u8) bool {
        ziguard.assert(c == 3 and st.refs == 1, "INV-CTL-001: child ref");
        return st.child_permitted;
    }
    pub fn acquireParent(g: u8) ?u8 {
        ziguard.assert(g == 1, "INV-CTL-001: acquireParent");
        if (!st.parent_exists) return null;
        st.refs += 1;
        return 2;
    }
    pub fn acquireGuestByCid(g: u8, cid: usize) ?u8 {
        ziguard.assert(
            g == 1 and cid == st.expected_a2,
            "INV-CTL-001: acquireGuestByCid forwards exact a2",
        );
        if (!st.child_exists) return null;
        st.refs += 1;
        return 3;
    }
    pub fn releaseRef(target: u8) void {
        ziguard.assert(
            (target == 2 or target == 3) and st.refs == 1,
            "INV-CTL-001: balanced ref release",
        );
        st.refs -= 1;
    }
    pub fn copyFromGuest(g: u8, dst: []u8, gpa: usize) anyerror!void {
        ziguard.assert(
            g == 1 and gpa == st.expected_a0,
            "INV-CTL-002: copyFromGuest forwards exact a0 on caller",
        );
        st.copy_calls += 1;
        if (st.fail_copy) return error.Fault;
        if (dst.len > 0) dst[0] = 0x5a;
    }
    pub fn zeroBytes(buf: []u8) void {
        @memset(buf, 0);
        st.zero_calls += 1;
        st.zero_bytes = buf.len;
    }
    pub fn pushCtrl(target: u8, src_cid: u64, msg: []const u8) bool {
        ziguard.assert(
            (target == 2 or target == 3) and st.refs == 1,
            "INV-CTL-002: push holds target ref",
        );
        st.push_calls += 1;
        st.push_target = target;
        st.push_src_cid = src_cid;
        st.push_len = msg.len;
        return st.push_ok;
    }
    pub fn wakeBlockedVcores(target: u8) void {
        ziguard.assert(
            (target == 2 or target == 3) and st.refs == 1,
            "INV-CTL-002: wake holds target ref",
        );
        st.wake_calls += 1;
    }
    pub fn popCtrlFilteredToGuest(
        g: u8,
        filter_cid: usize,
        gpa: usize,
        max_len: usize,
    ) anyerror!usize {
        ziguard.assert(g == 1, "INV-CTL-003: pop on caller");
        st.pop_calls += 1;
        st.pop_filter = filter_cid;
        st.pop_gpa = gpa;
        st.pop_max = max_len;
        if (st.fail_pop) return error.Fault;
        return st.pop_ret;
    }
};

pub export fn proof_ctrl_send_recv_and_edge_isolation() void {
    // Part A: `isChildCtrlPermittedFrom` independent security spec.
    const valid = ziguard.any(bool);
    const mode = ziguard.any(iface.ContainmentMode);
    const c_lock = ziguard.any(bool);
    const conf = ziguard.any(bool);
    const trusted = ziguard.any(bool);
    const stew = ziguard.any(bool);
    const stby = ziguard.any(bool);
    const net_iso = ziguard.any(bool);
    const exp_perm = valid and mode != .jail and !c_lock and !conf and
        !trusted and !stew and !stby and !net_iso;
    ziguard.assert(
        ctrl.isChildCtrlPermittedFrom(
            valid,
            mode,
            c_lock,
            conf,
            trusted,
            stew,
            stby,
            net_iso,
        ) == exp_perm,
        "INV-CTL-001: protected child ctrl gate matches security policy",
    );

    // Part B: `handleCtrlSendWith` symbolic security & stamping proof.
    const a0 = ziguard.any(usize);
    const a1: usize = switch (ziguard.anyRange(u8, 0, 3)) {
        0 => 0,
        1 => 16,
        2 => guest.MAX_PACKET_LEN,
        else => guest.MAX_PACKET_LEN + 1,
    };
    const a2 = ziguard.anyRange(usize, 0, 3);
    const c_ok = ziguard.any(bool);
    const f_copy = ziguard.any(bool);
    const p_ex = ziguard.any(bool);
    const p_val = ziguard.any(bool);
    const p_jail = ziguard.any(bool);
    const c_iso = ziguard.any(bool);
    const l_cid = ziguard.anyRange(u64, 2, 100);
    const ch_ex = ziguard.any(bool);
    const ch_dir = ziguard.any(bool);
    const p_ok = ziguard.any(bool);

    st = .{
        .containment_ok = c_ok,
        .fail_copy = f_copy,
        .parent_exists = p_ex,
        .parent_valid = p_val,
        .parent_jail = p_jail,
        .caller_isolated = c_iso,
        .caller_local_cid = l_cid,
        .child_exists = ch_ex,
        .child_direct = ch_dir,
        .child_permitted = exp_perm,
        .push_ok = p_ok,
        .expected_fid = iface.DIOSIX.CTRL_SEND,
        .expected_a0 = a0,
        .expected_a2 = a2,
    };

    ctrl.handleCtrlSendWith(MockCtrlOps, 1, 1, 1, a0, a1, a2);
    ziguard.assert(
        st.replied and st.refs == 0 and
            (st.copy_calls == 0 or
                (st.zero_calls == 1 and st.zero_bytes == a1)),
        "INV-CTL-001: CTRL_SEND balances refs, replies, and zeroizes msg",
    );

    const len_ok = a1 > 0 and a1 <= guest.MAX_PACKET_LEN;
    const addr_bad = a0 == 0 or (std.math.add(usize, a0, a1) == error.Overflow);
    if (!c_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.copy_calls == 0 and
                st.push_calls == 0,
            "INV-CTL-002: containment deny blocks CTRL_SEND",
        );
    } else if (!len_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.copy_calls == 0,
            "INV-CTL-002: invalid length returns INVALID_PARAM",
        );
    } else if (addr_bad) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.copy_calls == 0,
            "INV-CTL-002: null/overflow GPA rejected before copy",
        );
    } else if (f_copy) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.push_calls == 0,
            "INV-CTL-002: copy fault returns INVALID_ADDRESS",
        );
    } else if (a2 == guest.CID_PARENT) {
        if (!p_ex or !p_val or c_iso or p_jail) {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_DENIED and st.push_calls == 0,
                "INV-CTL-002: invalid/jailed parent or isolated caller denied",
            );
        } else if (!p_ok) {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_FAILED and st.wake_calls == 0,
                "INV-CTL-002: full queue fails without waking",
            );
        } else {
            ziguard.assert(
                st.reply_err == sbi.SBI_SUCCESS and st.reply_val == a1 and
                    st.push_target == 2 and st.push_src_cid == l_cid and
                    st.push_len == a1 and st.wake_calls == 1,
                "INV-CTL-002: upward CTRL_SEND stamps unspoofable local_cid",
            );
        }
    } else if (a2 >= guest.CID_FIRST_CHILD) {
        if (!ch_ex or !ch_dir or !exp_perm) {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_DENIED and st.push_calls == 0,
                "INV-CTL-002: non-child or protected child CTRL_SEND denied",
            );
        } else if (!p_ok) {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_FAILED and st.wake_calls == 0,
                "INV-CTL-002: full child queue fails without waking",
            );
        } else {
            ziguard.assert(
                st.reply_err == sbi.SBI_SUCCESS and st.reply_val == a1 and
                    st.push_target == 3 and
                    st.push_src_cid == guest.CID_PARENT and
                    st.push_len == a1 and st.wake_calls == 1,
                "INV-CTL-002: downward CTRL_SEND stamps CID_PARENT",
            );
        }
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1 and
                st.viol_fid == iface.DIOSIX.CTRL_SEND and st.push_calls == 0,
            "INV-CTL-002: CID_SELF CTRL_SEND denied + traps",
        );
    }

    // Part C: `handleCtrlRecvWith` symbolic bounds & forwarding proof.
    const r_a0 = ziguard.any(usize);
    const r_a1 = ziguard.any(usize);
    const r_a2 = ziguard.any(usize);
    const r_ok = ziguard.any(bool);
    const r_fpop = ziguard.any(bool);
    const r_ret = ziguard.anyRange(usize, 0, guest.MAX_PACKET_LEN);
    st = .{
        .containment_ok = r_ok,
        .fail_pop = r_fpop,
        .pop_ret = r_ret,
        .expected_fid = iface.DIOSIX.CTRL_RECV,
        .expected_a2 = 0,
    };
    ctrl.handleCtrlRecvWith(MockCtrlOps, 1, 1, 1, r_a0, r_a1, r_a2);
    const r_max: usize = @min(r_a1, guest.MAX_PACKET_LEN);
    const r_bad = r_a0 == 0 or
        (std.math.add(usize, r_a0, r_max) == error.Overflow);
    ziguard.assert(st.replied, "INV-CTL-003: CTRL_RECV always replies");
    if (!r_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.pop_calls == 0,
            "INV-CTL-003: jailed CTRL_RECV denied before pop",
        );
    } else if (r_a1 == 0) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and st.pop_calls == 0,
            "INV-CTL-003: zero length rejected",
        );
    } else if (r_bad) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.pop_calls == 0,
            "INV-CTL-003: null/overflow GPA rejected before pop",
        );
    } else if (r_fpop) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.pop_calls == 1,
            "INV-CTL-003: pop fault returns INVALID_ADDRESS",
        );
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.reply_val == r_ret and
                st.pop_calls == 1 and st.pop_filter == r_a2 and
                st.pop_gpa == r_a0 and st.pop_max == r_max,
            "INV-CTL-003: CTRL_RECV forwards filter_cid, gpa, clamped len",
        );
    }

    ziguard.cover(exp_perm);
    ziguard.cover(c_ok and len_ok and !addr_bad and !f_copy and a2 == 0 and
        p_ex and p_val and !c_iso and !p_jail and p_ok);
    ziguard.cover(c_ok and len_ok and !addr_bad and !f_copy and a2 >= 2 and
        ch_ex and ch_dir and exp_perm and p_ok);
    ziguard.cover(r_ok and r_a1 > 0 and r_bad);
    ziguard.cover(r_ok and r_a1 > 0 and !r_bad and !r_fpop);
}
