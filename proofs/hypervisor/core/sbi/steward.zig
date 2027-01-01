// Formal verification proofs for Steward whisper parsing, `WHISPER_SEND`, and
// `WHISPER_RECV` (`hypervisor/core/sbi/steward.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const steward = hv.sbi_steward;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MsgKind = enum(u8) {
    malformed,
    cid_parent,
    cid_self,
    cid_self_local,
    cid_spoof,
};

const MockState = struct {
    containment_ok: bool = true,
    has_parent: bool = false,
    is_steward: bool = false,
    local_cid: usize = 3,
    fail_alloc: bool = false,
    fail_copy: bool = false,
    fail_pop: bool = false,
    pop_len: usize = 0,
    msg_kind: MsgKind = .cid_parent,
    parent_exists: bool = true,
    parent_jail: bool = false,
    child_exists: bool = true,
    child_direct: bool = true,
    child_jail: bool = false,
    child_steward: bool = false,
    child_standby: bool = false,
    expected_fid: usize = 0,
    expected_arg: usize = 0,
    expected_a0: usize = 0,
    expected_dest_cid: usize = 0,

    backing: [24]u8 = @splat(0),
    allocs: i8 = 0,
    zero_calls: u8 = 0,
    zero_bytes: usize = 0,
    freed_zeroed: bool = true,
    refs: i8 = 0,
    violations: u8 = 0,
    viol_fid: usize = 0,
    delivered_target: u8 = 0,
    delivered_len: usize = 0,
    pop_calls: u8 = 0,
    pop_gpa: usize = 0,
    pop_max: usize = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var st: MockState = .{};

const MockWhisperOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn getGuest(vc: u8) u8 {
        ziguard.assert(vc == 1, "INV-STW-001: vcore handle");
        return 1;
    }
    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn enforceDiosixCall(g: u8, fid: usize, a1: usize, arg: usize) bool {
        ziguard.assert(
            g == 1 and fid == st.expected_fid and a1 == 0 and
                arg == st.expected_arg,
            "INV-STW-001: containment forwards exact fid & arg on caller",
        );
        return st.containment_ok;
    }
    pub fn recordViolation(g: u8, fid: usize, cid: usize) void {
        ziguard.assert(
            g == 1 and fid == iface.DIOSIX.WHISPER_SEND and
                cid == st.expected_dest_cid,
            "INV-STW-001: violation forwards exact fid & dest_cid",
        );
        st.violations += 1;
        st.viol_fid = fid;
    }
    pub fn hasParent(g: u8) bool {
        ziguard.assert(g == 1, "INV-STW-001: hasParent on caller");
        return st.has_parent;
    }
    pub fn isSteward(g: u8) bool {
        return if (g == 1) st.is_steward else st.child_steward;
    }
    pub fn isStandbyRoot(g: u8) bool {
        ziguard.assert(g == 3, "INV-STW-001: standby check on child");
        return st.child_standby;
    }
    pub fn localCid(g: u8) usize {
        ziguard.assert(g == 1, "INV-STW-001: localCid on caller");
        return st.local_cid;
    }
    pub fn allocMsgBuf(g: u8, len: usize) anyerror![]u8 {
        ziguard.assert(
            g == 1 and len > 0 and len <= st.backing.len,
            "INV-STW-002: bounded whisper alloc",
        );
        if (st.fail_alloc) return error.OutOfMemory;
        st.allocs += 1;
        return st.backing[0..len];
    }
    pub fn freeMsgBuf(g: u8, buf: []u8) void {
        ziguard.assert(g == 1 and st.allocs == 1, "INV-STW-002: balanced free");
        if (st.zero_calls == 0 or st.zero_bytes != buf.len) {
            st.freed_zeroed = false;
        }
        st.allocs -= 1;
    }
    pub fn zeroBytes(buf: []u8) void {
        @memset(buf, 0);
        st.zero_calls += 1;
        st.zero_bytes = buf.len;
    }
    pub fn copyFromGuest(g: u8, dst: []u8, gpa: usize) anyerror!void {
        ziguard.assert(
            g == 1 and st.allocs == 1 and gpa == st.expected_a0,
            "INV-STW-002: copyFromGuest forwards exact a0 under live buf",
        );
        if (st.fail_copy) return error.Fault;
        if (dst.len > 0) dst[0] = 0x77;
    }
    pub fn parseWhisperSenderCid(msg: []const u8) ?usize {
        ziguard.assert(st.allocs == 1 and msg.len > 0, "INV-STW-002: parse");
        return switch (st.msg_kind) {
            .malformed => null,
            .cid_parent => guest.CID_PARENT,
            .cid_self => guest.CID_SELF,
            .cid_self_local => 3,
            .cid_spoof => 9,
        };
    }
    pub fn acquireParent(g: u8) ?u8 {
        ziguard.assert(g == 1, "INV-STW-001: acquireParent on caller");
        if (!st.parent_exists) return null;
        st.refs += 1;
        return 2;
    }
    pub fn acquireGuestByCid(g: u8, cid: usize) ?u8 {
        ziguard.assert(
            g == 1 and cid == st.expected_dest_cid,
            "INV-STW-001: acquireGuestByCid forwards exact dest_cid",
        );
        if (!st.child_exists) return null;
        st.refs += 1;
        return 3;
    }
    pub fn releaseRef(target: u8) void {
        ziguard.assert(
            (target == 2 or target == 3) and st.refs == 1,
            "INV-STW-001: balanced target ref",
        );
        st.refs -= 1;
    }
    pub fn isDirectChild(p: u8, c: u8) bool {
        ziguard.assert(p == 1 and c == 3 and st.refs == 1, "INV-STW-001: ref");
        return st.child_direct;
    }
    pub fn effectiveContainmentMode(target: u8) iface.ContainmentMode {
        if (target == 2) return if (st.parent_jail) .jail else .normal;
        return if (st.child_jail) .jail else .normal;
    }
    pub fn deliverWhisper(target: u8, msg: []const u8) void {
        ziguard.assert(
            (target == 2 or target == 3) and st.refs == 1 and st.allocs == 1,
            "INV-STW-003: deliver holds target ref and buffer",
        );
        st.delivered_target = target;
        st.delivered_len = msg.len;
    }
    pub fn popWhisperToGuest(
        g: u8,
        gpa: usize,
        max_len: usize,
    ) anyerror!usize {
        ziguard.assert(g == 1, "INV-STW-004: pop on caller");
        st.pop_calls += 1;
        st.pop_gpa = gpa;
        st.pop_max = max_len;
        if (st.fail_pop) return error.Fault;
        return st.pop_len;
    }
};

pub export fn proof_whisper_parser_strict_digits() void {
    // 1. Symbolic prefix/type/2-char sender_cid verification (no '+' or '_').
    var buf: [17]u8 = "whisper:v1:a:00:x".*;
    const bad_pfx = ziguard.any(bool);
    if (bad_pfx) buf[0] = 'X';
    const empty_type = ziguard.any(bool);
    if (empty_type) buf[11] = ':';
    const c0 = ziguard.any(u8);
    const c1 = ziguard.any(u8);
    buf[13] = c0;
    buf[14] = c1;
    const res = steward.parseWhisperSenderCid(&buf);

    if (bad_pfx or empty_type) {
        ziguard.assert(
            res == null,
            "INV-STW-005: bad prefix or empty type rejected",
        );
    } else if (c0 == ':') {
        ziguard.assert(res == null, "INV-STW-005: empty sender_cid rejected");
    } else if (c1 == ':') {
        const d0 = c0 >= '0' and c0 <= '9';
        if (d0) {
            ziguard.assert(
                res == @as(usize, c0 - '0'),
                "INV-STW-005: single decimal digit parsed exactly",
            );
        } else {
            ziguard.assert(res == null, "INV-STW-005: non-digit rejected");
        }
    } else {
        const both = c0 >= '0' and c0 <= '9' and c1 >= '0' and c1 <= '9';
        if (both) {
            const exp: usize = @as(usize, c0 - '0') * 10 + (c1 - '0');
            ziguard.assert(
                res == exp,
                "INV-STW-005: two decimal digits parsed exactly",
            );
        } else {
            ziguard.assert(
                res == null,
                "INV-STW-005: '+'/'_'/non-digit sender_cid rejected",
            );
        }
    }

    // 2. Overflow boundary: u64::MAX succeeds, u64::MAX + 1 fails closed.
    ziguard.assert(
        steward.parseWhisperSenderCid("whisper:v1:h:18446744073709551615:x") ==
            std.math.maxInt(usize),
        "INV-STW-005: maxInt(usize) parses cleanly",
    );
    ziguard.assert(
        steward.parseWhisperSenderCid("whisper:v1:h:18446744073709551616:x") ==
            null,
        "INV-STW-005: maxInt(usize)+1 overflows safely to null",
    );

    ziguard.cover(!bad_pfx and !empty_type and c0 == '+');
    ziguard.cover(!bad_pfx and !empty_type and c0 == '1' and c1 == '_');
    ziguard.cover(res != null and res.? == 42);
}

pub export fn proof_whisper_send_and_recv() void {
    // Part A: `handleWhisperSendWith` symbolic security & zeroization proof.
    const a0 = ziguard.any(usize);
    const a1: usize = switch (ziguard.anyRange(u8, 0, 3)) {
        0 => 0,
        1 => 10,
        2 => 16,
        else => guest.MAX_PACKET_LEN + 1,
    };
    const a2 = ziguard.anyRange(usize, 0, 3);
    const c_ok = ziguard.any(bool);
    const has_p = ziguard.any(bool);
    const is_stew = ziguard.any(bool);
    const f_alloc = ziguard.any(bool);
    const f_copy = ziguard.any(bool);
    const kind = ziguard.any(MsgKind);
    const p_ex = ziguard.any(bool);
    const p_jail = ziguard.any(bool);
    const c_ex = ziguard.any(bool);
    const c_dir = ziguard.any(bool);
    const c_jail = ziguard.any(bool);
    const c_stew = ziguard.any(bool);
    const c_stby = ziguard.any(bool);

    st = .{
        .containment_ok = c_ok,
        .has_parent = has_p,
        .is_steward = is_stew,
        .local_cid = 3,
        .fail_alloc = f_alloc,
        .fail_copy = f_copy,
        .msg_kind = kind,
        .parent_exists = p_ex,
        .parent_jail = p_jail,
        .child_exists = c_ex,
        .child_direct = c_dir,
        .child_jail = c_jail,
        .child_steward = c_stew,
        .child_standby = c_stby,
        .expected_fid = iface.DIOSIX.WHISPER_SEND,
        .expected_arg = a2,
        .expected_a0 = a0,
        .expected_dest_cid = a2,
    };

    steward.handleWhisperSendWith(MockWhisperOps, 1, 1, a0, a1, a2);
    ziguard.assert(
        st.replied and st.refs == 0 and st.allocs == 0 and st.freed_zeroed,
        "INV-STW-001: WHISPER_SEND balances refs/allocs and zeroizes buffer",
    );

    const add_ovf = a0 == 0 or
        (std.math.add(usize, a0, a1) == error.Overflow);
    const len_ok = a1 > 0 and a1 <= guest.MAX_PACKET_LEN;
    const msg_valid = kind != .malformed;
    const claimed: usize = switch (kind) {
        .cid_parent => guest.CID_PARENT,
        .cid_self => guest.CID_SELF,
        .cid_self_local => 3,
        .cid_spoof => 9,
        .malformed => 99,
    };

    if (!c_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.delivered_target == 0,
            "INV-STW-002: containment deny blocks WHISPER_SEND",
        );
    } else if (has_p and !is_stew) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1 and
                st.delivered_target == 0,
            "INV-STW-002: non-steward child denied + traps",
        );
    } else if (!len_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                st.delivered_target == 0,
            "INV-STW-002: invalid length returns INVALID_PARAM",
        );
    } else if (add_ovf) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                st.delivered_target == 0,
            "INV-STW-002: null/overflow GPA rejected before alloc",
        );
    } else if (f_alloc) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_FAILED and st.delivered_target == 0,
            "INV-STW-002: alloc failure returns FAILED",
        );
    } else if (f_copy) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                st.delivered_target == 0,
            "INV-STW-002: copy fault returns INVALID_ADDRESS",
        );
    } else if (!msg_valid) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                st.delivered_target == 0,
            "INV-STW-002: malformed whisper prefix rejected",
        );
    } else if (a2 == guest.CID_PARENT) {
        if (!p_ex or p_jail or claimed != 3) {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_DENIED and st.delivered_target == 0,
                "INV-STW-003: upward spoof/jail/missing parent denied",
            );
        } else {
            ziguard.assert(
                st.reply_err == sbi.SBI_SUCCESS and st.reply_val == a1 and
                    st.delivered_target == 2 and st.delivered_len == a1,
                "INV-STW-003: authorized upward whisper delivered to parent",
            );
        }
    } else if (a2 >= guest.CID_FIRST_CHILD) {
        const dn_ok = !has_p and c_ex and c_dir and !c_jail and
            (c_stew or c_stby) and
            (claimed == guest.CID_PARENT or claimed == guest.CID_SELF);
        if (!dn_ok) {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_DENIED and st.delivered_target == 0,
                "INV-STW-003: unauthorized downward whisper denied",
            );
        } else {
            ziguard.assert(
                st.reply_err == sbi.SBI_SUCCESS and st.reply_val == a1 and
                    st.delivered_target == 3 and st.delivered_len == a1,
                "INV-STW-003: authorized downward whisper delivered to child",
            );
        }
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1 and
                st.delivered_target == 0,
            "INV-STW-003: CID_SELF whisper denied + traps",
        );
    }

    // Part B: `handleWhisperRecvWith` GPA overflow/null & containment proof.
    const r_a0 = ziguard.any(usize);
    const r_a1 = ziguard.any(usize);
    const r_ok = ziguard.any(bool);
    const r_fpop = ziguard.any(bool);
    const r_plen = ziguard.anyRange(usize, 0, guest.MAX_PACKET_LEN);
    st = .{
        .containment_ok = r_ok,
        .fail_pop = r_fpop,
        .pop_len = r_plen,
        .expected_fid = iface.DIOSIX.WHISPER_RECV,
        .expected_arg = 0,
    };
    steward.handleWhisperRecvWith(MockWhisperOps, 1, 1, r_a0, r_a1);
    const exp_max: usize = @min(r_a1, guest.MAX_PACKET_LEN);
    const r_bad_addr = exp_max > 0 and
        (r_a0 == 0 or (std.math.add(usize, r_a0, exp_max) == error.Overflow));
    ziguard.assert(st.replied, "INV-STW-004: WHISPER_RECV always replies");
    if (!r_ok) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.pop_calls == 0,
            "INV-STW-004: jailed WHISPER_RECV denied before pop",
        );
    } else if (r_bad_addr) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.pop_calls == 0,
            "INV-STW-004: null/overflow GPA rejected before pop",
        );
    } else if (r_fpop) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and st.pop_calls == 1,
            "INV-STW-004: pop fault returns INVALID_ADDRESS",
        );
    } else {
        ziguard.assert(
            st.reply_err == sbi.SBI_SUCCESS and st.reply_val == r_plen and
                st.pop_calls == 1 and st.pop_gpa == r_a0 and
                st.pop_max == exp_max,
            "INV-STW-004: valid WHISPER_RECV forwards exact gpa & clamped len",
        );
    }

    ziguard.cover(st.reply_err == sbi.SBI_SUCCESS and r_ok and !r_bad_addr);
    ziguard.cover(r_ok and r_bad_addr);
    ziguard.cover(c_ok and !has_p and a2 >= 2 and c_ex and c_dir and !c_jail and
        c_stew and kind == .cid_parent and a1 == 16 and !add_ovf and
        !f_alloc and !f_copy);
    ziguard.cover(c_ok and has_p and is_stew and a2 == 0 and p_ex and
        !p_jail and kind == .cid_self_local and a1 == 16 and !add_ovf and
        !f_alloc and !f_copy);
}
