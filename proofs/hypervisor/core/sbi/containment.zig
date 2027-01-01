// Formal verification proofs for `DIOSIX.CONTAINMENT` SBI handler and
// torn-snapshot clamping (`hypervisor/core/sbi/containment.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const containment = hv.sbi_containment;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockState = struct {
    in_cargs: iface.ContainmentArgs = .{},
    in_fargs: iface.FlowStatsArgs = .{},
    flow_out: iface.FlowStatsArgs = .{},
    fail_read: bool = false,
    fail_write: bool = false,
    target_exists: bool = true,
    target_is_self: bool = true,
    target_is_direct_child: bool = true,
    target_cid: usize = 2,
    target_active_root: bool = false,
    target_steward: bool = false,
    target_standby: bool = false,
    charter_sealed: bool = false,
    caller_eff: iface.ContainmentMode = .normal,
    target_own: iface.ContainmentMode = .normal,
    target_eff: iface.ContainmentMode = .normal,
    post_escalate_own: iface.ContainmentMode = .normal,
    trap_flags: u32 = 0,
    trap_count: u16 = 0,
    epoch: u64 = 7,
    heartbeat: u64 = 99,
    gpa_start_writable: bool = true,
    gpa_end_writable: bool = true,
    quorum_ok: bool = false,
    expected_a0: usize = 0,
    expected_cid: usize = 0,

    refs: i8 = 0,
    violations: u8 = 0,
    viol_detail: usize = 0,
    quorum_checks: u8 = 0,
    quorum_cid: usize = 0,
    quorum_op: ?iface.CharterRatifyOp = null,
    escalate_calls: u8 = 0,
    set_mode_calls: u8 = 0,
    set_mode_val: iface.ContainmentMode = .normal,
    wrote_cargs: bool = false,
    out_cargs: iface.ContainmentArgs = .{},
    wrote_fargs: bool = false,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
    gpa_checks: u8 = 0,
};

var st: MockState = .{};

const MockContainmentOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn loadGuestOwnMode(g: u8) iface.ContainmentMode {
        ziguard.assert(g == 1 or g == 2, "INV-CSB-001: valid guest handle");
        if (st.escalate_calls > 0) return st.post_escalate_own;
        return st.target_own;
    }
    pub fn effectiveContainmentMode(g: u8) iface.ContainmentMode {
        if (g == 1 and !st.target_is_self) return st.caller_eff;
        return st.target_eff;
    }
    pub fn loadSecurityTrapFlags(_: u8) u32 {
        return st.trap_flags;
    }
    pub fn loadSecurityTrapCount(_: u8) u16 {
        return st.trap_count;
    }
    pub fn getContainmentEpoch() u64 {
        return st.epoch;
    }
    pub fn getRootHeartbeatTicks() u64 {
        return st.heartbeat;
    }
    pub fn snapshotFlowStats(caller: u8, target: u8) iface.FlowStatsArgs {
        ziguard.assert(
            caller == 1 and (target == 1 or target == 2) and st.refs == 1,
            "INV-CSB-001: snapshotFlowStats holds target ref",
        );
        return st.flow_out;
    }
    pub fn recordViolation(g: u8, fid: usize, detail: usize) void {
        ziguard.assert(
            g == 1 and fid == iface.DIOSIX.CONTAINMENT,
            "INV-CSB-001: violation attributed to CONTAINMENT",
        );
        st.violations += 1;
        st.viol_detail = detail;
    }
    pub fn isCharterSealed() bool {
        return st.charter_sealed;
    }
    pub fn checkAndConsumeQuorumOp(
        cid: usize,
        op: iface.CharterRatifyOp,
    ) bool {
        st.quorum_checks += 1;
        st.quorum_cid = cid;
        st.quorum_op = op;
        const ok = st.quorum_ok;
        st.quorum_ok = false;
        return ok;
    }
    pub fn escalateGuestContainmentMode(
        g: u8,
        mode: iface.ContainmentMode,
    ) bool {
        ziguard.assert(g == 1 and st.refs == 1, "INV-CSB-002: self escalate");
        st.escalate_calls += 1;
        if (@backingInt(mode) > @backingInt(st.post_escalate_own)) {
            st.post_escalate_own = mode;
        }
        return true;
    }
    pub fn setGuestContainmentMode(
        target: u8,
        mode: iface.ContainmentMode,
    ) void {
        ziguard.assert(target == 2 and st.refs == 1, "INV-CSB-002: set child");
        st.set_mode_calls += 1;
        st.set_mode_val = mode;
        st.target_own = mode;
    }
    pub fn localCid(g: u8) usize {
        ziguard.assert(g == 2, "INV-CSB-001: localCid on child");
        return st.target_cid;
    }
    pub fn acquireGuestByCid(g: u8, cid: usize) ?u8 {
        ziguard.assert(
            g == 1 and cid == st.expected_cid,
            "INV-CSB-001: acquire on caller forwards exact target_cid",
        );
        if (!st.target_exists) return null;
        st.refs += 1;
        return if (st.target_is_self) 1 else 2;
    }
    pub fn releaseRef(g: u8) void {
        ziguard.assert(g == 1 or g == 2, "INV-CSB-001: release target ref");
        st.refs -= 1;
    }
    pub fn isDirectChild(p: u8, c: u8) bool {
        ziguard.assert(p == 1 and c == 2 and st.refs == 1, "INV-CSB-001: ref");
        return st.target_is_direct_child;
    }
    pub fn isActiveRoot(_: u8) bool {
        return st.target_active_root;
    }
    pub fn isSteward(g: u8) bool {
        ziguard.assert(g == 2, "INV-CSB-002: steward check on child");
        return st.target_steward;
    }
    pub fn isStandbyRoot(g: u8) bool {
        ziguard.assert(g == 2, "INV-CSB-002: standby check on child");
        return st.target_standby;
    }
    pub fn isGpaPageWritable(g: u8, addr: usize) bool {
        ziguard.assert(g == 1, "INV-CSB-003: writability on caller");
        const idx = st.gpa_checks;
        st.gpa_checks += 1;
        if (idx == 0) {
            ziguard.assert(
                addr == st.expected_a0,
                "INV-CSB-003: first writability check uses exact a0",
            );
            return st.gpa_start_writable;
        }
        ziguard.assert(
            idx == 1 and
                addr == st.expected_a0 + (@sizeOf(iface.ContainmentArgs) - 1),
            "INV-CSB-003: second writability check uses exact end_gpa",
        );
        return st.gpa_end_writable;
    }
    pub fn readFlowStatsArgs(g: u8, a0: usize) anyerror!iface.FlowStatsArgs {
        ziguard.assert(
            g == 1 and a0 == st.expected_a0,
            "INV-CSB-003: readFlowStats forwards exact a0",
        );
        if (st.fail_read) return error.Fault;
        return st.in_fargs;
    }
    pub fn writeFlowStatsArgs(
        g: u8,
        a0: usize,
        _: iface.FlowStatsArgs,
    ) anyerror!void {
        ziguard.assert(
            g == 1 and a0 == st.expected_a0,
            "INV-CSB-003: writeFlowStats forwards exact a0",
        );
        if (st.fail_write) return error.Fault;
        st.wrote_fargs = true;
    }
    pub fn readContainmentArgs(
        g: u8,
        a0: usize,
    ) anyerror!iface.ContainmentArgs {
        ziguard.assert(
            g == 1 and a0 == st.expected_a0,
            "INV-CSB-003: readContainment forwards exact a0",
        );
        if (st.fail_read) return error.Fault;
        return st.in_cargs;
    }
    pub fn writeContainmentArgs(
        g: u8,
        a0: usize,
        out: iface.ContainmentArgs,
    ) anyerror!void {
        ziguard.assert(
            g == 1 and a0 == st.expected_a0,
            "INV-CSB-003: writeContainment forwards exact a0",
        );
        if (st.fail_write) return error.Fault;
        st.wrote_cargs = true;
        st.out_cargs = out;
    }
};

pub export fn proof_containment_handler_and_torn_snapshot() void {
    // Part A: `fillContainmentQueryWith` torn-snapshot clamping (Bug 3).
    const own_m = ziguard.any(iface.ContainmentMode);
    const raw_eff = ziguard.any(iface.ContainmentMode);
    const q_self = ziguard.any(bool);
    st = .{
        .target_is_self = q_self,
        .target_cid = 5,
        .target_own = own_m,
        .target_eff = raw_eff,
        .trap_flags = ziguard.any(u32) &
            ~iface.ContainmentFlags.SUBTREE_INHERITED,
    };
    const q_out = containment.fillContainmentQueryWith(
        MockContainmentOps,
        1,
        if (q_self) 1 else 2,
    );
    ziguard.assert(
        q_out.effective_mode >= q_out.mode and
            q_out.mode == @backingInt(own_m),
        "INV-CSB-004: effective_mode is never weaker than own mode",
    );
    const inh_bit = (q_out.flags &
        iface.ContainmentFlags.SUBTREE_INHERITED) != 0;
    ziguard.assert(
        inh_bit == (q_out.effective_mode > q_out.mode),
        "INV-CSB-004: SUBTREE_INHERITED set iff effective_mode > mode",
    );
    ziguard.assert(
        q_out.target_cid == (if (q_self) guest.CID_SELF else 5),
        "INV-CSB-004: target_cid masks self as CID_SELF",
    );

    // Part B: `handleContainmentWith` full symbolic proof.
    const a0 = ziguard.any(usize);
    const a1 = ziguard.anyRange(usize, 0, 3);
    const raw_cid = ziguard.anyRange(u64, 0, 4);
    const req_raw = ziguard.anyRange(u8, 0, 3);
    const f_read = ziguard.any(bool);
    const f_write = ziguard.any(bool);
    const t_exists = ziguard.any(bool);
    const t_self = (raw_cid == guest.CID_SELF);
    const t_direct = ziguard.any(bool);
    const t_root = ziguard.any(bool);
    const t_stew = ziguard.any(bool);
    const t_stby = ziguard.any(bool);
    const sealed = ziguard.any(bool);
    const c_eff = ziguard.any(iface.ContainmentMode);
    const t_own = ziguard.any(iface.ContainmentMode);
    const t_eff = ziguard.any(iface.ContainmentMode);
    const post_own = ziguard.any(iface.ContainmentMode);
    const w0 = ziguard.any(bool);
    const w1 = ziguard.any(bool);
    const q_ok = ziguard.any(bool);

    st = .{
        .in_cargs = .{ .target_cid = raw_cid, .mode = req_raw },
        .in_fargs = .{ .target_cid = raw_cid },
        .flow_out = .{ .distinct_peers = 3 },
        .fail_read = f_read,
        .fail_write = f_write,
        .target_exists = t_exists,
        .target_is_self = t_self,
        .target_is_direct_child = t_direct,
        .target_cid = 2,
        .target_active_root = t_root,
        .target_steward = t_stew,
        .target_standby = t_stby,
        .charter_sealed = sealed,
        .caller_eff = c_eff,
        .target_own = t_own,
        .target_eff = t_eff,
        .post_escalate_own = post_own,
        .gpa_start_writable = w0,
        .gpa_end_writable = w1,
        .quorum_ok = q_ok,
        .expected_a0 = a0,
        .expected_cid = @intCast(raw_cid),
    };

    containment.handleContainmentWith(MockContainmentOps, 1, 1, 1, a0, a1);

    ziguard.assert(
        st.replied and st.refs == 0,
        "INV-CSB-001: handleContainment balances refcount and replies",
    );

    const end_ovf = std.math.add(
        usize,
        a0,
        @sizeOf(iface.ContainmentArgs) - 1,
    ) == error.Overflow;

    if (a1 > 2) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                st.escalate_calls == 0 and st.set_mode_calls == 0,
            "INV-CSB-005: unknown ContainmentOp returns INVALID_PARAM",
        );
    } else if (f_read) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                st.escalate_calls == 0 and st.set_mode_calls == 0,
            "INV-CSB-005: faulting input returns INVALID_ADDRESS",
        );
    } else if (raw_cid == guest.CID_PARENT) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1 and
                st.escalate_calls == 0 and st.set_mode_calls == 0,
            "INV-CSB-005: CID_PARENT denied with tripwire",
        );
    } else if (!t_exists) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                st.escalate_calls == 0 and st.set_mode_calls == 0,
            "INV-CSB-005: missing target returns INVALID_PARAM",
        );
    } else if (!t_self and !t_direct) {
        ziguard.assert(
            st.reply_err == sbi.SBI_ERR_DENIED and st.violations == 1 and
                st.escalate_calls == 0 and st.set_mode_calls == 0,
            "INV-CSB-005: non-child target denied with tripwire",
        );
    } else if (a1 == @backingInt(iface.ContainmentOp.query)) {
        ziguard.assert(
            st.escalate_calls == 0 and st.set_mode_calls == 0 and
                st.quorum_checks == 0,
            "INV-CSB-006: query never mutates mode or consumes quorum",
        );
    } else if (a1 == @backingInt(iface.ContainmentOp.query_flow)) {
        ziguard.assert(
            st.escalate_calls == 0 and st.set_mode_calls == 0 and
                st.quorum_checks == 0,
            "INV-CSB-006: query_flow never mutates mode or consumes quorum",
        );
        if (!f_write) {
            ziguard.assert(
                st.reply_err == sbi.SBI_SUCCESS and st.reply_val == 3,
                "INV-CSB-006: query_flow returns distinct_peers",
            );
        }
    } else {
        if (end_ovf or !w0 or !w1) {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_INVALID_ADDRESS and
                    st.quorum_checks == 0 and st.escalate_calls == 0 and
                    st.set_mode_calls == 0,
                "INV-CSB-007: unwritable/overflow GPA rejects before mutate",
            );
        } else if (req_raw > 2) {
            ziguard.assert(
                st.reply_err == sbi.SBI_ERR_INVALID_PARAM and
                    st.quorum_checks == 0 and st.escalate_calls == 0 and
                    st.set_mode_calls == 0,
                "INV-CSB-007: invalid ContainmentMode rejects before mutate",
            );
        } else {
            const allowed = if (t_self)
                (!(t_root and sealed) and req_raw >= @backingInt(t_own))
            else
                (c_eff != .jail and req_raw >= @backingInt(c_eff));
            if (!allowed) {
                const exp_v: u8 = if (t_self and t_root and sealed) 0 else 1;
                ziguard.assert(
                    st.reply_err == sbi.SBI_ERR_DENIED and
                        st.violations == exp_v and st.quorum_checks == 0 and
                        st.escalate_calls == 0 and st.set_mode_calls == 0,
                    "INV-CSB-008: disallowed transition fails closed",
                );
            } else if (t_self) {
                ziguard.assert(
                    st.escalate_calls == 1 and st.set_mode_calls == 0 and
                        st.quorum_checks == 0,
                    "INV-CSB-008: self transition uses non-downgrade escalate",
                );
                if (@backingInt(post_own) > req_raw) {
                    ziguard.assert(
                        st.reply_err == sbi.SBI_ERR_DENIED,
                        "INV-CSB-008: concurrent stricter escalation denied",
                    );
                }
            } else if ((t_stew or t_stby) and sealed and !q_ok) {
                ziguard.assert(
                    st.quorum_checks == 1 and st.quorum_cid == 2 and
                        st.quorum_op == .root_contain_steward and
                        st.reply_err == sbi.SBI_ERR_DENIED and
                        st.set_mode_calls == 0,
                    "INV-CSB-009: sealed steward/standby set_mode needs quorum",
                );
            } else {
                ziguard.assert(
                    st.set_mode_calls == 1 and
                        @backingInt(st.set_mode_val) == req_raw,
                    "INV-CSB-009: authorized child set_mode applies exact mode",
                );
            }
        }
    }

    ziguard.cover(@backingInt(raw_eff) < @backingInt(own_m));
    ziguard.cover(a1 == 1 and end_ovf and t_exists and t_self and !f_read);
    ziguard.cover(a1 == 1 and !t_self and t_exists and t_direct and sealed and
        t_stew and !q_ok and !end_ovf and w0 and w1 and req_raw <= 2 and
        c_eff != .jail and req_raw >= @backingInt(c_eff) and !f_read);
    ziguard.cover(a1 == 1 and t_self and t_exists and !f_read and !f_write and
        !end_ovf and w0 and w1 and st.reply_err == sbi.SBI_SUCCESS);
}
