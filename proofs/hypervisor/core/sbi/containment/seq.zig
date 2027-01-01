// Multi-step monotonicity proof for `DIOSIX.CONTAINMENT`
// (`hypervisor/core/sbi/containment.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const containment = hv.sbi_containment;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const SeqState = struct {
    sealed: bool = false,
    parent_is_root: bool = true,
    parent_own: iface.ContainmentMode = .normal,
    child_own: iface.ContainmentMode = .normal,
    child_steward: bool = false,
    quorum: bool = false,
    req_cid: u64 = 0,
    req_mode: u8 = 0,
    refs: i8 = 0,
    last_err: isize = 0,
};

var seq: SeqState = .{};

const SeqOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn reply(_: u8, _: u8, err: isize, _: usize) void {
        seq.last_err = err;
    }
    pub fn loadGuestOwnMode(g: u8) iface.ContainmentMode {
        return if (g == 1) seq.parent_own else seq.child_own;
    }
    pub fn effectiveContainmentMode(g: u8) iface.ContainmentMode {
        if (g == 1) return seq.parent_own;
        const p: u8 = if (seq.sealed and seq.parent_is_root)
            0
        else
            @backingInt(seq.parent_own);
        const c: u8 = @backingInt(seq.child_own);
        return @fromBackingInt(@intCast(@max(p, c)));
    }
    pub fn loadSecurityTrapFlags(_: u8) u32 {
        return 0;
    }
    pub fn loadSecurityTrapCount(_: u8) u16 {
        return 0;
    }
    pub fn getContainmentEpoch() u64 {
        return 0;
    }
    pub fn getRootHeartbeatTicks() u64 {
        return 0;
    }
    pub fn snapshotFlowStats(_: u8, _: u8) iface.FlowStatsArgs {
        return .{};
    }
    pub fn recordViolation(_: u8, _: usize, _: usize) void {}
    pub fn isCharterSealed() bool {
        return seq.sealed;
    }
    pub fn checkAndConsumeQuorumOp(_: usize, _: iface.CharterRatifyOp) bool {
        const ok = seq.quorum;
        seq.quorum = false;
        return ok;
    }
    pub fn escalateGuestContainmentMode(
        g: u8,
        mode: iface.ContainmentMode,
    ) bool {
        const slot = if (g == 1) &seq.parent_own else &seq.child_own;
        if (@backingInt(mode) > @backingInt(slot.*)) {
            slot.* = mode;
            return true;
        }
        return false;
    }
    pub fn setGuestContainmentMode(
        target: u8,
        mode: iface.ContainmentMode,
    ) void {
        ziguard.assert(target == 2, "INV-CSB-010: child target");
        seq.child_own = mode;
    }
    pub fn localCid(_: u8) usize {
        return 2;
    }
    pub fn acquireGuestByCid(caller: u8, cid: usize) ?u8 {
        seq.refs += 1;
        if (cid == guest.CID_SELF) return caller;
        if (caller == 1 and cid == 2) return 2;
        seq.refs -= 1;
        return null;
    }
    pub fn releaseRef(_: u8) void {
        seq.refs -= 1;
    }
    pub fn isDirectChild(p: u8, c: u8) bool {
        return p == 1 and c == 2;
    }
    pub fn isActiveRoot(g: u8) bool {
        return g == 1 and seq.parent_is_root;
    }
    pub fn isSteward(g: u8) bool {
        return g == 2 and seq.child_steward;
    }
    pub fn isStandbyRoot(_: u8) bool {
        return false;
    }
    pub fn isGpaPageWritable(_: u8, _: usize) bool {
        return true;
    }
    pub fn readFlowStatsArgs(_: u8, _: usize) anyerror!iface.FlowStatsArgs {
        return .{ .target_cid = seq.req_cid };
    }
    pub fn writeFlowStatsArgs(
        _: u8,
        _: usize,
        _: iface.FlowStatsArgs,
    ) anyerror!void {}
    pub fn readContainmentArgs(_: u8, _: usize) anyerror!iface.ContainmentArgs {
        return .{ .target_cid = seq.req_cid, .mode = seq.req_mode };
    }
    pub fn writeContainmentArgs(
        _: u8,
        _: usize,
        _: iface.ContainmentArgs,
    ) anyerror!void {}
};

pub export fn proof_containment_multi_step_monotonicity() void {
    seq = .{
        .sealed = ziguard.any(bool),
        .parent_is_root = ziguard.any(bool),
        .child_steward = ziguard.any(bool),
    };
    var saw_self_escalate = false;
    var saw_child_set = false;
    for (0..4) |_| {
        const caller: u8 = if (ziguard.any(bool)) 1 else 2;
        const prev_p = seq.parent_own;
        const prev_c = seq.child_own;
        seq.quorum = ziguard.any(bool);
        seq.req_cid = ziguard.anyRange(u64, 0, 2);
        seq.req_mode = ziguard.anyRange(u8, 0, 2);
        const op = ziguard.anyRange(usize, 0, 1);

        containment.handleContainmentWith(SeqOps, 1, 1, caller, 0x8000, op);
        ziguard.assert(seq.refs == 0, "INV-CSB-010: seq ref balance");
        ziguard.assert(
            @backingInt(seq.parent_own) >= @backingInt(prev_p),
            "INV-CSB-010: guest own mode never self-downgrades",
        );
        if (seq.sealed and seq.parent_is_root) {
            ziguard.assert(
                seq.parent_own == .normal,
                "INV-CSB-010: sealed active root stays normal",
            );
        }
        if (caller == 2) {
            ziguard.assert(
                @backingInt(seq.child_own) >= @backingInt(prev_c),
                "INV-CSB-010: child can never self-downgrade",
            );
        } else if (op == 1 and seq.req_cid == 2 and
            seq.last_err == sbi.SBI_SUCCESS)
        {
            ziguard.assert(
                @backingInt(seq.child_own) >= @backingInt(prev_p),
                "INV-CSB-010: parent cannot set child weaker than self",
            );
            saw_child_set = true;
        }
        if (seq.last_err == sbi.SBI_SUCCESS and op == 1 and
            seq.req_cid == guest.CID_SELF and seq.req_mode > 0)
        {
            saw_self_escalate = true;
        }
    }
    ziguard.cover(saw_self_escalate);
    ziguard.cover(saw_child_set);
}
