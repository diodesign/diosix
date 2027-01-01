// Formal verification proofs for Diosix custom SBI extension dispatch,
// containment gating, root heartbeat, tripwire trap recording, POLL_EVENT/
// NET_RECV bounds, and exact FID/argument forwarding for all 35 live FIDs
// (`hypervisor/core/sbi/diosix.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const diosix = hv.sbi_diosix;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const U = usize;

const HandlerId = enum(u8) {
    none,
    terminate,
    yield,
    drop_trust,
    get_info,
    run,
    poll_event,
    poll_sec_event,
    set_quota,
    get_hv_info,
    get_manifest,
    set_manifest,
    map_child_mem,
    unmap_child_mem,
    start,
    net_send,
    net_recv,
    net_poll,
    seal_charter,
    ratify_charter,
    whisper_send,
    whisper_recv,
    reset_steward,
    request_root_failover,
    console_write,
    console_read,
    set_net_policy,
    seal_mission,
    vote_mission,
    map_child_mmio,
    delegate_child_irq,
    containment,
    snapshot,
    get_entropy,
    list_children,
    ctrl_send,
    ctrl_recv,
};

const MockState = struct {
    has_parent: bool = false,
    mode: iface.ContainmentMode = .normal,
    is_emu: bool = false,
    pop_fault: bool = false,
    pop_found: bool = false,
    net_fault: bool = false,
    net_copied: U = 0,
    net_count: U = 0,

    heartbeats: u8 = 0,
    violations: u8 = 0,
    viol_fid: U = 0,
    handler: HandlerId = .none,
    handler_calls: u8 = 0,
    mepc_delta: U = 0,
    reply_before_yield: bool = false,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: U = 0,
    fwd_a0: U = 0,
    fwd_a1: U = 0,
    fwd_a2: U = 0,
};

var st: MockState = .{};

const MockOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;

    pub fn getGuest(vc: u8) u8 {
        ziguard.assert(vc == 1, "INV-DSX-001: caller vc preserved");
        return 2;
    }
    pub fn hasParent(g: u8) bool {
        ziguard.assert(g == 2, "INV-DSX-001: guest pointer preserved");
        return st.has_parent;
    }
    pub fn recordRootHeartbeat() void {
        st.heartbeats += 1;
    }
    pub fn effectiveContainmentMode(g: u8) iface.ContainmentMode {
        ziguard.assert(g == 2, "INV-DSX-001: mode guest handle");
        return st.mode;
    }
    pub fn recordViolation(g: u8, fid: U, _: U) void {
        ziguard.assert(g == 2, "INV-DSX-001: violation guest handle");
        st.violations += 1;
        st.viol_fid = fid;
    }
    pub fn reply(vc: u8, ctx: u8, err: isize, val: U) void {
        ziguard.assert(vc == 1 and ctx == 1, "INV-DSX-001: reply handles");
        st.replied = true;
        st.reply_err = err;
        st.reply_val = val;
    }
    pub fn isEmulated(vc: u8) bool {
        ziguard.assert(vc == 1, "INV-DSX-001: emu vc handle");
        return st.is_emu;
    }
    pub fn advanceMepcOnly(vc: u8, delta: U) void {
        ziguard.assert(vc == 1, "INV-DSX-001: mepc vc handle");
        st.mepc_delta = delta;
    }
    pub fn yieldVcore(vc: u8) void {
        ziguard.assert(vc == 1, "INV-DSX-001: yield vc handle");
        st.reply_before_yield = st.replied and
            st.reply_err == sbi.SBI_SUCCESS and st.reply_val == 0;
        st.handler = .yield;
        st.handler_calls += 1;
    }
    pub fn dropTrust(g: u8) void {
        ziguard.assert(g == 2, "INV-DSX-001: dropTrust guest handle");
        st.handler = .drop_trust;
        st.handler_calls += 1;
    }
    pub fn popSecurityEvent(cid: U, g: u8, gpa: U) anyerror!bool {
        ziguard.assert(g == 2, "INV-DSX-005: popSecurityEvent guest");
        st.handler = .poll_sec_event;
        st.handler_calls += 1;
        st.fwd_a0 = gpa;
        st.fwd_a2 = cid;
        return if (st.pop_fault) error.Fault else st.pop_found;
    }
    pub fn popEvent(cid: U, g: u8, gpa: U) anyerror!bool {
        ziguard.assert(g == 2, "INV-DSX-005: popEvent guest");
        st.handler = .poll_event;
        st.handler_calls += 1;
        st.fwd_a0 = gpa;
        st.fwd_a2 = cid;
        return if (st.pop_fault) error.Fault else st.pop_found;
    }
    pub fn popNetRx(g: u8, gpa: U, max_len: U) anyerror!U {
        ziguard.assert(g == 2, "INV-DSX-006: popNetRx guest");
        st.handler = .net_recv;
        st.handler_calls += 1;
        st.fwd_a0 = gpa;
        st.fwd_a1 = max_len;
        return if (st.net_fault) error.Fault else st.net_copied;
    }
    pub fn netRxCount(g: u8) U {
        ziguard.assert(g == 2, "INV-DSX-006: netRxCount guest");
        st.handler = .net_poll;
        st.handler_calls += 1;
        return st.net_count;
    }
    fn recV(v: u8, c: u8, h: HandlerId, a0: U, a1: U, a2: U) void {
        ziguard.assert(v == 1 and c == 1, "INV-DSX-007: handler vc/ctx");
        st.handler = h;
        st.handler_calls += 1;
        st.fwd_a0 = a0;
        st.fwd_a1 = a1;
        st.fwd_a2 = a2;
    }
    fn recG(v: u8, c: u8, g: u8, h: HandlerId, a0: U, a1: U, a2: U) void {
        ziguard.assert(g == 2, "INV-DSX-007: handler guest handle");
        recV(v, c, h, a0, a1, a2);
    }
    pub fn handleTerminate(v: u8, c: u8, g: u8, a0: U, a1: U) void {
        recG(v, c, g, .terminate, a0, a1, 0);
    }
    pub fn handleGetInfo(v: u8, c: u8, g: u8, a0: U, a1: U, a2: U) void {
        recG(v, c, g, .get_info, a0, a1, a2);
    }
    pub fn handleRun(v: u8, c: u8, g: u8, a0: U) void {
        recG(v, c, g, .run, a0, 0, 0);
    }
    pub fn handleSetQuota(v: u8, c: u8, g: u8, a0: U) void {
        recG(v, c, g, .set_quota, a0, 0, 0);
    }
    pub fn handleGetHvInfo(v: u8, c: u8, g: u8, a0: U, a1: U) void {
        recG(v, c, g, .get_hv_info, a0, a1, 0);
    }
    pub fn handleGetManifest(v: u8, c: u8, g: u8, a0: U) void {
        recG(v, c, g, .get_manifest, a0, 0, 0);
    }
    pub fn handleSetManifest(v: u8, c: u8, g: u8, a0: U) void {
        recG(v, c, g, .set_manifest, a0, 0, 0);
    }
    pub fn handleMapChildMem(v: u8, c: u8, g: u8, a0: U) void {
        recG(v, c, g, .map_child_mem, a0, 0, 0);
    }
    pub fn handleUnmapChildMem(v: u8, c: u8, g: u8, a0: U) void {
        recG(v, c, g, .unmap_child_mem, a0, 0, 0);
    }
    pub fn handleStart(v: u8, c: u8, g: u8, a0: U) void {
        recG(v, c, g, .start, a0, 0, 0);
    }
    pub fn handleNetSend(v: u8, c: u8, g: u8, a0: U, a1: U, a2: U) void {
        recG(v, c, g, .net_send, a0, a1, a2);
    }
    pub fn handleSealCharter(v: u8, c: u8, a0: U, a1: U) void {
        recV(v, c, .seal_charter, a0, a1, 0);
    }
    pub fn handleRatifyCharter(v: u8, c: u8, a0: U) void {
        recV(v, c, .ratify_charter, a0, 0, 0);
    }
    pub fn handleWhisperSend(v: u8, c: u8, a0: U, a1: U, a2: U) void {
        recV(v, c, .whisper_send, a0, a1, a2);
    }
    pub fn handleWhisperRecv(v: u8, c: u8, a0: U, a1: U) void {
        recV(v, c, .whisper_recv, a0, a1, 0);
    }
    pub fn handleResetSteward(v: u8, c: u8, a0: U, a1: U) void {
        recV(v, c, .reset_steward, a0, a1, 0);
    }
    pub fn handleRequestRootFailover(v: u8, c: u8, a0: U) void {
        recV(v, c, .request_root_failover, a0, 0, 0);
    }
    pub fn handleConsoleWrite(v: u8, c: u8, g: u8, a0: U) void {
        recG(v, c, g, .console_write, a0, 0, 0);
    }
    pub fn handleConsoleRead(v: u8, c: u8, g: u8, a0: U) void {
        recG(v, c, g, .console_read, a0, 0, 0);
    }
    pub fn handleSetNetPolicy(v: u8, c: u8, g: u8, a0: U, a1: U, a2: U) void {
        recG(v, c, g, .set_net_policy, a0, a1, a2);
    }
    pub fn handleSealMission(v: u8, c: u8, a0: U, a1: U) void {
        recV(v, c, .seal_mission, a0, a1, 0);
    }
    pub fn handleVoteMission(v: u8, c: u8, a0: U) void {
        recV(v, c, .vote_mission, a0, 0, 0);
    }
    pub fn handleMapChildMmio(v: u8, c: u8, a0: U) void {
        recV(v, c, .map_child_mmio, a0, 0, 0);
    }
    pub fn handleDelegateChildIrq(v: u8, c: u8, a0: U) void {
        recV(v, c, .delegate_child_irq, a0, 0, 0);
    }
    pub fn handleContainment(v: u8, c: u8, g: u8, a0: U, a1: U) void {
        recG(v, c, g, .containment, a0, a1, 0);
    }
    pub fn handleSnapshot(v: u8, c: u8, g: u8, a0: U) void {
        recG(v, c, g, .snapshot, a0, 0, 0);
    }
    pub fn handleGetEntropy(v: u8, c: u8, g: u8, a0: U, a1: U) void {
        recG(v, c, g, .get_entropy, a0, a1, 0);
    }
    pub fn handleListChildren(v: u8, c: u8, g: u8, a0: U) void {
        recG(v, c, g, .list_children, a0, 0, 0);
    }
    pub fn handleCtrlSend(v: u8, c: u8, g: u8, a0: U, a1: U, a2: U) void {
        recG(v, c, g, .ctrl_send, a0, a1, a2);
    }
    pub fn handleCtrlRecv(v: u8, c: u8, g: u8, a0: U, a1: U, a2: U) void {
        recG(v, c, g, .ctrl_recv, a0, a1, a2);
    }
};

const ExpectedRoute = struct { h: HandlerId, a0: U, a1: U, a2: U };

fn route(h: HandlerId, a0: U, a1: U, a2: U) ExpectedRoute {
    return .{ .h = h, .a0 = a0, .a1 = a1, .a2 = a2 };
}

fn specDelegatedRoute(func: U, a0: U, a1: U, a2: U) ?ExpectedRoute {
    const D = iface.DIOSIX;
    return switch (func) {
        D.TERMINATE => route(.terminate, a0, a1, 0),
        D.GET_INFO => route(.get_info, a0, a1, a2),
        D.RUN => route(.run, a0, 0, 0),
        D.SET_QUOTA => route(.set_quota, a0, 0, 0),
        D.GET_HV_INFO => route(.get_hv_info, a0, a1, 0),
        D.GET_MANIFEST => route(.get_manifest, a0, 0, 0),
        D.SET_MANIFEST => route(.set_manifest, a0, 0, 0),
        D.MAP_CHILD_MEM => route(.map_child_mem, a0, 0, 0),
        D.UNMAP_CHILD_MEM => route(.unmap_child_mem, a0, 0, 0),
        D.START => route(.start, a0, 0, 0),
        D.NET_SEND => route(.net_send, a0, a1, a2),
        D.SEAL_CHARTER => route(.seal_charter, a0, a1, 0),
        D.RATIFY_CHARTER => route(.ratify_charter, a0, 0, 0),
        D.WHISPER_SEND => route(.whisper_send, a0, a1, a2),
        D.WHISPER_RECV => route(.whisper_recv, a0, a1, 0),
        D.RESET_STEWARD => route(.reset_steward, a0, a1, 0),
        D.REQUEST_ROOT_FAILOVER => route(.request_root_failover, a0, 0, 0),
        D.CONSOLE_WRITE => route(.console_write, a0, 0, 0),
        D.CONSOLE_READ => route(.console_read, a0, 0, 0),
        D.SET_NET_POLICY => route(.set_net_policy, a0, a1, a2),
        D.SEAL_MISSION => route(.seal_mission, a0, a1, 0),
        D.VOTE_MISSION => route(.vote_mission, a0, 0, 0),
        D.MAP_CHILD_MMIO => route(.map_child_mmio, a0, 0, 0),
        D.DELEGATE_CHILD_IRQ => route(.delegate_child_irq, a0, 0, 0),
        D.CONTAINMENT => route(.containment, a0, a1, 0),
        D.SNAPSHOT => route(.snapshot, a0, 0, 0),
        D.GET_ENTROPY => route(.get_entropy, a0, a1, 0),
        D.LIST_CHILDREN => route(.list_children, a0, 0, 0),
        D.CTRL_SEND => route(.ctrl_send, a0, a1, a2),
        D.CTRL_RECV => route(.ctrl_recv, a0, a1, a2),
        else => null,
    };
}

pub export fn proof_diosix_dispatch_containment_and_forwarding() void {
    const D = iface.DIOSIX;
    const func = ziguard.any(U);
    const a0 = ziguard.any(U);
    const a1 = ziguard.any(U);
    const a2 = ziguard.any(U);
    const mode = ziguard.any(iface.ContainmentMode);
    st = .{
        .has_parent = ziguard.any(bool),
        .mode = mode,
        .is_emu = ziguard.any(bool),
        .pop_fault = ziguard.any(bool),
        .pop_found = ziguard.any(bool),
        .net_fault = ziguard.any(bool),
        .net_copied = ziguard.any(U),
        .net_count = ziguard.any(U),
    };

    diosix.handleDiosixWith(MockOps, 1, 1, func, a0, a1, a2);

    ziguard.assert(
        st.heartbeats == @intFromBool(!st.has_parent),
        "INV-DSX-001: root heartbeat recorded iff !has_parent",
    );

    const is_gui = (func == 28 or func == 29 or func == 30);
    const is_known = (func <= 40 and func != 2 and func != 7 and func != 8);
    const normal_only = (func == D.RUN or func == D.MAP_CHILD_MEM or
        func == D.START or func == D.MAP_CHILD_MMIO or
        func == D.DELEGATE_CHILD_IRQ or func == D.SNAPSHOT or
        ((func == D.SEAL_CHARTER or func == D.SEAL_MISSION) and a1 != 0));
    const silent_jail = (func == D.NET_SEND or func == D.NET_RECV or
        func == D.NET_POLL or func == D.WHISPER_RECV or func == D.CTRL_RECV);
    const trap_jail = (func == D.GET_HV_INFO or func == D.SET_MANIFEST or
        func == D.RATIFY_CHARTER or func == D.WHISPER_SEND or
        func == D.RESET_STEWARD or func == D.REQUEST_ROOT_FAILOVER or
        func == D.CONSOLE_WRITE or func == D.CONSOLE_READ or
        func == D.SET_NET_POLICY or func == D.VOTE_MISSION or
        func == D.LIST_CHILDREN or func == D.CTRL_SEND or
        ((func == D.SEAL_CHARTER or func == D.SEAL_MISSION) and a1 == 0));

    if (is_gui) {
        ziguard.assert(
            st.handler_calls == 0 and st.violations == 0 and st.replied and
                st.reply_err == sbi.SBI_ERR_NOT_SUPPORTED and st.reply_val == 0,
            "INV-DSX-002: reserved GUI FIDs return NOT_SUPPORTED silently",
        );
    } else if (!is_known) {
        ziguard.assert(
            st.handler_calls == 0 and st.violations == 1 and
                st.viol_fid == func and st.replied and
                st.reply_err == sbi.SBI_ERR_NOT_SUPPORTED and st.reply_val == 0,
            "INV-DSX-002: unknown FIDs trap and return NOT_SUPPORTED",
        );
    } else if (normal_only and mode != .normal) {
        ziguard.assert(
            st.handler_calls == 0 and st.violations == 1 and
                st.viol_fid == func and st.replied and
                st.reply_err == sbi.SBI_ERR_DENIED and st.reply_val == 0,
            "INV-DSX-003: normal-only FIDs denied with trap outside .normal",
        );
    } else if (silent_jail and mode == .jail) {
        ziguard.assert(
            st.handler_calls == 0 and st.violations == 0 and st.replied and
                st.reply_err == sbi.SBI_ERR_DENIED and st.reply_val == 0,
            "INV-DSX-003: silent-jail FIDs return DENIED without trap storm",
        );
    } else if (trap_jail and mode == .jail) {
        ziguard.assert(
            st.handler_calls == 0 and st.violations == 1 and
                st.viol_fid == func and st.replied and
                st.reply_err == sbi.SBI_ERR_DENIED and st.reply_val == 0,
            "INV-DSX-003: trapping-jail FIDs deny and record trap in .jail",
        );
    } else if (func == D.YIELD) {
        ziguard.assert(
            st.handler == .yield and st.handler_calls == 1 and
                st.reply_before_yield and
                st.mepc_delta == (if (!st.is_emu) @as(U, 4) else 0),
            "INV-DSX-004: YIELD advances native mepc and sets SUCCESS first",
        );
    } else if (func == D.DROP_TRUST) {
        ziguard.assert(
            st.handler == .drop_trust and st.handler_calls == 1 and
                st.replied and st.reply_err == sbi.SBI_SUCCESS,
            "INV-DSX-004: DROP_TRUST revokes trust and returns SUCCESS",
        );
    } else if (func == D.POLL_EVENT) {
        if (a1 < @sizeOf(iface.Event)) {
            ziguard.assert(
                st.handler_calls == 0 and st.replied and
                    st.reply_err == sbi.SBI_ERR_INVALID_PARAM,
                "INV-DSX-005: POLL_EVENT rejects short buffer before pop",
            );
        } else {
            const tflag: U = @intCast(iface.WAIT_EVENT_SECURITY_TRAP_FLAG);
            const is_sec = (a2 & tflag) != 0;
            const exp_h: HandlerId =
                if (is_sec) .poll_sec_event else .poll_event;
            const exp_cid = if (is_sec) (a2 & ~tflag) else a2;
            const exp_err: isize = if (st.pop_fault)
                sbi.SBI_ERR_INVALID_ADDRESS
            else
                sbi.SBI_SUCCESS;
            const exp_val: U = if (st.pop_fault) 0 else @intFromBool(
                st.pop_found,
            );
            ziguard.assert(
                st.handler == exp_h and st.handler_calls == 1 and
                    st.fwd_a0 == a0 and st.fwd_a2 == exp_cid and st.replied and
                    st.reply_err == exp_err and st.reply_val == exp_val,
                "INV-DSX-005: POLL_EVENT routes exact queue & maps result",
            );
        }
    } else if (func == D.NET_RECV) {
        const exp_max: U = @min(a1, guest.MAX_PACKET_LEN);
        const exp_err: isize = if (st.net_fault)
            sbi.SBI_ERR_INVALID_ADDRESS
        else
            sbi.SBI_SUCCESS;
        const exp_val: U = if (st.net_fault) 0 else st.net_copied;
        ziguard.assert(
            st.handler == .net_recv and st.handler_calls == 1 and
                st.fwd_a0 == a0 and st.fwd_a1 == exp_max and st.replied and
                st.reply_err == exp_err and st.reply_val == exp_val,
            "INV-DSX-006: NET_RECV clamps length and maps result exact",
        );
    } else if (func == D.NET_POLL) {
        ziguard.assert(
            st.handler == .net_poll and st.handler_calls == 1 and st.replied and
                st.reply_err == sbi.SBI_SUCCESS and
                st.reply_val == st.net_count,
            "INV-DSX-006: NET_POLL returns rx count",
        );
    } else {
        const exp = specDelegatedRoute(func, a0, a1, a2).?;
        ziguard.assert(
            st.handler == exp.h and st.handler_calls == 1 and
                st.violations == 0 and st.fwd_a0 == exp.a0 and
                st.fwd_a1 == exp.a1 and st.fwd_a2 == exp.a2,
            "INV-DSX-007: all 35 live FIDs route to exact handler & args",
        );
    }

    ziguard.cover(!st.has_parent and mode == .normal and func == D.RUN);
    ziguard.cover(st.has_parent and mode == .jail and func == D.NET_RECV);
    ziguard.cover(mode == .jail and func == D.VOTE_MISSION);
    ziguard.cover(mode == .restricted and func == D.SEAL_CHARTER and a1 != 0);
    ziguard.cover(mode == .restricted and func == D.SEAL_CHARTER and a1 == 0);
    ziguard.cover(func == D.POLL_EVENT and a1 >= @sizeOf(iface.Event) and
        st.pop_fault);
    ziguard.cover(func == D.YIELD and !st.is_emu);
    ziguard.cover(is_gui);
    ziguard.cover(!is_known);
}
