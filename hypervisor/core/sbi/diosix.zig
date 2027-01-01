// Diosix hypervisor SBI extension (0x0a000005) handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const passthrough = @import("../passthrough.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const scheduler = @import("../scheduler.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const children_sbi = @import("children.zig");
const containment = @import("containment.zig");
const ctrl_sbi = @import("ctrl.zig");
const lifecycle = @import("diosix/lifecycle.zig");
const snapshot_sbi = @import("snapshot.zig");
const entropy = @import("entropy.zig");
const ipc = @import("ipc.zig");
const console = @import("console.zig");
const info = @import("info.zig");
const interface = @import("interface").sbi;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;
const Guest = guest.Guest;
const containment_policy = @import("../guest/containment/policy.zig");

inline fn reply(vc: *VCore, ctx: *ThreadCtx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

/// Diosix custom SBI extension dispatcher parameterized over operations so
/// CBMC verifies containment enforcement, heartbeat, trap recording, and exact
/// FID routing/argument forwarding.
pub fn handleDiosixWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    function: usize,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    const g = Ops.getGuest(vc);
    if (!Ops.hasParent(g)) Ops.recordRootHeartbeat();
    const dec = containment_policy.evaluateDiosixSbi(
        function,
        a1,
        Ops.effectiveContainmentMode(g),
    );
    if (!dec.allowed) {
        if (dec.record_trap) Ops.recordViolation(g, function, 0);
        const code = if (dec.not_supported)
            sbi_core.SBI_ERR_NOT_SUPPORTED
        else
            sbi_core.SBI_ERR_DENIED;
        Ops.reply(vc, ctx, code, 0);
        return;
    }
    const D = interface.DIOSIX;
    switch (function) {
        D.TERMINATE => Ops.handleTerminate(vc, ctx, g, a0, a1),
        D.YIELD => {
            if (!Ops.isEmulated(vc)) {
                Ops.advanceMepcOnly(vc, sbi_core.ECALL_INSTRUCTION_SIZE_BYTES);
            }
            Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
            Ops.yieldVcore(vc);
        },
        D.DROP_TRUST => {
            Ops.dropTrust(g);
            Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
        },
        D.GET_INFO => Ops.handleGetInfo(vc, ctx, g, a0, a1, a2),
        D.RUN => Ops.handleRun(vc, ctx, g, a0),
        D.POLL_EVENT => {
            if (a1 < @sizeOf(interface.Event)) {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
                return;
            }
            const tflag: usize =
                @intCast(interface.WAIT_EVENT_SECURITY_TRAP_FLAG);
            const pop_res = if ((a2 & tflag) != 0)
                Ops.popSecurityEvent(a2 & ~tflag, g, a0)
            else
                Ops.popEvent(a2, g, a0);
            if (pop_res) |found| {
                Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, if (found) 1 else 0);
            } else |_| {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            }
        },
        D.SET_QUOTA => Ops.handleSetQuota(vc, ctx, g, a0),
        D.GET_HV_INFO => Ops.handleGetHvInfo(vc, ctx, g, a0, a1),
        D.GET_MANIFEST => Ops.handleGetManifest(vc, ctx, g, a0),
        D.SET_MANIFEST => Ops.handleSetManifest(vc, ctx, g, a0),
        D.MAP_CHILD_MEM => Ops.handleMapChildMem(vc, ctx, g, a0),
        D.UNMAP_CHILD_MEM => Ops.handleUnmapChildMem(vc, ctx, g, a0),
        D.START => Ops.handleStart(vc, ctx, g, a0),
        D.NET_SEND => Ops.handleNetSend(vc, ctx, g, a0, a1, a2),
        D.NET_RECV => {
            const max_len: usize = @min(a1, guest.MAX_PACKET_LEN);
            if (Ops.popNetRx(g, a0, max_len)) |copy_len| {
                Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, copy_len);
            } else |_| {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            }
        },
        D.NET_POLL => {
            Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, Ops.netRxCount(g));
        },
        D.SEAL_CHARTER => Ops.handleSealCharter(vc, ctx, a0, a1),
        D.RATIFY_CHARTER => Ops.handleRatifyCharter(vc, ctx, a0),
        D.WHISPER_SEND => Ops.handleWhisperSend(vc, ctx, a0, a1, a2),
        D.WHISPER_RECV => Ops.handleWhisperRecv(vc, ctx, a0, a1),
        D.RESET_STEWARD => Ops.handleResetSteward(vc, ctx, a0, a1),
        D.REQUEST_ROOT_FAILOVER => Ops.handleRequestRootFailover(vc, ctx, a0),
        D.CONSOLE_WRITE => Ops.handleConsoleWrite(vc, ctx, g, a0),
        D.CONSOLE_READ => Ops.handleConsoleRead(vc, ctx, g, a0),
        D.SET_NET_POLICY => Ops.handleSetNetPolicy(vc, ctx, g, a0, a1, a2),
        D.GPU_READ_SCANOUT,
        D.GPU_MAP_SCANOUT,
        D.INPUT_SEND_EVENT,
        => Ops.reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0),
        D.SEAL_MISSION => Ops.handleSealMission(vc, ctx, a0, a1),
        D.VOTE_MISSION => Ops.handleVoteMission(vc, ctx, a0),
        D.MAP_CHILD_MMIO => Ops.handleMapChildMmio(vc, ctx, a0),
        D.DELEGATE_CHILD_IRQ => Ops.handleDelegateChildIrq(vc, ctx, a0),
        D.CONTAINMENT => Ops.handleContainment(vc, ctx, g, a0, a1),
        D.SNAPSHOT => Ops.handleSnapshot(vc, ctx, g, a0),
        D.GET_ENTROPY => Ops.handleGetEntropy(vc, ctx, g, a0, a1),
        D.LIST_CHILDREN => Ops.handleListChildren(vc, ctx, g, a0),
        D.CTRL_SEND => Ops.handleCtrlSend(vc, ctx, g, a0, a1, a2),
        D.CTRL_RECV => Ops.handleCtrlRecv(vc, ctx, g, a0, a1, a2),
        else => {
            Ops.recordViolation(g, function, 0);
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
        },
    }
}

const NativeDiosixOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *ThreadCtx;
    pub const GuestPtr = *Guest;

    pub fn getGuest(vc: VCorePtr) GuestPtr {
        return vc.getGuest();
    }
    pub fn hasParent(g: GuestPtr) bool {
        return g.hasParent();
    }
    pub const recordRootHeartbeat = guest.containment_mod.recordRootHeartbeat;
    pub const effectiveContainmentMode =
        guest.containment_mod.effectiveContainmentMode;
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;
    pub const reply = @import("diosix.zig").reply;
    pub fn isEmulated(vc: VCorePtr) bool {
        return vc.exec_path == .emulated;
    }
    pub fn advanceMepcOnly(vc: VCorePtr, delta: usize) void {
        vc.getNativeMachine().mepc += delta;
    }
    pub const yieldVcore = scheduler.yield;
    pub fn dropTrust(g: GuestPtr) void {
        g.dropTrust();
    }
    pub fn popSecurityEvent(cid: usize, g: GuestPtr, gpa: usize) anyerror!bool {
        return g.security_events.popIfWritten(cid, g, gpa);
    }
    pub fn popEvent(cid: usize, g: GuestPtr, gpa: usize) anyerror!bool {
        return g.events.popIfWritten(cid, g, gpa);
    }
    pub fn popNetRx(g: GuestPtr, gpa: usize, max_len: usize) anyerror!usize {
        return g.net_rx.popToGuest(&g.space, gpa, max_len);
    }
    pub fn netRxCount(g: GuestPtr) usize {
        return g.net_rx.getCount();
    }
    pub const handleTerminate = lifecycle.handleTerminate;
    pub const handleGetInfo = info.handleGetInfo;
    pub const handleRun = lifecycle.handleRun;
    pub const handleSetQuota = lifecycle.handleSetQuota;
    pub const handleGetHvInfo = info.handleGetHvInfo;
    pub const handleGetManifest = ipc.handleGetManifest;
    pub const handleSetManifest = ipc.handleSetManifest;
    pub const handleMapChildMem = ipc.handleMapChildMem;
    pub const handleUnmapChildMem = ipc.handleUnmapChildMem;
    pub const handleStart = lifecycle.handleStart;
    pub const handleNetSend = ipc.handleNetSend;
    pub const handleSealCharter = charter.handleSealCharter;
    pub const handleRatifyCharter = charter.handleRatifyCharter;
    pub const handleWhisperSend = charter.handleWhisperSend;
    pub const handleWhisperRecv = charter.handleWhisperRecv;
    pub const handleResetSteward = charter.handleResetSteward;
    pub const handleRequestRootFailover = charter.handleRequestRootFailover;
    pub const handleConsoleWrite = console.handleConsoleWrite;
    pub const handleConsoleRead = console.handleConsoleRead;
    pub const handleSetNetPolicy = ipc.handleSetNetPolicy;
    pub const handleSealMission = charter.handleSealMission;
    pub const handleVoteMission = charter.handleVoteMission;
    pub const handleMapChildMmio = passthrough.handleMapChildMmio;
    pub const handleDelegateChildIrq = passthrough.handleDelegateChildIrq;
    pub const handleContainment = containment.handleContainment;
    pub const handleSnapshot = snapshot_sbi.handleSnapshot;
    pub const handleGetEntropy = entropy.handleGetEntropy;
    pub const handleListChildren = children_sbi.handleListChildren;
    pub const handleCtrlSend = ctrl_sbi.handleCtrlSend;
    pub const handleCtrlRecv = ctrl_sbi.handleCtrlRecv;
};

pub fn handleDiosix(
    vc: *VCore,
    ctx: *ThreadCtx,
    function: usize,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    handleDiosixWith(NativeDiosixOps, vc, ctx, function, a0, a1, a2);
}

test "diosix sbi declarations and submodule tests" {
    _ = children_sbi;
    _ = containment;
    _ = ctrl_sbi;
    _ = lifecycle;
    _ = @import("diosix/quota.zig");
    _ = snapshot_sbi;
    _ = entropy;
    std.testing.refAllDecls(@This());
}
