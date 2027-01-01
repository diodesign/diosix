// M-mode Constitutional Charter and Autonomic Steward consensus handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const sbi_core = @import("../sbi.zig");
const ipc = @import("ipc.zig");
const interface = @import("interface").sbi;

pub const state = @import("charter/state.zig");
pub const MAX_STEWARD_QUORUM_TOTAL = state.MAX_STEWARD_QUORUM_TOTAL;
pub const MAX_STEWARD_CID_EXCL = state.MAX_STEWARD_CID_EXCL;
pub const CharterState = state.CharterState;
pub const resetCharterForTest = state.resetCharterForTest;
pub const isCharterSealed = state.isCharterSealed;
pub const isStewardCharterSealed = state.isStewardCharterSealed;
pub const beginSealBarrier = state.beginSealBarrier;
pub const endSealBarrier = state.endSealBarrier;
pub const isSealingInProgress = state.isSealingInProgress;
pub const rootHasStewardChild = state.rootHasStewardChild;
pub const syncCharterHashFromMission = state.syncCharterHashFromMission;
pub const incrementFailoverEpoch = state.incrementFailoverEpoch;
pub const clearStewardVote = state.clearStewardVote;
pub const hasQuorumOp = state.hasQuorumOp;
pub const checkAndConsumeQuorumOp = state.checkAndConsumeQuorumOp;
pub const checkAndConsumeQuorumOpAux = state.checkAndConsumeQuorumOpAux;

const VCore = vcore.VirtualCore;
const Ctx = riscv.ThreadContext;
const Guest = guest.Guest;

inline fn reply(vc: *VCore, ctx: *Ctx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

/// Validates Charter quorum bounds (`1 <= req <= total <= 62`) and ensures
/// `charter_hash` is non-zero before seal/amend state transitions.
pub fn validateSealCharterArgs(in_args: interface.CharterArgs) bool {
    return state.quorum.QuorumState.paramsValid(
        in_args.quorum_required,
        in_args.quorum_total,
    ) and !state.quorum.isZeroHash(&in_args.charter_hash);
}

/// `DIOSIX.SEAL_CHARTER` handler parameterized over runtime operations.
/// Enforces containment, role/quorum pre-authorization BEFORE entering the
/// seal barrier or revoking foreign maps / capturing golden images, DMA
/// isolation, and atomic quorum-gated `sealOrAmend`.
pub fn handleSealCharterWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    a0: usize,
    a1: usize,
) void {
    const g = Ops.getGuest(vc);
    if (!Ops.enforceSealContainment(g, a1)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (Ops.hasParent(g) and !Ops.isSteward(g)) {
        if (a1 != 0) {
            Ops.recordViolation(g, interface.DIOSIX.SEAL_CHARTER, 0);
        }
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (a1 == 0) {
        const out_args = Ops.snapshotArgs();
        if (a0 != 0) {
            Ops.writeCharterArgs(g, a0, out_args) catch {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
        }
        Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, out_args.is_sealed);
        return;
    }

    const in_args = Ops.readCharterArgs(g, a0) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if (!validateSealCharterArgs(in_args)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }

    // Non-consuming authorization pre-check before touching seal barriers,
    // revoking Root foreign maps, or locking Steward golden images.
    if (!Ops.isCharterSealed()) {
        if (Ops.hasParent(g)) {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
    } else {
        if (!Ops.isSteward(g) or
            !Ops.hasQuorumOp(guest.CID_SELF, .amend_charter))
        {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
    }

    if (Ops.hasUnisolatedDmaGuest(g)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    Ops.beginSealBarrier();
    defer Ops.endSealBarrier();
    if (Ops.hasUnisolatedDmaGuest(g)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (!Ops.hasParent(g)) {
        Ops.revokeParentForeignMaps(g);
        Ops.captureAllStewardsForRoot(g) catch {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
            return;
        };
    }
    if (Ops.loadGlobalRootVm()) |root| {
        if (root != g and Ops.tryAcquireRef(root)) {
            defer Ops.releaseRef(root);
            Ops.revokeParentForeignMaps(root);
            Ops.captureAllStewardsForRoot(root) catch {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
                return;
            };
        }
    }

    Ops.sealOrAmend(!Ops.hasParent(g), Ops.isSteward(g), in_args) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 1);
}

/// `DIOSIX.RATIFY_CHARTER` handler parameterized over runtime operations.
pub fn handleRatifyCharterWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    a0: usize,
) void {
    const g = Ops.getGuest(vc);
    if (!Ops.enforceRatifyContainment(g, a0)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const cid = Ops.localCid(g);
    if (!Ops.isSteward(g) or
        cid < guest.CID_FIRST_CHILD or
        cid >= MAX_STEWARD_CID_EXCL)
    {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const arg = interface.unpackRatifyCharterArg(@intCast(a0)) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const vote_count = Ops.recordVote(cid, arg);
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, vote_count);
}

const NativeCharterOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *Ctx;
    pub const GuestPtr = *Guest;

    pub fn getGuest(vc: VCorePtr) GuestPtr {
        return vc.getGuest();
    }
    pub const reply = @import("charter.zig").reply;
    pub fn enforceSealContainment(g: GuestPtr, a1: usize) bool {
        return guest.containment_mod.enforceDiosixCall(
            g,
            interface.DIOSIX.SEAL_CHARTER,
            a1,
            a1,
        );
    }
    pub fn enforceRatifyContainment(g: GuestPtr, a0: usize) bool {
        return guest.containment_mod.enforceDiosixCall(
            g,
            interface.DIOSIX.RATIFY_CHARTER,
            0,
            a0,
        );
    }
    pub fn hasParent(g: GuestPtr) bool {
        return g.hasParent();
    }
    pub fn isSteward(g: GuestPtr) bool {
        return g.loadSteward();
    }
    pub fn localCid(g: GuestPtr) usize {
        return g.local_cid;
    }
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;
    pub const snapshotArgs = state.snapshotArgs;
    pub const isCharterSealed = state.isCharterSealed;
    pub const hasQuorumOp = state.hasQuorumOp;
    pub const beginSealBarrier = state.beginSealBarrier;
    pub const endSealBarrier = state.endSealBarrier;
    pub const sealOrAmend = state.sealOrAmend;
    pub const recordVote = state.recordVote;
    pub const loadGlobalRootVm = guest.loadGlobalRootVm;
    pub fn tryAcquireRef(g: GuestPtr) bool {
        return g.tryAcquireRef();
    }
    pub fn releaseRef(g: GuestPtr) void {
        g.releaseRef();
    }
    pub fn writeCharterArgs(
        g: GuestPtr,
        a0: usize,
        out_args: interface.CharterArgs,
    ) anyerror!void {
        return g.space.writeGuestStruct(interface.CharterArgs, a0, out_args);
    }
    pub fn readCharterArgs(
        g: GuestPtr,
        a0: usize,
    ) anyerror!interface.CharterArgs {
        return g.space.readGuestStruct(interface.CharterArgs, a0);
    }
    pub fn hasUnisolatedDmaGuest(g: GuestPtr) bool {
        return @import("../passthrough.zig").hasUnisolatedDmaGuest(g);
    }
    pub fn revokeParentForeignMaps(g: GuestPtr) void {
        ipc.revokeParentForeignMaps(g, null);
    }
    pub fn captureAllStewardsForRoot(g: GuestPtr) anyerror!void {
        return guest.golden_mod.captureAllStewardsForRoot(g);
    }
};

pub fn handleSealCharter(vc: *VCore, ctx: *Ctx, a0: usize, a1: usize) void {
    handleSealCharterWith(NativeCharterOps, vc, ctx, a0, a1);
}

pub fn handleRatifyCharter(vc: *VCore, ctx: *Ctx, a0: usize) void {
    handleRatifyCharterWith(NativeCharterOps, vc, ctx, a0);
}

pub const steward = @import("steward.zig");
pub const mission = @import("mission.zig");
pub const handleSealMission = mission.handleSealMission;
pub const handleVoteMission = mission.handleVoteMission;
pub const handleWhisperSend = steward.handleWhisperSend;
pub const handleWhisperRecv = steward.handleWhisperRecv;
pub const handleResetSteward = steward.handleResetSteward;
pub const handleRequestRootFailover = steward.handleRequestRootFailover;

test "sbi/charter declarations and submodule tests" {
    _ = state;
    _ = state.quorum;
    _ = steward;
    _ = mission;
    _ = @import("charter/tests.zig");
    std.testing.refAllDecls(@This());
}
