// M-mode Cryptographic Mission Governance & Conserved Quota-Stake Consensus.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const atomic = @import("../atomic.zig");
const hal = @import("../hal.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const ipc = @import("ipc.zig");
const tally_mod = @import("mission/tally.zig");
pub const seal = @import("mission/seal.zig");
const interface = @import("interface").sbi;

const MissionState = tally_mod.MissionState;
const TallyResult = tally_mod.TallyResult;
const isZeroBytes = tally_mod.isZeroBytes;
const acquireTreeRoot = tally_mod.acquireTreeRoot;
const computeEffectiveStakePages = tally_mod.computeEffectiveStakePages;
const tallyTreeMissionVotes = tally_mod.tallyTreeMissionVotes;
const verifyMissionMlDsa87 = tally_mod.verifyMissionMlDsa87;

var mission_manager = atomic.LockPayload(MissionState).init(
    "M-mode Mission Governance state",
    .{},
);

const VCore = vcore.VirtualCore;
const Ctx = riscv.ThreadContext;
const Guest = guest.Guest;

inline fn reply(vc: *VCore, ctx: *Ctx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

pub fn resetMissionForTest() void {
    if (!builtin.is_test and hal.backend != .proof) {
        @compileError("resetMissionForTest is restricted to tests and proofs");
    }
    const guard = mission_manager.acquire();
    defer guard.release();
    guard.get().* = .{};
}

/// Clear a Steward guest's pending Mission vote under `mission_manager`.
pub fn clearGuestMissionVoteWith(
    comptime Ops: type,
    target: Ops.GuestPtr,
) void {
    const guard = Ops.acquireMissionLock();
    defer Ops.releaseMissionLock(guard);
    Ops.clearGuestVote(target);
}

pub fn clearGuestMissionVote(target: *Guest) void {
    clearGuestMissionVoteWith(NativeMissionOps, target);
}

pub const queryMissionStateWith = seal.queryMissionStateWith;

/// `DIOSIX.VOTE_MISSION` handler parameterized over runtime operations.
/// Guards post-seal Sybils (`id > sealed_guest_id_floor`) from recording votes
/// or clobbering `last_voted_proposal_hash`.
pub fn handleVoteMissionWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    a0: usize,
) void {
    const g = Ops.getGuest(vc);
    if (!Ops.enforceVoteContainment(g)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (!Ops.hasParent(g) or !Ops.hasVotingStake(g)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (!seal.isGuestRangeWritableWith(
        Ops,
        g,
        a0,
        @sizeOf(interface.MissionVoteArgs),
    )) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    }
    const in_vote = Ops.readVoteInput(g, a0) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const app_v = @backingInt(interface.MissionVoteDecision.approve);
    const rej_v = @backingInt(interface.MissionVoteDecision.reject);
    const dec_ok = in_vote.decision == app_v or in_vote.decision == rej_v;
    if (!dec_ok or Ops.isZeroHash(in_vote.proposal_hash)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }

    const root = Ops.acquireTreeRoot(g) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    defer Ops.releaseRef(root);

    const vote_res = blk: {
        const guard = Ops.acquireMissionLock();
        defer Ops.releaseMissionLock(guard);
        const st = Ops.lockState(guard);
        const post_seal_sybil = st.sealed and
            st.sealed_guest_id_floor != 0 and
            Ops.guestId(g) > st.sealed_guest_id_floor;
        const c_stake = if (post_seal_sybil)
            0
        else
            Ops.computeEffectiveStake(g, st.sealed);
        if (!post_seal_sybil) {
            Ops.storeGuestVote(g, in_vote.proposal_hash, in_vote.decision);
            st.last_voted_proposal_hash = in_vote.proposal_hash;
        }
        const t = Ops.tallyVotes(
            root,
            in_vote.proposal_hash,
            st.sealed_guest_id_floor,
            st.sealed,
        );
        break :blk .{ .caller_stake = c_stake, .tally = t };
    };

    Ops.writeVoteOutput(
        g,
        a0,
        in_vote.proposal_hash,
        in_vote.decision,
        vote_res.caller_stake,
        vote_res.tally,
    ) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    Ops.reply(
        vc,
        ctx,
        sbi_core.SBI_SUCCESS,
        @intCast(vote_res.tally.approved_stake_pages),
    );
}

const SealScratch = struct {
    io: interface.MissionArgs,
    verify_pk: [interface.MISSION_PUBKEY_LEN]u8,
    msg_scratch: [interface.MISSION_SIGN_MSG_LEN]u8,
    proposal_hash: [interface.CHARTER_HASH_LEN]u8,
};

const NativeMissionOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *Ctx;
    pub const GuestPtr = *Guest;
    pub const Hash = [interface.CHARTER_HASH_LEN]u8;
    pub const Pubkey = [interface.MISSION_PUBKEY_LEN]u8;
    pub const ScratchPtr = *SealScratch;
    pub const QueryBufPtr = *interface.MissionArgs;
    pub const LockGuard = atomic.LockPayload(MissionState).Guard;
    pub const VoteInput = struct { proposal_hash: Hash, decision: u8 };

    pub fn getGuest(vc: VCorePtr) GuestPtr {
        return vc.getGuest();
    }
    pub const reply = @import("mission.zig").reply;
    pub fn queryMissionState(
        vc: VCorePtr,
        ctx: CtxPtr,
        g: GuestPtr,
        a0: usize,
    ) void {
        queryMissionStateWith(NativeMissionOps, vc, ctx, g, a0);
    }
    pub fn enforceQueryContainment(g: GuestPtr) bool {
        return guest.containment_mod.enforceDiosixCall(
            g,
            interface.DIOSIX.SEAL_MISSION,
            0,
            0,
        );
    }
    pub fn enforceSealContainment(g: GuestPtr, a1: usize) bool {
        return guest.containment_mod.enforceDiosixCall(
            g,
            interface.DIOSIX.SEAL_MISSION,
            a1,
            a1,
        );
    }
    pub fn enforceVoteContainment(g: GuestPtr) bool {
        return guest.containment_mod.enforceDiosixCall(
            g,
            interface.DIOSIX.VOTE_MISSION,
            0,
            0,
        );
    }
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;
    pub fn hasParent(g: GuestPtr) bool {
        return g.hasParent();
    }
    pub fn isSteward(g: GuestPtr) bool {
        return g.loadSteward();
    }
    pub fn hasVotingStake(g: GuestPtr) bool {
        return g.loadVotingStake();
    }
    pub fn guestId(g: GuestPtr) usize {
        return g.id;
    }
    pub fn isGpaPageWritable(g: GuestPtr, addr: usize) bool {
        _ = g.space.translateGPAWritable(addr) catch return false;
        return true;
    }
    pub fn zeroHash() Hash {
        return @splat(0);
    }
    pub fn isZeroHash(h: Hash) bool {
        return isZeroBytes(&h);
    }
    pub fn isZeroPubkey(pk: Pubkey) bool {
        return isZeroBytes(&pk);
    }
    pub fn pubkeysEqual(a: Pubkey, b: Pubkey) bool {
        return std.mem.eql(u8, &a, &b);
    }
    pub fn allocQueryBuf(g: GuestPtr) ?QueryBufPtr {
        return g.allocator.create(interface.MissionArgs) catch null;
    }
    pub fn freeQueryBuf(g: GuestPtr, buf: QueryBufPtr) void {
        g.allocator.destroy(buf);
    }
    pub fn readQueryReqHash(
        g: GuestPtr,
        buf: QueryBufPtr,
        a0: usize,
    ) anyerror!Hash {
        try g.space.copyFromGuest(std.mem.asBytes(buf), a0);
        return buf.charter_hash;
    }
    pub fn zeroQueryBuf(buf: QueryBufPtr) void {
        buf.* = std.mem.zeroes(interface.MissionArgs);
    }
    pub fn fillQueryAnchor(buf: QueryBufPtr, st: *const MissionState) void {
        buf.charter_hash = st.charter_hash;
        buf.principal_pubkey = st.principal_pubkey;
        buf.version = st.version;
        buf.is_sealed = if (st.sealed) 1 else 0;
        buf.has_pubkey = if (st.has_pubkey) 1 else 0;
    }
    pub fn fillQueryFullView(
        buf: QueryBufPtr,
        st: *const MissionState,
        t: TallyResult,
    ) void {
        buf.min_total_replicas = st.min_total_replicas;
        buf.flags = st.flags;
        buf.stake_quorum_pct = st.stake_quorum_pct;
        buf.max_stepdown_pct = st.max_stepdown_pct;
        buf.eligible_stake_pages = t.eligible_stake_pages;
        buf.approved_stake_pages = t.approved_stake_pages;
        buf.rejected_stake_pages = t.rejected_stake_pages;
        buf.voter_count = t.voter_count;
    }
    pub fn fillQueryCharterQuorum(
        buf: QueryBufPtr,
        req: u8,
        tot: u8,
        stby: u8,
    ) void {
        buf.quorum_required = req;
        buf.quorum_total = tot;
        buf.standby_replicas = stby;
    }
    pub fn writeQueryBuf(
        g: GuestPtr,
        a0: usize,
        buf: QueryBufPtr,
    ) anyerror!void {
        return g.space.copyToGuest(a0, std.mem.asBytes(buf));
    }
    pub fn allocScratch(g: GuestPtr) ?ScratchPtr {
        return g.allocator.create(SealScratch) catch null;
    }
    pub fn freeScratch(g: GuestPtr, sc: ScratchPtr) void {
        g.allocator.destroy(sc);
    }
    pub fn copyMissionFromGuest(
        g: GuestPtr,
        sc: ScratchPtr,
        a0: usize,
    ) anyerror!void {
        return g.space.copyFromGuest(std.mem.asBytes(&sc.io), a0);
    }
    pub fn copyMissionToGuest(
        g: GuestPtr,
        a0: usize,
        sc: ScratchPtr,
    ) anyerror!void {
        return g.space.copyToGuest(a0, std.mem.asBytes(&sc.io));
    }
    pub fn scratchMeta(sc: ScratchPtr) seal.SealMissionMeta {
        return .{
            .version = sc.io.version,
            .min_total_replicas = sc.io.min_total_replicas,
            .flags = sc.io.flags,
            .stake_quorum_pct = sc.io.stake_quorum_pct,
            .max_stepdown_pct = sc.io.max_stepdown_pct,
            .quorum_required = sc.io.quorum_required,
            .quorum_total = sc.io.quorum_total,
            .standby_replicas = sc.io.standby_replicas,
        };
    }
    pub fn scratchCharterHash(sc: ScratchPtr) Hash {
        return sc.io.charter_hash;
    }
    pub fn scratchPubkey(sc: ScratchPtr) Pubkey {
        return sc.io.principal_pubkey;
    }
    pub fn scratchVerifyPubkey(sc: ScratchPtr) Pubkey {
        return sc.verify_pk;
    }
    pub fn selectVerifyPubkey(sc: ScratchPtr, st: *const MissionState) void {
        sc.verify_pk = if (st.sealed and st.has_pubkey)
            st.principal_pubkey
        else
            sc.io.principal_pubkey;
    }
    pub fn computeProposalHash(sc: ScratchPtr) Hash {
        interface.hashMissionProposalInto(
            &sc.io,
            &sc.msg_scratch,
            &sc.proposal_hash,
        );
        return sc.proposal_hash;
    }
    pub fn setScratchTally(sc: ScratchPtr, t: TallyResult) void {
        sc.io.eligible_stake_pages = t.eligible_stake_pages;
        sc.io.approved_stake_pages = t.approved_stake_pages;
        sc.io.rejected_stake_pages = t.rejected_stake_pages;
        sc.io.voter_count = t.voter_count;
    }
    pub fn markScratchSealed(sc: ScratchPtr) void {
        sc.io.is_sealed = 1;
        sc.io.has_pubkey = 1;
    }
    pub const acquireTreeRoot = tally_mod.acquireTreeRoot;
    pub fn releaseRef(g: GuestPtr) void {
        g.releaseRef();
    }
    pub const readTime = riscv.readTime;
    pub fn loadLastFailedSigTick(g: GuestPtr) u64 {
        return g.last_failed_mission_sig_tick.load(.acquire);
    }
    pub fn storeLastFailedSigTick(g: GuestPtr, tick: u64) void {
        g.last_failed_mission_sig_tick.store(tick, .release);
    }
    pub fn acquireMissionLock() LockGuard {
        return mission_manager.acquire();
    }
    pub fn releaseMissionLock(guard: LockGuard) void {
        guard.release();
    }
    pub fn lockState(guard: LockGuard) *MissionState {
        return guard.get();
    }
    pub const isCharterSealed = charter.isCharterSealed;
    pub const hasCharterQuorumOp = charter.hasQuorumOp;
    pub const snapshotCharterArgs = charter.state.snapshotArgs;
    pub const rootHasStewardChild = charter.rootHasStewardChild;
    pub const syncCharterFromMission = charter.syncCharterHashFromMission;
    pub const beginSealBarrier = charter.beginSealBarrier;
    pub const endSealBarrier = charter.endSealBarrier;
    pub const tallyVotes = tallyTreeMissionVotes;
    pub const computeEffectiveStake = computeEffectiveStakePages;
    pub const clearTreeVotes = tally_mod.clearTreeMissionVotes;
    pub const snapshotTreeStake = tally_mod.snapshotTreeMissionStake;
    pub fn verifyMlDsa87(g: GuestPtr, sc: ScratchPtr) bool {
        return verifyMissionMlDsa87(g.allocator, &sc.io, &sc.verify_pk);
    }
    pub fn hasUnisolatedDmaGuest(root: GuestPtr) bool {
        return @import("../passthrough.zig").hasUnisolatedDmaGuest(root);
    }
    pub fn revokeParentForeignMaps(root: GuestPtr) void {
        ipc.revokeParentForeignMaps(root, null);
    }
    pub fn captureAllStewardsForRoot(root: GuestPtr) anyerror!void {
        return guest.golden_mod.captureAllStewardsForRoot(root);
    }
    pub const peekLastGuestId = guest.quota_mod.vmid_mod.peekLastGuestId;
    pub fn clearGuestVote(g: GuestPtr) void {
        g.mission_vote_hash = @splat(0);
        @atomicStore(u8, &g.mission_vote_decision, 0, .release);
    }
    pub fn storeGuestVote(g: GuestPtr, h: Hash, dec: u8) void {
        g.mission_vote_hash = h;
        @atomicStore(u8, &g.mission_vote_decision, dec, .release);
    }
    pub fn readVoteInput(g: GuestPtr, a0: usize) anyerror!VoteInput {
        const a = try g.space.readGuestStruct(interface.MissionVoteArgs, a0);
        return .{ .proposal_hash = a.proposal_hash, .decision = a.decision };
    }
    pub fn writeVoteOutput(
        g: GuestPtr,
        a0: usize,
        h: Hash,
        dec: u8,
        c_stake: u64,
        t: TallyResult,
    ) anyerror!void {
        const out_args = interface.MissionVoteArgs{
            .proposal_hash = h,
            .decision = dec,
            .caller_stake_pages = c_stake,
            .eligible_stake_pages = t.eligible_stake_pages,
            .approved_stake_pages = t.approved_stake_pages,
            .rejected_stake_pages = t.rejected_stake_pages,
        };
        return g.space.writeGuestStruct(
            interface.MissionVoteArgs,
            a0,
            out_args,
        );
    }
};

pub fn handleSealMission(vc: *VCore, ctx: *Ctx, a0: usize, a1: usize) void {
    seal.handleSealMissionWith(NativeMissionOps, vc, ctx, a0, a1);
}

pub fn handleVoteMission(vc: *VCore, ctx: *Ctx, a0: usize) void {
    handleVoteMissionWith(NativeMissionOps, vc, ctx, a0);
}

test "mission: tests registered" {
    _ = tally_mod;
    _ = seal;
    _ = @import("mission/tests.zig");
    std.testing.refAllDecls(@This());
}
