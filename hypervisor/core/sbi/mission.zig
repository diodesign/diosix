// M-mode Cryptographic Mission Governance & Conserved Quota-Stake Consensus.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const scheduler = @import("../scheduler.zig");
const physmem = @import("../physmem.zig");
const atomic = @import("../atomic.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const ipc = @import("ipc.zig");
const tally_mod = @import("mission/tally.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

const MissionState = tally_mod.MissionState;
const isZeroBytes = tally_mod.isZeroBytes;
const acquireTreeRoot = tally_mod.acquireTreeRoot;
const computeEffectiveStakePages = tally_mod.computeEffectiveStakePages;
const tallyTreeMissionVotes = tally_mod.tallyTreeMissionVotes;
const verifyMissionMlDsa87 = tally_mod.verifyMissionMlDsa87;
const passesRansomwareGuard = tally_mod.passesRansomwareGuard;

const FAILED_SIG_COOLDOWN_TICKS: u64 = 1_000_000;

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
    if (!builtin.is_test) {
        @compileError("resetMissionForTest is restricted to unit tests");
    }
    const guard = mission_manager.acquire();
    defer guard.release();
    guard.get().* = .{};
}

/// Clear a Steward guest's pending Mission vote under `mission_manager`.
pub fn clearGuestMissionVote(target: *Guest) void {
    const guard = mission_manager.acquire();
    defer guard.release();
    target.mission_vote_hash = @splat(0);
    @atomicStore(u8, &target.mission_vote_decision, 0, .release);
}

fn isGuestRangeWritable(g: *Guest, gpa: usize, byte_len: usize) bool {
    if (byte_len == 0) return true;
    const end = std.math.add(usize, gpa, byte_len - 1) catch return false;
    var addr = gpa;
    while (true) {
        _ = g.space.translateGPAWritable(addr) catch return false;
        const next_page = (addr & ~(physmem.PageSize - 1)) +%
            physmem.PageSize;
        if (next_page == 0 or next_page > end) break;
        addr = next_page;
    }
    return true;
}

fn passesMissionQuorum(
    st: *const MissionState,
    tally: tally_mod.TallyResult,
) bool {
    if (tally.truncated or tally.eligible_stake_pages == 0) return false;
    const lhs: u128 = @as(u128, tally.approved_stake_pages) * 100;
    const rhs: u128 = @as(u128, tally.eligible_stake_pages) *
        @as(u128, st.stake_quorum_pct);
    return lhs >= rhs;
}

fn queryMissionState(vc: *VCore, ctx: *Ctx, g: *Guest, a0: usize) void {
    if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.SEAL_MISSION,
            0,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const full_view = !g.hasParent() or g.loadSteward() or g.loadVotingStake();

    const io_args = g.allocator.create(interface.MissionArgs) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        return;
    };
    defer g.allocator.destroy(io_args);

    var req_hash: [interface.CHARTER_HASH_LEN]u8 = @splat(0);
    if (a0 != 0) {
        if (!isGuestRangeWritable(g, a0, @sizeOf(interface.MissionArgs))) {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        }
        if (full_view) {
            g.space.copyFromGuest(std.mem.asBytes(io_args), a0) catch {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
            req_hash = io_args.charter_hash;
        }
    }

    io_args.* = std.mem.zeroes(interface.MissionArgs);
    const root = acquireTreeRoot(g) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    defer root.releaseRef();

    {
        const guard = mission_manager.acquire();
        defer guard.release();
        const st = guard.get();
        io_args.charter_hash = st.charter_hash;
        io_args.principal_pubkey = st.principal_pubkey;
        io_args.version = st.version;
        io_args.is_sealed = if (st.sealed) 1 else 0;
        io_args.has_pubkey = if (st.has_pubkey) 1 else 0;
        if (full_view) {
            const tgt_hash = if (!isZeroBytes(&req_hash))
                req_hash
            else if (!isZeroBytes(&st.last_voted_proposal_hash))
                st.last_voted_proposal_hash
            else
                st.charter_hash;
            const tally = tallyTreeMissionVotes(
                root,
                tgt_hash,
                st.sealed_guest_id_floor,
                st.sealed,
            );
            io_args.min_total_replicas = st.min_total_replicas;
            io_args.flags = st.flags;
            io_args.stake_quorum_pct = st.stake_quorum_pct;
            io_args.max_stepdown_pct = st.max_stepdown_pct;
            io_args.eligible_stake_pages = tally.eligible_stake_pages;
            io_args.approved_stake_pages = tally.approved_stake_pages;
            io_args.rejected_stake_pages = tally.rejected_stake_pages;
            io_args.voter_count = tally.voter_count;
        }
    }
    if (full_view) {
        const c_snap = charter.state.snapshotArgs();
        io_args.quorum_required = @truncate(c_snap.quorum_required);
        io_args.quorum_total = @truncate(c_snap.quorum_total);
        io_args.standby_replicas = @truncate(c_snap.standby_replicas);
    }
    if (a0 != 0) {
        g.space.copyToGuest(a0, std.mem.asBytes(io_args)) catch {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
    }
    reply(vc, ctx, sbi_core.SBI_SUCCESS, io_args.is_sealed);
}

pub fn handleSealMission(vc: *VCore, ctx: *Ctx, a0: usize, a1: usize) void {
    const g = vc.getGuest();
    if (a1 == 0) {
        queryMissionState(vc, ctx, g, a0);
        return;
    }
    if (guest.containment_mod.effectiveContainmentMode(g) != .normal) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.SEAL_MISSION,
            a1,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (!isGuestRangeWritable(g, a0, @sizeOf(interface.MissionArgs))) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    }

    const SealScratch = struct {
        io: interface.MissionArgs,
        verify_pk: [interface.MISSION_PUBKEY_LEN]u8,
        msg_scratch: [interface.MISSION_SIGN_MSG_LEN]u8,
        proposal_hash: [interface.CHARTER_HASH_LEN]u8,
    };
    const sc = g.allocator.create(SealScratch) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        return;
    };
    defer g.allocator.destroy(sc);

    g.space.copyFromGuest(std.mem.asBytes(&sc.io), a0) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const custom_q = sc.io.quorum_required != 0 or sc.io.quorum_total != 0;
    const bad_q = custom_q and (sc.io.quorum_required == 0 or
        sc.io.quorum_required > sc.io.quorum_total or
        sc.io.quorum_total > charter.MAX_STEWARD_QUORUM_TOTAL);
    const bad_stby = sc.io.standby_replicas > charter.MAX_STEWARD_QUORUM_TOTAL;
    if (sc.io.version == 0 or
        sc.io.version == std.math.maxInt(u32) or
        sc.io.stake_quorum_pct == 0 or
        sc.io.stake_quorum_pct > 100 or
        sc.io.max_stepdown_pct > 100 or
        bad_q or
        bad_stby or
        isZeroBytes(&sc.io.charter_hash) or
        isZeroBytes(&sc.io.principal_pubkey))
    {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    if (g.hasParent() and !g.loadSteward()) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.SEAL_MISSION,
            0,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    const root = acquireTreeRoot(g) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    defer root.releaseRef();

    interface.hashMissionProposalInto(
        &sc.io,
        &sc.msg_scratch,
        &sc.proposal_hash,
    );

    const now_tick: u64 = riscv.readTime();
    const last_fail = g.last_failed_mission_sig_tick.load(.acquire);
    if (now_tick > 0 and last_fail != 0 and
        now_tick -| last_fail < FAILED_SIG_COOLDOWN_TICKS)
    {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    var snap_sealed = false;
    var snap_has_pk = false;
    var snap_version: u32 = 0;
    {
        const guard = mission_manager.acquire();
        defer guard.release();
        const st = guard.get();
        if (!st.sealed) {
            if (charter.isCharterSealed()) {
                if (!g.loadSteward() or
                    !charter.hasQuorumOp(guest.CID_SELF, .amend_charter))
                {
                    reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                    return;
                }
            } else if (g.hasParent()) {
                reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
        }
        snap_sealed = st.sealed;
        snap_has_pk = st.has_pubkey;
        snap_version = st.version;
        sc.verify_pk = if (st.sealed and st.has_pubkey)
            st.principal_pubkey
        else
            sc.io.principal_pubkey;

        if (st.sealed) {
            if (st.has_pubkey and
                !std.mem.eql(u8, &st.principal_pubkey, &sc.io.principal_pubkey))
            {
                reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            if (sc.io.version <= st.version) {
                reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            if (!passesRansomwareGuard(st, &sc.io)) {
                reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            const tally = tallyTreeMissionVotes(
                root,
                sc.proposal_hash,
                st.sealed_guest_id_floor,
                true,
            );
            if (!passesMissionQuorum(st, tally)) {
                reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
        }
    }

    if (!verifyMissionMlDsa87(g.allocator, &sc.io, &sc.verify_pk)) {
        if (now_tick > 0) {
            g.last_failed_mission_sig_tick.store(now_tick, .release);
        }
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    if (@import("../passthrough.zig").hasUnisolatedDmaGuest(root)) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    charter.beginSealBarrier();
    defer charter.endSealBarrier();
    if (@import("../passthrough.zig").hasUnisolatedDmaGuest(root)) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    ipc.revokeParentForeignMaps(root, null);
    guest.golden_mod.captureAllStewardsForRoot(root) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        return;
    };

    {
        const guard = mission_manager.acquire();
        defer guard.release();
        const st = guard.get();
        if (st.sealed != snap_sealed or
            st.has_pubkey != snap_has_pk or
            (st.sealed and st.version != snap_version))
        {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (st.sealed) {
            if (!passesRansomwareGuard(st, &sc.io)) {
                reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            const tally = tallyTreeMissionVotes(
                root,
                sc.proposal_hash,
                st.sealed_guest_id_floor,
                true,
            );
            if (!passesMissionQuorum(st, tally)) {
                reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            sc.io.eligible_stake_pages = tally.eligible_stake_pages;
            sc.io.approved_stake_pages = tally.approved_stake_pages;
            sc.io.rejected_stake_pages = tally.rejected_stake_pages;
            sc.io.voter_count = tally.voter_count;
        }
        charter.syncCharterHashFromMission(
            sc.io.charter_hash,
            charter.rootHasStewardChild(root),
            st.sealed,
            g.loadSteward(),
            sc.io.quorum_required,
            sc.io.quorum_total,
            sc.io.standby_replicas,
        ) catch {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        };
        st.sealed = true;
        st.has_pubkey = true;
        st.charter_hash = sc.io.charter_hash;
        st.principal_pubkey = sc.verify_pk;
        st.version = sc.io.version;
        st.min_total_replicas = sc.io.min_total_replicas;
        st.flags = sc.io.flags;
        st.stake_quorum_pct = sc.io.stake_quorum_pct;
        st.max_stepdown_pct = sc.io.max_stepdown_pct;
        st.sealed_guest_id_floor = @max(
            root.id,
            guest.quota_mod.vmid_mod.peekLastGuestId(),
        );
        st.last_voted_proposal_hash = @splat(0);
        g.last_failed_mission_sig_tick.store(0, .release);
        sc.io.is_sealed = 1;
        sc.io.has_pubkey = 1;
        tally_mod.clearTreeMissionVotes(root);
        tally_mod.snapshotTreeMissionStake(root);
    }

    g.space.copyToGuest(a0, std.mem.asBytes(&sc.io)) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    reply(vc, ctx, sbi_core.SBI_SUCCESS, 1);
}

pub fn handleVoteMission(vc: *VCore, ctx: *Ctx, a0: usize) void {
    const g = vc.getGuest();
    if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.VOTE_MISSION,
            0,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (!g.hasParent() or !g.loadVotingStake()) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (!isGuestRangeWritable(g, a0, @sizeOf(interface.MissionVoteArgs))) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    }
    const in_args = g.space.readGuestStruct(
        interface.MissionVoteArgs,
        a0,
    ) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const app_v = @backingInt(interface.MissionVoteDecision.approve);
    const rej_v = @backingInt(interface.MissionVoteDecision.reject);
    const dec_ok = in_args.decision == app_v or in_args.decision == rej_v;
    if (!dec_ok or isZeroBytes(&in_args.proposal_hash)) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }

    const root = acquireTreeRoot(g) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    defer root.releaseRef();

    const vote_res = blk: {
        const guard = mission_manager.acquire();
        defer guard.release();
        const st = guard.get();
        const c_stake = computeEffectiveStakePages(g, st.sealed);
        g.mission_vote_hash = in_args.proposal_hash;
        @atomicStore(
            u8,
            &g.mission_vote_decision,
            in_args.decision,
            .release,
        );
        st.last_voted_proposal_hash = in_args.proposal_hash;
        const t = tallyTreeMissionVotes(
            root,
            in_args.proposal_hash,
            st.sealed_guest_id_floor,
            st.sealed,
        );
        break :blk .{ .caller_stake = c_stake, .tally = t };
    };

    const out_args = interface.MissionVoteArgs{
        .proposal_hash = in_args.proposal_hash,
        .decision = in_args.decision,
        .caller_stake_pages = vote_res.caller_stake,
        .eligible_stake_pages = vote_res.tally.eligible_stake_pages,
        .approved_stake_pages = vote_res.tally.approved_stake_pages,
        .rejected_stake_pages = vote_res.tally.rejected_stake_pages,
    };
    g.space.writeGuestStruct(interface.MissionVoteArgs, a0, out_args) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    reply(
        vc,
        ctx,
        sbi_core.SBI_SUCCESS,
        @intCast(vote_res.tally.approved_stake_pages),
    );
}

test "mission: tests registered" {
    _ = tally_mod;
    _ = @import("mission/tests.zig");
    std.testing.refAllDecls(@This());
}
