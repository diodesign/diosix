// M-mode SEAL_MISSION handler kernel, parameter validation & range checker.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const sbi_core = @import("../../sbi.zig");
const charter = @import("../charter.zig");
const policy = @import("policy.zig");
const interface = @import("interface").sbi;

pub const FAILED_SIG_COOLDOWN_TICKS: u64 = 1_000_000;

/// Compact parameter header of `MissionArgs` validated before verification.
pub const SealMissionMeta = struct {
    version: u32 = 0,
    min_total_replicas: u32 = 0,
    flags: u32 = 0,
    stake_quorum_pct: u8 = 0,
    max_stepdown_pct: u8 = 0,
    quorum_required: u8 = 0,
    quorum_total: u8 = 0,
    standby_replicas: u8 = 0,
};

/// Validates every guest page spanning `[gpa, gpa + byte_len)` is writable,
/// rejecting `usize` wraparound cleanly without overflow.
pub fn isGuestRangeWritableWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    gpa: usize,
    byte_len: usize,
) bool {
    if (byte_len == 0) return true;
    const end = std.math.add(usize, gpa, byte_len - 1) catch return false;
    var addr = gpa;
    while (true) {
        if (!Ops.isGpaPageWritable(g, addr)) return false;
        const next_page = (addr & ~(physmem.PageSize - 1)) +%
            physmem.PageSize;
        if (next_page == 0 or next_page > end) break;
        addr = next_page;
    }
    return true;
}

/// Validates scalar `SEAL_MISSION` metadata bounds before signature checking.
pub fn validateSealMissionMeta(meta: SealMissionMeta) bool {
    const custom_q = meta.quorum_required != 0 or meta.quorum_total != 0;
    const bad_q = custom_q and (meta.quorum_required == 0 or
        meta.quorum_required > meta.quorum_total or
        meta.quorum_total > charter.MAX_STEWARD_QUORUM_TOTAL);
    const bad_stby = meta.standby_replicas > charter.MAX_STEWARD_QUORUM_TOTAL;
    return meta.version != 0 and
        meta.version != std.math.maxInt(u32) and
        meta.stake_quorum_pct != 0 and
        meta.stake_quorum_pct <= 100 and
        meta.max_stepdown_pct <= 100 and
        !bad_q and
        !bad_stby;
}

/// `DIOSIX.SEAL_MISSION` handler parameterized over runtime operations.
/// Enforces containment, role/tripwire rejection before scratch allocation,
/// parameter bounds, per-guest signature cooldown, two-phase TOCTOU-safe
/// quorum/ransomware guards, ML-DSA-87 verification, DMA isolation barrier,
/// foreign map revocation, Steward golden capture, atomic Charter sync, and
/// vote-clear + stake-snapshot commit.
pub fn handleSealMissionWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    a0: usize,
    a1: usize,
) void {
    const g = Ops.getGuest(vc);
    if (a1 == 0) {
        Ops.queryMissionState(vc, ctx, g, a0);
        return;
    }
    if (!Ops.enforceSealContainment(g, a1)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (Ops.hasParent(g) and !Ops.isSteward(g)) {
        Ops.recordViolation(g, interface.DIOSIX.SEAL_MISSION, 0);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (!isGuestRangeWritableWith(Ops, g, a0, @sizeOf(interface.MissionArgs))) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    }

    const sc = Ops.allocScratch(g) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        return;
    };
    defer Ops.freeScratch(g, sc);

    Ops.copyMissionFromGuest(g, sc, a0) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const meta = Ops.scratchMeta(sc);
    if (!validateSealMissionMeta(meta) or
        Ops.isZeroHash(Ops.scratchCharterHash(sc)) or
        Ops.isZeroPubkey(Ops.scratchPubkey(sc)))
    {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }

    const root = Ops.acquireTreeRoot(g) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    defer Ops.releaseRef(root);

    const proposal_hash = Ops.computeProposalHash(sc);

    const now_tick = Ops.readTime();
    const last_fail = Ops.loadLastFailedSigTick(g);
    if (now_tick > 0 and last_fail != 0 and
        now_tick -| last_fail < FAILED_SIG_COOLDOWN_TICKS)
    {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    const next_pol = policy.MissionPolicy{
        .min_total_replicas = meta.min_total_replicas,
        .flags = meta.flags,
        .stake_quorum_pct = meta.stake_quorum_pct,
        .max_stepdown_pct = meta.max_stepdown_pct,
    };

    var snap_sealed = false;
    var snap_has_pk = false;
    var snap_version: u32 = 0;
    {
        const guard = Ops.acquireMissionLock();
        defer Ops.releaseMissionLock(guard);
        const st = Ops.lockState(guard);
        if (!st.sealed) {
            if (Ops.isCharterSealed()) {
                if (!Ops.isSteward(g) or
                    !Ops.hasCharterQuorumOp(guest.CID_SELF, .amend_charter))
                {
                    Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                    return;
                }
            } else if (Ops.hasParent(g)) {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
        }
        snap_sealed = st.sealed;
        snap_has_pk = st.has_pubkey;
        snap_version = st.version;
        Ops.selectVerifyPubkey(sc, st);

        if (st.sealed) {
            if (st.has_pubkey and
                !Ops.pubkeysEqual(
                    st.principal_pubkey,
                    Ops.scratchPubkey(sc),
                ))
            {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            if (meta.version <= st.version) {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            const cur_pol = policy.MissionPolicy{
                .min_total_replicas = st.min_total_replicas,
                .flags = st.flags,
                .stake_quorum_pct = st.stake_quorum_pct,
                .max_stepdown_pct = st.max_stepdown_pct,
            };
            if (!policy.passesRansomwareGuardPolicy(cur_pol, next_pol)) {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            const tally = Ops.tallyVotes(
                root,
                proposal_hash,
                st.sealed_guest_id_floor,
                true,
            );
            if (!policy.passesMissionQuorumPct(st.stake_quorum_pct, tally)) {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
        }
    }

    if (!Ops.verifyMlDsa87(g, sc)) {
        if (now_tick > 0) Ops.storeLastFailedSigTick(g, now_tick);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    if (Ops.hasUnisolatedDmaGuest(root)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    Ops.beginSealBarrier();
    defer Ops.endSealBarrier();
    if (Ops.hasUnisolatedDmaGuest(root)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    Ops.revokeParentForeignMaps(root);
    Ops.captureAllStewardsForRoot(root) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        return;
    };

    {
        const guard = Ops.acquireMissionLock();
        defer Ops.releaseMissionLock(guard);
        const st = Ops.lockState(guard);
        if (st.sealed != snap_sealed or
            st.has_pubkey != snap_has_pk or
            (st.sealed and st.version != snap_version))
        {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (st.sealed) {
            const cur_pol = policy.MissionPolicy{
                .min_total_replicas = st.min_total_replicas,
                .flags = st.flags,
                .stake_quorum_pct = st.stake_quorum_pct,
                .max_stepdown_pct = st.max_stepdown_pct,
            };
            if (!policy.passesRansomwareGuardPolicy(cur_pol, next_pol)) {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            const tally = Ops.tallyVotes(
                root,
                proposal_hash,
                st.sealed_guest_id_floor,
                true,
            );
            if (!policy.passesMissionQuorumPct(st.stake_quorum_pct, tally)) {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            Ops.setScratchTally(sc, tally);
        }
        Ops.syncCharterFromMission(
            Ops.scratchCharterHash(sc),
            Ops.rootHasStewardChild(root),
            st.sealed,
            Ops.isSteward(g),
            meta.quorum_required,
            meta.quorum_total,
            meta.standby_replicas,
        ) catch {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        };
        st.sealed = true;
        st.has_pubkey = true;
        st.charter_hash = Ops.scratchCharterHash(sc);
        st.principal_pubkey = Ops.scratchVerifyPubkey(sc);
        st.version = meta.version;
        st.min_total_replicas = meta.min_total_replicas;
        st.flags = meta.flags;
        st.stake_quorum_pct = meta.stake_quorum_pct;
        st.max_stepdown_pct = meta.max_stepdown_pct;
        st.sealed_guest_id_floor = @max(
            Ops.guestId(root),
            Ops.peekLastGuestId(),
        );
        st.last_voted_proposal_hash = Ops.zeroHash();
        Ops.storeLastFailedSigTick(g, 0);
        Ops.markScratchSealed(sc);
        Ops.clearTreeVotes(root);
        Ops.snapshotTreeStake(root);
    }

    Ops.copyMissionToGuest(g, a0, sc) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 1);
}

/// `DIOSIX.SEAL_MISSION(a1=0)` query handler parameterized over runtime ops.
/// Enforces containment, guest buffer writability, refcount balance, and
/// public-anchor-only isolation for non-Root non-Steward non-voting leaves.
pub fn queryMissionStateWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
) void {
    if (!Ops.enforceQueryContainment(g)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const full_view = !Ops.hasParent(g) or Ops.isSteward(g) or
        Ops.hasVotingStake(g);

    const io_buf = Ops.allocQueryBuf(g) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
        return;
    };
    defer Ops.freeQueryBuf(g, io_buf);

    var req_hash = Ops.zeroHash();
    if (a0 != 0) {
        if (!isGuestRangeWritableWith(
            Ops,
            g,
            a0,
            @sizeOf(interface.MissionArgs),
        )) {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        }
        if (full_view) {
            req_hash = Ops.readQueryReqHash(g, io_buf, a0) catch {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
        }
    }

    Ops.zeroQueryBuf(io_buf);
    const root = Ops.acquireTreeRoot(g) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    defer Ops.releaseRef(root);

    var is_sealed_out: u8 = 0;
    {
        const guard = Ops.acquireMissionLock();
        defer Ops.releaseMissionLock(guard);
        const st = Ops.lockState(guard);
        is_sealed_out = if (st.sealed) 1 else 0;
        Ops.fillQueryAnchor(io_buf, st);
        if (full_view) {
            const tgt_hash = if (!Ops.isZeroHash(req_hash))
                req_hash
            else if (!Ops.isZeroHash(st.last_voted_proposal_hash))
                st.last_voted_proposal_hash
            else
                st.charter_hash;
            const tally = Ops.tallyVotes(
                root,
                tgt_hash,
                st.sealed_guest_id_floor,
                st.sealed,
            );
            Ops.fillQueryFullView(io_buf, st, tally);
        }
    }
    if (full_view) {
        const c_snap = Ops.snapshotCharterArgs();
        const stby: u8 = @intCast(
            @min(c_snap.standby_replicas, std.math.maxInt(u8)),
        );
        Ops.fillQueryCharterQuorum(
            io_buf,
            @truncate(c_snap.quorum_required),
            @truncate(c_snap.quorum_total),
            stby,
        );
    }
    if (a0 != 0) {
        Ops.writeQueryBuf(g, a0, io_buf) catch {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
    }
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, is_sealed_out);
}

test "mission/seal declarations" {
    std.testing.refAllDecls(@This());
}
