// Formal verification proofs for Charter quorum & sealing totality.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const sbi = @import("interface").sbi;
const quorum = @import("hv").charter_quorum;

pub const panic = ziguard.panic;

const SmallQuorum = quorum.QuorumTable(4);

pub export fn proof_quorum_binding_and_single_use() void {
    var st = SmallQuorum{};
    st.sealed = true;
    const req = ziguard.anyRange(u16, 1, 4);
    const tot = ziguard.anyRange(u16, 1, 4);
    // ASSUME(precondition): Sealed charters always carry valid quorum bounds
    // established by sealOrAmend.
    ziguard.assume(SmallQuorum.paramsValid(req, tot));
    st.quorum_required = req;
    st.quorum_total = tot;

    const c1 = ziguard.anyRange(usize, 2, 5);
    const c2 = ziguard.anyRange(usize, 2, 5);
    const op1 = ziguard.any(sbi.CharterRatifyOp);
    const op2 = ziguard.any(sbi.CharterRatifyOp);
    const tgt1 = ziguard.anyRange(u32, 0, 8);
    const tgt2 = ziguard.anyRange(u32, 0, 8);
    const aux1 = ziguard.anyRange(u16, 0, 8);
    const aux2 = ziguard.anyRange(u16, 0, 8);

    const v1 = st.recordVote(c1, .{
        .target_cid = tgt1,
        .op = op1,
        .aux_cid = aux1,
    });
    const v2 = st.recordVote(c2, .{
        .target_cid = tgt2,
        .op = op2,
        .aux_cid = aux2,
    });

    ziguard.assert(
        st.satisfiesQuorumInvariant(),
        "INV-GOV-001: vote recording preserves quorum state invariant",
    );
    const pop: usize = @popCount(st.ratified_mask);
    ziguard.assert(
        v1 <= 1 and v2 <= pop and pop <= 2,
        "INV-GOV-001: votes never exceed distinct ratified steward bits",
    );
    if (c1 == c2) {
        ziguard.assert(
            pop == 1 and v2 <= 1,
            "INV-GOV-001: duplicate steward CID cannot double-count",
        );
    }

    // Cross-op / target / aux isolation check before consumption.
    const q_op = ziguard.any(sbi.CharterRatifyOp);
    const q_tgt = ziguard.anyRange(usize, 0, 8);
    const q_aux = ziguard.anyRange(u16, 0, 8);
    const matched = st.countVotesForOp(@intCast(q_tgt), q_op, q_aux);
    ziguard.assert(
        matched <= pop,
        "INV-GOV-001: matched vote count bounded by ratified steward popcount",
    );

    const consumed = st.consumeQuorumOp(q_tgt, q_op, q_aux);
    if (consumed) {
        ziguard.assert(
            matched >= st.quorum_required,
            "INV-GOV-001: consumeQuorumOp succeeds only with >= required votes",
        );
        ziguard.assert(
            st.ratified_mask == 0,
            "INV-GOV-001: consumed quorum clears all votes to prevent replay",
        );
        ziguard.assert(
            !st.consumeQuorumOp(q_tgt, q_op, q_aux),
            "INV-GOV-001: cleared quorum cannot be replayed",
        );
    } else {
        ziguard.assert(
            matched < st.quorum_required,
            "INV-GOV-001: consumeQuorumOp denies whenever votes < required",
        );
    }

    // Clearing a steward's vote resets its bit and prevents replay.
    st.clearStewardVote(c1);
    const bit1 = @as(u64, 1) << @as(u6, @intCast(c1));
    ziguard.assert(
        (st.ratified_mask & bit1) == 0,
        "INV-GOV-001: clearStewardVote removes steward bit from mask",
    );

    ziguard.cover(consumed and c1 != c2 and req == 2);
    ziguard.cover(!consumed and c1 == c2 and req == 2);
    ziguard.cover(!consumed and q_op == .root_failover and aux1 != q_aux);
    ziguard.cover(!consumed and q_op == .amend_charter and
        op1 == .steward_default);
}

pub export fn proof_seal_and_amend_totality() void {
    var st = SmallQuorum{};
    st.sealed = ziguard.any(bool);
    const init_req = ziguard.anyRange(u16, 1, 4);
    const init_tot = ziguard.anyRange(u16, 1, 4);
    // ASSUME(precondition): Existing charter quorum parameters satisfy the
    // valid invariant before sealOrAmend or syncFromMission.
    ziguard.assume(SmallQuorum.paramsValid(init_req, init_tot));
    st.quorum_required = init_req;
    st.quorum_total = init_tot;

    // Seed up to 2 symbolic steward votes for .amend_charter on CID_SELF.
    const seed_votes = ziguard.anyRange(u8, 0, 2);
    const amend_arg = sbi.PackedRatifyArg{
        .target_cid = @intCast(sbi.CID_SELF),
        .op = .amend_charter,
        .aux_cid = 0,
    };
    if (seed_votes >= 1) _ = st.recordVote(2, amend_arg);
    if (seed_votes >= 2) _ = st.recordVote(3, amend_arg);

    const is_root = ziguard.any(bool);
    const is_steward = ziguard.any(bool);
    const non_zero_hash = ziguard.any(bool);
    var args = sbi.CharterArgs{
        .quorum_required = ziguard.anyRange(u16, 0, 6),
        .quorum_total = ziguard.anyRange(u16, 0, 6),
        .standby_replicas = ziguard.anyRange(u16, 0, 4),
    };
    if (non_zero_hash) args.charter_hash[0] = 0x5a;

    const before = st;
    const ok = if (st.sealOrAmend(is_root, is_steward, args)) |_|
        true
    else |_|
        false;

    if (ok) {
        ziguard.assert(
            st.sealed and st.satisfiesQuorumInvariant(),
            "INV-GOV-001: sealOrAmend leaves sealed state satisfying invariant",
        );
        ziguard.assert(
            non_zero_hash and SmallQuorum.paramsValid(
                args.quorum_required,
                args.quorum_total,
            ),
            "INV-GOV-001: accepted sealOrAmend has valid hash and quorum",
        );
        if (!before.sealed) {
            ziguard.assert(
                is_root,
                "INV-GOV-001: pre-seal sealOrAmend permits Root only",
            );
        } else {
            ziguard.assert(
                is_steward and seed_votes >= before.quorum_required,
                "INV-GOV-001: post-seal amend permits Steward with quorum only",
            );
        }
        ziguard.assert(
            st.ratified_mask == 0,
            "INV-GOV-001: accepted sealOrAmend clears pending votes",
        );
    } else {
        ziguard.assert(
            st.sealed == before.sealed and
                st.quorum_required == before.quorum_required and
                st.quorum_total == before.quorum_total and
                st.ratified_mask == before.ratified_mask,
            "INV-GOV-001: rejected sealOrAmend mutates no Charter state",
        );
    }

    // Separate syncFromMission totality check on post-state with symbolic
    // pending votes (both amend and non-amend votes) to verify clearing.
    const m_seed_amend = ziguard.anyRange(u8, 0, 2);
    if (m_seed_amend >= 1) _ = st.recordVote(2, amend_arg);
    if (m_seed_amend >= 2) _ = st.recordVote(3, amend_arg);
    if (ziguard.any(bool)) {
        _ = st.recordVote(4, .{
            .target_cid = 2,
            .op = .root_terminate_steward,
            .aux_cid = 0,
        });
    }
    const m_before = st;
    const m_amend_votes = m_before.countVotesForOp(
        @intCast(sbi.CID_SELF),
        .amend_charter,
        0,
    );
    var m_hash: [sbi.CHARTER_HASH_LEN]u8 = @splat(0);
    const m_nz = ziguard.any(bool);
    if (m_nz) m_hash[0] = 0xa5;
    const m_req = ziguard.anyRange(u8, 0, 6);
    const m_tot = ziguard.anyRange(u8, 0, 6);
    const m_stby = ziguard.anyRange(u8, 0, 4);
    const m_already = ziguard.any(bool);
    const m_stew = ziguard.any(bool);

    const m_ok = if (st.syncFromMission(
        m_hash,
        ziguard.any(bool),
        m_already,
        m_stew,
        m_req,
        m_tot,
        m_stby,
    )) |_| true else |_| false;

    if (m_ok) {
        ziguard.assert(
            st.sealed and st.satisfiesQuorumInvariant(),
            "INV-GOV-001: syncFromMission preserves sealed state & invariant",
        );
        ziguard.assert(
            m_nz,
            "INV-GOV-001: syncFromMission rejects all-zero charter hash",
        );
        ziguard.assert(
            st.ratified_mask == 0,
            "INV-GOV-001: accepted syncFromMission clears pending votes",
        );
        if (m_before.sealed and !m_already) {
            ziguard.assert(
                m_stew and m_amend_votes >= m_before.quorum_required,
                "INV-GOV-001: sealed mission sync requires steward quorum",
            );
        }
        if (m_req != 0 or m_tot != 0) {
            ziguard.assert(
                SmallQuorum.paramsValid(m_req, m_tot),
                "INV-GOV-001: syncFromMission validates non-zero quorum args",
            );
        }
    } else {
        ziguard.assert(
            st.sealed == m_before.sealed and
                st.quorum_required == m_before.quorum_required and
                st.quorum_total == m_before.quorum_total and
                st.ratified_mask == m_before.ratified_mask,
            "INV-GOV-001: rejected syncFromMission mutates no Charter state",
        );
    }

    ziguard.cover(ok and !before.sealed);
    ziguard.cover(ok and before.sealed and is_steward);
    ziguard.cover(!ok and before.sealed and is_root and !is_steward);
    ziguard.cover(!ok and args.quorum_required == 0);
    ziguard.cover(m_ok and m_req != 0);
    ziguard.cover(m_ok and !m_before.sealed and m_before.ratified_mask != 0);
    ziguard.cover(m_ok and m_before.sealed and !m_already and m_stew);
    ziguard.cover(!m_ok and m_req == 0 and m_tot > 0);
}

pub export fn proof_charter_full_64_cid_bounds() void {
    var st = quorum.QuorumState{};
    const cid = ziguard.any(usize);
    const req = ziguard.any(u16);
    const tot = ziguard.any(u16);
    const arg = sbi.PackedRatifyArg{
        .target_cid = ziguard.any(u32),
        .op = ziguard.any(sbi.CharterRatifyOp),
        .aux_cid = ziguard.any(u16),
    };

    const valid_cid = quorum.QuorumState.validateStewardCid(cid);
    const in_range = cid >= sbi.CID_FIRST_CHILD and
        cid < quorum.MAX_STEWARD_CID_EXCL;
    ziguard.assert(
        (valid_cid != null) == in_range,
        "INV-GOV-001: validateStewardCid matches [2, 64) over all usize",
    );

    const stored = st.storeVoteSlot(cid, arg);
    ziguard.assert(
        (stored != null) == in_range,
        "INV-GOV-001: storeVoteSlot accepts iff CID in [2, 64)",
    );
    ziguard.assert(
        st.satisfiesQuorumInvariant(),
        "INV-GOV-001: full 64-CID storeVoteSlot preserves state invariant",
    );
    if (in_range) {
        const bit = @as(u64, 1) << @as(u6, @intCast(cid));
        ziguard.assert(
            (st.ratified_mask & bit) != 0,
            "INV-GOV-001: storeVoteSlot sets exact steward bit in [2, 64)",
        );
    } else {
        ziguard.assert(
            st.ratified_mask == 0,
            "INV-GOV-001: out-of-range CID leaves ratified_mask unchanged",
        );
    }

    st.clearStewardVote(cid);
    ziguard.assert(
        st.ratified_mask == 0 and st.satisfiesQuorumInvariant(),
        "INV-GOV-001: clearStewardVote safely clears or ignores any usize CID",
    );

    const p_ok = quorum.QuorumState.paramsValid(req, tot);
    ziguard.assert(
        p_ok == (req >= 1 and req <= tot and
            tot <= quorum.MAX_STEWARD_QUORUM_TOTAL),
        "INV-GOV-001: paramsValid enforces 1 <= required <= total <= 62",
    );

    ziguard.cover(cid == 0);
    ziguard.cover(cid == 1);
    ziguard.cover(cid == 2);
    ziguard.cover(cid == 63);
    ziguard.cover(cid == 64);
    ziguard.cover(cid == std.math.maxInt(usize));
    ziguard.cover(p_ok and tot == quorum.MAX_STEWARD_QUORUM_TOTAL);
    ziguard.cover(!p_ok and req == 0);
}
