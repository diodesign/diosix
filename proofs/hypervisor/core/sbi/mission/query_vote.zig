// Formal verification proofs for `queryMissionStateWith`,
// `handleVoteMissionWith`, `clearGuestMissionVoteWith`, and
// `isGuestRangeWritableWith` (`hypervisor/core/sbi/mission.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const physmem = hv.physmem;
const mission = hv.sbi_mission;
const seal = hv.sbi_mission_seal;
const policy = hv.mission_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockMissionState = struct {
    sealed: bool = false,
    has_pubkey: bool = false,
    charter_hash: u16 = 0,
    principal_pubkey: u16 = 0,
    version: u32 = 1,
    min_total_replicas: u32 = 0,
    flags: u32 = 0,
    stake_quorum_pct: u8 = 67,
    max_stepdown_pct: u8 = 33,
    sealed_guest_id_floor: usize = 0,
    last_voted_proposal_hash: u16 = 0,
};

const MockEnv = struct {
    mstate: MockMissionState = .{},
    expected_base: usize = 0,
    containment_ok: bool = true,
    has_parent: bool = false,
    is_steward: bool = false,
    has_voting_stake: bool = false,
    caller_id: usize = 2,
    caller_eff_stake: u64 = 0,
    page_writable_0: bool = true,
    page_writable_1: bool = true,
    page_writable_2: bool = true,
    fail_alloc: bool = false,
    fail_copy_from: bool = false,
    fail_copy_to: bool = false,
    fail_root: bool = false,
    charter_snap: iface.CharterArgs = .{},
    req_hash: u16 = 0,
    tally_pre: policy.TallyResult = .{},
    vote_hash: u16 = 0,
    vote_dec: u8 = 0,
    query_allocs: i8 = 0,
    root_refs: i8 = 0,
    lock_depth: i8 = 0,
    guest_vote_stored: u8 = 0,
    guest_vote_cleared: u8 = 0,
    stored_vote_hash: u16 = 0,
    stored_vote_dec: u8 = 0,
    wrote_caller_stake: u64 = 0,
    query_anchor_filled: u8 = 0,
    query_full_filled: u8 = 0,
    query_quorum_filled: u8 = 0,
    query_tally_hash: u16 = 0,
    query_stby_out: u8 = 0,
    page_checks: u8 = 0,
    replied: bool = false,
    reply_err: isize = 0,
    reply_val: usize = 0,
};

var env: MockEnv = .{};

const MockOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;
    pub const Hash = u16;
    pub const QueryBufPtr = u8;
    pub const LockGuard = u8;
    pub const VoteInput = struct { proposal_hash: u16, decision: u8 };

    pub fn getGuest(vc: u8) u8 {
        ziguard.assert(vc == 1, "INV-MSN-101: vcore handle");
        return 1;
    }
    pub fn reply(_: u8, _: u8, err: isize, val: usize) void {
        env.replied = true;
        env.reply_err = err;
        env.reply_val = val;
    }
    pub fn enforceQueryContainment(g: u8) bool {
        ziguard.assert(g == 1, "INV-MSN-101: query containment");
        return env.containment_ok;
    }
    pub fn enforceVoteContainment(g: u8) bool {
        ziguard.assert(g == 1, "INV-MSN-101: vote containment");
        return env.containment_ok;
    }
    pub fn hasParent(g: u8) bool {
        ziguard.assert(g == 1, "INV-MSN-101: caller");
        return env.has_parent;
    }
    pub fn isSteward(g: u8) bool {
        ziguard.assert(g == 1, "INV-MSN-101: caller");
        return env.is_steward;
    }
    pub fn hasVotingStake(g: u8) bool {
        ziguard.assert(g == 1, "INV-MSN-101: caller");
        return env.has_voting_stake;
    }
    pub fn guestId(g: u8) usize {
        ziguard.assert(g == 1, "INV-MSN-101: caller id");
        return env.caller_id;
    }
    pub fn isGpaPageWritable(g: u8, addr: usize) bool {
        ziguard.assert(g == 1, "INV-MSN-102: page check on caller");
        const p0 = env.expected_base & ~(physmem.PageSize - 1);
        const idx = env.page_checks;
        env.page_checks +|= 1;
        if (idx == 0) {
            ziguard.assert(
                addr == env.expected_base,
                "INV-MSN-102: first page check uses exact gpa",
            );
            return env.page_writable_0;
        }
        if (idx == 1) {
            ziguard.assert(
                addr == p0 +% physmem.PageSize,
                "INV-MSN-102: second page check uses exact next page",
            );
            return env.page_writable_1;
        }
        ziguard.assert(
            idx == 2 and addr == p0 +% (2 * physmem.PageSize),
            "INV-MSN-102: third page check uses exact third page",
        );
        return env.page_writable_2;
    }
    pub fn zeroHash() u16 {
        return 0;
    }
    pub fn isZeroHash(h: u16) bool {
        return h == 0;
    }
    pub fn allocQueryBuf(g: u8) ?u8 {
        ziguard.assert(g == 1, "INV-MSN-103: query alloc");
        if (env.fail_alloc) return null;
        env.query_allocs += 1;
        return 10;
    }
    pub fn freeQueryBuf(g: u8, b: u8) void {
        ziguard.assert(g == 1 and b == 10, "INV-MSN-103: query free");
        env.query_allocs -= 1;
    }
    pub fn readQueryReqHash(g: u8, b: u8, a0: usize) anyerror!u16 {
        ziguard.assert(
            g == 1 and b == 10 and a0 == env.expected_base,
            "INV-MSN-103: query read uses exact a0",
        );
        if (env.fail_copy_from) return error.Fault;
        return env.req_hash;
    }
    pub fn zeroQueryBuf(b: u8) void {
        ziguard.assert(b == 10, "INV-MSN-103: zero query buf");
    }
    pub fn fillQueryAnchor(b: u8, _: *const MockMissionState) void {
        ziguard.assert(b == 10 and env.lock_depth == 1, "INV-MSN-103: anchor");
        env.query_anchor_filled += 1;
    }
    pub fn fillQueryFullView(
        b: u8,
        _: *const MockMissionState,
        _: policy.TallyResult,
    ) void {
        ziguard.assert(b == 10 and env.lock_depth == 1, "INV-MSN-103: full");
        env.query_full_filled += 1;
    }
    pub fn fillQueryCharterQuorum(b: u8, _: u8, _: u8, stby: u8) void {
        ziguard.assert(b == 10 and env.lock_depth == 0, "INV-MSN-103: quorum");
        env.query_quorum_filled += 1;
        env.query_stby_out = stby;
    }
    pub fn writeQueryBuf(g: u8, a0: usize, b: u8) anyerror!void {
        ziguard.assert(
            g == 1 and b == 10 and a0 == env.expected_base,
            "INV-MSN-103: query write uses exact a0",
        );
        if (env.fail_copy_to) return error.Fault;
    }
    pub fn acquireTreeRoot(g: u8) ?u8 {
        ziguard.assert(g == 1, "INV-MSN-105: acquireTreeRoot");
        if (env.fail_root) return null;
        env.root_refs += 1;
        return 2;
    }
    pub fn releaseRef(r: u8) void {
        ziguard.assert(r == 2, "INV-MSN-105: release root ref");
        env.root_refs -= 1;
    }
    pub fn acquireMissionLock() u8 {
        ziguard.assert(env.lock_depth == 0, "INV-MSN-106: non-reentrant lock");
        env.lock_depth += 1;
        return 30;
    }
    pub fn releaseMissionLock(guard: u8) void {
        ziguard.assert(guard == 30 and env.lock_depth == 1, "INV-MSN-106: rel");
        env.lock_depth -= 1;
    }
    pub fn lockState(guard: u8) *MockMissionState {
        ziguard.assert(guard == 30 and env.lock_depth == 1, "INV-MSN-106: st");
        return &env.mstate;
    }
    pub fn snapshotCharterArgs() iface.CharterArgs {
        return env.charter_snap;
    }
    pub fn tallyVotes(
        r: u8,
        h: u16,
        cutoff: usize,
        use_sealed: bool,
    ) policy.TallyResult {
        ziguard.assert(
            r == 2 and env.lock_depth == 1 and
                cutoff == env.mstate.sealed_guest_id_floor and
                use_sealed == env.mstate.sealed,
            "INV-MSN-107: tallyVotes forwards exact cutoff and sealed flag",
        );
        env.query_tally_hash = h;
        return env.tally_pre;
    }
    pub fn computeEffectiveStake(g: u8, use_sealed: bool) u64 {
        ziguard.assert(
            g == 1 and env.lock_depth == 1 and
                use_sealed == env.mstate.sealed,
            "INV-MSN-107: computeEffectiveStake forwards exact sealed flag",
        );
        return env.caller_eff_stake;
    }
    pub fn clearGuestVote(g: u8) void {
        ziguard.assert(g == 1 and env.lock_depth == 1, "INV-MSN-108: clear");
        env.guest_vote_cleared += 1;
    }
    pub fn storeGuestVote(g: u8, h: u16, dec: u8) void {
        ziguard.assert(g == 1 and env.lock_depth == 1, "INV-MSN-108: store");
        env.guest_vote_stored += 1;
        env.stored_vote_hash = h;
        env.stored_vote_dec = dec;
    }
    pub fn readVoteInput(g: u8, a0: usize) anyerror!VoteInput {
        ziguard.assert(
            g == 1 and a0 == env.expected_base,
            "INV-MSN-108: readVoteInput uses exact a0",
        );
        if (env.fail_copy_from) return error.Fault;
        return .{ .proposal_hash = env.vote_hash, .decision = env.vote_dec };
    }
    pub fn writeVoteOutput(
        g: u8,
        a0: usize,
        h: u16,
        dec: u8,
        c_stake: u64,
        t: policy.TallyResult,
    ) anyerror!void {
        ziguard.assert(
            g == 1 and a0 == env.expected_base and h == env.vote_hash and
                dec == env.vote_dec and
                t.eligible_stake_pages == env.tally_pre.eligible_stake_pages and
                t.approved_stake_pages == env.tally_pre.approved_stake_pages and
                t.rejected_stake_pages == env.tally_pre.rejected_stake_pages and
                t.voter_count == env.tally_pre.voter_count and
                t.truncated == env.tally_pre.truncated,
            "INV-MSN-108: writeVoteOutput forwards exact a0, h, dec, tally",
        );
        env.wrote_caller_stake = c_stake;
        if (env.fail_copy_to) return error.Fault;
    }
};

pub export fn proof_mission_query_vote_and_range_writable() void {
    const gpa = ziguard.any(usize);
    const blen = ziguard.anyRange(usize, 0, physmem.PageSize * 2);
    const pw0 = ziguard.any(bool);
    const pw1 = ziguard.any(bool);
    const pw2 = ziguard.any(bool);
    env = .{
        .expected_base = gpa,
        .page_writable_0 = pw0,
        .page_writable_1 = pw1,
        .page_writable_2 = pw2,
    };
    const w_ok = seal.isGuestRangeWritableWith(MockOps, 1, gpa, blen);
    var spanned_3_fail = false;
    if (blen == 0) {
        ziguard.assert(
            w_ok and env.page_checks == 0,
            "INV-MSN-102: zero-length range is trivially writable",
        );
    } else if (std.math.add(usize, gpa, blen - 1)) |end| {
        const p0 = gpa & ~(physmem.PageSize - 1);
        const p1 = p0 +% physmem.PageSize;
        const p2 = p0 +% (2 * physmem.PageSize);
        const spans_2 = p1 != 0 and p1 <= end;
        const spans_3 = spans_2 and p2 != 0 and p2 <= end;
        const exp_ok = pw0 and (!spans_2 or pw1) and (!spans_3 or pw2);
        spanned_3_fail = spans_3 and pw0 and pw1 and !pw2;
        ziguard.assert(
            w_ok == exp_ok,
            "INV-MSN-102: multi-page writability rejects any unwritable page",
        );
    } else |_| {
        ziguard.assert(
            !w_ok and env.page_checks == 0,
            "INV-MSN-102: overflowing gpa+len fails closed without probing",
        );
    }

    env = .{};
    mission.clearGuestMissionVoteWith(MockOps, 1);
    ziguard.assert(
        env.lock_depth == 0 and env.guest_vote_cleared == 1,
        "INV-MSN-108: clearGuestMissionVoteWith clears under lock",
    );

    const q_a0 = if (ziguard.any(bool)) @as(usize, 0) else 0x8000_0000;
    const q_c_ok = ziguard.any(bool);
    const q_hp = ziguard.any(bool);
    const q_stew = ziguard.any(bool);
    const q_stake = ziguard.any(bool);
    const q_sealed = ziguard.any(bool);
    const q_stby = ziguard.anyRange(u16, 0, 300);
    const q_req = ziguard.anyRange(u16, 0, 2);
    const q_last = ziguard.anyRange(u16, 0, 2);
    const q_floor = ziguard.anyRange(usize, 0, 4);
    env = .{
        .mstate = .{
            .sealed = q_sealed,
            .charter_hash = 0x1111,
            .sealed_guest_id_floor = q_floor,
            .last_voted_proposal_hash = q_last,
        },
        .expected_base = q_a0,
        .containment_ok = q_c_ok,
        .has_parent = q_hp,
        .is_steward = q_stew,
        .has_voting_stake = q_stake,
        .req_hash = q_req,
        .charter_snap = .{ .standby_replicas = q_stby },
        .fail_alloc = ziguard.any(bool),
        .fail_root = ziguard.any(bool),
        .fail_copy_to = ziguard.any(bool),
    };
    mission.queryMissionStateWith(MockOps, 1, 1, 1, q_a0);
    ziguard.assert(
        env.replied and env.query_allocs == 0 and env.root_refs == 0 and
            env.lock_depth == 0,
        "INV-MSN-103: queryMissionState balances alloc, ref, and lock",
    );
    const full_view = !q_hp or q_stew or q_stake;
    if (!q_c_ok) {
        ziguard.assert(
            env.reply_err == sbi.SBI_ERR_DENIED and
                env.query_anchor_filled == 0 and env.query_full_filled == 0,
            "INV-MSN-103: containment deny blocks queryMissionState",
        );
    } else if (env.reply_err == sbi.SBI_SUCCESS) {
        ziguard.assert(
            q_c_ok and env.reply_val == (if (q_sealed) @as(usize, 1) else 0) and
                env.query_anchor_filled == 1 and
                (env.query_full_filled == 1) == full_view and
                (env.query_quorum_filled == 1) == full_view,
            "INV-MSN-103: non-full leaf receives public anchor ONLY",
        );
        if (full_view) {
            const eff_req: u16 = if (q_a0 != 0) q_req else 0;
            const exp_tgt: u16 = if (eff_req != 0)
                eff_req
            else if (q_last != 0)
                q_last
            else
                0x1111;
            const exp_stby: u8 = @intCast(@min(q_stby, 255));
            ziguard.assert(
                env.query_tally_hash == exp_tgt and
                    env.query_stby_out == exp_stby,
                "INV-MSN-103: full view uses exact hash precedence and stby",
            );
        }
    }

    const v_a0 = ziguard.any(usize);
    const v_c_ok = ziguard.any(bool);
    const v_hp = ziguard.any(bool);
    const v_stake = ziguard.any(bool);
    const v_sealed = ziguard.any(bool);
    const v_floor = ziguard.anyRange(usize, 0, 4);
    const v_cid = ziguard.anyRange(usize, 2, 6);
    const v_dec = ziguard.anyRange(u8, 0, 3);
    const v_hash = ziguard.anyRange(u16, 0, 2);
    const init_last: u16 = 0x7777;
    env = .{
        .mstate = .{
            .sealed = v_sealed,
            .sealed_guest_id_floor = v_floor,
            .last_voted_proposal_hash = init_last,
        },
        .expected_base = v_a0,
        .containment_ok = v_c_ok,
        .has_parent = v_hp,
        .has_voting_stake = v_stake,
        .caller_id = v_cid,
        .caller_eff_stake = 64,
        .vote_hash = v_hash,
        .vote_dec = v_dec,
        .tally_pre = .{
            .eligible_stake_pages = 128,
            .approved_stake_pages = 64,
            .rejected_stake_pages = 16,
            .voter_count = 2,
        },
        .fail_copy_from = ziguard.any(bool),
        .fail_copy_to = ziguard.any(bool),
        .fail_root = ziguard.any(bool),
    };
    mission.handleVoteMissionWith(MockOps, 1, 1, v_a0);
    ziguard.assert(
        env.replied and env.root_refs == 0 and env.lock_depth == 0,
        "INV-MSN-108: handleVoteMission balances root ref and lock",
    );
    const sybil = v_sealed and v_floor != 0 and v_cid > v_floor;
    if (!v_c_ok or !v_hp or !v_stake) {
        ziguard.assert(
            env.reply_err == sbi.SBI_ERR_DENIED and env.guest_vote_stored == 0,
            "INV-MSN-108: containment/root/no-stake caller denied",
        );
    } else if (env.reply_err == sbi.SBI_SUCCESS) {
        ziguard.assert(
            v_c_ok and v_hp and v_stake and v_hash != 0 and
                (v_dec == 1 or v_dec == 2) and env.reply_val == 64 and
                env.query_tally_hash == v_hash,
            "INV-MSN-108: accepted vote enforces auth, containment, and hash",
        );
        if (sybil) {
            ziguard.assert(
                env.guest_vote_stored == 0 and env.wrote_caller_stake == 0 and
                    env.mstate.last_voted_proposal_hash == init_last,
                "INV-MSN-108: post-seal Sybil cannot vote or clobber hash",
            );
        } else {
            ziguard.assert(
                env.guest_vote_stored == 1 and
                    env.stored_vote_hash == v_hash and
                    env.stored_vote_dec == v_dec and
                    env.wrote_caller_stake == 64 and
                    env.mstate.last_voted_proposal_hash == v_hash,
                "INV-MSN-108: eligible voter records exact vote and hash",
            );
        }
    }

    ziguard.cover(blen > 0 and !w_ok and
        std.math.add(usize, gpa, blen - 1) == error.Overflow);
    ziguard.cover(spanned_3_fail);
    ziguard.cover(env.reply_err == sbi.SBI_SUCCESS and sybil);
    ziguard.cover(env.reply_err == sbi.SBI_SUCCESS and !sybil);
    ziguard.cover(!full_view and q_c_ok and q_a0 != 0);
    ziguard.cover(full_view and q_stby > 255);
}
