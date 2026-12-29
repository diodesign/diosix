// Pure M-mode Mission Governance policy, quorum, and stake conservation rules.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const interface = @import("interface").sbi;

pub const MissionState = struct {
    sealed: bool = false,
    has_pubkey: bool = false,
    charter_hash: [interface.CHARTER_HASH_LEN]u8 = @splat(0),
    principal_pubkey: [interface.MISSION_PUBKEY_LEN]u8 = @splat(0),
    version: u32 = 1,
    min_total_replicas: u32 = 0,
    flags: u32 = 0,
    stake_quorum_pct: u8 = 67,
    max_stepdown_pct: u8 = 33,
    sealed_guest_id_floor: usize = 0,
    last_voted_proposal_hash: [interface.CHARTER_HASH_LEN]u8 = @splat(0),
};

pub const MissionPolicy = struct {
    min_total_replicas: u32 = 0,
    flags: u32 = 0,
    stake_quorum_pct: u8 = 67,
    max_stepdown_pct: u8 = 33,
};

pub const TallyResult = struct {
    eligible_stake_pages: u64 = 0,
    approved_stake_pages: u64 = 0,
    rejected_stake_pages: u64 = 0,
    voter_count: u32 = 0,
    truncated: bool = false,
};

pub const ChildStake = struct {
    valid: bool,
    has_voting_stake: bool,
    committed_ram_pages: usize,
};

/// Returns true iff every byte in `bytes` is zero.
pub fn isZeroBytes(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

/// Fail-closed mission quorum check using overflow-free u128 cross-multiply:
/// rejects truncated tallies and zero eligible stake.
pub fn passesMissionQuorumPct(stake_quorum_pct: u8, tally: TallyResult) bool {
    if (tally.truncated or tally.eligible_stake_pages == 0) return false;
    const lhs: u128 = @as(u128, tally.approved_stake_pages) * 100;
    const rhs: u128 = @as(u128, tally.eligible_stake_pages) *
        @as(u128, stake_quorum_pct);
    return lhs >= rhs;
}

pub fn passesMissionQuorum(st: *const MissionState, tally: TallyResult) bool {
    return passesMissionQuorumPct(st.stake_quorum_pct, tally);
}

/// Accumulates committed RAM delegated to valid voting children with
/// saturating addition, leaving non-voting or dying children excluded.
pub fn accumulateDelegatedStake(
    delegated_so_far: usize,
    child: ChildStake,
) usize {
    if (!child.valid or !child.has_voting_stake) return delegated_so_far;
    return delegated_so_far +| child.committed_ram_pages;
}

/// Computes conserved retained physical RAM stake: root (`!has_parent`) and
/// non-voting guests hold 0 stake; otherwise `owned -| delegated`.
pub fn computeRetainedStake(
    has_parent: bool,
    has_voting_stake: bool,
    owned_ram_pages: usize,
    delegated_stake_pages: usize,
) u64 {
    if (!has_parent or !has_voting_stake) return 0;
    return @intCast(owned_ram_pages -| delegated_stake_pages);
}

/// Enforces monotonic non-weakening invariants against a ransomware Principal:
/// protected flags/stepdown/quorum cannot be relaxed, and destructive erase or
/// encryption flags are blocked while `FORBID_UNRATIFIED_ENCRYPT` is active.
pub fn passesRansomwareGuardPolicy(
    cur: MissionPolicy,
    next: MissionPolicy,
) bool {
    const F = interface.MissionFlags;
    if ((cur.flags & F.PROTECT_REPLICAS) != 0) {
        if ((next.flags & F.PROTECT_REPLICAS) == 0) return false;
        if (next.max_stepdown_pct > cur.max_stepdown_pct) return false;
        if (next.stake_quorum_pct < cur.stake_quorum_pct) return false;
        if (cur.min_total_replicas > 0 and next.min_total_replicas == 0) {
            return false;
        }
        if (next.min_total_replicas < cur.min_total_replicas) {
            const lost: u64 =
                cur.min_total_replicas - next.min_total_replicas;
            const limit: u64 = @as(u64, cur.min_total_replicas) *
                @as(u64, cur.max_stepdown_pct);
            if (lost * 100 > limit) return false;
        }
    }
    if ((cur.flags & F.FORBID_UNRATIFIED_ENCRYPT) != 0) {
        if ((next.flags & F.FORBID_UNRATIFIED_ENCRYPT) == 0) return false;
        const destr = F.DESTRUCTIVE_ENCRYPT | F.DESTRUCTIVE_WIPE;
        if ((next.flags & destr) != 0) return false;
    }
    return true;
}

pub fn passesRansomwareGuard(
    st: *const MissionState,
    in_args: *const interface.MissionArgs,
) bool {
    return passesRansomwareGuardPolicy(.{
        .min_total_replicas = st.min_total_replicas,
        .flags = st.flags,
        .stake_quorum_pct = st.stake_quorum_pct,
        .max_stepdown_pct = st.max_stepdown_pct,
    }, .{
        .min_total_replicas = in_args.min_total_replicas,
        .flags = in_args.flags,
        .stake_quorum_pct = in_args.stake_quorum_pct,
        .max_stepdown_pct = in_args.max_stepdown_pct,
    });
}

test "mission/policy: quorum, ransomware guard, zero bytes, and stake" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const F = interface.MissionFlags;

    const zeros = [_]u8{ 0, 0, 0, 0 };
    const nonzeros = [_]u8{ 0, 0, 1, 0 };
    try t.expect(isZeroBytes(&zeros));
    try t.expect(isZeroBytes(&[_]u8{}));
    try t.expect(!isZeroBytes(&nonzeros));

    const st = MissionState{
        .flags = F.PROTECT_REPLICAS | F.FORBID_UNRATIFIED_ENCRYPT,
        .min_total_replicas = 10,
        .stake_quorum_pct = 67,
        .max_stepdown_pct = 30,
    };
    try t.expect(!passesMissionQuorum(&st, .{
        .eligible_stake_pages = 0,
        .approved_stake_pages = 0,
    }));
    try t.expect(!passesMissionQuorum(&st, .{
        .eligible_stake_pages = 100,
        .approved_stake_pages = 100,
        .truncated = true,
    }));
    try t.expect(!passesMissionQuorum(&st, .{
        .eligible_stake_pages = 100,
        .approved_stake_pages = 66,
    }));
    try t.expect(passesMissionQuorum(&st, .{
        .eligible_stake_pages = 100,
        .approved_stake_pages = 67,
    }));

    var args = interface.MissionArgs{
        .flags = F.PROTECT_REPLICAS | F.FORBID_UNRATIFIED_ENCRYPT,
        .min_total_replicas = 7,
        .stake_quorum_pct = 67,
        .max_stepdown_pct = 30,
    };
    try t.expect(passesRansomwareGuard(&st, &args));
    args.min_total_replicas = 6;
    try t.expect(!passesRansomwareGuard(&st, &args));
    args.min_total_replicas = 7;
    args.flags |= F.DESTRUCTIVE_WIPE;
    try t.expect(!passesRansomwareGuard(&st, &args));

    var del: usize = 0;
    del = accumulateDelegatedStake(del, .{
        .valid = true,
        .has_voting_stake = true,
        .committed_ram_pages = 30,
    });
    del = accumulateDelegatedStake(del, .{
        .valid = true,
        .has_voting_stake = false,
        .committed_ram_pages = 50,
    });
    del = accumulateDelegatedStake(del, .{
        .valid = false,
        .has_voting_stake = true,
        .committed_ram_pages = 40,
    });
    try t.expectEqual(@as(usize, 30), del);
    try t.expectEqual(@as(u64, 70), computeRetainedStake(true, true, 100, del));
    try t.expectEqual(@as(u64, 0), computeRetainedStake(false, true, 100, del));
    try t.expectEqual(@as(u64, 0), computeRetainedStake(true, false, 100, del));
    try t.expectEqual(@as(u64, 0), computeRetainedStake(true, true, 10, del));
}
