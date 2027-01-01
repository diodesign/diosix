// Formal verification proofs for Mission stake tree snapshot, tally, vote
// clearing, and truncation (`hypervisor/core/sbi/mission/tally.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const tally = hv.sbi_mission_tally;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MAX_N: usize = 4;

const Node = struct {
    id: usize = 1,
    valid: bool = true,
    voting: bool = false,
    committed_ram: usize = 0,
    has_sealed_stake: bool = false,
    sealed_stake: u64 = 0,
    vote_hash: u16 = 0,
    vote_dec: u8 = 0,
    parent: ?u8 = null,
    refs: i8 = 0,
    locks: i8 = 0,
    child_count: usize = 0,
    children: [2]u8 = @splat(0),
};

const ChildCursor = struct { parent: u8, idx: usize };

var nodes: [MAX_N]Node = @splat(.{});

const MockTreeOps = struct {
    pub const GuestPtr = u8;
    pub const NodePtr = ChildCursor;
    pub const Hash = u16;

    pub fn tryAcquireRef(g: u8) bool {
        nodes[g].refs += 1;
        return true;
    }
    pub fn releaseRef(g: u8) void {
        nodes[g].refs -= 1;
    }
    pub fn hasParent(g: u8) bool {
        return nodes[g].parent != null;
    }
    pub fn hasVotingStake(g: u8) bool {
        return nodes[g].voting;
    }
    pub fn isValid(g: u8) bool {
        return nodes[g].valid;
    }
    pub fn guestId(g: u8) usize {
        return nodes[g].id;
    }
    pub fn committedRamPages(g: u8) usize {
        return nodes[g].committed_ram;
    }
    pub fn hasSealedStake(g: u8) bool {
        return nodes[g].has_sealed_stake;
    }
    pub fn sealedStakePages(g: u8) u64 {
        return nodes[g].sealed_stake;
    }
    pub fn storeSealedStake(g: u8, stake: u64) void {
        nodes[g].sealed_stake = stake;
        nodes[g].has_sealed_stake = true;
    }
    pub fn lockTree(g: u8) usize {
        nodes[g].locks += 1;
        return 0x42;
    }
    pub fn unlockTree(g: u8, s: usize) void {
        ziguard.assert(s == 0x42, "INV-TLY-003: lock token");
        nodes[g].locks -= 1;
    }
    pub fn firstChild(g: u8) ?ChildCursor {
        ziguard.assert(nodes[g].locks == 1, "INV-TLY-003: locked walk");
        return if (nodes[g].child_count > 0)
            .{ .parent = g, .idx = 0 }
        else
            null;
    }
    pub fn nextChild(c: ChildCursor) ?ChildCursor {
        ziguard.assert(nodes[c.parent].locks == 1, "INV-TLY-003: locked next");
        return if (c.idx + 1 < nodes[c.parent].child_count)
            .{ .parent = c.parent, .idx = c.idx + 1 }
        else
            null;
    }
    pub fn nodeGuest(c: ChildCursor) u8 {
        return nodes[c.parent].children[c.idx];
    }
    pub fn isZeroHash(h: u16) bool {
        return h == 0;
    }
    pub fn voteHashMatches(g: u8, h: u16) bool {
        return nodes[g].vote_hash == h;
    }
    pub fn loadVoteDecision(g: u8) u8 {
        return nodes[g].vote_dec;
    }
    pub fn clearNodeVote(g: u8) void {
        nodes[g].vote_hash = 0;
        nodes[g].vote_dec = 0;
    }
};

pub export fn proof_tally_tree_snapshot_and_tally() void {
    // Tree: root(0) -> { child(1), child(2) }, child(1) -> { grandchild(3) }
    nodes = @splat(.{});
    nodes[0] = .{
        .id = 1,
        .valid = true,
        .voting = ziguard.any(bool),
        .committed_ram = 500,
        .vote_hash = ziguard.anyRange(u16, 0, 2),
        .vote_dec = 1,
        .parent = null,
        .child_count = 2,
        .children = .{ 1, 2 },
    };
    const c1_v = ziguard.any(bool);
    const c1_s = ziguard.any(bool);
    const c1_ram = ziguard.anyRange(usize, 0, 100);
    const c2_v = ziguard.any(bool);
    const c2_s = ziguard.any(bool);
    const c2_ram = ziguard.anyRange(usize, 0, 100);
    const gc_v = ziguard.any(bool);
    const gc_s = ziguard.any(bool);
    const gc_ram = ziguard.anyRange(usize, 0, 50);

    nodes[1] = .{
        .id = 2,
        .valid = c1_v,
        .voting = c1_s,
        .committed_ram = c1_ram,
        .vote_hash = ziguard.anyRange(u16, 0, 2),
        .vote_dec = ziguard.anyRange(u8, 0, 3),
        .parent = 0,
        .child_count = 1,
        .children = .{ 3, 0 },
    };
    nodes[2] = .{
        .id = 3,
        .valid = c2_v,
        .voting = c2_s,
        .committed_ram = c2_ram,
        .vote_hash = ziguard.anyRange(u16, 0, 2),
        .vote_dec = ziguard.anyRange(u8, 0, 3),
        .parent = 0,
        .child_count = 0,
    };
    nodes[3] = .{
        .id = 4,
        .valid = gc_v,
        .voting = gc_s,
        .committed_ram = gc_ram,
        .vote_hash = ziguard.anyRange(u16, 0, 2),
        .vote_dec = ziguard.anyRange(u8, 0, 3),
        .parent = 1,
        .child_count = 0,
    };

    tally.snapshotTreeMissionStakeWith(MockTreeOps, 3, 4, 0);
    for (0..MAX_N) |i| {
        ziguard.assert(
            nodes[i].refs == 0 and nodes[i].locks == 0,
            "INV-TLY-003: snapshot balances all refs and locks",
        );
    }
    const c1_exp: u64 = if (c1_v and c1_s)
        @intCast(c1_ram -| (if (gc_v and gc_s) gc_ram else 0))
    else
        0;
    const c2_exp: u64 = if (c2_v and c2_s) @intCast(c2_ram) else 0;
    const gc_exp: u64 = if (c1_v and c1_s and gc_v and gc_s)
        @intCast(gc_ram)
    else
        0;

    // Live RAM inflation after seal snapshot must not affect sealed tally!
    nodes[1].committed_ram = 9999;
    nodes[2].committed_ram = 9999;
    nodes[3].committed_ram = 9999;

    const target_hash = ziguard.anyRange(u16, 0, 2);
    const cutoff = ziguard.anyRange(usize, 0, 4);
    const res = tally.tallyTreeMissionVotesWith(
        MockTreeOps,
        3,
        4,
        0,
        target_hash,
        cutoff,
        true,
    );
    for (0..MAX_N) |i| {
        ziguard.assert(
            nodes[i].refs == 0 and nodes[i].locks == 0,
            "INV-TLY-003: tally balances all refs and locks",
        );
    }

    var exp_elig: u64 = 0;
    var exp_app: u64 = 0;
    var exp_rej: u64 = 0;
    var exp_cnt: u32 = 0;
    const stakes = [3]u64{ c1_exp, c2_exp, gc_exp };
    const reach = [3]bool{
        c1_v and c1_s,
        c2_v and c2_s,
        c1_v and c1_s and gc_v and gc_s,
    };
    const ids = [3]usize{ 2, 3, 4 };
    for (0..3) |k| {
        if (!reach[k]) continue;
        if (cutoff != 0 and ids[k] > cutoff) continue;
        exp_elig += stakes[k];
        if (target_hash != 0 and nodes[k + 1].vote_hash == target_hash) {
            if (nodes[k + 1].vote_dec == 1) {
                exp_app += stakes[k];
                exp_cnt += 1;
            } else if (nodes[k + 1].vote_dec == 2) {
                exp_rej += stakes[k];
                exp_cnt += 1;
            }
        }
    }
    ziguard.assert(
        !res.truncated and res.eligible_stake_pages == exp_elig and
            res.approved_stake_pages == exp_app and
            res.rejected_stake_pages == exp_rej and
            res.voter_count == exp_cnt and
            res.approved_stake_pages + res.rejected_stake_pages <=
                res.eligible_stake_pages,
        "INV-TLY-003: sealed tally matches exact stake-conserved spec",
    );

    ziguard.cover(res.approved_stake_pages > 0 and cutoff == 3);
    ziguard.cover(res.rejected_stake_pages > 0 and target_hash == 1);
    ziguard.cover(target_hash == 0 and res.eligible_stake_pages > 0);
}

pub export fn proof_tally_tree_clear_and_truncate() void {
    nodes = @splat(.{});
    const c1_v = ziguard.any(bool);
    const c1_s = ziguard.any(bool);
    const c2_v = ziguard.any(bool);
    const c2_s = ziguard.any(bool);
    const gc_v = ziguard.any(bool);
    const gc_s = ziguard.any(bool);
    nodes[0] = .{
        .id = 1,
        .valid = true,
        .voting = true,
        .vote_hash = 1,
        .vote_dec = 1,
        .parent = null,
        .child_count = 2,
        .children = .{ 1, 2 },
    };
    nodes[1] = .{
        .id = 2,
        .valid = c1_v,
        .voting = c1_s,
        .vote_hash = 1,
        .vote_dec = 1,
        .parent = 0,
        .child_count = 1,
        .children = .{ 3, 0 },
    };
    nodes[2] = .{
        .id = 3,
        .valid = c2_v,
        .voting = c2_s,
        .vote_hash = 2,
        .vote_dec = 2,
        .parent = 0,
        .child_count = 0,
    };
    nodes[3] = .{
        .id = 4,
        .valid = gc_v,
        .voting = gc_s,
        .vote_hash = 1,
        .vote_dec = 2,
        .parent = 1,
        .child_count = 0,
    };

    tally.clearTreeMissionVotesWith(MockTreeOps, 3, 4, 0);
    for (0..MAX_N) |i| {
        ziguard.assert(
            nodes[i].refs == 0 and nodes[i].locks == 0,
            "INV-TLY-004: clearTreeMissionVotes balances refs and locks",
        );
    }
    ziguard.assert(
        nodes[0].vote_hash == 0 and nodes[0].vote_dec == 0,
        "INV-TLY-004: root vote cleared",
    );
    if (c1_v and c1_s) {
        ziguard.assert(
            nodes[1].vote_hash == 0 and nodes[1].vote_dec == 0,
            "INV-TLY-004: reachable child1 vote cleared",
        );
    }
    if (c2_v and c2_s) {
        ziguard.assert(
            nodes[2].vote_hash == 0 and nodes[2].vote_dec == 0,
            "INV-TLY-004: reachable child2 vote cleared",
        );
    }
    if (c1_v and c1_s and gc_v and gc_s) {
        ziguard.assert(
            nodes[3].vote_hash == 0 and nodes[3].vote_dec == 0,
            "INV-TLY-004: reachable grandchild vote cleared",
        );
    }

    const trunc_res = tally.tallyTreeMissionVotesWith(
        MockTreeOps,
        3,
        1,
        0,
        1,
        0,
        true,
    );
    for (0..MAX_N) |i| {
        ziguard.assert(
            nodes[i].refs == 0 and nodes[i].locks == 0,
            "INV-TLY-004: truncated tally balances refs and locks",
        );
    }
    if (c1_s and c2_s) {
        ziguard.assert(
            trunc_res.truncated,
            "INV-TLY-004: node stack overflow sets truncated=true",
        );
    }
    ziguard.cover(trunc_res.truncated);
    ziguard.cover(c1_v and c1_s and gc_v and gc_s);
}
