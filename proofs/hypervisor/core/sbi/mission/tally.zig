// Formal verification proofs for conserved Mission stake tally, root walk,
// and ML-DSA-87 wrapper (`hypervisor/core/sbi/mission/tally.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const tally = hv.sbi_mission_tally;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub const MAX_N: usize = 4;

pub const Node = struct {
    id: usize = 1,
    valid: bool = true,
    voting: bool = false,
    committed_ram: usize = 0,
    has_sealed_stake: bool = false,
    sealed_stake: u64 = 0,
    vote_hash: u16 = 0,
    vote_dec: u8 = 0,
    parent: ?u8 = null,
    parent_dying: bool = false,
    try_ref_ok: bool = true,
    refs: i8 = 0,
    locks: i8 = 0,
    child_count: usize = 0,
    children: [3]u8 = @splat(0),
};

pub const TreeEnv = struct {
    nodes: [MAX_N]Node = @splat(.{}),
    verify_pk_zero: bool = false,
    args_pk_zero: bool = false,
    alloc_fail: bool = false,
    sig_ok: bool = false,
    msg_allocs: i8 = 0,
    built_msg: u8 = 0,
    verified_calls: u8 = 0,
};

pub var env: TreeEnv = .{};

pub const ChildCursor = struct {
    parent: u8,
    idx: usize,
};

pub const MockTallyOps = struct {
    pub const GuestPtr = u8;
    pub const NodePtr = ChildCursor;
    pub const Hash = u16;
    pub const VerifyCtx = u8;
    pub const ArgsPtr = u8;
    pub const PubkeyPtr = u8;
    pub const MsgPtr = u8;

    pub fn tryAcquireRef(g: u8) bool {
        if (!env.nodes[g].try_ref_ok) return false;
        env.nodes[g].refs += 1;
        return true;
    }
    pub fn releaseRef(g: u8) void {
        env.nodes[g].refs -= 1;
    }
    pub fn acquireParent(g: u8) ?u8 {
        const p = env.nodes[g].parent orelse return null;
        if (env.nodes[g].parent_dying) return null;
        env.nodes[p].refs += 1;
        return p;
    }
    pub fn hasParent(g: u8) bool {
        return env.nodes[g].parent != null;
    }
    pub fn hasVotingStake(g: u8) bool {
        return env.nodes[g].voting;
    }
    pub fn isValid(g: u8) bool {
        return env.nodes[g].valid;
    }
    pub fn guestId(g: u8) usize {
        return env.nodes[g].id;
    }
    pub fn committedRamPages(g: u8) usize {
        return env.nodes[g].committed_ram;
    }
    pub fn hasSealedStake(g: u8) bool {
        return env.nodes[g].has_sealed_stake;
    }
    pub fn sealedStakePages(g: u8) u64 {
        return env.nodes[g].sealed_stake;
    }
    pub fn storeSealedStake(g: u8, stake: u64) void {
        env.nodes[g].sealed_stake = stake;
        env.nodes[g].has_sealed_stake = true;
    }
    pub fn lockTree(g: u8) usize {
        env.nodes[g].locks += 1;
        return 0x42;
    }
    pub fn unlockTree(g: u8, s: usize) void {
        ziguard.assert(s == 0x42, "INV-TLY-001: lock token preserved");
        env.nodes[g].locks -= 1;
    }
    pub fn firstChild(g: u8) ?ChildCursor {
        ziguard.assert(env.nodes[g].locks == 1, "INV-TLY-001: locked walk");
        if (env.nodes[g].child_count == 0) return null;
        return .{ .parent = g, .idx = 0 };
    }
    pub fn nextChild(c: ChildCursor) ?ChildCursor {
        ziguard.assert(
            env.nodes[c.parent].locks == 1,
            "INV-TLY-001: locked next",
        );
        if (c.idx + 1 >= env.nodes[c.parent].child_count) return null;
        return .{ .parent = c.parent, .idx = c.idx + 1 };
    }
    pub fn nodeGuest(c: ChildCursor) u8 {
        return env.nodes[c.parent].children[c.idx];
    }
    pub fn isZeroHash(h: u16) bool {
        return h == 0;
    }
    pub fn voteHashMatches(g: u8, h: u16) bool {
        return env.nodes[g].vote_hash == h;
    }
    pub fn loadVoteDecision(g: u8) u8 {
        return env.nodes[g].vote_dec;
    }
    pub fn clearNodeVote(g: u8) void {
        env.nodes[g].vote_hash = 0;
        env.nodes[g].vote_dec = 0;
    }
    pub fn isZeroPubkey(pk: u8) bool {
        ziguard.assert(pk == 7, "INV-TLY-005: verify_pk forwarded");
        return env.verify_pk_zero;
    }
    pub fn isZeroArgsPubkey(args: u8) bool {
        ziguard.assert(args == 9, "INV-TLY-005: args forwarded");
        return env.args_pk_zero;
    }
    pub fn allocSignMsg(ctx: u8) ?u8 {
        ziguard.assert(ctx == 3, "INV-TLY-005: alloc ctx forwarded");
        if (env.alloc_fail) return null;
        env.msg_allocs += 1;
        return 11;
    }
    pub fn freeSignMsg(ctx: u8, msg: u8) void {
        ziguard.assert(ctx == 3 and msg == 11, "INV-TLY-005: free exact msg");
        env.msg_allocs -= 1;
    }
    pub fn buildSignMessage(args: u8, msg: u8) void {
        ziguard.assert(args == 9 and msg == 11, "INV-TLY-005: build msg");
        env.built_msg += 1;
    }
    pub fn verifyStreaming(ctx: u8, msg: u8, pk: u8, args: u8) bool {
        ziguard.assert(
            ctx == 3 and msg == 11 and pk == 7 and args == 9 and
                env.built_msg == 1,
            "INV-TLY-005: verifyStreaming receives built msg and exact args",
        );
        env.verified_calls += 1;
        return env.sig_ok;
    }
};

pub export fn proof_tally_fast_acquire_root_and_stake() void {
    env = .{};
    const start = ziguard.anyRange(u8, 0, 3);
    env.nodes[0].parent = null;
    env.nodes[1].parent = 0;
    env.nodes[2].parent = 1;
    env.nodes[3].parent = 2;
    env.nodes[start].try_ref_ok = ziguard.any(bool);
    const dying_hop = ziguard.anyRange(u8, 0, 4);
    if (dying_hop < 4) env.nodes[dying_hop].parent_dying = true;

    const root_opt = tally.acquireTreeRootWith(MockTallyOps, 2, start);
    if (root_opt) |r| {
        ziguard.assert(
            r == 0 and env.nodes[0].refs == 1 and env.nodes[1].refs == 0 and
                env.nodes[2].refs == 0 and env.nodes[3].refs == 0,
            "INV-TLY-001: acquireTreeRoot returns root with single ref only",
        );
        ziguard.assert(
            start <= 2 and env.nodes[start].try_ref_ok,
            "INV-TLY-001: depth > max_depth or failed ref never succeeds",
        );
        env.nodes[r].refs -= 1;
    } else {
        for (0..MAX_N) |i| {
            ziguard.assert(
                env.nodes[i].refs == 0,
                "INV-TLY-001: failed acquireTreeRoot leaks zero refs",
            );
        }
        const blocked = !env.nodes[start].try_ref_ok or start > 2 or
            (start >= 1 and env.nodes[1].parent_dying) or
            (start >= 2 and env.nodes[2].parent_dying);
        ziguard.assert(
            blocked,
            "INV-TLY-001: valid bounded chain always resolves root",
        );
    }

    env = .{};
    const is_child = ziguard.any(bool);
    const has_vote = ziguard.any(bool);
    const use_sealed = ziguard.any(bool);
    const has_snap = ziguard.any(bool);
    const snap_val = ziguard.anyRange(u64, 0, 200);
    const owned = ziguard.anyRange(usize, 0, 200);
    const c1_v = ziguard.any(bool);
    const c1_s = ziguard.any(bool);
    const c1_r = ziguard.anyRange(usize, 0, 120);
    const c2_v = ziguard.any(bool);
    const c2_s = ziguard.any(bool);
    const c2_r = ziguard.anyRange(usize, 0, 120);

    env.nodes[1] = .{
        .parent = if (is_child) 0 else null,
        .voting = has_vote,
        .committed_ram = owned,
        .has_sealed_stake = has_snap,
        .sealed_stake = snap_val,
        .child_count = 2,
        .children = .{ 2, 3, 0 },
    };
    env.nodes[2] = .{ .valid = c1_v, .voting = c1_s, .committed_ram = c1_r };
    env.nodes[3] = .{ .valid = c2_v, .voting = c2_s, .committed_ram = c2_r };

    const eff = tally.computeEffectiveStakePagesWith(
        MockTallyOps,
        1,
        use_sealed,
    );
    ziguard.assert(
        env.nodes[1].locks == 0,
        "INV-TLY-002: stake computation releases tree lock",
    );
    if (!is_child or !has_vote) {
        ziguard.assert(eff == 0, "INV-TLY-002: root/non-voter has 0 stake");
    } else if (use_sealed) {
        const exp: u64 = if (has_snap) snap_val else 0;
        ziguard.assert(
            eff == exp,
            "INV-TLY-002: sealed stake ignores live RAM inflation",
        );
    } else {
        const d1: usize = if (c1_v and c1_s) c1_r else 0;
        const d2: usize = if (c2_v and c2_s) c2_r else 0;
        const exp: u64 = @intCast(owned -| (d1 +| d2));
        ziguard.assert(
            eff == exp,
            "INV-TLY-002: unsealed retained stake equals owned -| delegated",
        );
    }

    ziguard.cover(root_opt != null and start == 2);
    ziguard.cover(root_opt == null and start == 3);
    ziguard.cover(root_opt == null and dying_hop == 1 and start == 2);
    ziguard.cover(use_sealed and has_snap and eff == snap_val and eff != owned);
    ziguard.cover(!use_sealed and eff > 0 and c1_v and c1_s);
}

pub export fn proof_tally_fast_verify_mldsa87() void {
    env = .{};
    env.verify_pk_zero = ziguard.any(bool);
    env.args_pk_zero = ziguard.any(bool);
    env.alloc_fail = ziguard.any(bool);
    env.sig_ok = ziguard.any(bool);
    const v_ok = tally.verifyMissionMlDsa87With(MockTallyOps, 3, 9, 7);
    ziguard.assert(
        env.msg_allocs == 0,
        "INV-TLY-005: verifyMissionMlDsa87 always frees sign buffer",
    );
    const exp_v = !env.verify_pk_zero and !env.args_pk_zero and
        !env.alloc_fail and env.sig_ok;
    ziguard.assert(
        v_ok == exp_v,
        "INV-TLY-005: verifyMissionMlDsa87 fails closed on zero pk or OOM",
    );
    if (env.verify_pk_zero or env.args_pk_zero) {
        ziguard.assert(
            env.verified_calls == 0 and env.built_msg == 0,
            "INV-TLY-005: zero pubkey short-circuits before alloc/verify",
        );
    }

    ziguard.cover(v_ok);
    ziguard.cover(!v_ok and env.alloc_fail);
    ziguard.cover(!v_ok and env.verify_pk_zero);
}
