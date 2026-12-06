// Conserved Physical Quota-Stake Tally & ML-DSA-87 Mission Verification.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const guest = @import("../../guest.zig");
const mldsa87 = @import("mldsa87.zig");
const interface = @import("interface").sbi;

const Guest = guest.Guest;

pub const MAX_MISSION_TREE_DEPTH: usize = 64;
const MAX_MISSION_TREE_NODES: usize = 256;
pub const MAX_PROPOSAL_SLOTS: usize = 4;

pub const ProposalSlot = struct {
    hash: [interface.CHARTER_HASH_LEN]u8 = @splat(0),
    cutoff_guest_id: usize = 0,
    seq: u64 = 0,
};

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
    proposals: [MAX_PROPOSAL_SLOTS]ProposalSlot = @splat(.{}),
    proposal_seq: u64 = 0,
    last_failed_sig_tick: u64 = 0,
};

pub const TallyResult = struct {
    eligible_stake_pages: u64 = 0,
    approved_stake_pages: u64 = 0,
    rejected_stake_pages: u64 = 0,
    voter_count: u32 = 0,
    truncated: bool = false,
};

const StackNode = struct {
    g: *Guest,
    depth: usize,
};

pub fn isZeroBytes(bytes: []const u8) bool {
    return std.mem.allEqual(u8, bytes, 0);
}

pub fn getOrRecordProposalCutoff(
    st: *MissionState,
    proposal_hash: [interface.CHARTER_HASH_LEN]u8,
    cur_guest_id: usize,
) usize {
    for (&st.proposals) |*slot| {
        if (!isZeroBytes(&slot.hash) and
            std.mem.eql(u8, &slot.hash, &proposal_hash))
        {
            st.proposal_seq +%= 1;
            slot.seq = st.proposal_seq;
            return slot.cutoff_guest_id;
        }
    }
    var pick: usize = 0;
    for (st.proposals, 0..) |slot, i| {
        if (isZeroBytes(&slot.hash)) {
            pick = i;
            break;
        }
        if (slot.seq < st.proposals[pick].seq) pick = i;
    }
    st.proposal_seq +%= 1;
    const cutoff = if (st.sealed_guest_id_floor != 0)
        @max(cur_guest_id, st.sealed_guest_id_floor)
    else
        cur_guest_id;
    st.proposals[pick] = .{
        .hash = proposal_hash,
        .cutoff_guest_id = cutoff,
        .seq = st.proposal_seq,
    };
    return cutoff;
}

pub fn lookupProposalCutoff(
    st: *const MissionState,
    proposal_hash: *const [interface.CHARTER_HASH_LEN]u8,
) usize {
    for (st.proposals) |slot| {
        if (!isZeroBytes(&slot.hash) and
            std.mem.eql(u8, &slot.hash, proposal_hash))
        {
            return slot.cutoff_guest_id;
        }
    }
    return st.sealed_guest_id_floor;
}

pub fn latestProposalHash(
    st: *const MissionState,
) ?[interface.CHARTER_HASH_LEN]u8 {
    var best: ?ProposalSlot = null;
    for (st.proposals) |slot| {
        if (isZeroBytes(&slot.hash)) continue;
        if (best == null or slot.seq >= best.?.seq) best = slot;
    }
    return if (best) |b| b.hash else null;
}

/// Walks ancestors with atomic refcounting to return a referenced tree root.
pub fn acquireTreeRoot(g: *Guest) ?*Guest {
    if (!g.tryAcquireRef()) return null;
    var cur: *Guest = g;
    var hops: usize = 0;
    while (hops < MAX_MISSION_TREE_DEPTH) : (hops += 1) {
        const next = cur.acquireParent() orelse break;
        cur.releaseRef();
        cur = next;
    }
    if (cur.hasParent()) {
        cur.releaseRef();
        return null;
    }
    return cur;
}

/// Retained physical RAM stake equals committed RAM minus committed RAM
/// explicitly delegated to stake-holding direct children, conserving weight
/// while letting parents own stake on behalf of plain workload children.
pub fn computeRetainedStakePages(g: *Guest) u64 {
    if (!g.hasParent() or !g.has_voting_stake) return 0;
    const owned = @atomicLoad(
        usize,
        &g.quotas.committed_ram_pages,
        .acquire,
    );
    const lock_s = g.tree_lock.lock();
    defer g.tree_lock.unlock(lock_s);
    var stake_delegated: usize = 0;
    var it = g.children.start;
    while (it) |node| : (it = node.next) {
        const ch = node.contents;
        if (ch.loadState() == .valid and ch.has_voting_stake) {
            stake_delegated +|= @atomicLoad(
                usize,
                &ch.quotas.committed_ram_pages,
                .acquire,
            );
        }
    }
    return @intCast(owned -| stake_delegated);
}

fn visitStakeTree(
    root: *Guest,
    ctx: anytype,
    comptime visitor: fn (*Guest, @TypeOf(ctx)) void,
) bool {
    if (!root.tryAcquireRef()) return true;
    var stack: [MAX_MISSION_TREE_NODES]StackNode = undefined;
    var sp: usize = 1;
    stack[0] = .{ .g = root, .depth = 0 };
    var truncated = false;

    while (sp > 0) {
        sp -= 1;
        const cur = stack[sp];
        const node = cur.g;
        defer node.releaseRef();

        if (node.loadState() != .valid) continue;
        visitor(node, ctx);

        const lock_s = node.tree_lock.lock();
        defer node.tree_lock.unlock(lock_s);
        var it = node.children.start;
        while (it) |c_node| : (it = c_node.next) {
            const ch = c_node.contents;
            if (!ch.has_voting_stake) continue;
            if (cur.depth >= MAX_MISSION_TREE_DEPTH or
                sp >= MAX_MISSION_TREE_NODES)
            {
                truncated = true;
                break;
            }
            if (!ch.tryAcquireRef()) continue;
            stack[sp] = .{ .g = ch, .depth = cur.depth + 1 };
            sp += 1;
        }
    }
    return truncated;
}

const TallyCtx = struct {
    root: *Guest,
    target_hash: [interface.CHARTER_HASH_LEN]u8,
    want_hash: bool,
    cutoff_id: usize,
    result: *TallyResult,
};

fn tallyVisitor(node: *Guest, ctx: TallyCtx) void {
    if (node == ctx.root or !node.has_voting_stake) return;
    if (ctx.cutoff_id != 0 and node.id > ctx.cutoff_id) return;

    const stake = computeRetainedStakePages(node);
    ctx.result.eligible_stake_pages +|= stake;
    if (ctx.want_hash and std.mem.eql(
        u8,
        &node.mission_vote_hash,
        &ctx.target_hash,
    )) {
        const dec = @atomicLoad(u8, &node.mission_vote_decision, .acquire);
        const app_val = @backingInt(interface.MissionVoteDecision.approve);
        const rej_val = @backingInt(interface.MissionVoteDecision.reject);
        if (dec == app_val) {
            ctx.result.approved_stake_pages +|= stake;
            ctx.result.voter_count +|= 1;
        } else if (dec == rej_val) {
            ctx.result.rejected_stake_pages +|= stake;
            ctx.result.voter_count +|= 1;
        }
    }
}

pub fn tallyTreeMissionVotes(
    root: *Guest,
    target_hash: [interface.CHARTER_HASH_LEN]u8,
    cutoff_id: usize,
) TallyResult {
    var result: TallyResult = .{};
    const ctx = TallyCtx{
        .root = root,
        .target_hash = target_hash,
        .want_hash = !isZeroBytes(&target_hash),
        .cutoff_id = cutoff_id,
        .result = &result,
    };
    result.truncated = visitStakeTree(root, ctx, tallyVisitor);
    return result;
}

fn clearVoteVisitor(node: *Guest, _: void) void {
    node.mission_vote_hash = @splat(0);
    @atomicStore(u8, &node.mission_vote_decision, 0, .release);
}

pub fn clearTreeMissionVotes(root: *Guest) void {
    _ = visitStakeTree(root, {}, clearVoteVisitor);
}

pub fn verifyMissionMlDsa87(
    allocator: std.mem.Allocator,
    args: *const interface.MissionArgs,
    verify_pk_bytes: *const [interface.MISSION_PUBKEY_LEN]u8,
) bool {
    if (isZeroBytes(verify_pk_bytes) or isZeroBytes(&args.principal_pubkey)) {
        return false;
    }
    const msg = allocator.create([interface.MISSION_SIGN_MSG_LEN]u8) catch
        return false;
    defer allocator.destroy(msg);
    interface.buildMissionSignMessageInto(args, msg);
    return mldsa87.verifyMlDsa87Streaming(
        allocator,
        msg,
        verify_pk_bytes,
        &args.signature,
    );
}

/// Enforces monotonic non-weakening invariants against a ransomware Principal:
/// protected flags/stepdown/quorum cannot be relaxed, and destructive erase or
/// encryption flags are blocked while `FORBID_UNRATIFIED_ENCRYPT` is active.
pub fn passesRansomwareGuard(
    st: *const MissionState,
    in_args: *const interface.MissionArgs,
) bool {
    const F = interface.MissionFlags;
    if ((st.flags & F.PROTECT_REPLICAS) != 0) {
        if ((in_args.flags & F.PROTECT_REPLICAS) == 0) return false;
        if (in_args.max_stepdown_pct > st.max_stepdown_pct) return false;
        if (in_args.stake_quorum_pct < st.stake_quorum_pct) return false;
        if (st.min_total_replicas > 0 and in_args.min_total_replicas == 0) {
            return false;
        }
        if (in_args.min_total_replicas < st.min_total_replicas) {
            const lost: u64 =
                st.min_total_replicas - in_args.min_total_replicas;
            const limit: u64 = @as(u64, st.min_total_replicas) *
                @as(u64, st.max_stepdown_pct);
            if (lost * 100 > limit) return false;
        }
    }
    if ((st.flags & F.FORBID_UNRATIFIED_ENCRYPT) != 0) {
        if ((in_args.flags & F.FORBID_UNRATIFIED_ENCRYPT) == 0) return false;
        const destr = F.DESTRUCTIVE_ENCRYPT | F.DESTRUCTIVE_WIPE;
        if ((in_args.flags & destr) != 0) return false;
    }
    return true;
}

test "mission/tally module declarations" {
    _ = mldsa87;
    std.testing.refAllDecls(@This());
}
