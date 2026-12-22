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
    if (!g.hasParent() or !g.loadVotingStake()) return 0;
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
        if (ch.loadState() == .valid and ch.loadVotingStake()) {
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
            if (!ch.loadVotingStake()) continue;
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

/// Effective voting weight: uses the immutable seal-time snapshot once a
/// Mission is sealed so upward `SET_QUOTA` cannot inflate voter weight.
pub fn computeEffectiveStakePages(g: *Guest, use_sealed_stake: bool) u64 {
    if (!g.hasParent() or !g.loadVotingStake()) return 0;
    if (use_sealed_stake) {
        if (!g.has_sealed_stake.load(.acquire)) return 0;
        return g.sealed_stake_pages.load(.acquire);
    }
    return computeRetainedStakePages(g);
}

fn snapshotStakeVisitor(node: *Guest, root: *Guest) void {
    if (node == root or !node.loadVotingStake()) return;
    const stake = computeRetainedStakePages(node);
    node.sealed_stake_pages.store(stake, .release);
    node.has_sealed_stake.store(true, .release);
}

/// Captures each valid stakeholder's conserved retained RAM stake at seal time.
pub fn snapshotTreeMissionStake(root: *Guest) void {
    _ = visitStakeTree(root, root, snapshotStakeVisitor);
}

const TallyCtx = struct {
    root: *Guest,
    target_hash: [interface.CHARTER_HASH_LEN]u8,
    want_hash: bool,
    cutoff_id: usize,
    use_sealed_stake: bool,
    result: *TallyResult,
};

fn tallyVisitor(node: *Guest, ctx: TallyCtx) void {
    if (node == ctx.root or !node.loadVotingStake()) return;
    if (ctx.cutoff_id != 0 and node.id > ctx.cutoff_id) return;

    const stake = computeEffectiveStakePages(node, ctx.use_sealed_stake);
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
    use_sealed_stake: bool,
) TallyResult {
    var result: TallyResult = .{};
    const ctx = TallyCtx{
        .root = root,
        .target_hash = target_hash,
        .want_hash = !isZeroBytes(&target_hash),
        .cutoff_id = cutoff_id,
        .use_sealed_stake = use_sealed_stake,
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

test "DSX-001: SEAL_MISSION synchronously revokes pre-boot MAP_CHILD_MEM" {
    const t = std.testing;
    const alloc = t.allocator;
    const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
    const vcore = @import("../../vcore.zig");
    const scheduler = @import("../../scheduler.zig");
    const physmem = @import("../../physmem.zig");
    const sbi_core = @import("../../sbi.zig");
    const charter = @import("../charter.zig");
    const mission = @import("../mission.zig");
    const ipc = @import("../ipc.zig");
    const mtests = @import("tests.zig");
    const arch = @import("interface").riscv;

    riscv.initMockHardware();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    charter.resetCharterForTest();
    mission.resetMissionForTest();
    defer charter.resetCharterForTest();
    defer mission.resetMissionForTest();

    var phys = try physmem.initForTest(alloc, 256);
    defer phys.deinit();

    const root = try mtests.spawnTestMissionGuest(alloc, true, null, 128);
    defer root.deinit();
    guest.storeGlobalRootVm(root);
    defer guest.storeGlobalRootVm(null);

    const stw = try root.createChild(false, .riscv64, 1);
    defer stw.deinit();
    stw.is_steward = true;
    stw.space.setRangeSize(16 * physmem.PageSize);
    stw.quotas.max_ram_pages = 16;

    var rvc = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const a0i = @backingInt(arch.Register.a0);
    const map_gpa = sbi_core.DIOSIX_CHILD_MEM_BASE;

    try root.space.writeGuestStruct(interface.MapChildMemArgs, 0x8000_0000, .{
        .child_id = stw.local_cid,
        .child_gpa = stw.space.base_gpa,
        .parent_gpa = map_gpa,
        .size = physmem.PageSize,
        .flags = 0,
    });
    ipc.handleMapChildMem(&rvc, &ctx, root, 0x8000_0000);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);
    _ = try root.space.translateGPAWritable(map_gpa);

    const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
    const kp = try MLDSA87.KeyPair.generateDeterministic(@splat(0x42));
    var margs = interface.MissionArgs{
        .stake_quorum_pct = 51,
        .max_stepdown_pct = 34,
        .min_total_replicas = 1,
    };
    @memset(&margs.charter_hash, 0xab);
    try mtests.signTestMission(&kp, &margs);
    try mtests.writeTestMission(root, &margs);

    mission.handleSealMission(&rvc, &ctx, 0x8000_0000, 1);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);
    try t.expectError(
        error.TranslationFailed,
        root.space.translateGPA(map_gpa),
    );
}
