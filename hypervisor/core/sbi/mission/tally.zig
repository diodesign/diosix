// Conserved Physical Quota-Stake Tally & ML-DSA-87 Mission Verification.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest = @import("../../guest.zig");
const mldsa87 = @import("mldsa87.zig");
pub const policy = @import("policy.zig");
const interface = @import("interface").sbi;

const Guest = guest.Guest;

pub const MAX_MISSION_TREE_DEPTH: usize = 64;
const MAX_MISSION_TREE_NODES: usize = 256;

pub const MissionState = policy.MissionState;
pub const TallyResult = policy.TallyResult;
pub const isZeroBytes = policy.isZeroBytes;
pub const passesMissionQuorum = policy.passesMissionQuorum;
pub const passesRansomwareGuard = policy.passesRansomwareGuard;

/// Walks ancestors with atomic refcounting to return a referenced tree root.
/// Fails closed (`null`) if initial ref fails, an ancestor is dying while
/// `hasParent()` is true, or `max_depth` is exhausted before reaching root.
pub fn acquireTreeRootWith(
    comptime Ops: type,
    comptime max_depth: usize,
    g: Ops.GuestPtr,
) ?Ops.GuestPtr {
    if (!Ops.tryAcquireRef(g)) return null;
    var cur: Ops.GuestPtr = g;
    var hops: usize = 0;
    while (hops < max_depth) : (hops += 1) {
        const next = Ops.acquireParent(cur) orelse break;
        Ops.releaseRef(cur);
        cur = next;
    }
    if (Ops.hasParent(cur)) {
        Ops.releaseRef(cur);
        return null;
    }
    return cur;
}

/// Retained physical RAM stake equals committed RAM minus committed RAM
/// explicitly delegated to valid stake-holding direct children.
pub fn computeRetainedStakePagesWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
) u64 {
    const has_parent = Ops.hasParent(g);
    const has_stake = Ops.hasVotingStake(g);
    if (!has_parent or !has_stake) return 0;
    const owned = Ops.committedRamPages(g);
    const lock_s = Ops.lockTree(g);
    defer Ops.unlockTree(g, lock_s);
    var stake_delegated: usize = 0;
    var it = Ops.firstChild(g);
    while (it) |node| : (it = Ops.nextChild(node)) {
        const ch = Ops.nodeGuest(node);
        const valid = Ops.isValid(ch);
        const ch_stake = Ops.hasVotingStake(ch);
        const ch_ram = if (valid and ch_stake) Ops.committedRamPages(ch) else 0;
        stake_delegated = policy.accumulateDelegatedStake(stake_delegated, .{
            .valid = valid,
            .has_voting_stake = ch_stake,
            .committed_ram_pages = ch_ram,
        });
    }
    return policy.computeRetainedStake(
        has_parent,
        has_stake,
        owned,
        stake_delegated,
    );
}

/// Iterative bounded DFS over the voting-stake subtree, preserving refcount
/// and `tree_lock` balance across every exit path and returning `true` iff
/// traversal was truncated (forcing fail-closed quorum rejection).
pub fn visitStakeTreeWith(
    comptime Ops: type,
    comptime max_depth: usize,
    comptime max_nodes: usize,
    root: Ops.GuestPtr,
    ctx: anytype,
    comptime visitor: fn (Ops.GuestPtr, @TypeOf(ctx)) void,
) bool {
    const StackNode = struct { g: Ops.GuestPtr, depth: usize };
    if (!Ops.tryAcquireRef(root)) return true;
    var stack: [max_nodes]StackNode = undefined;
    var sp: usize = 1;
    stack[0] = .{ .g = root, .depth = 0 };
    var truncated = false;

    while (sp > 0) {
        sp -= 1;
        const cur = stack[sp];
        const node = cur.g;
        defer Ops.releaseRef(node);

        if (!Ops.isValid(node)) continue;
        visitor(node, ctx);

        const lock_s = Ops.lockTree(node);
        defer Ops.unlockTree(node, lock_s);
        var it = Ops.firstChild(node);
        while (it) |c_node| : (it = Ops.nextChild(c_node)) {
            const ch = Ops.nodeGuest(c_node);
            if (!Ops.hasVotingStake(ch)) continue;
            if (cur.depth >= max_depth or sp >= max_nodes) {
                truncated = true;
                break;
            }
            if (!Ops.tryAcquireRef(ch)) continue;
            stack[sp] = .{ .g = ch, .depth = cur.depth + 1 };
            sp += 1;
        }
    }
    return truncated;
}

/// Effective voting weight: uses the immutable seal-time snapshot once a
/// Mission is sealed so upward `SET_QUOTA` cannot inflate voter weight.
pub fn computeEffectiveStakePagesWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    use_sealed_stake: bool,
) u64 {
    if (!Ops.hasParent(g) or !Ops.hasVotingStake(g)) return 0;
    if (use_sealed_stake) {
        if (!Ops.hasSealedStake(g)) return 0;
        return Ops.sealedStakePages(g);
    }
    return computeRetainedStakePagesWith(Ops, g);
}

pub fn snapshotTreeMissionStakeWith(
    comptime Ops: type,
    comptime max_depth: usize,
    comptime max_nodes: usize,
    root: Ops.GuestPtr,
) void {
    const Snap = struct {
        fn visit(node: Ops.GuestPtr, r: Ops.GuestPtr) void {
            if (node == r or !Ops.hasVotingStake(node)) return;
            const stake = computeRetainedStakePagesWith(Ops, node);
            Ops.storeSealedStake(node, stake);
        }
    };
    _ = visitStakeTreeWith(Ops, max_depth, max_nodes, root, root, Snap.visit);
}

pub fn tallyTreeMissionVotesWith(
    comptime Ops: type,
    comptime max_depth: usize,
    comptime max_nodes: usize,
    root: Ops.GuestPtr,
    target_hash: Ops.Hash,
    cutoff_id: usize,
    use_sealed_stake: bool,
) TallyResult {
    const TallyCtx = struct {
        root: Ops.GuestPtr,
        target_hash: Ops.Hash,
        want_hash: bool,
        cutoff_id: usize,
        use_sealed_stake: bool,
        result: *TallyResult,
    };
    const Visitor = struct {
        fn visit(node: Ops.GuestPtr, ctx: TallyCtx) void {
            if (node == ctx.root or !Ops.hasVotingStake(node)) return;
            if (ctx.cutoff_id != 0 and Ops.guestId(node) > ctx.cutoff_id) {
                return;
            }
            const stake = computeEffectiveStakePagesWith(
                Ops,
                node,
                ctx.use_sealed_stake,
            );
            ctx.result.eligible_stake_pages +|= stake;
            if (ctx.want_hash and Ops.voteHashMatches(node, ctx.target_hash)) {
                const dec = Ops.loadVoteDecision(node);
                const Dec = interface.MissionVoteDecision;
                const app_v = @backingInt(Dec.approve);
                const rej_v = @backingInt(Dec.reject);
                if (dec == app_v) {
                    ctx.result.approved_stake_pages +|= stake;
                    ctx.result.voter_count +|= 1;
                } else if (dec == rej_v) {
                    ctx.result.rejected_stake_pages +|= stake;
                    ctx.result.voter_count +|= 1;
                }
            }
        }
    };
    var result: TallyResult = .{};
    const ctx = TallyCtx{
        .root = root,
        .target_hash = target_hash,
        .want_hash = !Ops.isZeroHash(target_hash),
        .cutoff_id = cutoff_id,
        .use_sealed_stake = use_sealed_stake,
        .result = &result,
    };
    result.truncated = visitStakeTreeWith(
        Ops,
        max_depth,
        max_nodes,
        root,
        ctx,
        Visitor.visit,
    );
    return result;
}

pub fn clearTreeMissionVotesWith(
    comptime Ops: type,
    comptime max_depth: usize,
    comptime max_nodes: usize,
    root: Ops.GuestPtr,
) void {
    const Clear = struct {
        fn visit(node: Ops.GuestPtr, _: void) void {
            Ops.clearNodeVote(node);
        }
    };
    _ = visitStakeTreeWith(Ops, max_depth, max_nodes, root, {}, Clear.visit);
}

/// Fail-closed ML-DSA-87 mission signature verification wrapper parameterized
/// so CBMC proves zero-pubkey rejection, OOM handling, and buffer cleanup.
pub fn verifyMissionMlDsa87With(
    comptime Ops: type,
    ctx: Ops.VerifyCtx,
    args: Ops.ArgsPtr,
    verify_pk: Ops.PubkeyPtr,
) bool {
    if (Ops.isZeroPubkey(verify_pk) or Ops.isZeroArgsPubkey(args)) {
        return false;
    }
    const msg = Ops.allocSignMsg(ctx) orelse return false;
    defer Ops.freeSignMsg(ctx, msg);
    Ops.buildSignMessage(args, msg);
    return Ops.verifyStreaming(ctx, msg, verify_pk, args);
}

const NativeTallyOps = struct {
    pub const GuestPtr = *Guest;
    pub const NodePtr =
        @typeInfo(@FieldType(@FieldType(Guest, "children"), "start"))
            .optional.child;
    pub const Hash = [interface.CHARTER_HASH_LEN]u8;
    pub const VerifyCtx = std.mem.Allocator;
    pub const ArgsPtr = *const interface.MissionArgs;
    pub const PubkeyPtr = *const [interface.MISSION_PUBKEY_LEN]u8;
    pub const MsgPtr = *[interface.MISSION_SIGN_MSG_LEN]u8;

    pub fn tryAcquireRef(g: GuestPtr) bool {
        return g.tryAcquireRef();
    }
    pub fn releaseRef(g: GuestPtr) void {
        g.releaseRef();
    }
    pub fn acquireParent(g: GuestPtr) ?GuestPtr {
        return g.acquireParent();
    }
    pub fn hasParent(g: GuestPtr) bool {
        return g.hasParent();
    }
    pub fn hasVotingStake(g: GuestPtr) bool {
        return g.loadVotingStake();
    }
    pub fn isValid(g: GuestPtr) bool {
        return g.loadState() == .valid;
    }
    pub fn guestId(g: GuestPtr) usize {
        return g.id;
    }
    pub fn committedRamPages(g: GuestPtr) usize {
        return @atomicLoad(usize, &g.quotas.committed_ram_pages, .acquire);
    }
    pub fn hasSealedStake(g: GuestPtr) bool {
        return g.has_sealed_stake.load(.acquire);
    }
    pub fn sealedStakePages(g: GuestPtr) u64 {
        return g.sealed_stake_pages.load(.acquire);
    }
    pub fn storeSealedStake(g: GuestPtr, stake: u64) void {
        g.sealed_stake_pages.store(stake, .release);
        g.has_sealed_stake.store(true, .release);
    }
    pub fn lockTree(g: GuestPtr) usize {
        return g.tree_lock.lock();
    }
    pub fn unlockTree(g: GuestPtr, s: usize) void {
        g.tree_lock.unlock(s);
    }
    pub fn firstChild(g: GuestPtr) ?NodePtr {
        return g.children.start;
    }
    pub fn nextChild(n: NodePtr) ?NodePtr {
        return n.next;
    }
    pub fn nodeGuest(n: NodePtr) GuestPtr {
        return n.contents;
    }
    pub fn isZeroHash(h: Hash) bool {
        return isZeroBytes(&h);
    }
    pub fn voteHashMatches(g: GuestPtr, h: Hash) bool {
        return std.mem.eql(u8, &g.mission_vote_hash, &h);
    }
    pub fn loadVoteDecision(g: GuestPtr) u8 {
        return @atomicLoad(u8, &g.mission_vote_decision, .acquire);
    }
    pub fn clearNodeVote(g: GuestPtr) void {
        g.mission_vote_hash = @splat(0);
        @atomicStore(u8, &g.mission_vote_decision, 0, .release);
    }
    pub fn isZeroPubkey(pk: PubkeyPtr) bool {
        return isZeroBytes(pk);
    }
    pub fn isZeroArgsPubkey(args: ArgsPtr) bool {
        return isZeroBytes(&args.principal_pubkey);
    }
    pub fn allocSignMsg(alloc: VerifyCtx) ?MsgPtr {
        return alloc.create([interface.MISSION_SIGN_MSG_LEN]u8) catch null;
    }
    pub fn freeSignMsg(alloc: VerifyCtx, msg: MsgPtr) void {
        alloc.destroy(msg);
    }
    pub fn buildSignMessage(args: ArgsPtr, msg: MsgPtr) void {
        interface.buildMissionSignMessageInto(args, msg);
    }
    pub fn verifyStreaming(
        alloc: VerifyCtx,
        msg: MsgPtr,
        pk: PubkeyPtr,
        args: ArgsPtr,
    ) bool {
        return mldsa87.verifyMlDsa87Streaming(
            alloc,
            msg,
            pk,
            &args.signature,
        );
    }
};

pub fn acquireTreeRoot(g: *Guest) ?*Guest {
    return acquireTreeRootWith(NativeTallyOps, MAX_MISSION_TREE_DEPTH, g);
}

pub fn computeRetainedStakePages(g: *Guest) u64 {
    return computeRetainedStakePagesWith(NativeTallyOps, g);
}

pub fn computeEffectiveStakePages(g: *Guest, use_sealed_stake: bool) u64 {
    return computeEffectiveStakePagesWith(NativeTallyOps, g, use_sealed_stake);
}

pub fn snapshotTreeMissionStake(root: *Guest) void {
    snapshotTreeMissionStakeWith(
        NativeTallyOps,
        MAX_MISSION_TREE_DEPTH,
        MAX_MISSION_TREE_NODES,
        root,
    );
}

pub fn tallyTreeMissionVotes(
    root: *Guest,
    target_hash: [interface.CHARTER_HASH_LEN]u8,
    cutoff_id: usize,
    use_sealed_stake: bool,
) TallyResult {
    return tallyTreeMissionVotesWith(
        NativeTallyOps,
        MAX_MISSION_TREE_DEPTH,
        MAX_MISSION_TREE_NODES,
        root,
        target_hash,
        cutoff_id,
        use_sealed_stake,
    );
}

pub fn clearTreeMissionVotes(root: *Guest) void {
    clearTreeMissionVotesWith(
        NativeTallyOps,
        MAX_MISSION_TREE_DEPTH,
        MAX_MISSION_TREE_NODES,
        root,
    );
}

pub fn verifyMissionMlDsa87(
    allocator: std.mem.Allocator,
    args: *const interface.MissionArgs,
    verify_pk_bytes: *const [interface.MISSION_PUBKEY_LEN]u8,
) bool {
    return verifyMissionMlDsa87With(
        NativeTallyOps,
        allocator,
        args,
        verify_pk_bytes,
    );
}

test "mission/tally module declarations" {
    _ = mldsa87;
    _ = policy;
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
