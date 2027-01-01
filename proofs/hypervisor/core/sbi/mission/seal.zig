// Formal verification proofs for `DIOSIX.SEAL_MISSION` security, TOCTOU
// re-checks, ransomware stepdown guard, cooldown, and atomic rollback
// (`hypervisor/core/sbi/mission/seal.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const iface = @import("interface").sbi;
const sbi = hv.sbi;
const guest = hv.guest;
const physmem = hv.physmem;
const charter = hv.sbi_charter;
const seal = hv.sbi_mission_seal;
const policy = hv.mission_policy;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const U = usize;

const MockMissionState = struct {
    sealed: bool = false,
    has_pubkey: bool = false,
    charter_hash: u16 = 0x00aa,
    principal_pubkey: u16 = 0,
    version: u32 = 1,
    min_total_replicas: u32 = 3,
    flags: u32 = iface.MissionFlags.PROTECT_REPLICAS |
        iface.MissionFlags.FORBID_UNRATIFIED_ENCRYPT,
    stake_quorum_pct: u8 = 67,
    max_stepdown_pct: u8 = 34,
    sealed_guest_id_floor: U = 4,
    last_voted_proposal_hash: u16 = 0x00bb,
};

const MockEnv = struct {
    mstate: MockMissionState = .{},
    a0: U = 0,
    a1: U = 0,
    page_w: [3]bool = .{ true, true, true },
    containment_ok: bool = true,
    has_parent: bool = false,
    is_steward: bool = false,
    root_id: U = 1,
    last_guest_id: U = 5,
    last_fail_tick: u64 = 0,
    now_tick: u64 = 0,
    fail_alloc: bool = false,
    fail_copy_from: bool = false,
    fail_copy_to: bool = false,
    fail_root: bool = false,
    charter_sealed: bool = false,
    charter_amend_quorum: bool = false,
    root_has_steward: bool = false,
    sig_valid: bool = true,
    dma_pre: bool = false,
    dma_in_barrier: bool = false,
    fail_capture: bool = false,
    concurrent_version_bump: bool = false,
    fail_sync_charter: bool = false,
    in_meta: seal.SealMissionMeta = .{},
    in_charter_hash: u16 = 0,
    in_pubkey: u16 = 0,
    proposal_hash: u16 = 1,
    verify_pk_selected: u16 = 0,
    t_ok1: bool = false,
    t_ok2: bool = false,

    query_routed: u8 = 0,
    violations: u8 = 0,
    scratch_allocs: i8 = 0,
    root_refs: i8 = 0,
    lock_depth: i8 = 0,
    lock_acquires: u8 = 0,
    verify_calls: u8 = 0,
    barrier_depth: i8 = 0,
    revoke_calls: u8 = 0,
    sync_calls: u8 = 0,
    clear_votes_calls: u8 = 0,
    snapshot_stake_calls: u8 = 0,
    copy_to_calls: u8 = 0,
    page_checks: u8 = 0,
    replied: bool = false,
    reply_err: isize = 0,
};

var env: MockEnv = .{};

const MockSealOps = struct {
    pub const VCorePtr = u8;
    pub const CtxPtr = u8;
    pub const GuestPtr = u8;
    pub const Hash = u16;
    pub const Pubkey = u16;
    pub const ScratchPtr = u8;
    pub const LockGuard = u8;

    pub fn getGuest(vc: u8) u8 {
        ziguard.assert(vc == 1, "INV-MSN-109: vcore handle");
        return 1;
    }
    pub fn reply(_: u8, _: u8, err: isize, _: U) void {
        env.replied = true;
        env.reply_err = err;
    }
    pub fn queryMissionState(vc: u8, ctx: u8, g: u8, a0: U) void {
        const ok = vc == 1 and ctx == 1 and g == 1 and a0 == env.a0;
        ziguard.assert(ok, "INV-MSN-109: queryMissionState exact a0");
        env.query_routed += 1;
        reply(vc, ctx, sbi.SBI_SUCCESS, 0);
    }
    pub fn enforceSealContainment(g: u8, a1: U) bool {
        ziguard.assert(g == 1 and a1 == env.a1, "INV-MSN-109: seal a1");
        return env.containment_ok;
    }
    pub fn recordViolation(g: u8, fid: U, _: U) void {
        const ok = g == 1 and fid == iface.DIOSIX.SEAL_MISSION;
        ziguard.assert(ok, "INV-MSN-110: violation on caller");
        env.violations += 1;
    }
    pub fn hasParent(g: u8) bool {
        ziguard.assert(g == 1, "INV-MSN-109: caller");
        return env.has_parent;
    }
    pub fn isSteward(g: u8) bool {
        ziguard.assert(g == 1, "INV-MSN-109: caller");
        return env.is_steward;
    }
    pub fn guestId(g: u8) U {
        ziguard.assert(g == 2, "INV-MSN-111: root guest id");
        return env.root_id;
    }
    pub fn isGpaPageWritable(g: u8, addr: U) bool {
        ziguard.assert(g == 1, "INV-MSN-109: page check");
        const p0 = env.a0 & ~(physmem.PageSize - 1);
        const idx = env.page_checks;
        env.page_checks +|= 1;
        const off: U = @as(U, idx) * physmem.PageSize;
        const exp: U = if (idx == 0) env.a0 else p0 +% off;
        ziguard.assert(idx <= 2 and addr == exp, "INV-MSN-109: page addr");
        return env.page_w[idx];
    }
    pub fn zeroHash() u16 {
        return 0;
    }
    pub fn isZeroHash(h: u16) bool {
        return h == 0;
    }
    pub fn isZeroPubkey(pk: u16) bool {
        return pk == 0;
    }
    pub fn pubkeysEqual(a: u16, b: u16) bool {
        return a == b;
    }
    pub fn allocScratch(g: u8) ?u8 {
        ziguard.assert(g == 1, "INV-MSN-109: scratch alloc");
        if (env.fail_alloc) return null;
        env.scratch_allocs += 1;
        return 20;
    }
    pub fn freeScratch(g: u8, sc: u8) void {
        ziguard.assert(g == 1 and sc == 20, "INV-MSN-109: scratch free");
        env.scratch_allocs -= 1;
    }
    pub fn copyMissionFromGuest(g: u8, sc: u8, a0: U) anyerror!void {
        const ok = g == 1 and sc == 20 and a0 == env.a0;
        ziguard.assert(ok, "INV-MSN-109: copyMissionFromGuest exact a0");
        if (env.fail_copy_from) return error.Fault;
    }
    pub fn copyMissionToGuest(g: u8, a0: U, sc: u8) anyerror!void {
        const ok = g == 1 and sc == 20 and a0 == env.a0;
        ziguard.assert(ok, "INV-MSN-109: copyMissionToGuest exact a0");
        env.copy_to_calls += 1;
        if (env.fail_copy_to) return error.Fault;
    }
    pub fn scratchMeta(sc: u8) seal.SealMissionMeta {
        ziguard.assert(sc == 20, "INV-MSN-109: scratchMeta");
        return env.in_meta;
    }
    pub fn scratchCharterHash(sc: u8) u16 {
        ziguard.assert(sc == 20, "INV-MSN-109: scratchCharterHash");
        return env.in_charter_hash;
    }
    pub fn scratchPubkey(sc: u8) u16 {
        ziguard.assert(sc == 20, "INV-MSN-109: scratchPubkey");
        return env.in_pubkey;
    }
    pub fn scratchVerifyPubkey(sc: u8) u16 {
        ziguard.assert(sc == 20, "INV-MSN-109: scratchVerifyPubkey");
        return env.verify_pk_selected;
    }
    pub fn selectVerifyPubkey(sc: u8, st: *const MockMissionState) void {
        ziguard.assert(sc == 20, "INV-MSN-109: selectVerifyPubkey");
        env.verify_pk_selected = if (st.sealed and st.has_pubkey)
            st.principal_pubkey
        else
            env.in_pubkey;
    }
    pub fn computeProposalHash(sc: u8) u16 {
        ziguard.assert(sc == 20, "INV-MSN-109: computeProposalHash");
        return env.proposal_hash;
    }
    pub fn setScratchTally(sc: u8, _: policy.TallyResult) void {
        ziguard.assert(sc == 20, "INV-MSN-109: setScratchTally");
    }
    pub fn markScratchSealed(sc: u8) void {
        ziguard.assert(sc == 20, "INV-MSN-109: markScratchSealed");
    }
    pub fn acquireTreeRoot(g: u8) ?u8 {
        ziguard.assert(g == 1, "INV-MSN-109: acquireTreeRoot");
        if (env.fail_root) return null;
        env.root_refs += 1;
        return 2;
    }
    pub fn releaseRef(r: u8) void {
        ziguard.assert(r == 2, "INV-MSN-109: release root ref");
        env.root_refs -= 1;
    }
    pub fn readTime() u64 {
        return env.now_tick;
    }
    pub fn loadLastFailedSigTick(g: u8) u64 {
        ziguard.assert(g == 1, "INV-MSN-109: load fail tick");
        return env.last_fail_tick;
    }
    pub fn storeLastFailedSigTick(g: u8, tick: u64) void {
        ziguard.assert(g == 1, "INV-MSN-109: store fail tick");
        env.last_fail_tick = tick;
    }
    pub fn acquireMissionLock() u8 {
        ziguard.assert(env.lock_depth == 0, "INV-MSN-109: non-reentrant lock");
        env.lock_depth += 1;
        env.lock_acquires += 1;
        if (env.lock_acquires == 2 and env.concurrent_version_bump) {
            env.mstate.version +|= 1;
        }
        return 30;
    }
    pub fn releaseMissionLock(guard: u8) void {
        ziguard.assert(guard == 30 and env.lock_depth == 1, "INV-MSN-109: rel");
        env.lock_depth -= 1;
    }
    pub fn lockState(guard: u8) *MockMissionState {
        ziguard.assert(guard == 30 and env.lock_depth == 1, "INV-MSN-109: st");
        return &env.mstate;
    }
    pub fn isCharterSealed() bool {
        return env.charter_sealed;
    }
    pub fn hasCharterQuorumOp(cid: U, op: iface.CharterRatifyOp) bool {
        const ok = cid == guest.CID_SELF and op == .amend_charter;
        ziguard.assert(ok, "INV-MSN-111: charter amend quorum op");
        return env.charter_amend_quorum;
    }
    pub fn rootHasStewardChild(r: u8) bool {
        ziguard.assert(r == 2, "INV-MSN-111: rootHasStewardChild");
        return env.root_has_steward;
    }
    pub fn syncCharterFromMission(
        ch_h: u16,
        hs: bool,
        ws: bool,
        cs: bool,
        qr: u8,
        qt: u8,
        sb: u8,
    ) charter.state.SealError!void {
        const m = env.in_meta;
        ziguard.assert(
            env.lock_depth == 1 and env.barrier_depth == 1 and
                ch_h == env.in_charter_hash and hs == env.root_has_steward and
                ws == env.mstate.sealed and cs == env.is_steward and
                qr == m.quorum_required and qt == m.quorum_total and
                sb == m.standby_replicas,
            "INV-MSN-111: syncCharterFromMission forwards exact 7 args",
        );
        env.sync_calls += 1;
        if (env.fail_sync_charter) return error.NeedQuorum;
    }
    pub fn beginSealBarrier() void {
        env.barrier_depth += 1;
    }
    pub fn endSealBarrier() void {
        env.barrier_depth -= 1;
    }
    pub fn tallyVotes(r: u8, h: u16, cut: U, use_s: bool) policy.TallyResult {
        ziguard.assert(
            r == 2 and env.lock_depth == 1 and h == env.proposal_hash and
                cut == env.mstate.sealed_guest_id_floor and use_s,
            "INV-MSN-111: tallyVotes forwards exact proposal, floor, sealed",
        );
        const ok = if (env.lock_acquires <= 1) env.t_ok1 else env.t_ok2;
        const app: u64 = if (ok) 67 else 66;
        return .{ .eligible_stake_pages = 100, .approved_stake_pages = app };
    }
    pub fn clearTreeVotes(r: u8) void {
        ziguard.assert(r == 2 and env.lock_depth == 1, "INV-MSN-111: clear");
        env.clear_votes_calls += 1;
    }
    pub fn snapshotTreeStake(r: u8) void {
        ziguard.assert(r == 2 and env.lock_depth == 1, "INV-MSN-111: snap");
        env.snapshot_stake_calls += 1;
    }
    pub fn verifyMlDsa87(g: u8, sc: u8) bool {
        const ok = g == 1 and sc == 20 and env.lock_depth == 0;
        ziguard.assert(ok, "INV-MSN-111: verify runs outside mission lock");
        env.verify_calls += 1;
        return env.sig_valid;
    }
    pub fn hasUnisolatedDmaGuest(r: u8) bool {
        ziguard.assert(r == 2, "INV-MSN-111: dma check on root");
        return if (env.barrier_depth == 0) env.dma_pre else env.dma_in_barrier;
    }
    pub fn revokeParentForeignMaps(r: u8) void {
        ziguard.assert(r == 2 and env.barrier_depth == 1, "INV-MSN-111: rev");
        env.revoke_calls += 1;
    }
    pub fn captureAllStewardsForRoot(r: u8) anyerror!void {
        ziguard.assert(r == 2 and env.barrier_depth == 1, "INV-MSN-111: cap");
        if (env.fail_capture) return error.CaptureFailed;
    }
    pub fn peekLastGuestId() U {
        return env.last_guest_id;
    }
};

pub export fn proof_mission_seal_security_and_rollback() void {
    const F = iface.MissionFlags;
    const M = std.math.maxInt(u32);
    const E_OK = sbi.SBI_SUCCESS;
    const E_DEN = sbi.SBI_ERR_DENIED;
    const E_ADDR = sbi.SBI_ERR_INVALID_ADDRESS;
    const a0 = ziguard.any(U);
    const a1 = ziguard.anyRange(U, 0, 1);
    const m_sealed = ziguard.any(bool);
    const cur_ver = ziguard.anyRange(u32, 1, 3);
    const init_pk: u16 = if (m_sealed) 0x1234 else 0;
    const anyR = ziguard.anyRange;
    const ver: u32 = if (ziguard.any(bool)) M else anyR(u32, 0, 4);
    const qtot: u8 = if (ziguard.any(bool)) 63 else anyR(u8, 0, 4);
    const pk: u16 = if (ziguard.any(bool)) 0x1234 else anyR(u16, 0, 2);
    const last_fail = anyR(u64, 0, 1_500_000);
    env = .{
        .mstate = .{
            .sealed = m_sealed,
            .has_pubkey = m_sealed,
            .principal_pubkey = init_pk,
            .version = cur_ver,
        },
        .a0 = a0,
        .a1 = a1,
        .page_w = .{ ziguard.any(bool), ziguard.any(bool), ziguard.any(bool) },
        .containment_ok = ziguard.any(bool),
        .has_parent = ziguard.any(bool),
        .is_steward = ziguard.any(bool),
        .root_id = ziguard.anyRange(U, 1, 6),
        .last_guest_id = ziguard.anyRange(U, 1, 6),
        .now_tick = ziguard.anyRange(u64, 0, 2_000_000),
        .last_fail_tick = last_fail,
        .fail_alloc = ziguard.any(bool),
        .fail_copy_from = ziguard.any(bool),
        .fail_copy_to = ziguard.any(bool),
        .fail_root = ziguard.any(bool),
        .charter_sealed = ziguard.any(bool),
        .charter_amend_quorum = ziguard.any(bool),
        .root_has_steward = ziguard.any(bool),
        .sig_valid = ziguard.any(bool),
        .dma_pre = ziguard.any(bool),
        .dma_in_barrier = ziguard.any(bool),
        .fail_capture = ziguard.any(bool),
        .concurrent_version_bump = ziguard.any(bool),
        .fail_sync_charter = ziguard.any(bool),
        .in_meta = .{
            .version = ver,
            .min_total_replicas = anyR(u32, 0, 4),
            .flags = anyR(u32, 0, 15),
            .stake_quorum_pct = anyR(u8, 0, 101),
            .max_stepdown_pct = anyR(u8, 0, 101),
            .quorum_required = anyR(u8, 0, 4),
            .quorum_total = qtot,
            .standby_replicas = anyR(u8, 0, 64),
        },
        .in_charter_hash = anyR(u16, 0, 2),
        .in_pubkey = pk,
        .proposal_hash = anyR(u16, 1, 5),
        .t_ok1 = ziguard.any(bool),
        .t_ok2 = ziguard.any(bool),
    };

    seal.handleSealMissionWith(MockSealOps, 1, 1, a0, a1);

    const e = env;
    const meta = e.in_meta;
    const p2 = (a0 & ~(physmem.PageSize - 1)) +% (2 * physmem.PageSize);
    const end_opt = std.math.add(U, a0, @sizeOf(iface.MissionArgs) - 1) catch
        null;
    const spans_3 = if (end_opt) |end| (p2 != 0 and p2 <= end) else false;
    const range_ok = end_opt != null and e.page_w[0] and e.page_w[1] and
        (!spans_3 or e.page_w[2]);
    const cq = meta.quorum_required != 0 or meta.quorum_total != 0;
    const meta_ok = meta.version > 0 and meta.version < M and
        meta.stake_quorum_pct >= 1 and meta.stake_quorum_pct <= 100 and
        meta.max_stepdown_pct <= 100 and meta.standby_replicas <= 62 and
        (!cq or (meta.quorum_required >= 1 and
            meta.quorum_required <= meta.quorum_total and
            meta.quorum_total <= 62));
    const rg_step = meta.min_total_replicas > 0 and
        (meta.min_total_replicas >= 3 or
            @as(u64, 3 - meta.min_total_replicas) * 100 <= 3 * 34);
    const rg_ok = (meta.flags & F.PROTECT_REPLICAS) != 0 and
        meta.max_stepdown_pct <= 34 and meta.stake_quorum_pct >= 67 and
        rg_step and (meta.flags & F.FORBID_UNRATIFIED_ENCRYPT) != 0 and
        (meta.flags & (F.DESTRUCTIVE_ENCRYPT | F.DESTRUCTIVE_WIPE)) == 0;
    const cool = e.now_tick > 0 and last_fail != 0 and
        e.now_tick -| last_fail < seal.FAILED_SIG_COOLDOWN_TICKS;
    const pre_cool = !e.fail_alloc and !e.fail_copy_from and meta_ok and
        e.in_charter_hash != 0 and e.in_pubkey != 0 and !e.fail_root;
    const sf = a1 != 0 and e.verify_calls == 1 and !e.sig_valid;
    const ft = if (e.now_tick > 0) e.now_tick else last_fail;
    const leaf = e.has_parent and !e.is_steward;
    const bump = e.lock_acquires >= 2 and e.concurrent_version_bump;
    ziguard.assert(
        e.replied and e.scratch_allocs == 0 and e.root_refs == 0 and
            e.lock_depth == 0 and e.barrier_depth == 0 and
            (!sf or (e.reply_err == E_DEN and e.last_fail_tick == ft)),
        "INV-MSN-109: balanced resources and cooldown tick on sig fail",
    );
    const committed = (e.reply_err == E_OK) or
        (e.copy_to_calls == 1 and e.fail_copy_to);
    if (a1 == 0) {
        const q_ok = e.query_routed == 1 and e.sync_calls == 0;
        ziguard.assert(q_ok, "INV-MSN-109: a1==0 routes to queryMissionState");
    } else if (!e.containment_ok or leaf) {
        const exp_v: u8 = @intFromBool(e.containment_ok);
        ziguard.assert(
            e.reply_err == E_DEN and e.violations == exp_v and
                e.page_checks == 0 and e.sync_calls == 0,
            "INV-MSN-110: containment or non-steward leaf rejected early",
        );
    } else if (!range_ok or (cool and pre_cool)) {
        const exp_e = if (!range_ok) E_ADDR else E_DEN;
        ziguard.assert(
            e.reply_err == exp_e and e.lock_acquires == 0 and
                e.verify_calls == 0 and e.sync_calls == 0,
            "INV-MSN-110: unwritable MissionArgs or active cooldown rejected",
        );
    } else if (committed) {
        const exp_e = if (e.fail_copy_to) E_ADDR else E_OK;
        const role_ok = if (m_sealed)
            (e.in_pubkey == 0x1234 and meta.version > cur_ver and rg_ok and
                e.t_ok1 and e.t_ok2)
        else if (e.charter_sealed)
            (e.is_steward and e.charter_amend_quorum)
        else
            !e.has_parent;
        const st = e.mstate;
        const fields_ok = st.charter_hash == e.in_charter_hash and
            st.principal_pubkey == e.in_pubkey and
            st.min_total_replicas == meta.min_total_replicas and
            st.flags == meta.flags and
            st.stake_quorum_pct == meta.stake_quorum_pct and
            st.max_stepdown_pct == meta.max_stepdown_pct;
        ziguard.assert(
            e.reply_err == exp_e and meta_ok and range_ok and role_ok and
                pre_cool and !cool and e.sig_valid and !e.dma_pre and
                !e.dma_in_barrier and !e.fail_capture and
                !e.fail_sync_charter and
                !(m_sealed and e.concurrent_version_bump) and st.sealed and
                st.has_pubkey and fields_ok and st.version == meta.version and
                st.sealed_guest_id_floor == @max(e.root_id, e.last_guest_id) and
                st.last_voted_proposal_hash == 0 and e.last_fail_tick == 0 and
                e.clear_votes_calls == 1 and e.snapshot_stake_calls == 1 and
                e.revoke_calls == 1,
            "INV-MSN-111: commit enforces meta, guard, sig, DMA, sync, state",
        );
    } else {
        const exp_ver = if (bump) cur_ver +| 1 else cur_ver;
        ziguard.assert(
            (!(m_sealed and !rg_ok) or e.verify_calls == 0) and
                e.mstate.sealed == m_sealed and
                e.mstate.principal_pubkey == init_pk and
                e.mstate.version == exp_ver and e.clear_votes_calls == 0 and
                e.snapshot_stake_calls == 0,
            "INV-MSN-112: failed SEAL_MISSION rolls back atomically",
        );
    }

    ziguard.cover(a1 == 0);
    ziguard.cover(a1 == 1 and leaf and e.containment_ok);
    ziguard.cover(a1 == 1 and e.containment_ok and !e.has_parent and !range_ok);
    ziguard.cover(a1 == 1 and cool and pre_cool and e.reply_err == E_DEN);
    ziguard.cover(sf and e.now_tick > 0);
    ziguard.cover(e.reply_err == E_OK and !m_sealed and !e.charter_sealed);
    ziguard.cover(e.reply_err == E_OK and m_sealed);
    ziguard.cover(a1 == 1 and e.sync_calls == 1 and e.fail_sync_charter);
    ziguard.cover(a1 == 1 and m_sealed and bump);
}
