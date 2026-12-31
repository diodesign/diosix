// Steward reset and Standby Root failover for Guest VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../hal.zig");
const atomic = @import("../atomic.zig");
const guest_mod = @import("../guest.zig");
const vcore = @import("../vcore.zig");
const lineage = @import("lineage.zig");
const pcore = @import("../pcore.zig");
const quota_mod = @import("quota.zig");
const plan = @import("failover/plan.zig");
pub const reparent = @import("failover/reparent.zig");
const sbi = @import("interface").sbi;

var failover_lock = atomic.SpinLock.init();

fn acquireFailoverLock() usize {
    while (true) {
        pcore.serviceLocalStage2Shootdown();
        if (failover_lock.tryLock()) |flags| return flags;
        std.atomic.spinLoopHint();
    }
}

/// Returns true iff a vCore snapshot is still executing or queued and must
/// finish draining before a Steward golden reset proceeds (DSX-024).
pub fn isVcoreActiveForReset(
    state: vcore.VirtualCoreState,
    is_native: bool,
    has_running_cpu: bool,
    is_queued: bool,
) bool {
    if (state != .stopped) return true;
    return is_native and (has_running_cpu or is_queued);
}

/// Resolves the Steward entry point after golden reload: honors an explicit
/// non-zero override, otherwise restores the verified golden entry point.
pub fn resolveStewardResetEntry(
    override_entry: usize,
    restored_entry: usize,
) usize {
    return if (override_entry != 0) override_entry else restored_entry;
}

/// Returns true iff a direct child qualifies as a healthy warm Standby Root.
pub fn isStandbyCandidate(
    is_standby_root: bool,
    state: guest_mod.GuestState,
    own_mode: sbi.ContainmentMode,
) bool {
    return is_standby_root and state == .valid and own_mode != .jail;
}

/// State-machine kernel for non-destructive Steward reset (DSX-024):
/// stops vCores outside `golden_busy`, re-verifies quiescence under lock,
/// fails closed on `.dying` or golden reload error, and releases `golden_busy`
/// on every exit path.
pub fn resetStewardWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    override_entry: usize,
) Ops.Err!void {
    while (true) {
        Ops.stopVcores(ctx);
        Ops.acquireGoldenOp(ctx);
        if (!Ops.hasAnyActiveVcore(ctx)) break;
        Ops.releaseGoldenOp(ctx);
    }
    defer Ops.releaseGoldenOp(ctx);

    if (Ops.loadState(ctx) == .dying) return error.GuestDying;
    const restored = try Ops.wipeAndReloadLocked(ctx);
    Ops.recordResetAndClearQueues(ctx);
    const entry = resolveStewardResetEntry(override_entry, restored.entry);
    Ops.resetForRun(ctx, entry, restored.dtb);
}

/// Atomic Standby Root promotion and handoff protocol (DSX-007 / DSX-029):
/// verifies eligibility, quiesces concurrent mutations under `failover_lock`,
/// pre-checks handle capacity, detaches Standby and promotes quota ceilings
/// BEFORE reparenting surviving children (preventing double-parentage and
/// `old_root.used_vcpus` double-debit), rolls back Standby detach + quotas if
/// reparenting fails, updates subtree depths, explicitly revokes old-root trust
/// BEFORE granting Standby trust and swapping the active root, and invokes
/// remote stop + TLB shootdown strictly OUTSIDE `failover_lock`.
pub fn executePromoteHandoffWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
) Ops.Err!void {
    {
        const lock_tok = Ops.lockFailover(ctx);
        defer Ops.unlockFailover(ctx, lock_tok);

        if (!plan.canPromoteStandby(Ops.buildPrecheck(ctx))) {
            return error.InvalidParam;
        }

        Ops.setReparentingFlags(ctx, true);
        defer Ops.setReparentingFlags(ctx, false);

        if (!Ops.quiesceAndRecheckLocked(ctx)) return error.InvalidParam;

        const cap = Ops.measureCapacityLocked(ctx);
        if (!plan.hasSlotCapacity(
            lineage.MAX_CHILD_HANDLES,
            cap.used_slots,
            cap.need_slots,
        )) return error.QuotaExceeded;

        Ops.detachStandbyAndPromoteQuotas(ctx);
        Ops.reparentAllChildrenAndRemap(ctx) catch |e| {
            Ops.rollbackStandbyDetachAndQuotas(ctx);
            return e;
        };
        Ops.updateSubtreeDepths(ctx);
        Ops.revokeOldRootTrust(ctx);
        Ops.grantStandbyTrustAndSwapRoot(ctx);
    }
    Ops.stopAndDropOldRootOutsideLock(ctx);
}

fn guestHasAnyActiveVcore(self: *guest_mod.Guest) bool {
    const vs = self.vcores_lock.lock();
    defer self.vcores_lock.unlock(vs);
    var it = self.vcores.start;
    while (it) |node| : (it = node.next) {
        const vc = node.contents;
        const has_cpu = hal.backend == .native and vc.getRunningCpu() != null;
        const queued = hal.backend == .native and
            @atomicLoad(bool, &vc.is_queued, .acquire);
        if (isVcoreActiveForReset(
            vc.getState(),
            hal.backend == .native,
            has_cpu,
            queued,
        )) return true;
    }
    return false;
}

const GuestResetOps = struct {
    pub const Ctx = *guest_mod.Guest;
    pub const Err = guest_mod.golden_mod.GoldenError;
    pub fn stopVcores(g: Ctx) void {
        g.stop();
    }
    pub fn acquireGoldenOp(g: Ctx) void {
        guest_mod.golden_mod.acquireGoldenOp(g);
    }
    pub fn releaseGoldenOp(g: Ctx) void {
        guest_mod.golden_mod.releaseGoldenOp(g);
    }
    pub const hasAnyActiveVcore = guestHasAnyActiveVcore;
    pub fn loadState(g: Ctx) guest_mod.GuestState {
        return g.loadState();
    }
    pub fn wipeAndReloadLocked(
        g: Ctx,
    ) Err!guest_mod.golden_mod.RestoredBootState {
        return guest_mod.golden_mod.wipeAndReloadStewardLocked(g);
    }
    pub fn recordResetAndClearQueues(g: Ctx) void {
        quota_mod.atomicAddUsize(&g.steward_reset_count, 1);
        @import("../sbi/mission.zig").clearGuestMissionVote(g);
        g.events.clear();
        g.security_events.clear();
        g.net_rx.clear();
        g.whisper_rx.clear();
        g.console_tx.clear();
    }
    pub fn resetForRun(g: Ctx, entry: usize, dtb: usize) void {
        _ = g.tryResetForRun(entry, dtb);
    }
};

/// Non-destructively reset a Steward VM back to its SHA-384-verified golden
/// image and boot entry point without disturbing any of its child Leaf VMs.
pub fn resetSteward(self: *guest_mod.Guest, override_entry: usize) !void {
    return resetStewardWith(GuestResetOps, self, override_entry);
}

/// Acquire a refcounted handle to a healthy warm Standby Root VM among this
/// Root VM's direct children. Caller MUST invoke `releaseRef()` on non-null.
pub fn acquireStandbyRoot(self: *guest_mod.Guest) ?*guest_mod.Guest {
    const s = self.tree_lock.lock();
    defer self.tree_lock.unlock(s);
    var it = self.children.start;
    while (it) |node| : (it = node.next) {
        const child = node.contents;
        const c_mode = guest_mod.containment_mod.loadGuestOwnMode(child);
        if (isStandbyCandidate(
            child.loadStandbyRoot(),
            child.loadState(),
            c_mode,
        ) and child.tryAcquireRef()) {
            return child;
        }
    }
    return null;
}

fn loadUsize(p: *const usize) usize {
    return @atomicLoad(usize, p, .acquire);
}
fn storeUsize(p: *usize, v: usize) void {
    @atomicStore(usize, p, v, .release);
}
fn loadU32(p: *const u32) u32 {
    return @atomicLoad(u32, p, .acquire);
}
fn storeU32(p: *u32, v: u32) void {
    @atomicStore(u32, p, v, .release);
}

const GuestNode = @import("../dsa.zig").LinkedList(*guest_mod.Guest).Node;

const StandbyDetachSnapshot = struct {
    stby_node: ?*GuestNode = null,
    stby_orig_cid: usize = 0,
    delta_pcpu: u32 = 0,
    delta_ram: usize = 0,
    delta_vcpus: usize = 0,
    stby_pcpu_quota: u32 = 0,
    stby_committed_pcpu: u32 = 0,
    stby_max_ram: usize = 0,
    stby_max_vcpus: usize = 0,
    stby_current_depth: usize = 0,
    stby_max_child_depth: usize = 0,
    stby_max_descendants: usize = 0,
};

const CapCount = struct { used_slots: usize, need_slots: usize };

const PromoteCtx = struct {
    old_root: *guest_mod.Guest,
    standby: *guest_mod.Guest,
    snap: StandbyDetachSnapshot = .{},
    inherited_delegate: bool = false,
    inherited_passthrough: bool = false,
};

const GuestPromoteOps = struct {
    pub const Ctx = *PromoteCtx;
    pub const Err = anyerror;

    pub fn lockFailover(_: Ctx) usize {
        return acquireFailoverLock();
    }
    pub fn unlockFailover(_: Ctx, flags: usize) void {
        failover_lock.unlock(flags);
    }
    pub fn buildPrecheck(c: Ctx) plan.PromotionPrecheck {
        return .{
            .old_root_active = c.old_root.isActiveRoot(),
            .old_root_has_parent = c.old_root.hasParent(),
            .standby_is_standby_root = c.standby.loadStandbyRoot(),
            .standby_valid = c.standby.loadState() == .valid,
            .standby_parent_is_old_root = c.standby.loadParent() == c.old_root,
            .standby_jailed = guest_mod.containment_mod.loadGuestOwnMode(
                c.standby,
            ) == .jail,
        };
    }
    pub fn setReparentingFlags(c: Ctx, val: bool) void {
        if (val) {
            c.old_root.failover_reparenting.store(true, .seq_cst);
            c.standby.failover_reparenting.store(true, .seq_cst);
        } else {
            c.old_root.failover_reparenting.store(false, .release);
            c.standby.failover_reparenting.store(false, .release);
        }
    }
    pub fn quiesceAndRecheckLocked(c: Ctx) bool {
        const oq = c.old_root.quota_lock.lock();
        const sq = c.standby.quota_lock.lock();
        const ok = c.old_root.loadState() == .valid and
            c.standby.loadState() == .valid and
            c.standby.loadParent() == c.old_root;
        c.standby.quota_lock.unlock(sq);
        c.old_root.quota_lock.unlock(oq);
        return ok;
    }
    pub fn measureCapacityLocked(c: Ctx) CapCount {
        const need_slots = blk: {
            const s = c.old_root.tree_lock.lock();
            defer c.old_root.tree_lock.unlock(s);
            break :blk reparent.countTransferableChildrenLocked(
                c.old_root,
                c.standby,
            );
        };
        const used_slots = blk: {
            const s = c.standby.tree_lock.lock();
            defer c.standby.tree_lock.unlock(s);
            break :blk reparent.countUsedChildHandlesLocked(c.standby);
        };
        return .{ .used_slots = used_slots, .need_slots = need_slots };
    }
    pub fn detachStandbyAndPromoteQuotas(c: Ctx) void {
        const old_root = c.old_root;
        const standby = c.standby;
        c.snap.stby_orig_cid = standby.local_cid;
        old_root.freeChildHandle(standby);
        {
            const s = old_root.tree_lock.lock();
            defer old_root.tree_lock.unlock(s);
            if (standby.child_node) |stby_node| {
                old_root.children.remove(stby_node);
                standby.child_node = null;
                c.snap.stby_node = stby_node;
            }
        }
        {
            const oq = old_root.quota_lock.lock();
            const sq = standby.quota_lock.lock();
            defer {
                standby.quota_lock.unlock(sq);
                old_root.quota_lock.unlock(oq);
            }
            const oqu = &old_root.quotas;
            const squ = &standby.quotas;
            const old_pcpu = loadU32(&oqu.delegated_pcpu_pct);
            const old_ram = loadUsize(&oqu.delegated_ram_pages);
            const old_vc = loadUsize(&oqu.used_vcpus);
            c.snap.stby_pcpu_quota = loadU32(&squ.pcpu_quota_pct);
            c.snap.stby_committed_pcpu = loadU32(&squ.committed_pcpu_pct);
            c.snap.stby_max_ram = loadUsize(&squ.max_ram_pages);
            c.snap.stby_max_vcpus = loadUsize(&squ.max_vcpus);
            c.snap.stby_current_depth = loadUsize(&squ.current_depth);
            c.snap.stby_max_child_depth = loadUsize(&squ.max_child_depth);
            c.snap.stby_max_descendants = loadUsize(&squ.max_descendants);

            @atomicStore(?*guest_mod.Guest, &standby.parent, null, .release);
            quota_mod.promoteStandbyQuotas(old_root, standby);
            c.snap.delta_pcpu = old_pcpu -| loadU32(&oqu.delegated_pcpu_pct);
            c.snap.delta_ram = old_ram -| loadUsize(&oqu.delegated_ram_pages);
            c.snap.delta_vcpus = old_vc -| loadUsize(&oqu.used_vcpus);
            storeUsize(&squ.current_depth, 0);
            reparent.copyAtomicUsize(
                &squ.max_child_depth,
                &oqu.max_child_depth,
            );
            reparent.copyAtomicUsize(
                &squ.max_descendants,
                &oqu.max_descendants,
            );
        }
    }
    pub fn rollbackStandbyDetachAndQuotas(c: Ctx) void {
        const old_root = c.old_root;
        const standby = c.standby;
        const snap = c.snap;
        {
            const oq = old_root.quota_lock.lock();
            const sq = standby.quota_lock.lock();
            defer {
                standby.quota_lock.unlock(sq);
                old_root.quota_lock.unlock(oq);
            }
            const oqu = &old_root.quotas;
            const squ = &standby.quotas;
            @atomicStore(
                ?*guest_mod.Guest,
                &standby.parent,
                old_root,
                .release,
            );
            storeU32(&squ.pcpu_quota_pct, snap.stby_pcpu_quota);
            storeU32(&squ.committed_pcpu_pct, snap.stby_committed_pcpu);
            storeUsize(&squ.max_ram_pages, snap.stby_max_ram);
            storeUsize(&squ.max_vcpus, snap.stby_max_vcpus);
            storeUsize(&squ.current_depth, snap.stby_current_depth);
            storeUsize(&squ.max_child_depth, snap.stby_max_child_depth);
            storeUsize(&squ.max_descendants, snap.stby_max_descendants);
            quota_mod.atomicAddU32(&oqu.delegated_pcpu_pct, snap.delta_pcpu);
            quota_mod.atomicAddUsize(&oqu.delegated_ram_pages, snap.delta_ram);
            const cur_sv = loadUsize(&squ.used_vcpus);
            quota_mod.atomicAddUsize(
                &oqu.used_vcpus,
                @min(snap.delta_vcpus, cur_sv),
            );
        }
        {
            const s = old_root.tree_lock.lock();
            defer old_root.tree_lock.unlock(s);
            reparent.restoreExactCidLocked(
                old_root,
                standby,
                snap.stby_orig_cid,
            );
            if (c.snap.stby_node) |stby_node| {
                stby_node.next = null;
                stby_node.previous = null;
                old_root.children.pushStart(stby_node);
                standby.child_node = stby_node;
                c.snap.stby_node = null;
            }
        }
    }
    pub fn reparentAllChildrenAndRemap(c: Ctx) !void {
        return reparent.reparentAllChildrenAndRemap(c.old_root, c.standby);
    }
    pub fn updateSubtreeDepths(c: Ctx) void {
        reparent.updateSubtreeDepth(c.standby, 0);
    }
    pub fn revokeOldRootTrust(c: Ctx) void {
        c.inherited_delegate = c.old_root.loadCanDelegatePassthrough();
        c.inherited_passthrough = c.old_root.loadHostPassthrough();
        c.old_root.storeTrusted(false);
        c.old_root.storeCanDelegatePassthrough(false);
        c.old_root.storeHostPassthrough(false);
    }
    pub fn grantStandbyTrustAndSwapRoot(c: Ctx) void {
        const standby = c.standby;
        if (c.snap.stby_node) |stby_node| {
            c.old_root.allocator.destroy(stby_node);
            c.snap.stby_node = null;
        }
        standby.storeStandbyRoot(false);
        standby.storeVotingStake(false);
        guest_mod.containment_mod.setGuestContainmentMode(standby, .normal);
        standby.setNetIsolated(false);
        standby.setNetUpstreamCid(0);
        standby.ctrl_rx.clear();
        standby.local_cid = sbi.CID_SELF;
        standby.vsock.guest_cid = sbi.CID_SELF;
        standby.storeTrusted(true);
        standby.storeCanDelegatePassthrough(c.inherited_delegate);
        standby.storeHostPassthrough(c.inherited_passthrough);
        _ = guest_mod.casGlobalRootVm(c.old_root, standby);
    }
    pub fn stopAndDropOldRootOutsideLock(c: Ctx) void {
        c.old_root.stop();
        c.old_root.dropTrust();
    }
};

/// Promote a designated Standby Root VM (`standby`) to replace `old_root` as
/// the active top-of-tree VM (`CID 1`, `parent = null`, `is_trusted = true`).
pub fn promoteStandbyRoot(
    old_root: *guest_mod.Guest,
    standby: *guest_mod.Guest,
) !void {
    var ctx = PromoteCtx{ .old_root = old_root, .standby = standby };
    return executePromoteHandoffWith(GuestPromoteOps, &ctx);
}

pub fn testPromoteBypassCap(
    old_root: *guest_mod.Guest,
    standby: *guest_mod.Guest,
    comptime on_commit: ?fn (*guest_mod.Guest, *guest_mod.Guest) void,
) !void {
    comptime std.debug.assert(@import("builtin").is_test);
    const B = GuestPromoteOps;
    const Ops = struct {
        pub const Ctx = *PromoteCtx;
        pub const Err = anyerror;
        pub const lockFailover = B.lockFailover;
        pub const unlockFailover = B.unlockFailover;
        pub const buildPrecheck = B.buildPrecheck;
        pub const setReparentingFlags = B.setReparentingFlags;
        pub const quiesceAndRecheckLocked = B.quiesceAndRecheckLocked;
        pub fn measureCapacityLocked(_: Ctx) CapCount {
            return .{ .used_slots = 0, .need_slots = 0 };
        }
        pub const detachStandbyAndPromoteQuotas =
            B.detachStandbyAndPromoteQuotas;
        pub const rollbackStandbyDetachAndQuotas =
            B.rollbackStandbyDetachAndQuotas;
        pub fn reparentAllChildrenAndRemap(c: Ctx) !void {
            return reparent.testReparentWithCommit(
                c.old_root,
                c.standby,
                on_commit,
            );
        }
        pub const updateSubtreeDepths = B.updateSubtreeDepths;
        pub const revokeOldRootTrust = B.revokeOldRootTrust;
        pub const grantStandbyTrustAndSwapRoot = B.grantStandbyTrustAndSwapRoot;
        pub const stopAndDropOldRootOutsideLock =
            B.stopAndDropOldRootOutsideLock;
    };
    var ctx = PromoteCtx{ .old_root = old_root, .standby = standby };
    return executePromoteHandoffWith(Ops, &ctx);
}

test {
    _ = plan;
    _ = reparent;
    _ = @import("failover/tests.zig");
    _ = @import("failover/tests_ha.zig");
    _ = @import("failover/tests/rollback.zig");
    std.testing.refAllDecls(@This());
}
