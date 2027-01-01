// Diosix SBI child guest lifecycle, creation, quota, and start handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const passthrough = @import("../../passthrough.zig");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../../vcore.zig");
const guest = @import("../../guest.zig");
const loader = @import("../../loader.zig");
const sbi_core = @import("../../sbi.zig");
const charter = @import("../charter.zig");
const ipc = @import("../ipc.zig");
const pcore = @import("../../pcore.zig");
const interface = @import("interface").sbi;

pub const run = @import("lifecycle/run.zig");
pub const handleSetQuota = @import("quota.zig").handleSetQuota;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;
const Guest = guest.Guest;

inline fn reply(vc: *VCore, ctx: *ThreadCtx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

/// Revokes parent foreign maps for confidential/steward/standby children,
/// captures Steward golden image, and queues the primary vCore. Clears
/// `confidential_locking` on every error path.
pub fn launchPreparedChildWith(
    comptime Ops: type,
    parent: Ops.GuestPtr,
    child: Ops.GuestPtr,
    entry: usize,
    dtb: usize,
) isize {
    const rev = Ops.isConfidential(child) or Ops.isSteward(child) or
        Ops.isStandbyRoot(child);
    if (rev) {
        Ops.setConfidentialLocking(child, true);
        Ops.revokeParentForeignMaps(parent, child);
    }
    Ops.probeBackingFromBootRam(child);
    if (Ops.isSteward(child)) {
        Ops.captureStewardGolden(child, entry, dtb) catch {
            if (rev) Ops.setConfidentialLocking(child, false);
            return sbi_core.SBI_ERR_FAILED;
        };
    }
    if (!Ops.tryResetAndQueuePrimary(child, entry, dtb)) {
        if (rev) Ops.setConfidentialLocking(child, false);
        return sbi_core.SBI_ERR_DENIED;
    }
    return sbi_core.SBI_SUCCESS;
}

/// `DIOSIX.TERMINATE` handler parameterized over runtime operations.
pub fn handleTerminateWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    target_cid: usize,
    exit_code: usize,
) void {
    if (target_cid == guest.CID_SELF) {
        Ops.terminateOrRestartSelf(g, exit_code);
        return;
    }
    if (target_cid == guest.CID_PARENT) {
        Ops.recordViolation(g, interface.DIOSIX.TERMINATE, target_cid);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (target_cid >= guest.CID_FIRST_CHILD) {
        const child = Ops.acquireGuestByCid(g, target_cid) orelse {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        };
        defer Ops.releaseRef(child);

        const ok = (!Ops.isSteward(child) and !Ops.isStandbyRoot(child)) or
            Ops.checkAndConsumeQuorumOp(target_cid, .root_terminate_steward);
        if (!ok) {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        Ops.setAutoReap(child, false);
        Ops.terminateWithCode(child, exit_code);
        Ops.deinitChild(child);
        Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
        return;
    }
    Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
}

/// `DIOSIX.START` handler parameterized over runtime operations.
pub fn handleStartWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
) void {
    if (!Ops.enforceStartContainment(g)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const sargs = Ops.readStartArgs(g, a0) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if ((sargs.entry_point & 1) != 0 or (sargs.dtb_ptr & 3) != 0) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const req_entry = std.math.cast(usize, sargs.entry_point) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const req_dtb = std.math.cast(usize, sargs.dtb_ptr) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const cid = std.math.cast(usize, sargs.child_id) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const child = Ops.acquireGuestByCid(g, cid) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    defer Ops.releaseRef(child);

    if (cid < guest.CID_FIRST_CHILD or !Ops.isDirectChild(g, child)) {
        Ops.recordViolation(g, interface.DIOSIX.START, cid);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const arch = Ops.targetArch(child);
    if (arch == .aarch64 or arch == .x86_64) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
        return;
    }
    if (((Ops.isSteward(child) or Ops.isStandbyRoot(child)) and
        Ops.isCharterSealed()) or
        (Ops.isConfidential(child) and Ops.hasAnyVcoreStarted(child)))
    {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (Ops.isUnconfiguredUntrustedPmp(child)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    Ops.stopChild(child);
    Ops.invalidateRemoteStage2Tlbs();
    const entry: usize = if (req_entry != 0)
        req_entry
    else
        Ops.initialEntryPoint(child);
    const dtb: usize = if (req_dtb != 0 or req_entry != 0)
        req_dtb
    else
        Ops.initialDtbPtr(child);
    const rc = launchPreparedChildWith(Ops, g, child, entry, dtb);
    if (rc != sbi_core.SBI_SUCCESS) {
        Ops.reply(vc, ctx, rc, 0);
        return;
    }
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, Ops.localCid(child));
}

const NativeLifecycleOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *ThreadCtx;
    pub const GuestPtr = *Guest;
    const G = GuestPtr;

    pub const reply = @import("lifecycle.zig").reply;
    pub fn enforceRunContainment(g: G) bool {
        return guest.containment_mod.enforceDiosixCall(
            g,
            interface.DIOSIX.RUN,
            0,
            0,
        );
    }
    pub fn enforceStartContainment(g: G) bool {
        return guest.containment_mod.enforceDiosixCall(
            g,
            interface.DIOSIX.START,
            0,
            0,
        );
    }
    pub fn readRunArgs(g: G, a0: usize) anyerror!interface.RunArgs {
        return g.space.readGuestStruct(interface.RunArgs, a0);
    }
    pub fn readStartArgs(g: G, a0: usize) anyerror!interface.StartArgs {
        return g.space.readGuestStruct(interface.StartArgs, a0);
    }
    pub fn acquireGuestByCid(g: G, cid: usize) ?G {
        return g.acquireGuestByCid(cid);
    }
    pub fn createAndAcquireChild(
        g: G,
        want_trusted: bool,
        eff_arch: guest.TargetArch,
    ) ?G {
        const c = g.createChild(want_trusted, eff_arch, 1) catch return null;
        if (!c.tryAcquireRef()) {
            c.deinit();
            return null;
        }
        return c;
    }
    pub fn releaseRef(g: G) void {
        g.releaseRef();
    }
    pub fn isDirectChild(parent: G, child: G) bool {
        return child.loadParent() == parent;
    }
    pub fn localCid(g: G) usize {
        return g.local_cid;
    }
    pub fn isTrusted(g: G) bool {
        return g.loadTrusted();
    }
    pub fn storeTrusted(g: G, v: bool) void {
        g.storeTrusted(v);
    }
    pub fn dropTrust(g: G) void {
        g.dropTrust();
    }
    pub fn canDelegatePassthrough(g: G) bool {
        return g.loadCanDelegatePassthrough();
    }
    pub fn hasParent(g: G) bool {
        return g.hasParent();
    }
    pub fn isSteward(g: G) bool {
        return g.loadSteward();
    }
    pub fn isStandbyRoot(g: G) bool {
        return g.loadStandbyRoot();
    }
    pub fn isConfidential(g: G) bool {
        return g.loadConfidential();
    }
    pub fn isDmaTrusted(g: G) bool {
        return g.loadDmaTrusted();
    }
    pub fn hasVotingStake(g: G) bool {
        return g.loadVotingStake();
    }
    pub fn hasAnyVcoreStarted(g: G) bool {
        return g.hasAnyVcoreStarted();
    }
    pub const isCharterSealed = charter.isCharterSealed;
    pub const isStewardCharterSealed = charter.isStewardCharterSealed;
    pub const rootHasStewardChild = charter.rootHasStewardChild;
    pub const checkAndConsumeQuorumOp = charter.checkAndConsumeQuorumOp;
    pub const isDmaPassthroughPermitted = passthrough.isDmaPassthroughPermitted;
    pub const hasUnisolatedDmaGuest = passthrough.hasUnisolatedDmaGuest;
    pub const tryCommitGuestRoles = passthrough.iommu.tryCommitGuestRoles;
    pub const releaseAllPassthrough = passthrough.releaseAllForGuest;
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;
    pub const terminateOrRestartSelf = sbi_core.terminateOrRestart;
    pub fn setAutoReap(g: G, v: bool) void {
        @atomicStore(bool, &g.auto_reap_on_cascade, v, .release);
    }
    pub fn terminateChild(g: G) void {
        g.terminate();
    }
    pub fn terminateWithCode(g: G, code: usize) void {
        g.terminateWithCode(code);
    }
    pub fn deinitChild(g: G) void {
        g.deinit();
    }
    pub fn stopChild(g: G) void {
        g.stop();
    }
    pub fn clampLeafQuotas(g: G) void {
        @atomicStore(usize, &g.quotas.max_descendants, 0, .release);
        @atomicStore(
            usize,
            &g.quotas.max_child_depth,
            @atomicLoad(usize, &g.quotas.current_depth, .acquire),
            .release,
        );
    }
    pub fn setNetIsolated(g: G, v: bool) void {
        g.setNetIsolated(v);
    }
    pub fn setNetUpstreamCid(g: G, cid: usize) void {
        g.setNetUpstreamCid(cid);
    }
    pub fn isUnconfiguredUntrustedPmp(g: G) bool {
        return g.space.mode == .pmp_fallback and !g.space.is_trusted and
            (g.space.base_hpa == 0 or g.space.range_size == 0 or
                g.space.pmp_config == null);
    }
    pub const invalidateRemoteStage2Tlbs = pcore.invalidateRemoteStage2Tlbs;
    pub fn targetArch(g: G) guest.TargetArch {
        return g.target_arch;
    }
    pub fn setTargetArch(g: G, a: guest.TargetArch) void {
        g.target_arch = a;
    }
    pub fn detectArchFromGuest(
        g: G,
        ptr: usize,
        sz: usize,
    ) anyerror!guest.TargetArch {
        return loader.Loader.detectArchFromGuest(&g.space, ptr, sz);
    }
    pub fn loadFromGuest(
        child: G,
        parent: G,
        ptr: usize,
        sz: usize,
    ) anyerror!usize {
        return loader.Loader.loadFromGuest(child, &parent.space, ptr, sz);
    }
    pub fn initialEntryPoint(g: G) usize {
        return @atomicLoad(usize, &g.initial_entry_point, .acquire);
    }
    pub fn initialDtbPtr(g: G) usize {
        return @atomicLoad(usize, &g.initial_dtb_ptr, .acquire);
    }
    pub fn setConfidentialLocking(g: G, v: bool) void {
        if (v) {
            g.confidential_locking.store(true, .seq_cst);
        } else {
            g.confidential_locking.store(false, .release);
        }
    }
    pub const revokeParentForeignMaps = ipc.revokeParentForeignMaps;
    pub fn probeBackingFromBootRam(g: G) void {
        g.blk.probeBackingFromBootRam(g.space.range_size);
    }
    pub fn captureStewardGolden(g: G, entry: usize, dtb: usize) anyerror!void {
        return guest.golden_mod.captureStewardGolden(g, entry, dtb, false);
    }
    pub fn tryResetAndQueuePrimary(g: G, entry: usize, dtb: usize) bool {
        return g.tryResetAndQueuePrimary(entry, dtb);
    }
};

pub fn handleTerminate(
    vc: *VCore,
    ctx: *ThreadCtx,
    g: *Guest,
    target_cid: usize,
    exit_code: usize,
) void {
    handleTerminateWith(NativeLifecycleOps, vc, ctx, g, target_cid, exit_code);
}

pub fn handleRun(vc: *VCore, ctx: *ThreadCtx, g: *Guest, a0: usize) void {
    run.handleRunWith(NativeLifecycleOps, vc, ctx, g, a0);
}

pub fn handleStart(vc: *VCore, ctx: *ThreadCtx, g: *Guest, a0: usize) void {
    handleStartWith(NativeLifecycleOps, vc, ctx, g, a0);
}

test "sbi/diosix/lifecycle declarations and submodule tests" {
    _ = run;
    std.testing.refAllDecls(@This());
}
