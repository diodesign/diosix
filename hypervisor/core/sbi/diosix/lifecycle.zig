// Diosix SBI child guest lifecycle, creation, quota, and start handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const passthrough = @import("../../passthrough.zig");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../../vcore.zig");
const guest = @import("../../guest.zig");
const scheduler = @import("../../scheduler.zig");
const physmem = @import("../../physmem.zig");
const loader = @import("../../loader.zig");
const sbi_core = @import("../../sbi.zig");
const charter = @import("../charter.zig");
const ipc = @import("../ipc.zig");
const pcore = @import("../../pcore.zig");
const interface = @import("interface").sbi;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;
const Guest = guest.Guest;

inline fn reply(vc: *VCore, ctx: *ThreadCtx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

fn launchPreparedChild(
    vc: *VCore,
    ctx: *ThreadCtx,
    parent: *Guest,
    child: *Guest,
    entry: usize,
    dtb: usize,
) void {
    const rev = child.loadConfidential() or child.loadSteward() or
        child.loadStandbyRoot();
    if (rev) {
        child.confidential_locking.store(true, .seq_cst);
        ipc.revokeParentForeignMaps(parent, child);
    }
    child.blk.probeBackingFromBootRam(child.space.range_size);
    if (child.loadSteward()) {
        guest.golden_mod.captureStewardGolden(child, entry, dtb, false) catch {
            if (rev) child.confidential_locking.store(false, .release);
            reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
            return;
        };
    }
    if (!child.tryResetAndQueuePrimary(entry, dtb)) {
        if (rev) child.confidential_locking.store(false, .release);
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    reply(vc, ctx, sbi_core.SBI_SUCCESS, child.local_cid);
}

pub fn handleTerminate(
    vc: *VCore,
    ctx: *ThreadCtx,
    g: *Guest,
    target_cid: usize,
    exit_code: usize,
) void {
    if (target_cid == guest.CID_SELF) {
        sbi_core.terminateOrRestart(g, exit_code);
        return;
    }
    if (target_cid == guest.CID_PARENT) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.TERMINATE,
            target_cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (target_cid >= guest.CID_FIRST_CHILD) {
        const child = g.acquireGuestByCid(target_cid) orelse {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        };
        defer child.releaseRef();

        const ok = (!child.loadSteward() and !child.loadStandbyRoot()) or
            charter.checkAndConsumeQuorumOp(
                target_cid,
                .root_terminate_steward,
            );
        if (!ok) {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        @atomicStore(bool, &child.auto_reap_on_cascade, false, .release);
        child.terminateWithCode(exit_code);
        child.deinit();
        reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
        return;
    }
    reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
}

pub fn handleRun(vc: *VCore, ctx: *ThreadCtx, g: *Guest, a0: usize) void {
    if (guest.containment_mod.effectiveContainmentMode(g) != .normal) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.RUN,
            0,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const args = g.space.readGuestStruct(interface.RunArgs, a0) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if ((args.flags & ~interface.RunFlags.VALID_MASK) != 0) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const req_upstream: usize = @intCast(
        (args.flags >> interface.RunFlags.NET_UPSTREAM_SHIFT) &
            interface.RunFlags.NET_UPSTREAM_MASK,
    );
    if (req_upstream != 0) {
        if (req_upstream < guest.CID_FIRST_CHILD or
            (args.child_id != 0 and req_upstream == args.child_id))
        {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        }
        const up = g.acquireGuestByCid(req_upstream) orelse {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        };
        up.releaseRef();
    }
    const want_trusted = (args.flags & interface.RunFlags.TRUSTED) != 0;
    const want_dma_trusted =
        (args.flags & interface.RunFlags.DMA_TRUSTED) != 0;
    const want_steward = (args.flags & interface.RunFlags.STEWARD) != 0;
    const want_standby = (args.flags & interface.RunFlags.STANDBY_ROOT) != 0;
    const want_stake = want_steward or
        (args.flags & interface.RunFlags.DELEGATE_STAKE) != 0;
    const sealed = charter.isCharterSealed();
    const steward_sealed = charter.isStewardCharterSealed();
    const g_trusted = g.loadTrusted();
    const g_can_delegate = g.loadCanDelegatePassthrough();
    if ((want_trusted and !g_trusted) or
        (want_dma_trusted and !(g_trusted and g_can_delegate)) or
        (want_steward and (g.hasParent() or sealed)) or
        (want_standby and (g.hasParent() or sealed)) or
        (want_stake and !want_steward and
            ((!g.hasParent() and
                (steward_sealed or charter.rootHasStewardChild(g))) or
                (g.hasParent() and !g.loadVotingStake()))))
    {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.RUN,
            args.flags,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    // DSX-005: Disallow DMA_TRUSTED alongside Sealed Charters or Confidential
    // VMs when hardware IOMMU isolation is absent (fail closed).
    const want_conf_role = want_steward or want_standby or
        ((args.flags & interface.RunFlags.CONFIDENTIAL) != 0);
    if ((want_dma_trusted and
        (want_conf_role or !passthrough.isDmaPassthroughPermitted(g))) or
        (want_conf_role and passthrough.hasUnisolatedDmaGuest(g)))
    {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.RUN,
            args.flags,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    const elf_ptr = std.math.cast(usize, args.elf_ptr) orelse
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const elf_sz = std.math.cast(usize, args.elf_size) orelse
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    if (elf_sz > sbi_core.MAX_FOREIGN_MAP_SIZE_BYTES) {
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    if (elf_sz > 0) {
        _ = std.math.add(usize, elf_ptr, elf_sz) catch
            return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    }
    const req_arch = std.enums.fromInt(
        guest.TargetArch,
        args.target_arch,
    ) orelse
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const detected_arch: ?guest.TargetArch = if (elf_sz > 0)
        loader.Loader.detectArchFromGuest(&g.space, elf_ptr, elf_sz) catch |e| {
            const code = if (e == loader.LoaderError.TranslationFailed)
                sbi_core.SBI_ERR_INVALID_ADDRESS
            else
                sbi_core.SBI_ERR_FAILED;
            reply(vc, ctx, code, 0);
            return;
        }
    else
        null;

    const eff_arch = detected_arch orelse req_arch;
    if (eff_arch == .aarch64 or eff_arch == .x86_64) {
        reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
        return;
    }

    const created_new = (args.child_id == 0);
    const req_cid = std.math.cast(usize, args.child_id) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const child = (if (req_cid >= guest.CID_FIRST_CHILD)
        g.acquireGuestByCid(req_cid)
    else if (created_new) blk: {
        const c = g.createChild(want_trusted, eff_arch, 1) catch
            break :blk null;
        if (!c.tryAcquireRef()) {
            c.deinit();
            break :blk null;
        }
        break :blk c;
    } else null) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    defer child.releaseRef();

    if (created_new) {
        @atomicStore(bool, &child.auto_reap_on_cascade, true, .release);
    }
    if ((want_steward or child.loadSteward()) and
        (child.local_cid < guest.CID_FIRST_CHILD or
            child.local_cid >= charter.MAX_STEWARD_CID_EXCL))
    {
        if (created_new) {
            @atomicStore(bool, &child.auto_reap_on_cascade, false, .release);
            child.terminate();
            child.deinit();
        }
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    if (!created_new) {
        if (child.loadConfidential() and child.hasAnyVcoreStarted()) {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if ((child.loadSteward() or child.loadStandbyRoot()) and sealed and
            !charter.checkAndConsumeQuorumOp(
                child.local_cid,
                .root_run_steward,
            ))
        {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (!child.loadDmaTrusted() and want_dma_trusted) {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (!child.loadVotingStake() and want_stake) {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
    }

    child.stop();
    const dropping_dma =
        !created_new and child.loadDmaTrusted() and !want_dma_trusted;

    if (want_trusted) child.storeTrusted(true) else child.dropTrust();
    const want_conf_flag = (args.flags & interface.RunFlags.CONFIDENTIAL) != 0;
    if (!passthrough.iommu.tryCommitGuestRoles(
        g,
        child,
        want_dma_trusted,
        want_steward,
        want_standby,
        want_conf_flag,
        want_stake,
    )) {
        if (created_new) {
            @atomicStore(bool, &child.auto_reap_on_cascade, false, .release);
            child.terminate();
            child.deinit();
        }
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    // Clear `is_dma_trusted` before releasing MMIO so a concurrent
    // MAP_CHILD_MMIO under mmio_lock observes the dropped role first.
    if (dropping_dma) {
        passthrough.releaseAllForGuest(child);
    }
    if ((args.flags & interface.RunFlags.LEAF_NO_CHILDREN) != 0) {
        @atomicStore(usize, &child.quotas.max_descendants, 0, .release);
        @atomicStore(
            usize,
            &child.quotas.max_child_depth,
            @atomicLoad(usize, &child.quotas.current_depth, .acquire),
            .release,
        );
    }
    if (created_new or (args.flags & interface.RunFlags.NET_ISOLATED) != 0) {
        child.setNetIsolated(
            (args.flags & interface.RunFlags.NET_ISOLATED) != 0,
        );
    }
    if (created_new or req_upstream != 0) {
        child.setNetUpstreamCid(req_upstream);
    }

    if (child.space.mode == .pmp_fallback and !child.space.is_trusted and
        elf_sz > 0 and
        (child.space.base_hpa == 0 or child.space.range_size == 0 or
            child.space.pmp_config == null))
    {
        if (created_new) {
            @atomicStore(bool, &child.auto_reap_on_cascade, false, .release);
            child.terminate();
            child.deinit();
        }
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    pcore.invalidateRemoteStage2Tlbs();

    if (elf_sz == 0) {
        reply(vc, ctx, sbi_core.SBI_SUCCESS, child.local_cid);
        return;
    }
    if (detected_arch) |da| child.target_arch = da;

    const entry_point = loader.Loader.loadFromGuest(
        child,
        &g.space,
        elf_ptr,
        elf_sz,
    ) catch |err| {
        if (created_new) {
            @atomicStore(bool, &child.auto_reap_on_cascade, false, .release);
            child.terminate();
            child.deinit();
        }
        const err_code = if (err == loader.LoaderError.TranslationFailed)
            sbi_core.SBI_ERR_INVALID_ADDRESS
        else
            sbi_core.SBI_ERR_FAILED;
        reply(vc, ctx, err_code, 0);
        return;
    };

    launchPreparedChild(vc, ctx, g, child, entry_point, @intCast(args.dtb_ptr));
}

pub const handleSetQuota = @import("quota.zig").handleSetQuota;

pub fn handleStart(vc: *VCore, ctx: *ThreadCtx, g: *Guest, a0: usize) void {
    if (guest.containment_mod.effectiveContainmentMode(g) != .normal) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.START,
            0,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const sargs = g.space.readGuestStruct(interface.StartArgs, a0) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if ((sargs.entry_point & 1) != 0 or (sargs.dtb_ptr & 3) != 0) {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const cid = std.math.cast(usize, sargs.child_id) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const child = g.acquireGuestByCid(cid) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    defer child.releaseRef();

    if (cid < guest.CID_FIRST_CHILD or child.loadParent() != g) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.START,
            cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (child.target_arch == .aarch64 or child.target_arch == .x86_64) {
        reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
        return;
    }
    if (((child.loadSteward() or child.loadStandbyRoot()) and
        charter.isCharterSealed()) or
        (child.loadConfidential() and child.hasAnyVcoreStarted()))
    {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (child.space.mode == .pmp_fallback and !child.space.is_trusted and
        (child.space.base_hpa == 0 or child.space.range_size == 0 or
            child.space.pmp_config == null))
    {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    child.stop();
    pcore.invalidateRemoteStage2Tlbs();
    const entry: usize = if (sargs.entry_point != 0)
        @intCast(sargs.entry_point)
    else
        @atomicLoad(usize, &child.initial_entry_point, .acquire);
    const dtb: usize = if (sargs.dtb_ptr != 0 or sargs.entry_point != 0)
        @intCast(sargs.dtb_ptr)
    else
        @atomicLoad(usize, &child.initial_dtb_ptr, .acquire);
    launchPreparedChild(vc, ctx, g, child, entry, dtb);
}
