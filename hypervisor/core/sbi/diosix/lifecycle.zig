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
    const rev = child.is_confidential or child.is_steward or
        child.is_standby_root;
    if (rev) {
        child.confidential_locking.store(true, .seq_cst);
        ipc.revokeParentForeignMaps(parent, child);
    }
    child.blk.probeBackingFromBootRam(child.space.range_size);
    if (child.is_steward) {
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

        const ok = (!child.is_steward and !child.is_standby_root) or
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
                (g.hasParent() and !g.has_voting_stake))))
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
    if ((want_steward or child.is_steward) and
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
        if (child.is_confidential and child.hasAnyVcoreStarted()) {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if ((child.is_steward or child.is_standby_root) and sealed and
            !charter.checkAndConsumeQuorumOp(
                child.local_cid,
                .root_run_steward,
            ))
        {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (!child.is_dma_trusted and want_dma_trusted) {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (!child.has_voting_stake and want_stake) {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
    }

    child.stop();
    if (!created_new and child.is_dma_trusted and !want_dma_trusted) {
        passthrough.releaseAllForGuest(child);
    }

    if (want_trusted) child.storeTrusted(true) else child.dropTrust();
    child.is_dma_trusted = want_dma_trusted;
    child.is_steward = child.is_steward or want_steward;
    child.has_voting_stake = child.has_voting_stake or want_stake;
    if ((args.flags & interface.RunFlags.LEAF_NO_CHILDREN) != 0) {
        child.quotas.max_descendants = 0;
        child.quotas.max_child_depth = child.quotas.current_depth;
    }
    child.is_standby_root = child.is_standby_root or
        (want_standby and !g.hasParent());
    child.is_confidential = child.is_confidential or child.is_steward or
        child.is_standby_root or
        ((args.flags & interface.RunFlags.CONFIDENTIAL) != 0);
    if (created_new or (args.flags & interface.RunFlags.NET_ISOLATED) != 0) {
        child.setNetIsolated(
            (args.flags & interface.RunFlags.NET_ISOLATED) != 0,
        );
    }
    const req_upstream: usize = @intCast(
        (args.flags >> interface.RunFlags.NET_UPSTREAM_SHIFT) &
            interface.RunFlags.NET_UPSTREAM_MASK,
    );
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

fn isShrinkingQuota(target: *const Guest, qargs: interface.QuotaArgs) bool {
    const sent = interface.QUOTA_ZERO_SENTINEL;
    const cur_ram = @atomicLoad(usize, &target.quotas.max_ram_pages, .acquire);
    const cur_vcpu = @atomicLoad(usize, &target.quotas.max_vcpus, .acquire);
    const red_ram = qargs.max_ram_pages > 0 and qargs.max_ram_pages < cur_ram;
    const red_vcpu = qargs.max_vcpus > 0 and qargs.max_vcpus < cur_vcpu;
    const red_pcpu = qargs.pcpu_quota_pct > 0 and
        qargs.pcpu_quota_pct < target.quotas.pcpu_quota_pct;
    const log_bytes = if (qargs.logical_ram_pages > 0)
        std.math.mul(
            usize,
            @intCast(qargs.logical_ram_pages),
            physmem.PageSize,
        ) catch std.math.maxInt(usize)
    else
        0;
    const red_log = qargs.logical_ram_pages > 0 and
        target.space.range_size > 0 and
        log_bytes < target.space.range_size;
    const red_depth = qargs.max_child_depth > 0 and
        ((qargs.max_child_depth == sent and
            target.quotas.current_depth < target.quotas.max_child_depth) or
            (qargs.max_child_depth != sent and
                qargs.max_child_depth < target.quotas.max_child_depth));
    const red_desc = qargs.max_descendants > 0 and
        ((qargs.max_descendants == sent and
            target.quotas.max_descendants > 0) or
            (qargs.max_descendants != sent and
                qargs.max_descendants < target.quotas.max_descendants));
    return red_ram or red_log or red_vcpu or red_pcpu or red_depth or red_desc;
}

pub fn handleSetQuota(vc: *VCore, ctx: *ThreadCtx, g: *Guest, a0: usize) void {
    const qargs = g.space.readGuestStruct(interface.QuotaArgs, a0) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const t_cid = std.math.cast(usize, qargs.target_cid) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    if (t_cid == guest.CID_PARENT) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.SET_QUOTA,
            t_cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const sealed = charter.isCharterSealed();
    if (t_cid == guest.CID_SELF) {
        if (!g.hasParent() and sealed and isShrinkingQuota(g, qargs) and
            !charter.checkAndConsumeQuorumOp(
                guest.CID_SELF,
                .root_quota_steward,
            ))
        {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
    } else if (t_cid >= guest.CID_FIRST_CHILD) {
        const child = g.acquireGuestByCid(t_cid) orelse {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        };
        defer child.releaseRef();
        const cur_ram = @atomicLoad(
            usize,
            &child.quotas.max_ram_pages,
            .acquire,
        );
        const chg_stake_ram = child.has_voting_stake and
            qargs.max_ram_pages > 0 and qargs.max_ram_pages != cur_ram and
            (child.has_sealed_stake.load(.acquire) or cur_ram > 0);
        const need_quorum = sealed and
            (((child.is_steward or child.is_standby_root) and
                isShrinkingQuota(child, qargs)) or chg_stake_ram);
        if (need_quorum and
            !charter.checkAndConsumeQuorumOp(t_cid, .root_quota_steward))
        {
            reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
    }

    g.setQuota(qargs) catch |err| {
        const code = switch (err) {
            error.AccessDenied => sbi_core.SBI_ERR_DENIED,
            error.InvalidParam => sbi_core.SBI_ERR_INVALID_PARAM,
            error.OutOfMemory => sbi_core.SBI_ERR_FAILED,
        };
        reply(vc, ctx, code, 0);
        return;
    };
    reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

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
    if (((child.is_steward or child.is_standby_root) and
        charter.isCharterSealed()) or
        (child.is_confidential and child.hasAnyVcoreStarted()))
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
        child.initial_entry_point;
    const dtb: usize = if (sargs.dtb_ptr != 0 or sargs.entry_point != 0)
        @intCast(sargs.dtb_ptr)
    else
        child.initial_dtb_ptr;
    launchPreparedChild(vc, ctx, g, child, entry, dtb);
}
