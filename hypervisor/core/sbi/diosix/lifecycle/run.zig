// Diosix SBI `DIOSIX.RUN` child creation, role-commit, and launch handler.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const guest = @import("../../../guest.zig");
const loader = @import("../../../loader.zig");
const sbi_core = @import("../../../sbi.zig");
const charter = @import("../../charter.zig");
const lifecycle = @import("../lifecycle.zig");
const interface = @import("interface").sbi;

fn rollbackCreatedChild(comptime Ops: type, child: Ops.GuestPtr) void {
    Ops.setAutoReap(child, false);
    Ops.terminateChild(child);
    Ops.deinitChild(child);
}

/// `DIOSIX.RUN` handler parameterized over runtime operations so CBMC proves
/// containment, privilege/DMA/Charter gates, ELF overflow/arch checks,
/// non-premature quorum consumption, atomic role commit, refcount balance, and
/// new-child rollback on every error path (including launch failure).
pub fn handleRunWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
) void {
    if (!Ops.enforceRunContainment(g)) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const args = Ops.readRunArgs(g, a0) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if ((args.flags & ~interface.RunFlags.VALID_MASK) != 0) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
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
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        }
        const up = Ops.acquireGuestByCid(g, req_upstream) orelse {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        };
        Ops.releaseRef(up);
    }

    const want_trusted = (args.flags & interface.RunFlags.TRUSTED) != 0;
    const want_dma_trusted =
        (args.flags & interface.RunFlags.DMA_TRUSTED) != 0;
    const want_steward = (args.flags & interface.RunFlags.STEWARD) != 0;
    const want_standby = (args.flags & interface.RunFlags.STANDBY_ROOT) != 0;
    const want_stake = want_steward or
        (args.flags & interface.RunFlags.DELEGATE_STAKE) != 0;
    const sealed = Ops.isCharterSealed();
    const steward_sealed = Ops.isStewardCharterSealed();
    const g_trusted = Ops.isTrusted(g);
    const g_can_delegate = Ops.canDelegatePassthrough(g);
    const g_has_parent = Ops.hasParent(g);

    if ((want_trusted and !g_trusted) or
        (want_dma_trusted and !(g_trusted and g_can_delegate)) or
        (want_steward and (g_has_parent or sealed)) or
        (want_standby and (g_has_parent or sealed)) or
        (want_stake and !want_steward and
            ((!g_has_parent and
                (steward_sealed or Ops.rootHasStewardChild(g))) or
                (g_has_parent and !Ops.hasVotingStake(g)))))
    {
        Ops.recordViolation(g, interface.DIOSIX.RUN, args.flags);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    // DSX-005: Disallow DMA_TRUSTED alongside Sealed Charters or Confidential
    // VMs when hardware IOMMU isolation is absent (fail closed).
    const want_conf_role = want_steward or want_standby or
        ((args.flags & interface.RunFlags.CONFIDENTIAL) != 0);
    if ((want_dma_trusted and
        (want_conf_role or !Ops.isDmaPassthroughPermitted(g))) or
        (want_conf_role and Ops.hasUnisolatedDmaGuest(g)))
    {
        Ops.recordViolation(g, interface.DIOSIX.RUN, args.flags);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    const elf_ptr = std.math.cast(usize, args.elf_ptr) orelse
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const elf_sz = std.math.cast(usize, args.elf_size) orelse
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const dtb_ptr = std.math.cast(usize, args.dtb_ptr) orelse
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    if (elf_sz > sbi_core.MAX_FOREIGN_MAP_SIZE_BYTES) {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    if (elf_sz > 0) {
        _ = std.math.add(usize, elf_ptr, elf_sz) catch
            return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    }
    const req_arch = std.enums.fromInt(
        guest.TargetArch,
        args.target_arch,
    ) orelse
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const detected_arch: ?guest.TargetArch = if (elf_sz > 0)
        Ops.detectArchFromGuest(g, elf_ptr, elf_sz) catch |e| {
            const code = if (e == loader.LoaderError.TranslationFailed)
                sbi_core.SBI_ERR_INVALID_ADDRESS
            else
                sbi_core.SBI_ERR_FAILED;
            Ops.reply(vc, ctx, code, 0);
            return;
        }
    else
        null;

    const eff_arch = detected_arch orelse req_arch;
    if (eff_arch == .aarch64 or eff_arch == .x86_64) {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
        return;
    }

    const created_new = (args.child_id == 0);
    const req_cid = std.math.cast(usize, args.child_id) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const child = (if (req_cid >= guest.CID_FIRST_CHILD)
        Ops.acquireGuestByCid(g, req_cid)
    else if (created_new)
        Ops.createAndAcquireChild(g, want_trusted, eff_arch)
    else
        null) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    defer Ops.releaseRef(child);

    if (created_new) Ops.setAutoReap(child, true);

    const child_cid = Ops.localCid(child);
    if ((want_steward or Ops.isSteward(child)) and
        (child_cid < guest.CID_FIRST_CHILD or
            child_cid >= charter.MAX_STEWARD_CID_EXCL))
    {
        if (created_new) rollbackCreatedChild(Ops, child);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    if (!created_new) {
        // Validate non-consuming escalation and confidential-started guards
        // before consuming any Steward quorum vote.
        if (Ops.isConfidential(child) and Ops.hasAnyVcoreStarted(child)) {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (!Ops.isDmaTrusted(child) and want_dma_trusted) {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if (!Ops.hasVotingStake(child) and want_stake) {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
        if ((Ops.isSteward(child) or Ops.isStandbyRoot(child)) and sealed and
            !Ops.checkAndConsumeQuorumOp(child_cid, .root_run_steward))
        {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
    }

    const dropping_dma =
        !created_new and Ops.isDmaTrusted(child) and !want_dma_trusted;
    const want_conf_flag = (args.flags & interface.RunFlags.CONFIDENTIAL) != 0;
    // Commit roles atomically before stopping/mutating an existing child so a
    // failed role check never leaves trust/MMIO partially mutated.
    if (!Ops.tryCommitGuestRoles(
        g,
        child,
        want_dma_trusted,
        want_steward,
        want_standby,
        want_conf_flag,
        want_stake,
    )) {
        if (created_new) rollbackCreatedChild(Ops, child);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    Ops.stopChild(child);
    if (want_trusted) Ops.storeTrusted(child, true) else Ops.dropTrust(child);
    if (dropping_dma) Ops.releaseAllPassthrough(child);

    if ((args.flags & interface.RunFlags.LEAF_NO_CHILDREN) != 0) {
        Ops.clampLeafQuotas(child);
    }
    if (created_new or (args.flags & interface.RunFlags.NET_ISOLATED) != 0) {
        Ops.setNetIsolated(
            child,
            (args.flags & interface.RunFlags.NET_ISOLATED) != 0,
        );
    }
    if (created_new or req_upstream != 0) {
        Ops.setNetUpstreamCid(child, req_upstream);
    }

    if (Ops.isUnconfiguredUntrustedPmp(child) and elf_sz > 0) {
        if (created_new) rollbackCreatedChild(Ops, child);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    Ops.invalidateRemoteStage2Tlbs();

    if (elf_sz == 0) {
        Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, child_cid);
        return;
    }
    if (detected_arch) |da| Ops.setTargetArch(child, da);

    const entry_point = Ops.loadFromGuest(child, g, elf_ptr, elf_sz) catch |e| {
        if (created_new) rollbackCreatedChild(Ops, child);
        const err_code = if (e == loader.LoaderError.TranslationFailed)
            sbi_core.SBI_ERR_INVALID_ADDRESS
        else
            sbi_core.SBI_ERR_FAILED;
        Ops.reply(vc, ctx, err_code, 0);
        return;
    };

    const rc = lifecycle.launchPreparedChildWith(
        Ops,
        g,
        child,
        entry_point,
        dtb_ptr,
    );
    if (rc != sbi_core.SBI_SUCCESS) {
        if (created_new) rollbackCreatedChild(Ops, child);
        Ops.reply(vc, ctx, rc, 0);
        return;
    }
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, child_cid);
}

test "sbi/diosix/lifecycle/run declarations" {
    std.testing.refAllDecls(@This());
}
