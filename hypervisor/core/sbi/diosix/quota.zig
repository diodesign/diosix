// Diosix SBI `SET_QUOTA` handler with sealed-Charter Steward quorum guard.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../../vcore.zig");
const guest = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const sbi_core = @import("../../sbi.zig");
const charter = @import("../charter.zig");
const interface = @import("interface").sbi;

const VCore = vcore.VirtualCore;
const ThreadCtx = riscv.ThreadContext;
const Guest = guest.Guest;

pub const SetQuotaErr = error{ AccessDenied, InvalidParam, OutOfMemory };

/// Immutable snapshot of a target guest's current quota ceilings for pure
/// shrink-detection evaluation.
pub const QuotaSnapshot = struct {
    max_ram_pages: usize,
    max_vcpus: usize,
    pcpu_quota_pct: u32,
    range_size: usize,
    current_depth: usize,
    max_child_depth: usize,
    max_descendants: usize,
};

inline fn reply(vc: *VCore, ctx: *ThreadCtx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

/// Returns true iff `qargs` would reduce any active quota dimension relative
/// to `cur`, using overflow-safe page-to-byte conversion.
pub fn isShrinkingQuotaSnapshot(
    cur: QuotaSnapshot,
    qargs: interface.QuotaArgs,
) bool {
    const sent = interface.QUOTA_ZERO_SENTINEL;
    const red_ram = qargs.max_ram_pages > 0 and
        qargs.max_ram_pages < cur.max_ram_pages;
    const red_vcpu = qargs.max_vcpus > 0 and
        qargs.max_vcpus < cur.max_vcpus;
    const red_pcpu = qargs.pcpu_quota_pct > 0 and
        qargs.pcpu_quota_pct < cur.pcpu_quota_pct;
    const log_bytes: usize = if (qargs.logical_ram_pages > 0) blk: {
        const pages = std.math.cast(usize, qargs.logical_ram_pages) orelse
            break :blk std.math.maxInt(usize);
        break :blk std.math.mul(usize, pages, physmem.PageSize) catch
            std.math.maxInt(usize);
    } else 0;
    const red_log = qargs.logical_ram_pages > 0 and
        cur.range_size > 0 and log_bytes < cur.range_size;
    const red_depth = qargs.max_child_depth > 0 and
        ((qargs.max_child_depth == sent and
            cur.current_depth < cur.max_child_depth) or
            (qargs.max_child_depth != sent and
                qargs.max_child_depth < cur.max_child_depth));
    const red_desc = qargs.max_descendants > 0 and
        ((qargs.max_descendants == sent and cur.max_descendants > 0) or
            (qargs.max_descendants != sent and
                qargs.max_descendants < cur.max_descendants));
    return red_ram or red_log or red_vcpu or red_pcpu or red_depth or red_desc;
}

/// `DIOSIX.SET_QUOTA` handler parameterized over runtime operations so CBMC
/// proves CID_PARENT denial, refcount release, sealed-Charter Steward quorum
/// gating (shrink + voting-stake RAM mutation), and SBI error mapping.
pub fn handleSetQuotaWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
) void {
    const qargs = Ops.readQuotaArgs(g, a0) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const t_cid = std.math.cast(usize, qargs.target_cid) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    if (t_cid == guest.CID_PARENT) {
        Ops.recordViolation(g, interface.DIOSIX.SET_QUOTA, t_cid);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const sealed = Ops.isCharterSealed();
    if (t_cid == guest.CID_SELF) {
        if (!Ops.hasParent(g) and sealed and
            isShrinkingQuotaSnapshot(Ops.snapshotQuotas(g), qargs) and
            !Ops.checkAndConsumeQuorumOp(guest.CID_SELF, .root_quota_steward))
        {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
    } else if (t_cid >= guest.CID_FIRST_CHILD) {
        const child = Ops.acquireGuestByCid(g, t_cid) orelse {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        };
        defer Ops.releaseRef(child);
        const snap = Ops.snapshotQuotas(child);
        const chg_stake_ram = Ops.hasVotingStake(child) and
            qargs.max_ram_pages > 0 and
            qargs.max_ram_pages != snap.max_ram_pages and
            (Ops.hasSealedStake(child) or snap.max_ram_pages > 0);
        const need_quorum = sealed and
            (((Ops.isSteward(child) or Ops.isStandbyRoot(child)) and
                isShrinkingQuotaSnapshot(snap, qargs)) or chg_stake_ram);
        if (need_quorum and
            !Ops.checkAndConsumeQuorumOp(t_cid, .root_quota_steward))
        {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
            return;
        }
    }

    Ops.applySetQuota(g, qargs) catch |err| {
        const code = switch (err) {
            error.AccessDenied => sbi_core.SBI_ERR_DENIED,
            error.InvalidParam => sbi_core.SBI_ERR_INVALID_PARAM,
            error.OutOfMemory => sbi_core.SBI_ERR_FAILED,
        };
        Ops.reply(vc, ctx, code, 0);
        return;
    };
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

const NativeQuotaOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *ThreadCtx;
    pub const GuestPtr = *Guest;

    pub const reply = @import("quota.zig").reply;
    pub fn readQuotaArgs(g: GuestPtr, a0: usize) anyerror!interface.QuotaArgs {
        return g.space.readGuestStruct(interface.QuotaArgs, a0);
    }
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;
    pub const isCharterSealed = charter.isCharterSealed;
    pub const checkAndConsumeQuorumOp = charter.checkAndConsumeQuorumOp;
    pub fn hasParent(g: GuestPtr) bool {
        return g.hasParent();
    }
    pub fn acquireGuestByCid(g: GuestPtr, cid: usize) ?GuestPtr {
        return g.acquireGuestByCid(cid);
    }
    pub fn releaseRef(g: GuestPtr) void {
        g.releaseRef();
    }
    pub fn hasVotingStake(g: GuestPtr) bool {
        return g.loadVotingStake();
    }
    pub fn hasSealedStake(g: GuestPtr) bool {
        return g.has_sealed_stake.load(.acquire);
    }
    pub fn isSteward(g: GuestPtr) bool {
        return g.loadSteward();
    }
    pub fn isStandbyRoot(g: GuestPtr) bool {
        return g.loadStandbyRoot();
    }
    pub fn snapshotQuotas(g: GuestPtr) QuotaSnapshot {
        return .{
            .max_ram_pages = @atomicLoad(
                usize,
                &g.quotas.max_ram_pages,
                .acquire,
            ),
            .max_vcpus = @atomicLoad(usize, &g.quotas.max_vcpus, .acquire),
            .pcpu_quota_pct = @atomicLoad(
                u32,
                &g.quotas.pcpu_quota_pct,
                .acquire,
            ),
            .range_size = g.space.range_size,
            .current_depth = @atomicLoad(
                usize,
                &g.quotas.current_depth,
                .acquire,
            ),
            .max_child_depth = @atomicLoad(
                usize,
                &g.quotas.max_child_depth,
                .acquire,
            ),
            .max_descendants = @atomicLoad(
                usize,
                &g.quotas.max_descendants,
                .acquire,
            ),
        };
    }
    pub fn applySetQuota(
        g: GuestPtr,
        qargs: interface.QuotaArgs,
    ) SetQuotaErr!void {
        return g.setQuota(qargs);
    }
};

pub fn handleSetQuota(vc: *VCore, ctx: *ThreadCtx, g: *Guest, a0: usize) void {
    handleSetQuotaWith(NativeQuotaOps, vc, ctx, g, a0);
}

test "sbi/diosix/quota module declarations" {
    std.testing.refAllDecls(@This());
}
