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

inline fn reply(vc: *VCore, ctx: *ThreadCtx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

fn isShrinkingQuota(target: *const Guest, qargs: interface.QuotaArgs) bool {
    const sent = interface.QUOTA_ZERO_SENTINEL;
    const cur_ram = @atomicLoad(usize, &target.quotas.max_ram_pages, .acquire);
    const cur_vcpu = @atomicLoad(usize, &target.quotas.max_vcpus, .acquire);
    const cur_pcpu = @atomicLoad(u32, &target.quotas.pcpu_quota_pct, .acquire);
    const red_ram = qargs.max_ram_pages > 0 and qargs.max_ram_pages < cur_ram;
    const red_vcpu = qargs.max_vcpus > 0 and qargs.max_vcpus < cur_vcpu;
    const red_pcpu = qargs.pcpu_quota_pct > 0 and
        qargs.pcpu_quota_pct < cur_pcpu;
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
    const cur_depth =
        @atomicLoad(usize, &target.quotas.current_depth, .acquire);
    const cur_max_depth =
        @atomicLoad(usize, &target.quotas.max_child_depth, .acquire);
    const cur_max_desc =
        @atomicLoad(usize, &target.quotas.max_descendants, .acquire);
    const red_depth = qargs.max_child_depth > 0 and
        ((qargs.max_child_depth == sent and cur_depth < cur_max_depth) or
            (qargs.max_child_depth != sent and
                qargs.max_child_depth < cur_max_depth));
    const red_desc = qargs.max_descendants > 0 and
        ((qargs.max_descendants == sent and cur_max_desc > 0) or
            (qargs.max_descendants != sent and
                qargs.max_descendants < cur_max_desc));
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
        const chg_stake_ram = child.loadVotingStake() and
            qargs.max_ram_pages > 0 and qargs.max_ram_pages != cur_ram and
            (child.has_sealed_stake.load(.acquire) or cur_ram > 0);
        const need_quorum = sealed and
            (((child.loadSteward() or child.loadStandbyRoot()) and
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

test "sbi/diosix/quota module declarations" {
    std.testing.refAllDecls(@This());
}
