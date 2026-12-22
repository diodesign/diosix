// M-mode SBI handler for bidirectional subtree containment modes.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const physmem = @import("../physmem.zig");
const scheduler = @import("../scheduler.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("charter.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

const VCore = vcore.VirtualCore;
const Ctx = riscv.ThreadContext;
const Guest = guest.Guest;
const CMod = guest.containment_mod;

inline fn reply(vc: *VCore, ctx: *Ctx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

fn fillContainmentQuery(g: *Guest, target: *Guest) interface.ContainmentArgs {
    const own_mode = CMod.loadGuestOwnMode(target);
    const eff_mode = CMod.effectiveContainmentMode(target);
    var fl: u32 = guest.tripwire_mod.loadSecurityTrapFlags(target);
    if (eff_mode != own_mode) {
        fl |= interface.ContainmentFlags.SUBTREE_INHERITED;
    }
    return .{
        .target_cid = if (target == g) guest.CID_SELF else target.local_cid,
        .mode = @backingInt(own_mode),
        .effective_mode = @backingInt(eff_mode),
        .security_traps = guest.tripwire_mod.loadSecurityTrapCount(target),
        .flags = fl,
        .containment_epoch = CMod.getContainmentEpoch(),
        .root_heartbeat_ticks = CMod.getRootHeartbeatTicks(),
    };
}

pub fn handleContainment(
    vc: *VCore,
    ctx: *Ctx,
    g: *Guest,
    a0: usize,
    a1: usize,
) void {
    const op = std.enums.fromInt(interface.ContainmentOp, a1) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    var in_args: interface.ContainmentArgs = undefined;
    const raw_cid: u64 = if (op == .query_flow) blk: {
        const fs_in = g.space.readGuestStruct(
            interface.FlowStatsArgs,
            a0,
        ) catch {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
        break :blk fs_in.target_cid;
    } else blk: {
        in_args = g.space.readGuestStruct(
            interface.ContainmentArgs,
            a0,
        ) catch {
            reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
        break :blk in_args.target_cid;
    };

    const t_cid = std.math.cast(usize, raw_cid) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    if (t_cid == guest.CID_PARENT) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.CONTAINMENT,
            @backingInt(op),
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const target = g.acquireGuestByCid(t_cid) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    defer target.releaseRef();

    if (target != g and target.loadParent() != g) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.CONTAINMENT,
            raw_cid,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    switch (op) {
        .query => {},
        .query_flow => {
            const flow_out = guest.tripwire_mod.snapshotFlowStats(g, target);
            g.space.writeGuestStruct(
                interface.FlowStatsArgs,
                a0,
                flow_out,
            ) catch {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
            reply(vc, ctx, sbi_core.SBI_SUCCESS, flow_out.distinct_peers);
            return;
        },
        .set_mode => {
            const end_gpa = std.math.add(
                usize,
                a0,
                @sizeOf(interface.ContainmentArgs) - 1,
            ) catch {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
            _ = g.space.translateGPAWritable(a0) catch {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
            _ = g.space.translateGPAWritable(end_gpa) catch {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
            const req_mode = std.enums.fromInt(
                interface.ContainmentMode,
                in_args.mode,
            ) orelse {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
                return;
            };
            if (target == g) {
                if (target.isActiveRoot() and charter.isCharterSealed()) {
                    reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                    return;
                }
                const cur = CMod.loadGuestOwnMode(g);
                if (@backingInt(req_mode) < @backingInt(cur)) {
                    guest.tripwire_mod.recordUntrustedSbiViolation(
                        g,
                        interface.DIOSIX.CONTAINMENT,
                        raw_cid,
                    );
                    reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                    return;
                }
                _ = CMod.escalateGuestContainmentMode(g, req_mode);
                if (@backingInt(CMod.loadGuestOwnMode(g)) >
                    @backingInt(req_mode))
                {
                    reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                    return;
                }
            } else {
                const caller_eff = CMod.effectiveContainmentMode(g);
                if (caller_eff == .jail or
                    @backingInt(req_mode) < @backingInt(caller_eff))
                {
                    guest.tripwire_mod.recordUntrustedSbiViolation(
                        g,
                        interface.DIOSIX.CONTAINMENT,
                        raw_cid,
                    );
                    reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                    return;
                }
                if ((target.loadSteward() or target.loadStandbyRoot()) and
                    charter.isCharterSealed())
                {
                    if (!charter.checkAndConsumeQuorumOp(
                        target.local_cid,
                        .root_contain_steward,
                    )) {
                        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                        return;
                    }
                }
                CMod.setGuestContainmentMode(target, req_mode);
            }
        },
    }

    const out_args = fillContainmentQuery(g, target);
    g.space.writeGuestStruct(interface.ContainmentArgs, a0, out_args) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    reply(vc, ctx, sbi_core.SBI_SUCCESS, out_args.effective_mode);
}

test "SBI containment: query, subtree jail propagation, and steward quorum" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    CMod.resetContainmentStateForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 128);
    defer phys.deinit();

    const root = try guest.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const p_root = try physmem.allocPage();
    try root.space.map(0x80000000, p_root, physmem.PageSize, rw);
    physmem.decrementPageRef(p_root);

    const child = try root.createChild(false, .riscv64, 1);
    defer child.deinit();
    const gc = try child.createChild(false, .riscv64, 1);
    defer gc.deinit();
    const p_gc = try physmem.allocPage();
    try gc.space.map(0x80000000, p_gc, physmem.PageSize, rw);
    physmem.decrementPageRef(p_gc);

    var vc_r = vcore.VirtualCore.init(0, root, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    const set_jail = interface.ContainmentArgs{
        .target_cid = child.local_cid,
        .mode = @backingInt(interface.ContainmentMode.jail),
    };
    try root.space.writeGuestStruct(
        interface.ContainmentArgs,
        0x80000000,
        set_jail,
    );
    handleContainment(
        &vc_r,
        &ctx,
        root,
        0x80000000,
        @backingInt(interface.ContainmentOp.set_mode),
    );
    const a0 = @backingInt(arch.Register.a0);
    const a1 = @backingInt(arch.Register.a1);
    try t.expectEqual(@as(usize, 0), ctx[a0]);
    try t.expectEqual(
        @as(usize, @backingInt(interface.ContainmentMode.jail)),
        ctx[a1],
    );

    // Grandchild inherits effective_mode == .jail despite own mode == .normal.
    var vc_gc = vcore.VirtualCore.init(0, gc, 0x80000000, 0, .normal);
    const q_self = interface.ContainmentArgs{ .target_cid = guest.CID_SELF };
    try gc.space.writeGuestStruct(
        interface.ContainmentArgs,
        0x80000000,
        q_self,
    );
    handleContainment(
        &vc_gc,
        &ctx,
        gc,
        0x80000000,
        @backingInt(interface.ContainmentOp.query),
    );
    try t.expectEqual(@as(usize, 0), ctx[a0]);
    const out_gc = try gc.space.readGuestStruct(
        interface.ContainmentArgs,
        0x80000000,
    );
    try t.expectEqual(@as(u64, guest.CID_SELF), out_gc.target_cid);
    try t.expectEqual(
        @backingInt(interface.ContainmentMode.jail),
        out_gc.effective_mode,
    );
    try t.expect(
        (out_gc.flags & interface.ContainmentFlags.SUBTREE_INHERITED) != 0,
    );

    // Self query_flow must report CID_SELF rather than parent local_cid.
    try gc.space.writeGuestStruct(
        interface.FlowStatsArgs,
        0x80000000,
        .{ .target_cid = guest.CID_SELF },
    );
    handleContainment(
        &vc_gc,
        &ctx,
        gc,
        0x80000000,
        @backingInt(interface.ContainmentOp.query_flow),
    );
    try t.expectEqual(@as(usize, 0), ctx[a0]);
    const self_fs = try gc.space.readGuestStruct(
        interface.FlowStatsArgs,
        0x80000000,
    );
    try t.expectEqual(@as(u64, guest.CID_SELF), self_fs.target_cid);

    guest.tripwire_mod.recordGuestTx(child, 512);
    guest.tripwire_mod.recordLateralProbe(child, 9);
    try root.space.writeGuestStruct(
        interface.FlowStatsArgs,
        0x80000000,
        .{ .target_cid = child.local_cid },
    );
    handleContainment(
        &vc_r,
        &ctx,
        root,
        0x80000000,
        @backingInt(interface.ContainmentOp.query_flow),
    );
    try t.expectEqual(@as(usize, 0), ctx[a0]);
    const fs_out = try root.space.readGuestStruct(
        interface.FlowStatsArgs,
        0x80000000,
    );
    try t.expectEqual(@as(u64, 512), fs_out.tx_bytes);
    try t.expectEqual(@as(u16, 1), fs_out.distinct_peers);

    // GAP-002: .restricted mode blocks mapping, passthrough, and governance
    // write hypercalls with SBI_ERR_DENIED.
    CMod.setGuestContainmentMode(root, .restricted);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    ctx[@backingInt(arch.Register.a7)] = interface.EXT.DIOSIX;
    const restricted_fids = [_]usize{
        interface.DIOSIX.MAP_CHILD_MEM,
        interface.DIOSIX.MAP_CHILD_MMIO,
        interface.DIOSIX.DELEGATE_CHILD_IRQ,
        interface.DIOSIX.SEAL_MISSION,
        interface.DIOSIX.SEAL_CHARTER,
    };
    for (restricted_fids) |fid| {
        ctx[@backingInt(arch.Register.a6)] = fid;
        ctx[a0] = 0x80000000;
        ctx[a1] = 1;
        sbi_core.handle(&vc_r, &ctx);
        try t.expectEqual(denied, ctx[a0]);
    }
}
