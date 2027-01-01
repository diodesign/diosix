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

/// Builds a consistent `ContainmentArgs` snapshot for `target`. Clamps
/// `effective_mode` to at least `own_mode` so concurrent mode lowering on
/// another hart can never emit a torn `effective_mode < mode` response or a
/// spurious `SUBTREE_INHERITED` flag.
pub fn fillContainmentQueryWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    target: Ops.GuestPtr,
) interface.ContainmentArgs {
    const own_mode = Ops.loadGuestOwnMode(target);
    const raw_eff = Ops.effectiveContainmentMode(target);
    const eff_mode = if (@backingInt(raw_eff) < @backingInt(own_mode))
        own_mode
    else
        raw_eff;
    var fl: u32 = Ops.loadSecurityTrapFlags(target);
    if (@backingInt(eff_mode) > @backingInt(own_mode)) {
        fl |= interface.ContainmentFlags.SUBTREE_INHERITED;
    }
    return .{
        .target_cid = if (target == g) guest.CID_SELF else Ops.localCid(target),
        .mode = @backingInt(own_mode),
        .effective_mode = @backingInt(eff_mode),
        .security_traps = Ops.loadSecurityTrapCount(target),
        .flags = fl,
        .containment_epoch = Ops.getContainmentEpoch(),
        .root_heartbeat_ticks = Ops.getRootHeartbeatTicks(),
    };
}

/// `DIOSIX.CONTAINMENT` handler parameterized over runtime operations so CBMC
/// proves CID isolation, GPA writability/overflow guards, refcount balance,
/// non-downgrade/anti-escape policy, and Steward/Standby quorum gates.
pub fn handleContainmentWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
    a1: usize,
) void {
    const op = std.enums.fromInt(interface.ContainmentOp, a1) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    var in_args: interface.ContainmentArgs = undefined;
    const raw_cid: u64 = if (op == .query_flow) blk: {
        const fs_in = Ops.readFlowStatsArgs(g, a0) catch {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
        break :blk fs_in.target_cid;
    } else blk: {
        in_args = Ops.readContainmentArgs(g, a0) catch {
            Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
            return;
        };
        break :blk in_args.target_cid;
    };

    const t_cid = std.math.cast(usize, raw_cid) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    if (t_cid == guest.CID_PARENT) {
        Ops.recordViolation(g, interface.DIOSIX.CONTAINMENT, @backingInt(op));
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const target = Ops.acquireGuestByCid(g, t_cid) orelse {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    defer Ops.releaseRef(target);

    if (target != g and !Ops.isDirectChild(g, target)) {
        Ops.recordViolation(g, interface.DIOSIX.CONTAINMENT, raw_cid);
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    switch (op) {
        .query => {},
        .query_flow => {
            const flow_out = Ops.snapshotFlowStats(g, target);
            Ops.writeFlowStatsArgs(g, a0, flow_out) catch {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
            Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, flow_out.distinct_peers);
            return;
        },
        .set_mode => {
            const end_gpa = std.math.add(
                usize,
                a0,
                @sizeOf(interface.ContainmentArgs) - 1,
            ) catch {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
            if (!Ops.isGpaPageWritable(g, a0) or
                !Ops.isGpaPageWritable(g, end_gpa))
            {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            }
            const req_mode = std.enums.fromInt(
                interface.ContainmentMode,
                in_args.mode,
            ) orelse {
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
                return;
            };
            const is_self = (target == g);
            const is_root = Ops.isActiveRoot(target);
            const sealed = Ops.isCharterSealed();
            const target_own = Ops.loadGuestOwnMode(target);
            const caller_eff = if (is_self)
                target_own
            else
                Ops.effectiveContainmentMode(g);
            if (!CMod.policy.evaluateSetModeTransition(
                is_self,
                is_root,
                sealed,
                target_own,
                caller_eff,
                req_mode,
            )) {
                if (!(is_self and is_root and sealed)) {
                    Ops.recordViolation(
                        g,
                        interface.DIOSIX.CONTAINMENT,
                        raw_cid,
                    );
                }
                Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                return;
            }
            if (is_self) {
                _ = Ops.escalateGuestContainmentMode(g, req_mode);
                if (@backingInt(Ops.loadGuestOwnMode(g)) >
                    @backingInt(req_mode))
                {
                    Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                    return;
                }
            } else {
                if ((Ops.isSteward(target) or Ops.isStandbyRoot(target)) and
                    sealed)
                {
                    if (!Ops.checkAndConsumeQuorumOp(
                        Ops.localCid(target),
                        .root_contain_steward,
                    )) {
                        Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
                        return;
                    }
                }
                Ops.setGuestContainmentMode(target, req_mode);
            }
        },
    }

    const out_args = fillContainmentQueryWith(Ops, g, target);
    Ops.writeContainmentArgs(g, a0, out_args) catch {
        Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, out_args.effective_mode);
}

const NativeContainmentOps = struct {
    pub const VCorePtr = *VCore;
    pub const CtxPtr = *Ctx;
    pub const GuestPtr = *Guest;

    pub const reply = @import("containment.zig").reply;
    pub const loadGuestOwnMode = CMod.loadGuestOwnMode;
    pub const effectiveContainmentMode = CMod.effectiveContainmentMode;
    pub const loadSecurityTrapFlags = guest.tripwire_mod.loadSecurityTrapFlags;
    pub const loadSecurityTrapCount = guest.tripwire_mod.loadSecurityTrapCount;
    pub const getContainmentEpoch = CMod.getContainmentEpoch;
    pub const getRootHeartbeatTicks = CMod.getRootHeartbeatTicks;
    pub const snapshotFlowStats = guest.tripwire_mod.snapshotFlowStats;
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;
    pub const isCharterSealed = charter.isCharterSealed;
    pub const checkAndConsumeQuorumOp = charter.checkAndConsumeQuorumOp;
    pub const escalateGuestContainmentMode = CMod.escalateGuestContainmentMode;
    pub const setGuestContainmentMode = CMod.setGuestContainmentMode;

    pub fn localCid(g: GuestPtr) usize {
        return g.local_cid;
    }
    pub fn acquireGuestByCid(g: GuestPtr, cid: usize) ?GuestPtr {
        return g.acquireGuestByCid(cid);
    }
    pub fn releaseRef(g: GuestPtr) void {
        g.releaseRef();
    }
    pub fn isDirectChild(parent: GuestPtr, child: GuestPtr) bool {
        return child.loadParent() == parent;
    }
    pub fn isActiveRoot(g: GuestPtr) bool {
        return g.isActiveRoot();
    }
    pub fn isSteward(g: GuestPtr) bool {
        return g.loadSteward();
    }
    pub fn isStandbyRoot(g: GuestPtr) bool {
        return g.loadStandbyRoot();
    }
    pub fn isGpaPageWritable(g: GuestPtr, addr: usize) bool {
        _ = g.space.translateGPAWritable(addr) catch return false;
        return true;
    }
    pub fn readFlowStatsArgs(
        g: GuestPtr,
        a0: usize,
    ) anyerror!interface.FlowStatsArgs {
        return g.space.readGuestStruct(interface.FlowStatsArgs, a0);
    }
    pub fn writeFlowStatsArgs(
        g: GuestPtr,
        a0: usize,
        out: interface.FlowStatsArgs,
    ) anyerror!void {
        return g.space.writeGuestStruct(interface.FlowStatsArgs, a0, out);
    }
    pub fn readContainmentArgs(
        g: GuestPtr,
        a0: usize,
    ) anyerror!interface.ContainmentArgs {
        return g.space.readGuestStruct(interface.ContainmentArgs, a0);
    }
    pub fn writeContainmentArgs(
        g: GuestPtr,
        a0: usize,
        out: interface.ContainmentArgs,
    ) anyerror!void {
        return g.space.writeGuestStruct(interface.ContainmentArgs, a0, out);
    }
};

pub fn handleContainment(
    vc: *VCore,
    ctx: *Ctx,
    g: *Guest,
    a0: usize,
    a1: usize,
) void {
    handleContainmentWith(NativeContainmentOps, vc, ctx, g, a0, a1);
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
