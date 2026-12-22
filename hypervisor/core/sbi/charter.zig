// M-mode Constitutional Charter and Autonomic Steward consensus handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const vcore = @import("../vcore.zig");
const guest = @import("../guest.zig");
const scheduler = @import("../scheduler.zig");
const physmem = @import("../physmem.zig");
const sbi_core = @import("../sbi.zig");
const ipc = @import("ipc.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

pub const state = @import("charter/state.zig");
pub const MAX_STEWARD_QUORUM_TOTAL = state.MAX_STEWARD_QUORUM_TOTAL;
pub const MAX_STEWARD_CID_EXCL = state.MAX_STEWARD_CID_EXCL;
pub const CharterState = state.CharterState;
pub const resetCharterForTest = state.resetCharterForTest;
pub const isCharterSealed = state.isCharterSealed;
pub const isStewardCharterSealed = state.isStewardCharterSealed;
pub const beginSealBarrier = state.beginSealBarrier;
pub const endSealBarrier = state.endSealBarrier;
pub const isSealingInProgress = state.isSealingInProgress;
pub const rootHasStewardChild = state.rootHasStewardChild;
pub const syncCharterHashFromMission = state.syncCharterHashFromMission;
pub const incrementFailoverEpoch = state.incrementFailoverEpoch;
pub const clearStewardVote = state.clearStewardVote;
pub const hasQuorumOp = state.hasQuorumOp;
pub const checkAndConsumeQuorumOp = state.checkAndConsumeQuorumOp;
pub const checkAndConsumeQuorumOpAux = state.checkAndConsumeQuorumOpAux;

const VCore = vcore.VirtualCore;
const Ctx = riscv.ThreadContext;
const Guest = guest.Guest;

inline fn reply(vc: *VCore, ctx: *Ctx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

pub fn handleSealCharter(vc: *VCore, ctx: *Ctx, a0: usize, a1: usize) void {
    const g = vc.getGuest();
    const eff_mode = guest.containment_mod.effectiveContainmentMode(g);
    if (eff_mode == .jail or (a1 != 0 and eff_mode != .normal)) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.SEAL_CHARTER,
            a1,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (g.hasParent() and !g.loadSteward()) {
        if (a1 != 0) {
            guest.tripwire_mod.recordUntrustedSbiViolation(
                g,
                interface.DIOSIX.SEAL_CHARTER,
                0,
            );
        }
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (a1 == 0) {
        const out_args = state.snapshotArgs();
        if (a0 != 0) {
            const CArgs = interface.CharterArgs;
            g.space.writeGuestStruct(CArgs, a0, out_args) catch {
                reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
                return;
            };
        }
        reply(vc, ctx, sbi_core.SBI_SUCCESS, out_args.is_sealed);
        return;
    }

    const in_args = g.space.readGuestStruct(interface.CharterArgs, a0) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    if (in_args.quorum_required == 0 or
        in_args.quorum_required > in_args.quorum_total or
        in_args.quorum_total > MAX_STEWARD_QUORUM_TOTAL or
        std.mem.allEqual(u8, &in_args.charter_hash, 0))
    {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }

    if (@import("../passthrough.zig").hasUnisolatedDmaGuest(g)) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }

    beginSealBarrier();
    defer endSealBarrier();
    if (@import("../passthrough.zig").hasUnisolatedDmaGuest(g)) {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (!g.hasParent()) {
        ipc.revokeParentForeignMaps(g, null);
        guest.golden_mod.captureAllStewardsForRoot(g) catch {
            reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
            return;
        };
    }
    if (guest.loadGlobalRootVm()) |root| {
        if (root != g and root.tryAcquireRef()) {
            defer root.releaseRef();
            ipc.revokeParentForeignMaps(root, null);
            guest.golden_mod.captureAllStewardsForRoot(root) catch {
                reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
                return;
            };
        }
    }

    state.sealOrAmend(!g.hasParent(), g.loadSteward(), in_args) catch {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    };
    reply(vc, ctx, sbi_core.SBI_SUCCESS, 1);
}

pub fn handleRatifyCharter(vc: *VCore, ctx: *Ctx, a0: usize) void {
    const g = vc.getGuest();
    if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.RATIFY_CHARTER,
            a0,
        );
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    if (!g.loadSteward() or
        g.local_cid < guest.CID_FIRST_CHILD or
        g.local_cid >= MAX_STEWARD_CID_EXCL)
    {
        reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        return;
    }
    const arg = interface.unpackRatifyCharterArg(@intCast(a0)) orelse {
        reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const vote_count = state.recordVote(g.local_cid, arg);
    reply(vc, ctx, sbi_core.SBI_SUCCESS, vote_count);
}

pub const steward = @import("steward.zig");
pub const mission = @import("mission.zig");
pub const handleSealMission = mission.handleSealMission;
pub const handleVoteMission = mission.handleVoteMission;
pub const handleWhisperSend = steward.handleWhisperSend;
pub const handleWhisperRecv = steward.handleWhisperRecv;
pub const handleResetSteward = steward.handleResetSteward;
pub const handleRequestRootFailover = steward.handleRequestRootFailover;

fn spawnTestGuest(
    alloc: std.mem.Allocator,
    is_trusted: bool,
    parent: ?*guest.Guest,
) !*guest.Guest {
    return guest.createGuest(
        alloc,
        is_trusted,
        is_trusted and parent == null,
        parent,
        0,
        0,
        0,
        .riscv64,
    );
}

fn spawnTestSteward(alloc: std.mem.Allocator, root: *Guest) !*Guest {
    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const st = try spawnTestGuest(alloc, false, root);
    st.is_steward = true;
    const page = try physmem.allocPage();
    try st.space.map(0x80000000, page, physmem.PageSize, rw);
    physmem.decrementPageRef(page);
    return st;
}

test "SBI Diosix Phase 5: Charter sealing, Steward quorum guard, and failover" {
    std.testing.refAllDecls(@This());
    _ = state;
    _ = steward;
    _ = mission;
    const testing = std.testing;
    resetCharterForTest();
    defer resetCharterForTest();
    scheduler.init();
    scheduler.initCpu();

    var phys_test = try physmem.initForTest(testing.allocator, 256);
    defer phys_test.deinit();

    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const root_vm = try spawnTestGuest(testing.allocator, true, null);
    defer root_vm.deinit();
    const root_page = try physmem.allocPage();
    try root_vm.space.map(0x80000000, root_page, physmem.PageSize, rw);
    physmem.decrementPageRef(root_page);

    const standby_root = try spawnTestGuest(testing.allocator, false, root_vm);
    standby_root.is_standby_root = true;

    const steward1 = try spawnTestSteward(testing.allocator, root_vm);
    steward1.quotas.max_ram_pages = 1024;
    steward1.quotas.max_vcpus = 2;
    _ = try steward1.addVcore(0, 0x80200000, 0x80100000, .normal, null);
    steward1.resetForRun(0x80200000, 0x80100000);
    const steward2 = try spawnTestSteward(testing.allocator, root_vm);
    const steward3 = try spawnTestSteward(testing.allocator, root_vm);
    const leaf_vm = try spawnTestGuest(testing.allocator, false, steward1);
    leaf_vm.is_confidential = true;

    var root_vc = vcore.VirtualCore.init(0, root_vm, 0x80000000, 0, .normal);
    var s1_vc = vcore.VirtualCore.init(0, steward1, 0x80000000, 0, .normal);
    var s2_vc = vcore.VirtualCore.init(0, steward2, 0x80000000, 0, .normal);
    var s3_vc = vcore.VirtualCore.init(0, steward3, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    var cargs = interface.CharterArgs{
        .quorum_required = 2,
        .quorum_total = 3,
        .standby_replicas = 1,
    };
    @memset(&cargs.charter_hash, 0xab);
    const CArgs = interface.CharterArgs;
    try root_vm.space.writeGuestStruct(CArgs, 0x80000000, cargs);

    ctx[@backingInt(arch.Register.a7)] = interface.EXT.DIOSIX;
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.SEAL_CHARTER;
    ctx[@backingInt(arch.Register.a0)] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = 1;
    sbi_core.handle(&root_vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try testing.expect(isCharterSealed());

    const a0_idx = @backingInt(arch.Register.a0);
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.TERMINATE;
    ctx[a0_idx] = steward1.local_cid;
    ctx[@backingInt(arch.Register.a1)] = 1;
    sbi_core.handle(&root_vc, &ctx);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    const inv_param: usize = @bitCast(sbi_core.SBI_ERR_INVALID_PARAM);
    try testing.expectEqual(denied, ctx[a0_idx]);

    // Sealed charter grants standby_root identical protections as a Steward.
    ctx[a0_idx] = standby_root.local_cid;
    ctx[@backingInt(arch.Register.a1)] = 1;
    sbi_core.handle(&root_vc, &ctx);
    try testing.expectEqual(denied, ctx[a0_idx]);

    try root_vm.space.writeGuestStruct(interface.ContainmentArgs, 0x80000000, .{
        .target_cid = standby_root.local_cid,
        .mode = @backingInt(interface.ContainmentMode.jail),
    });
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.CONTAINMENT;
    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] =
        @backingInt(interface.ContainmentOp.set_mode);
    sbi_core.handle(&root_vc, &ctx);
    try testing.expectEqual(denied, ctx[a0_idx]);

    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.SET_NET_POLICY;
    ctx[a0_idx] = standby_root.local_cid;
    ctx[@backingInt(arch.Register.a1)] = interface.NetPolicyFlags.ISOLATED;
    ctx[@backingInt(arch.Register.a2)] = 0;
    sbi_core.handle(&root_vc, &ctx);
    try testing.expectEqual(denied, ctx[a0_idx]);

    try root_vm.space.writeGuestStruct(interface.ConsoleArgs, 0x80000000, .{
        .target_cid = standby_root.local_cid,
        .data_ptr = 0,
        .max_len = 0,
    });
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.CONSOLE_READ;
    ctx[a0_idx] = 0x80000000;
    sbi_core.handle(&root_vc, &ctx);
    try testing.expectEqual(denied, ctx[a0_idx]);

    // Reject non-steward leaves and unprefixed whispers in WHISPER_SEND.
    const leaf_p = try physmem.allocPage();
    try leaf_vm.space.map(0x80000000, leaf_p, physmem.PageSize, rw);
    physmem.decrementPageRef(leaf_p);
    var leaf_vc = vcore.VirtualCore.init(0, leaf_vm, 0x80000000, 0, .normal);
    var leaf_buf: [64]u8 = undefined;
    const leaf_msg = try std.fmt.bufPrint(
        &leaf_buf,
        "whisper:v1:heartbeat:{d}:0:spoof",
        .{leaf_vm.local_cid},
    );
    try leaf_vm.space.copyToGuest(0x80000000, leaf_msg);
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.WHISPER_SEND;
    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = leaf_msg.len;
    ctx[@backingInt(arch.Register.a2)] = guest.CID_PARENT;
    sbi_core.handle(&leaf_vc, &ctx);
    try testing.expectEqual(denied, ctx[a0_idx]);

    const raw_msg = "raw-unprefixed-whisper";
    try steward1.space.copyToGuest(0x80000000, raw_msg);
    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = raw_msg.len;
    ctx[@backingInt(arch.Register.a2)] = guest.CID_PARENT;
    sbi_core.handle(&s1_vc, &ctx);
    try testing.expectEqual(inv_param, ctx[a0_idx]);

    var up_buf: [64]u8 = undefined;
    const up_msg = try std.fmt.bufPrint(
        &up_buf,
        "whisper:v1:heartbeat:{d}:0:ok",
        .{steward1.local_cid},
    );
    try steward1.space.copyToGuest(0x80000000, up_msg);
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.WHISPER_SEND;
    ctx[@backingInt(arch.Register.a0)] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = up_msg.len;
    ctx[@backingInt(arch.Register.a2)] = guest.CID_PARENT;
    sbi_core.handle(&s1_vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);

    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.WHISPER_RECV;
    ctx[@backingInt(arch.Register.a0)] = 0x80000200;
    ctx[@backingInt(arch.Register.a1)] = 64;
    sbi_core.handle(&root_vc, &ctx);
    const a1_idx = @backingInt(arch.Register.a1);
    try testing.expectEqual(up_msg.len, ctx[a1_idx]);

    // Lateral sibling-to-sibling whisper is denied to prevent collusion.
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.WHISPER_SEND;
    ctx[@backingInt(arch.Register.a0)] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = up_msg.len;
    ctx[@backingInt(arch.Register.a2)] = steward2.local_cid;
    sbi_core.handle(&s1_vc, &ctx);
    try testing.expectEqual(denied, ctx[@backingInt(arch.Register.a0)]);

    const dn_msg = "whisper:v1:propose:0:0:ok";
    try root_vm.space.copyToGuest(0x80000100, dn_msg);
    ctx[@backingInt(arch.Register.a0)] = 0x80000100;
    ctx[@backingInt(arch.Register.a1)] = dn_msg.len;
    ctx[@backingInt(arch.Register.a2)] = steward2.local_cid;
    sbi_core.handle(&root_vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);

    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.WHISPER_RECV;
    ctx[@backingInt(arch.Register.a0)] = 0x80000200;
    ctx[@backingInt(arch.Register.a1)] = 64;
    sbi_core.handle(&s2_vc, &ctx);
    try testing.expectEqual(dn_msg.len, ctx[a1_idx]);

    // 2-of-3 Steward ratification unlocks RESET_STEWARD even if Steward 3
    // attempts to vote for a conflicting target_cid!
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.RATIFY_CHARTER;
    ctx[@backingInt(arch.Register.a0)] = steward1.local_cid;
    sbi_core.handle(&s1_vc, &ctx);
    ctx[@backingInt(arch.Register.a0)] = 99;
    sbi_core.handle(&s3_vc, &ctx);
    ctx[@backingInt(arch.Register.a0)] = steward1.local_cid;
    sbi_core.handle(&s2_vc, &ctx);
    try testing.expectEqual(@as(usize, 2), ctx[a1_idx]);

    // Sealed RESET_STEWARD refuses Root caller and any non-zero override_entry
    // without consuming the Steward quorum ratification.
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.RESET_STEWARD;
    ctx[@backingInt(arch.Register.a0)] = steward1.local_cid;
    ctx[@backingInt(arch.Register.a1)] = 0;
    sbi_core.handle(&root_vc, &ctx);
    try testing.expectEqual(denied, ctx[@backingInt(arch.Register.a0)]);
    ctx[@backingInt(arch.Register.a1)] = 0x8000_0000;
    sbi_core.handle(&s2_vc, &ctx);
    try testing.expectEqual(denied, ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(@as(usize, 0), steward1.steward_reset_count);

    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.RESET_STEWARD;
    ctx[@backingInt(arch.Register.a0)] = steward1.local_cid;
    ctx[@backingInt(arch.Register.a1)] = 0;
    sbi_core.handle(&s2_vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try testing.expectEqual(@as(usize, 1), steward1.steward_reset_count);
    try testing.expectEqual(guest.GuestState.valid, leaf_vm.loadState());

    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.RATIFY_CHARTER;
    ctx[@backingInt(arch.Register.a0)] = guest.CID_SELF;
    sbi_core.handle(&s1_vc, &ctx);
    ctx[@backingInt(arch.Register.a0)] = guest.CID_SELF;
    sbi_core.handle(&s2_vc, &ctx);

    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.REQUEST_ROOT_FAILOVER;
    ctx[@backingInt(arch.Register.a0)] = 0;
    sbi_core.handle(&s1_vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try testing.expect(!standby_root.hasParent());
    try testing.expect(!root_vm.has_host_passthrough);
    try testing.expectEqual(standby_root, steward1.loadParent().?);

    // Zero charter hash and cross-op quorum binding checks.
    resetCharterForTest();
    var zero_cargs = interface.CharterArgs{
        .quorum_required = 2,
        .quorum_total = 3,
        .standby_replicas = 1,
    };
    const stby_page = try physmem.allocPage();
    try standby_root.space.map(
        0x80000000,
        stby_page,
        physmem.PageSize,
        rw,
    );
    physmem.decrementPageRef(stby_page);
    var stby_vc = vcore.VirtualCore.init(
        0,
        standby_root,
        0x80000000,
        0,
        .normal,
    );
    try standby_root.space.writeGuestStruct(CArgs, 0x80000000, zero_cargs);
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.SEAL_CHARTER;
    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = 1;
    sbi_core.handle(&stby_vc, &ctx);
    try testing.expectEqual(inv_param, ctx[a0_idx]);

    @memset(&zero_cargs.charter_hash, 0xcd);
    try standby_root.space.writeGuestStruct(CArgs, 0x80000000, zero_cargs);
    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = 1;
    sbi_core.handle(&stby_vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[a0_idx]);

    // Steward vote with steward_default does NOT allow Root or Steward amend.
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.RATIFY_CHARTER;
    ctx[a0_idx] = guest.CID_SELF;
    sbi_core.handle(&s1_vc, &ctx);
    ctx[a0_idx] = guest.CID_SELF;
    sbi_core.handle(&s2_vc, &ctx);
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.SEAL_CHARTER;
    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = 1;
    sbi_core.handle(&stby_vc, &ctx);
    try testing.expectEqual(denied, ctx[a0_idx]);
    try steward1.space.writeGuestStruct(CArgs, 0x80000000, zero_cargs);
    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = 1;
    sbi_core.handle(&s1_vc, &ctx);
    try testing.expectEqual(denied, ctx[a0_idx]);

    // Explicit amend_charter quorum unlocks Steward amend, still denies Root.
    const amend_arg: usize = @intCast(
        interface.packRatifyCharterArg(guest.CID_SELF, .amend_charter, 0),
    );
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.RATIFY_CHARTER;
    ctx[a0_idx] = amend_arg;
    sbi_core.handle(&s1_vc, &ctx);
    ctx[a0_idx] = amend_arg;
    sbi_core.handle(&s2_vc, &ctx);
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.SEAL_CHARTER;
    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = 1;
    sbi_core.handle(&stby_vc, &ctx);
    try testing.expectEqual(denied, ctx[a0_idx]);
    try steward1.space.writeGuestStruct(CArgs, 0x80000000, zero_cargs);
    ctx[a0_idx] = 0x80000000;
    ctx[@backingInt(arch.Register.a1)] = 1;
    sbi_core.handle(&s1_vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[a0_idx]);

    standby_root.terminate();
    standby_root.deinit();
    steward1.deinit();
    steward2.deinit();
    steward3.deinit();
    leaf_vm.deinit();
}
