// Security regression tests for DSX-022, DSX-023, and DSX-114 (Mission).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../../../vcore.zig");
const guest = @import("../../../guest.zig");
const scheduler = @import("../../../scheduler.zig");
const physmem = @import("../../../physmem.zig");
const sbi_core = @import("../../../sbi.zig");
const charter = @import("../../charter.zig");
const mission = @import("../../mission.zig");
const mtests = @import("../tests.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
const A0 = @backingInt(arch.Register.a0);
const A1 = @backingInt(arch.Register.a1);
const A6 = @backingInt(arch.Register.a6);
const A7 = @backingInt(arch.Register.a7);
const DENIED: usize = @bitCast(sbi_core.SBI_ERR_DENIED);

fn runSbi(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    fid: usize,
    a0: usize,
    a1: usize,
) void {
    ctx[A7] = interface.EXT.DIOSIX;
    ctx[A6] = fid;
    ctx[A0] = a0;
    ctx[A1] = a1;
    sbi_core.handle(vc, ctx);
}

test "DSX-022: sealed Charter blocks Root SEAL_MISSION & pubkey mismatch" {
    const t = std.testing;
    const alloc = t.allocator;
    riscv.initMockHardware();
    mission.resetMissionForTest();
    defer mission.resetMissionForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(alloc, 256);
    defer phys.deinit();

    const kp1 = try alloc.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp1.secret_key));
        alloc.destroy(kp1);
    }
    kp1.* = try MLDSA87.KeyPair.generateDeterministic(@splat(0x21));

    const kp2 = try alloc.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp2.secret_key));
        alloc.destroy(kp2);
    }
    kp2.* = try MLDSA87.KeyPair.generateDeterministic(@splat(0x22));

    const root = try mtests.spawnTestMissionGuest(alloc, true, null, 256);
    defer root.deinit();
    const stw1 = try mtests.spawnTestMissionGuest(alloc, false, root, 64);
    defer stw1.deinit();
    stw1.is_steward = true;
    const stw2 = try mtests.spawnTestMissionGuest(alloc, false, root, 64);
    defer stw2.deinit();
    stw2.is_steward = true;

    var r_vc = vcore.VirtualCore.init(0, root, 0x80000000, 0, .normal);
    var s1_vc = vcore.VirtualCore.init(0, stw1, 0x80000000, 0, .normal);
    var s2_vc = vcore.VirtualCore.init(0, stw2, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    // 1. Seal Constitutional Charter via SEAL_CHARTER.
    var ca = interface.CharterArgs{ .quorum_required = 2, .quorum_total = 2 };
    @memset(&ca.charter_hash, 0x77);
    try root.space.writeGuestStruct(interface.CharterArgs, 0x80000000, ca);
    runSbi(&r_vc, &ctx, interface.DIOSIX.SEAL_CHARTER, 0x80000000, 1);
    try t.expectEqual(@as(usize, 0), ctx[A0]);
    try t.expect(charter.isStewardCharterSealed());

    // 2. Compromised Root calling SEAL_MISSION with fresh keypair is denied.
    const m_box = try alloc.create(interface.MissionArgs);
    defer alloc.destroy(m_box);
    m_box.* = .{ .version = 1, .min_total_replicas = 2 };
    @memset(&m_box.charter_hash, 0x99);
    try mtests.signTestMission(kp1, m_box);
    try mtests.writeTestMission(root, m_box);
    runSbi(&r_vc, &ctx, interface.DIOSIX.SEAL_MISSION, 0x80000000, 1);
    try t.expectEqual(DENIED, ctx[A0]);

    const snap = charter.state.snapshotArgs();
    try t.expect(std.mem.allEqual(u8, &snap.charter_hash, 0x77));
    try t.expect(charter.isStewardCharterSealed());

    // 3. Steward without amend_charter quorum is also denied.
    try mtests.writeTestMission(stw1, m_box);
    runSbi(&s1_vc, &ctx, interface.DIOSIX.SEAL_MISSION, 0x80000000, 1);
    try t.expectEqual(DENIED, ctx[A0]);

    // 4. Steward with amend_charter quorum seals Mission; steward_sealed stays.
    const amend_arg: usize = @intCast(
        interface.packRatifyCharterArg(guest.CID_SELF, .amend_charter, 0),
    );
    runSbi(&s1_vc, &ctx, interface.DIOSIX.RATIFY_CHARTER, amend_arg, 0);
    runSbi(&s2_vc, &ctx, interface.DIOSIX.RATIFY_CHARTER, amend_arg, 0);
    try mtests.writeTestMission(stw1, m_box);
    runSbi(&s1_vc, &ctx, interface.DIOSIX.SEAL_MISSION, 0x80000000, 1);
    try t.expectEqual(@as(usize, 0), ctx[A0]);
    try t.expect(charter.isStewardCharterSealed());

    // 5. Sealed amendment with mismatched io.principal_pubkey is denied even
    // when signed by the mismatched key or the original key (mission.zig:219).
    m_box.* = .{ .version = 2, .min_total_replicas = 2 };
    @memset(&m_box.charter_hash, 0xaa);
    try mtests.signTestMission(kp2, m_box);
    const v_args = interface.MissionVoteArgs{
        .proposal_hash = interface.hashMissionProposal(m_box),
        .decision = @backingInt(interface.MissionVoteDecision.approve),
    };
    const MVA = interface.MissionVoteArgs;
    try stw1.space.writeGuestStruct(MVA, 0x80000000, v_args);
    runSbi(&s1_vc, &ctx, interface.DIOSIX.VOTE_MISSION, 0x80000000, 0);
    try stw2.space.writeGuestStruct(MVA, 0x80000000, v_args);
    runSbi(&s2_vc, &ctx, interface.DIOSIX.VOTE_MISSION, 0x80000000, 0);
    try mtests.writeTestMission(root, m_box);
    runSbi(&r_vc, &ctx, interface.DIOSIX.SEAL_MISSION, 0x80000000, 1);
    try t.expectEqual(DENIED, ctx[A0]);
}

test "DSX-023: upward SET_QUOTA stake inflation & dummy vote eviction blocked" {
    const t = std.testing;
    const alloc = t.allocator;
    riscv.initMockHardware();
    mission.resetMissionForTest();
    defer mission.resetMissionForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(alloc, 256);
    defer phys.deinit();

    const kp = try alloc.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        alloc.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(@splat(0x31));

    const root = try mtests.spawnTestMissionGuest(alloc, true, null, 512);
    defer root.deinit();
    const c1 = try mtests.spawnTestMissionGuest(alloc, false, root, 64);
    defer c1.deinit();
    const c2 = try mtests.spawnTestMissionGuest(alloc, false, root, 64);
    defer c2.deinit();

    var r_vc = vcore.VirtualCore.init(0, root, 0x80000000, 0, .normal);
    var c1_vc = vcore.VirtualCore.init(0, c1, 0x80000000, 0, .normal);
    var c2_vc = vcore.VirtualCore.init(0, c2, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    const m_box = try alloc.create(interface.MissionArgs);
    defer alloc.destroy(m_box);
    m_box.* = .{
        .version = 1,
        .min_total_replicas = 2,
        .stake_quorum_pct = 67,
    };
    @memset(&m_box.charter_hash, 0x51);
    try mtests.signTestMission(kp, m_box);
    try mtests.writeTestMission(root, m_box);
    runSbi(&r_vc, &ctx, interface.DIOSIX.SEAL_MISSION, 0x80000000, 1);
    try t.expectEqual(@as(usize, 0), ctx[A0]);

    // (a) Upward SET_QUOTA on voting child after SEAL_MISSION is denied.
    try root.space.writeGuestStruct(interface.QuotaArgs, 0x80000000, .{
        .target_cid = c1.local_cid,
        .max_ram_pages = 256,
    });
    runSbi(&r_vc, &ctx, interface.DIOSIX.SET_QUOTA, 0x80000000, 0);
    try t.expectEqual(DENIED, ctx[A0]);

    // Even if live committed_ram_pages were mutated, stake stays frozen at 64.
    @atomicStore(usize, &c1.quotas.committed_ram_pages, 400, .release);
    m_box.* = .{
        .version = 2,
        .min_total_replicas = 2,
        .stake_quorum_pct = 67,
    };
    @memset(&m_box.charter_hash, 0x52);
    try mtests.signTestMission(kp, m_box);
    const prop_hash = interface.hashMissionProposal(m_box);

    const MVA = interface.MissionVoteArgs;
    const vote_p = MVA{
        .proposal_hash = prop_hash,
        .decision = @backingInt(interface.MissionVoteDecision.approve),
    };
    try c2.space.writeGuestStruct(MVA, 0x80000000, vote_p);
    runSbi(&c2_vc, &ctx, interface.DIOSIX.VOTE_MISSION, 0x80000000, 0);
    try t.expectEqual(@as(usize, 64), ctx[A1]);

    // (b) Spawn post-seal Sybil child and cast 10 dummy votes; cutoff never
    // shifts and honest voter's proposal tally stays intact.
    const sybil = try mtests.spawnTestMissionGuest(alloc, false, root, 1024);
    defer sybil.deinit();
    var syb_vc = vcore.VirtualCore.init(0, sybil, 0x80000000, 0, .normal);

    for (0..10) |i| {
        var dummy: [interface.CHARTER_HASH_LEN]u8 = @splat(0);
        dummy[0] = @intCast(i + 1);
        const dv = MVA{
            .proposal_hash = dummy,
            .decision = @backingInt(interface.MissionVoteDecision.reject),
        };
        try c1.space.writeGuestStruct(MVA, 0x80000000, dv);
        runSbi(&c1_vc, &ctx, interface.DIOSIX.VOTE_MISSION, 0x80000000, 0);
    }

    // Sybil voting for prop_hash contributes 0 weight.
    try sybil.space.writeGuestStruct(MVA, 0x80000000, vote_p);
    runSbi(&syb_vc, &ctx, interface.DIOSIX.VOTE_MISSION, 0x80000000, 0);
    try t.expectEqual(@as(usize, 64), ctx[A1]);
    const out_v = try sybil.space.readGuestStruct(MVA, 0x80000000);
    try t.expectEqual(@as(u64, 0), out_v.caller_stake_pages);
    try t.expectEqual(@as(u64, 128), out_v.eligible_stake_pages);
    try t.expectEqual(@as(u64, 64), out_v.approved_stake_pages);

    // c1 alone (even with inflated live committed_ram_pages) only adds 64.
    try c1.space.writeGuestStruct(MVA, 0x80000000, vote_p);
    runSbi(&c1_vc, &ctx, interface.DIOSIX.VOTE_MISSION, 0x80000000, 0);
    const c1_out = try c1.space.readGuestStruct(
        interface.MissionVoteArgs,
        0x80000000,
    );
    try t.expectEqual(@as(u64, 64), c1_out.caller_stake_pages);
    try t.expectEqual(@as(u64, 128), c1_out.approved_stake_pages);
}

test "DSX-114: Mission failed-signature cooldown is per-guest, not global" {
    const t = std.testing;
    const alloc = t.allocator;
    riscv.initMockHardware();
    riscv.test_time = 5_000_000;
    defer riscv.test_time = 0;
    mission.resetMissionForTest();
    defer mission.resetMissionForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(alloc, 256);
    defer phys.deinit();

    const kp = try alloc.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        alloc.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(@splat(0x41));

    const root = try mtests.spawnTestMissionGuest(alloc, true, null, 256);
    defer root.deinit();
    const s1 = try mtests.spawnTestMissionGuest(alloc, false, root, 64);
    defer s1.deinit();
    s1.is_steward = true;
    const s2 = try mtests.spawnTestMissionGuest(alloc, false, root, 64);
    defer s2.deinit();
    s2.is_steward = true;

    var r_vc = vcore.VirtualCore.init(0, root, 0x80000000, 0, .normal);
    var s1_vc = vcore.VirtualCore.init(0, s1, 0x80000000, 0, .normal);
    var s2_vc = vcore.VirtualCore.init(0, s2, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    const m_box = try alloc.create(interface.MissionArgs);
    defer alloc.destroy(m_box);
    m_box.* = .{ .version = 1, .min_total_replicas = 2 };
    @memset(&m_box.charter_hash, 0x61);
    try mtests.signTestMission(kp, m_box);
    try mtests.writeTestMission(root, m_box);
    runSbi(&r_vc, &ctx, interface.DIOSIX.SEAL_MISSION, 0x80000000, 1);
    try t.expectEqual(@as(usize, 0), ctx[A0]);

    // Prepare v2 amendment and reach quorum.
    m_box.* = .{ .version = 2, .min_total_replicas = 2 };
    @memset(&m_box.charter_hash, 0x62);
    try mtests.signTestMission(kp, m_box);
    const vote_p = interface.MissionVoteArgs{
        .proposal_hash = interface.hashMissionProposal(m_box),
        .decision = @backingInt(interface.MissionVoteDecision.approve),
    };
    const MVA = interface.MissionVoteArgs;
    try s1.space.writeGuestStruct(MVA, 0x80000000, vote_p);
    runSbi(&s1_vc, &ctx, interface.DIOSIX.VOTE_MISSION, 0x80000000, 0);
    try s2.space.writeGuestStruct(MVA, 0x80000000, vote_p);
    runSbi(&s2_vc, &ctx, interface.DIOSIX.VOTE_MISSION, 0x80000000, 0);

    // Rogue s1 submits corrupted signature -> triggers cooldown only on s1.
    m_box.signature[0] ^= 0xff;
    try mtests.writeTestMission(s1, m_box);
    runSbi(&s1_vc, &ctx, interface.DIOSIX.SEAL_MISSION, 0x80000000, 1);
    try t.expectEqual(DENIED, ctx[A0]);

    // Repair signature; within 100ms, s1 is still rate-limited, s2 succeeds!
    m_box.signature[0] ^= 0xff;
    riscv.test_time = 5_000_100;
    try mtests.writeTestMission(s1, m_box);
    runSbi(&s1_vc, &ctx, interface.DIOSIX.SEAL_MISSION, 0x80000000, 1);
    try t.expectEqual(DENIED, ctx[A0]);

    try mtests.writeTestMission(s2, m_box);
    runSbi(&s2_vc, &ctx, interface.DIOSIX.SEAL_MISSION, 0x80000000, 1);
    try t.expectEqual(@as(usize, 0), ctx[A0]);
}

fn invokeTestRun(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    cid: usize,
    flags: u64,
) !void {
    const a_i = @backingInt(guest.TargetArch.riscv64);
    try vc.getGuest().space.writeGuestStruct(interface.RunArgs, 0x80000000, .{
        .child_id = cid,
        .elf_ptr = 0,
        .elf_size = 0,
        .dtb_ptr = 0,
        .dtb_size = 0,
        .target_arch = a_i,
        .flags = flags,
    });
    runSbi(vc, ctx, interface.DIOSIX.RUN, 0x80000000, 0);
}

fn sealTestCharter(vc: *vcore.VirtualCore, ctx: *riscv.ThreadContext) !void {
    var ca = interface.CharterArgs{ .quorum_required = 1, .quorum_total = 1 };
    @memset(&ca.charter_hash, 0x44);
    try vc.getGuest().space.writeGuestStruct(
        interface.CharterArgs,
        0x80000000,
        ca,
    );
    runSbi(vc, ctx, interface.DIOSIX.SEAL_CHARTER, 0x80000000, 1);
}

test "mission: post-SEAL_MISSION DELEGATE_STAKE allowed and guarded" {
    const t = std.testing;
    const alloc = t.allocator;
    riscv.initMockHardware();
    mission.resetMissionForTest();
    defer mission.resetMissionForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(alloc, 256);
    defer phys.deinit();

    const kp = try alloc.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        alloc.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(@splat(0x55));

    const root = try mtests.spawnTestMissionGuest(alloc, true, null, 512);
    defer root.deinit();
    var r_vc = vcore.VirtualCore.init(0, root, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const stake_f = interface.RunFlags.DELEGATE_STAKE;

    try invokeTestRun(&r_vc, &ctx, 0, 0);
    try t.expectEqual(@as(usize, 0), ctx[A0]);
    const plain_cid = ctx[A1];
    {
        const ch = root.acquireGuestByCid(plain_cid).?;
        defer ch.releaseRef();
        try t.expect(!ch.has_voting_stake);
    }

    const m_box = try alloc.create(interface.MissionArgs);
    defer alloc.destroy(m_box);
    m_box.* = .{
        .version = 1,
        .min_total_replicas = 1,
        .flags = interface.MissionFlags.PROTECT_REPLICAS,
    };
    @memset(&m_box.charter_hash, 0x33);
    try mtests.signTestMission(kp, m_box);
    try mtests.writeTestMission(root, m_box);
    runSbi(&r_vc, &ctx, interface.DIOSIX.SEAL_MISSION, 0x80000000, 1);
    try t.expectEqual(@as(usize, 0), ctx[A0]);
    try t.expect(charter.isCharterSealed());
    try t.expect(!charter.isStewardCharterSealed());

    try invokeTestRun(&r_vc, &ctx, 0, stake_f);
    try t.expectEqual(@as(usize, 0), ctx[A0]);
    {
        const ch = root.acquireGuestByCid(ctx[A1]).?;
        defer ch.releaseRef();
        try t.expect(ch.has_voting_stake);
    }
    try invokeTestRun(&r_vc, &ctx, plain_cid, stake_f);
    try t.expectEqual(DENIED, ctx[A0]);

    const stw = try mtests.spawnTestMissionGuest(alloc, false, root, 32);
    defer stw.deinit();
    stw.is_steward = true;
    try invokeTestRun(&r_vc, &ctx, 0, stake_f);
    try t.expectEqual(DENIED, ctx[A0]);
    charter.resetCharterForTest();
    try invokeTestRun(&r_vc, &ctx, 0, stake_f);
    try t.expectEqual(DENIED, ctx[A0]);
    try invokeTestRun(&r_vc, &ctx, 0, interface.RunFlags.STEWARD | stake_f);
    try t.expectEqual(@as(usize, 0), ctx[A0]);
    const stw2 = root.acquireGuestByCid(ctx[A1]).?;
    stw2.is_steward = false;
    stw2.releaseRef();

    stw.is_steward = false;
    try sealTestCharter(&r_vc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[A0]);
    try t.expect(charter.isStewardCharterSealed());
    try invokeTestRun(&r_vc, &ctx, 0, stake_f);
    try t.expectEqual(DENIED, ctx[A0]);
}
