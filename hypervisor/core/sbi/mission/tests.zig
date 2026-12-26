// Unit tests for M-mode Mission governance, ML-DSA-87 signing, and tallies.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
const vcore = @import("../../vcore.zig");
const guest = @import("../../guest.zig");
const scheduler = @import("../../scheduler.zig");
const physmem = @import("../../physmem.zig");
const sbi_core = @import("../../sbi.zig");
const charter = @import("../charter.zig");
const mission = @import("../mission.zig");
const tally_mod = @import("tally.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;

pub fn signTestMission(
    kp: *const MLDSA87.KeyPair,
    args: *interface.MissionArgs,
) !void {
    args.principal_pubkey = kp.public_key.toBytes();
    const msg = interface.buildMissionSignMessage(args);
    const sig = try kp.sign(&msg, null);
    args.signature = sig.toBytes();
}

pub fn spawnTestMissionGuest(
    alloc: std.mem.Allocator,
    is_trusted: bool,
    parent: ?*guest.Guest,
    ram_pages: usize,
) !*guest.Guest {
    const g = try guest.createGuest(
        alloc,
        is_trusted,
        is_trusted and parent == null,
        parent,
        0,
        0,
        0,
        .riscv64,
    );
    g.quotas.max_ram_pages = ram_pages;
    g.quotas.committed_ram_pages = ram_pages;
    g.quotas.delegated_ram_pages = 0;
    g.has_voting_stake = (parent != null);
    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const p0 = try physmem.allocPage();
    try g.space.map(0x80000000, p0, physmem.PageSize, rw);
    physmem.decrementPageRef(p0);
    const p1 = try physmem.allocPage();
    try g.space.map(0x80001000, p1, physmem.PageSize, rw);
    physmem.decrementPageRef(p1);
    return g;
}

pub fn writeTestMission(
    g: *guest.Guest,
    args: *const interface.MissionArgs,
) !void {
    try g.space.copyToGuest(0x80000000, std.mem.asBytes(args));
}

fn castTestVotes(
    vcores: []const *vcore.VirtualCore,
    v_args: interface.MissionVoteArgs,
) !usize {
    var ctx: riscv.ThreadContext = @splat(0);
    ctx[@backingInt(arch.Register.a7)] = interface.EXT.DIOSIX;
    ctx[@backingInt(arch.Register.a6)] = interface.DIOSIX.VOTE_MISSION;
    for (vcores) |vc_p| {
        try vc_p.getGuest().space.writeGuestStruct(
            interface.MissionVoteArgs,
            0x80000000,
            v_args,
        );
        ctx[@backingInt(arch.Register.a0)] = 0x80000000;
        sbi_core.handle(vc_p, &ctx);
    }
    return ctx[@backingInt(arch.Register.a1)];
}

test "mission/tally: zero-byte and ransomware stepdown guards" {
    std.testing.refAllDecls(@This());
    try std.testing.expect(tally_mod.isZeroBytes(&[_]u8{ 0, 0, 0 }));
    try std.testing.expect(!tally_mod.isZeroBytes(&[_]u8{ 0, 1, 0 }));

    const base_flags = interface.MissionFlags.PROTECT_REPLICAS |
        interface.MissionFlags.FORBID_UNRATIFIED_ENCRYPT;
    const st = tally_mod.MissionState{
        .sealed = true,
        .min_total_replicas = 3,
        .flags = base_flags,
        .stake_quorum_pct = 67,
        .max_stepdown_pct = 34,
    };
    var ok_step = interface.MissionArgs{
        .min_total_replicas = 2,
        .flags = base_flags,
        .stake_quorum_pct = 67,
        .max_stepdown_pct = 34,
    };
    try std.testing.expect(tally_mod.passesRansomwareGuard(&st, &ok_step));

    var drop_prot = ok_step;
    drop_prot.flags = interface.MissionFlags.FORBID_UNRATIFIED_ENCRYPT;
    try std.testing.expect(!tally_mod.passesRansomwareGuard(&st, &drop_prot));

    var lax_step = ok_step;
    lax_step.max_stepdown_pct = 80;
    try std.testing.expect(!tally_mod.passesRansomwareGuard(&st, &lax_step));

    var lax_quorum = ok_step;
    lax_quorum.stake_quorum_pct = 10;
    try std.testing.expect(!tally_mod.passesRansomwareGuard(&st, &lax_quorum));

    var zero_drop = ok_step;
    zero_drop.min_total_replicas = 0;
    try std.testing.expect(!tally_mod.passesRansomwareGuard(&st, &zero_drop));

    var bad_step = ok_step;
    bad_step.min_total_replicas = 1;
    try std.testing.expect(!tally_mod.passesRansomwareGuard(&st, &bad_step));

    var enc_same = ok_step;
    enc_same.min_total_replicas = 3;
    enc_same.flags = base_flags | interface.MissionFlags.DESTRUCTIVE_WIPE;
    try std.testing.expect(!tally_mod.passesRansomwareGuard(&st, &enc_same));

    const testing = std.testing;
    const alloc = testing.allocator;
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(alloc, 128);
    defer phys.deinit();

    const rt = try guest.createGuest(
        alloc,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer rt.deinit();
    const steward = try guest.createGuest(
        alloc,
        false,
        false,
        rt,
        0,
        0,
        0,
        .riscv64,
    );
    defer steward.deinit();
    steward.has_voting_stake = true;
    steward.quotas.committed_ram_pages = 100;

    const web_leaf = try guest.createGuest(
        alloc,
        false,
        false,
        steward,
        0,
        0,
        0,
        .riscv64,
    );
    defer web_leaf.deinit();
    web_leaf.has_voting_stake = false;
    web_leaf.quotas.committed_ram_pages = 64;

    const sybil_zero = try guest.createGuest(
        alloc,
        false,
        false,
        steward,
        0,
        0,
        0,
        .riscv64,
    );
    defer sybil_zero.deinit();
    sybil_zero.has_voting_stake = true;
    sybil_zero.quotas.committed_ram_pages = 0;

    const comp = tally_mod.computeRetainedStakePages;
    try testing.expectEqual(@as(u64, 0), comp(rt));
    try testing.expectEqual(@as(u64, 0), comp(web_leaf));
    try testing.expectEqual(@as(u64, 0), comp(sybil_zero));
    try testing.expectEqual(@as(u64, 100), comp(steward));

    const kp = try alloc.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        alloc.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(@splat(0x44));
    const signed = try alloc.create(interface.MissionArgs);
    defer alloc.destroy(signed);
    signed.* = .{
        .version = 1,
        .min_total_replicas = 3,
        .stake_quorum_pct = 67,
        .max_stepdown_pct = 25,
        .flags = base_flags | (1 << 24),
    };
    @memset(&signed.charter_hash, 0xaa);
    try signTestMission(kp, signed);
    const pk_bytes = kp.public_key.toBytes();
    const ver = tally_mod.verifyMissionMlDsa87;
    try testing.expect(ver(alloc, signed, &pk_bytes));

    const tampered = try alloc.create(interface.MissionArgs);
    defer alloc.destroy(tampered);
    tampered.* = signed.*;
    tampered.max_stepdown_pct = 99;
    try testing.expect(!ver(alloc, tampered, &pk_bytes));
    tampered.* = signed.*;
    tampered.flags |= (1 << 25);
    try testing.expect(!ver(alloc, tampered, &pk_bytes));
}

test "mission: ML-DSA-87 sealing, conserved stake Sybil resistance, guards" {
    const testing = std.testing;
    const alloc_t = testing.allocator;
    mission.resetMissionForTest();
    defer mission.resetMissionForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    scheduler.init();
    scheduler.initCpu();
    guest.quota_mod.resetGuestManagerForTest();

    var phys_test = try physmem.initForTest(alloc_t, 256);
    defer phys_test.deinit();

    const kp = try alloc_t.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        alloc_t.destroy(kp);
    }
    kp.* = try MLDSA87.KeyPair.generateDeterministic(@splat(0x42));

    const root = try spawnTestMissionGuest(alloc_t, true, null, 512);
    defer root.deinit();
    const child1 = try spawnTestMissionGuest(alloc_t, false, root, 64);
    defer child1.deinit();
    const gc1a = try spawnTestMissionGuest(alloc_t, false, child1, 16);
    defer gc1a.deinit();
    const gc1b = try spawnTestMissionGuest(alloc_t, false, child1, 16);
    defer gc1b.deinit();
    const child2 = try spawnTestMissionGuest(alloc_t, false, root, 64);
    defer child2.deinit();
    const child3 = try spawnTestMissionGuest(alloc_t, false, root, 64);
    defer child3.deinit();

    var r_vc = vcore.VirtualCore.init(0, root, 0x80000000, 0, .normal);
    var c1_vc = vcore.VirtualCore.init(0, child1, 0x80000000, 0, .normal);
    var g1a_vc = vcore.VirtualCore.init(0, gc1a, 0x80000000, 0, .normal);
    var g1b_vc = vcore.VirtualCore.init(0, gc1b, 0x80000000, 0, .normal);
    var c2_vc = vcore.VirtualCore.init(0, child2, 0x80000000, 0, .normal);
    var c3_vc = vcore.VirtualCore.init(0, child3, 0x80000000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    const a0_i = @backingInt(arch.Register.a0);
    const a1_i = @backingInt(arch.Register.a1);
    const a6_i = @backingInt(arch.Register.a6);
    const a7_i = @backingInt(arch.Register.a7);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);

    const m_box = try alloc_t.create(interface.MissionArgs);
    defer alloc_t.destroy(m_box);

    m_box.* = .{
        .version = 1,
        .min_total_replicas = 3,
        .flags = interface.MissionFlags.PROTECT_REPLICAS |
            interface.MissionFlags.FORBID_UNRATIFIED_ENCRYPT,
        .stake_quorum_pct = 67,
        .max_stepdown_pct = 33,
    };
    @memset(&m_box.charter_hash, 0x11);
    try signTestMission(kp, m_box);
    m_box.signature[0] ^= 0xff;
    try writeTestMission(root, m_box);
    ctx[a7_i] = interface.EXT.DIOSIX;
    ctx[a6_i] = interface.DIOSIX.SEAL_MISSION;
    ctx[a0_i] = 0x80000000;
    ctx[a1_i] = 1;
    sbi_core.handle(&r_vc, &ctx);
    try testing.expectEqual(denied, ctx[a0_i]);

    m_box.signature[0] ^= 0xff;
    try writeTestMission(root, m_box);
    ctx[a0_i] = 0x80000000;
    ctx[a1_i] = 1;
    sbi_core.handle(&r_vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[a0_i]);
    try testing.expect(charter.isCharterSealed());

    @memset(&m_box.charter_hash, 0x99);
    m_box.version = 2;
    m_box.min_total_replicas = 0;
    m_box.flags |= interface.MissionFlags.DESTRUCTIVE_ENCRYPT;
    try signTestMission(kp, m_box);
    var v_app = interface.MissionVoteArgs{
        .proposal_hash = interface.hashMissionProposal(m_box),
        .decision = @backingInt(interface.MissionVoteDecision.approve),
    };
    _ = try castTestVotes(&.{ &c1_vc, &c2_vc, &c3_vc }, v_app);
    try writeTestMission(root, m_box);
    ctx[a6_i] = interface.DIOSIX.SEAL_MISSION;
    ctx[a0_i] = 0x80000000;
    ctx[a1_i] = 1;
    sbi_core.handle(&r_vc, &ctx);
    try testing.expectEqual(denied, ctx[a0_i]);

    @memset(&m_box.charter_hash, 0x22);
    m_box.version = 2;
    m_box.min_total_replicas = 4;
    m_box.flags = interface.MissionFlags.PROTECT_REPLICAS |
        interface.MissionFlags.FORBID_UNRATIFIED_ENCRYPT;
    try signTestMission(kp, m_box);
    v_app.proposal_hash = interface.hashMissionProposal(m_box);
    try testing.expectEqual(
        @as(usize, 64),
        try castTestVotes(&.{ &c1_vc, &g1a_vc, &g1b_vc }, v_app),
    );
    try writeTestMission(root, m_box);
    ctx[a6_i] = interface.DIOSIX.SEAL_MISSION;
    ctx[a0_i] = 0x80000000;
    ctx[a1_i] = 1;
    sbi_core.handle(&r_vc, &ctx);
    try testing.expectEqual(denied, ctx[a0_i]);

    const late = try spawnTestMissionGuest(alloc_t, false, root, 1024);
    defer late.deinit();
    var late_vc = vcore.VirtualCore.init(0, late, 0x80000000, 0, .normal);
    try testing.expectEqual(
        @as(usize, 64),
        try castTestVotes(&.{&late_vc}, v_app),
    );

    try testing.expectEqual(
        @as(usize, 192),
        try castTestVotes(&.{ &c2_vc, &c3_vc }, v_app),
    );

    try writeTestMission(root, m_box);
    ctx[a6_i] = interface.DIOSIX.SEAL_MISSION;
    ctx[a0_i] = 0x80000000;
    ctx[a1_i] = 1;
    sbi_core.handle(&r_vc, &ctx);
    try testing.expectEqual(@as(usize, 0), ctx[a0_i]);
    try testing.expectEqual(@as(usize, 1), ctx[a1_i]);
    _ = @import("tests/security.zig");
}

test "GAP-010: SEAL_MISSION syncs custom Steward quorum and standby counts" {
    const t = std.testing;
    const alloc = t.allocator;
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
    kp.* = try MLDSA87.KeyPair.generateDeterministic(@splat(0x71));

    const root = try spawnTestMissionGuest(alloc, true, null, 256);
    defer root.deinit();
    var rvc = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const a0i = @backingInt(arch.Register.a0);
    const inv_param: usize = @bitCast(sbi_core.SBI_ERR_INVALID_PARAM);

    const m_box = try alloc.create(interface.MissionArgs);
    defer alloc.destroy(m_box);
    m_box.* = .{
        .version = 1,
        .stake_quorum_pct = 67,
        .max_stepdown_pct = 33,
        .quorum_required = 5,
        .quorum_total = 4, // Invalid: required > total.
        .standby_replicas = 2,
    };
    @memset(&m_box.charter_hash, 0x33);
    try signTestMission(kp, m_box);
    try writeTestMission(root, m_box);
    mission.handleSealMission(&rvc, &ctx, 0x8000_0000, 1);
    try t.expectEqual(inv_param, ctx[a0i]);

    m_box.quorum_required = 4;
    m_box.quorum_total = 5;
    m_box.standby_replicas = 2;
    try signTestMission(kp, m_box);
    try writeTestMission(root, m_box);
    mission.handleSealMission(&rvc, &ctx, 0x8000_0000, 1);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);

    const c_snap = charter.state.snapshotArgs();
    try t.expectEqual(@as(u16, 4), c_snap.quorum_required);
    try t.expectEqual(@as(u16, 5), c_snap.quorum_total);
    try t.expectEqual(@as(u16, 2), c_snap.standby_replicas);

    // Non-jailed non-Steward non-voting leaf reads ONLY the public
    // cryptographic anchor; all governance/tally/quorum fields stay zero.
    const leaf = try spawnTestMissionGuest(alloc, false, root, 32);
    defer leaf.deinit();
    leaf.has_voting_stake = false;
    var lvc = vcore.VirtualCore.init(0, leaf, 0x8000_0000, 0, .normal);

    const out = try alloc.create(interface.MissionArgs);
    defer alloc.destroy(out);
    out.* = .{};
    @memset(&out.charter_hash, 0xee);
    try writeTestMission(leaf, out);

    mission.handleSealMission(&lvc, &ctx, 0x8000_0000, 0);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);
    try leaf.space.copyFromGuest(std.mem.asBytes(out), 0x8000_0000);
    try t.expectEqual(@as(u8, 1), out.is_sealed);
    try t.expectEqual(@as(u8, 1), out.has_pubkey);
    try t.expectEqual(@as(u32, 1), out.version);
    try t.expectEqualSlices(u8, &m_box.charter_hash, &out.charter_hash);
    try t.expectEqualSlices(
        u8,
        &m_box.principal_pubkey,
        &out.principal_pubkey,
    );
    try t.expectEqual(@as(u32, 0), out.stake_quorum_pct);
    try t.expectEqual(@as(u32, 0), out.max_stepdown_pct);
    try t.expectEqual(@as(u16, 0), out.quorum_required);
    try t.expectEqual(@as(u16, 0), out.quorum_total);
    try t.expectEqual(@as(u16, 0), out.standby_replicas);
    try t.expectEqual(@as(u64, 0), out.eligible_stake_pages);

    // Root still receives full governance/quorum view.
    mission.handleSealMission(&rvc, &ctx, 0x8000_0000, 0);
    try t.expectEqual(@as(usize, 0), ctx[a0i]);
    try root.space.copyFromGuest(std.mem.asBytes(out), 0x8000_0000);
    try t.expectEqual(@as(u32, 67), out.stake_quorum_pct);
    try t.expectEqual(@as(u16, 4), out.quorum_required);
    try t.expectEqual(@as(u16, 5), out.quorum_total);

    // Non-Steward leaf is still denied SEAL_CHARTER (isSelfVerifiedSteward).
    const denied_r: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    charter.handleSealCharter(&lvc, &ctx, 0x8000_0000, 0);
    try t.expectEqual(denied_r, ctx[a0i]);

    // Jailed leaf is strictly denied even the read-only anchor.
    @atomicStore(
        u8,
        &leaf.containment_mode,
        @backingInt(interface.ContainmentMode.jail),
        .release,
    );
    mission.handleSealMission(&lvc, &ctx, 0x8000_0000, 0);
    try t.expectEqual(denied_r, ctx[a0i]);
}
