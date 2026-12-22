// Unit tests for Steward golden resets (DSX-024) and Root failover (DSX-029).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
const guest_mod = @import("../../guest.zig");
const failover = @import("../failover.zig");
const golden = @import("../golden.zig");
const lineage = @import("../lineage.zig");
const quota_mod = @import("../quota.zig");
const pcore = @import("../../pcore.zig");
const physmem = @import("../../physmem.zig");
const scheduler = @import("../../scheduler.zig");
const vcore = @import("../../vcore.zig");
const sbi_core = @import("../../sbi.zig");
const charter = @import("../../sbi/charter.zig");
const sbi = @import("interface").sbi;
const arch = @import("interface").riscv;

test "DSX-029: refcounted acquireStandbyRoot & failover capacity pre-check" {
    const testing = std.testing;
    const alloc = testing.allocator;

    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    const root = try guest_mod.createGuest(
        alloc,
        true,
        true,
        null,
        0x80000000,
        0,
        0x10000,
        .riscv64,
    );
    defer root.deinit();
    _ = try root.addVcore(0, 0x80200000, 0x81000000, .normal, null);

    guest_mod.storeGlobalRootVm(root);
    defer guest_mod.storeGlobalRootVm(null);

    const standby = try root.createChild(true, .riscv64, 1);
    defer standby.deinit();
    standby.is_standby_root = true;

    const steward = try root.createChild(true, .riscv64, 1);
    defer steward.deinit();
    steward.is_steward = true;
    @atomicStore(usize, &steward.initial_entry_point, 0xe0000000, .release);
    @atomicStore(usize, &steward.initial_dtb_ptr, 0xe0100000, .release);

    try failover.resetSteward(steward, 0);
    try testing.expectEqual(@as(usize, 1), steward.steward_reset_count);

    const stby_ref = failover.acquireStandbyRoot(root).?;
    try testing.expectEqual(standby, stby_ref);
    try testing.expectEqual(@as(u32, 2), standby.refcount.load(.acquire));
    stby_ref.releaseRef();
    try testing.expectEqual(@as(u32, 1), standby.refcount.load(.acquire));

    var dummies = try alloc.alloc(guest_mod.Guest, lineage.MAX_CHILD_HANDLES);
    defer alloc.free(dummies);
    for (0..lineage.MAX_CHILD_HANDLES) |i| {
        dummies[i] = undefined;
        dummies[i].local_cid = 0;
        dummies[i].child_handle_next = null;
        _ = try standby.allocChildHandle(&dummies[i]);
    }
    try testing.expectError(
        error.QuotaExceeded,
        failover.promoteStandbyRoot(root, standby),
    );
    try testing.expectEqual(root, guest_mod.loadGlobalRootVm());
    try testing.expectEqual(root, standby.loadParent());
    try testing.expect(standby.is_standby_root);
    for (0..lineage.MAX_CHILD_HANDLES) |i| {
        standby.freeChildHandle(&dummies[i]);
    }

    try failover.promoteStandbyRoot(root, standby);
    try testing.expect(!standby.hasParent());
    try testing.expect(standby.isActiveRoot());
    try testing.expect(!root.isActiveRoot());
    try testing.expect(!root.loadHostPassthrough());
    try testing.expect(standby.loadTrusted());
    try testing.expect(!root.loadTrusted());
    try testing.expectEqual(standby, guest_mod.loadGlobalRootVm());
    try testing.expectEqual(standby, steward.loadParent());

    sbi_core.terminateOrRestart(root, 1);
    try testing.expectEqual(
        guest_mod.GuestLifecycleState.dying,
        root.loadState(),
    );
    try testing.expectEqual(standby, guest_mod.loadGlobalRootVm());
    try testing.expectEqual(
        guest_mod.GuestLifecycleState.valid,
        standby.loadState(),
    );
}

test "DSX-029: promoteStandbyRoot unlocks failover_lock before dropTrust TLB" {
    const t = std.testing;
    const alloc = t.allocator;

    riscv.initMockHardware();
    pcore.resetForTest();
    defer {
        riscv.initMockHardware();
        pcore.resetForTest();
    }
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(alloc, 128);
    defer phys.deinit();

    // Register 2 physical harts so old_root.dropTrust() blocks in
    // invalidateRemoteStage2Tlbs() waiting for remote Hart 1.
    pcore.registerStaticCore(0, 0, riscv.getCPUContext());
    @memset(std.mem.asBytes(&pcore.static_contexts[1]), 0);
    pcore.registerStaticCore(1, 1, &pcore.static_contexts[1]);

    const root = try guest_mod.createGuest(
        alloc,
        true,
        true,
        null,
        0x8000_0000,
        0,
        0x1_0000,
        .riscv64,
    );
    defer {
        pcore.resetForTest();
        root.deinit();
    }
    // Map a non-RAM MMIO page so dropTrustUnmapMmio triggers TLB shootdown.
    try root.space.map(
        0x1000_1000,
        0x1000_1000,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    guest_mod.storeGlobalRootVm(root);
    defer guest_mod.storeGlobalRootVm(null);

    const standby = try root.createChild(true, .riscv64, 1);
    defer {
        pcore.resetForTest();
        standby.deinit();
    }
    standby.is_standby_root = true;

    const Shared = struct {
        root_g: *guest_mod.Guest,
        stby_g: *guest_mod.Guest,
        gen_before: u64,
        concurrent_err_ok: std.atomic.Value(bool) =
            std.atomic.Value(bool).init(false),
    };
    var shared = Shared{
        .root_g = root,
        .stby_g = standby,
        .gen_before = pcore.tlb_shootdown_gen.load(.acquire),
    };
    const Worker = struct {
        fn run(st: *Shared) void {
            while (pcore.tlb_shootdown_gen.load(.acquire) <= st.gen_before) {
                std.atomic.spinLoopHint();
            }
            // Concurrent promoteStandbyRoot on Hart 1 MUST NOT deadlock while
            // Hart 0 is inside old_root.dropTrust() -> invalidateRemoteStage2!
            const res = failover.promoteStandbyRoot(st.root_g, st.stby_g);
            if (res == error.InvalidParam) {
                st.concurrent_err_ok.store(true, .release);
            }
            pcore.acknowledgeCoreShootdown(&pcore.static_contexts[1]);
        }
    };
    const thr = try std.Thread.spawn(.{}, Worker.run, .{&shared});
    try failover.promoteStandbyRoot(root, standby);
    thr.join();

    try t.expect(shared.concurrent_err_ok.load(.acquire));
    try t.expectEqual(standby, guest_mod.loadGlobalRootVm());
    try t.expect(!root.loadTrusted());
}

test "DSX-024: RESET_STEWARD wipes dirty RAM & reloads SHA-384 golden image" {
    const t = std.testing;
    const alloc = t.allocator;

    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();

    var phys = try physmem.initForTest(alloc, 256);
    defer phys.deinit();

    const rw = sv39x4.PTEFlags.leaf_rwx_user;
    const root = try guest_mod.createGuest(
        alloc,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    const rp = try physmem.allocPage();
    try root.space.map(0x8000_0000, rp, physmem.PageSize, rw);
    physmem.decrementPageRef(rp);

    const stw1 = try root.createChild(false, .riscv64, 1);
    defer stw1.deinit();
    stw1.is_steward = true;
    stw1.space.setRangeSize(16 * physmem.PageSize);
    stw1.quotas.max_ram_pages = 16;

    const stw2 = try root.createChild(false, .riscv64, 1);
    defer stw2.deinit();
    stw2.is_steward = true;

    const entry_gpa: usize = 0xe000_0000;
    const initrd_gpa: usize = 0xe000_1000;
    const dirty_gpa: usize = 0xe000_2000;
    const p_entry = try physmem.allocPage();
    try stw1.space.map(entry_gpa, p_entry, physmem.PageSize, rw);
    physmem.decrementPageRef(p_entry);
    const p_initrd = try physmem.allocPage();
    try stw1.space.map(initrd_gpa, p_initrd, physmem.PageSize, rw);
    physmem.decrementPageRef(p_initrd);

    const g_code = "GOLDEN-STEWARD-KERNEL-ENTRY-v1";
    const g_initrd = "GOLDEN-STEWARD-INITRAMFS-PAYLOAD";
    try stw1.space.copyToGuest(entry_gpa, g_code);
    try stw1.space.copyToGuest(initrd_gpa, g_initrd);
    stw1.resetForRun(entry_gpa, initrd_gpa);

    var r_vc = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var s2_vc = vcore.VirtualCore.init(0, stw2, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const a0_i = @backingInt(arch.Register.a0);
    const a1_i = @backingInt(arch.Register.a1);
    const a6_i = @backingInt(arch.Register.a6);
    const a7_i = @backingInt(arch.Register.a7);

    var ca = sbi.CharterArgs{ .quorum_required = 1, .quorum_total = 2 };
    @memset(&ca.charter_hash, 0xee);
    try root.space.writeGuestStruct(sbi.CharterArgs, 0x8000_0000, ca);
    ctx[a7_i] = sbi.EXT.DIOSIX;
    ctx[a6_i] = sbi.DIOSIX.SEAL_CHARTER;
    ctx[a0_i] = 0x8000_0000;
    ctx[a1_i] = 1;
    sbi_core.handle(&r_vc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[a0_i]);
    try t.expect(stw1.golden_image.valid and stw1.golden_image.sealed);
    const orig_digest = stw1.golden_image.sha384;

    try stw1.space.copyToGuest(entry_gpa, "EVIL-BACKDOOR-ENTRY-PAYLOAD!!!");
    try stw1.space.copyToGuest(initrd_gpa, "EVIL-TROJAN-INITRAMFS-CONTENT!!!");
    const p_dirty = try physmem.allocPage();
    try stw1.space.map(dirty_gpa, p_dirty, physmem.PageSize, rw);
    physmem.decrementPageRef(p_dirty);
    try stw1.space.copyToGuest(dirty_gpa, "STOLEN-SECRET-RESIDENT-IN-HEAP!!");

    const gen_before = pcore.tlb_shootdown_gen.load(.acquire);
    ctx[a6_i] = sbi.DIOSIX.RATIFY_CHARTER;
    ctx[a0_i] = stw1.local_cid;
    sbi_core.handle(&s2_vc, &ctx);
    ctx[a6_i] = sbi.DIOSIX.RESET_STEWARD;
    ctx[a0_i] = stw1.local_cid;
    ctx[a1_i] = 0;
    sbi_core.handle(&s2_vc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[a0_i]);
    try t.expect(pcore.tlb_shootdown_gen.load(.acquire) > gen_before);

    var got_code: [g_code.len]u8 = undefined;
    var got_initrd: [g_initrd.len]u8 = undefined;
    try stw1.space.copyFromGuest(&got_code, entry_gpa);
    try stw1.space.copyFromGuest(&got_initrd, initrd_gpa);
    try t.expectEqualStrings(g_code, &got_code);
    try t.expectEqualStrings(g_initrd, &got_initrd);
    try t.expectEqualSlices(u8, &orig_digest, &stw1.golden_image.sha384);
    try t.expect(golden.verifyGoldenDigest(&stw1.golden_image));

    try t.expectError(
        error.TranslationFailed,
        stw1.space.translateGPA(dirty_gpa),
    );
    const old_dirty: *const [32]u8 = @ptrFromInt(p_dirty);
    try t.expect(std.mem.allEqual(u8, old_dirty, 0));
}

test "DSX-024: golden serialization & foreign-map revocation on reset" {
    const t = std.testing;
    const alloc = t.allocator;

    riscv.initMockHardware();
    pcore.resetForTest();
    defer pcore.resetForTest();
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();

    var phys = try physmem.initForTest(alloc, 256);
    defer phys.deinit();

    const rw = sv39x4.PTEFlags.leaf_rwx_user;
    const root = try guest_mod.createGuest(
        alloc,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer root.deinit();
    root.quotas.max_ram_pages = 128;

    const stw = try root.createChild(false, .riscv64, 1);
    defer stw.deinit();
    stw.is_steward = true;
    try root.setQuota(.{ .target_cid = stw.local_cid, .max_ram_pages = 32 });

    const entry_gpa: usize = 0xe000_0000;
    const stw_pg = try physmem.allocPage();
    try stw.space.map(entry_gpa, stw_pg, physmem.PageSize, rw);
    physmem.decrementPageRef(stw_pg);
    stw.consumeQuota(1, 0);
    const gold_msg = "STEWARD-GOLDEN-SNAPSHOT-BYTES-01";
    try stw.space.copyToGuest(entry_gpa, gold_msg);
    try golden.captureStewardGolden(stw, entry_gpa, 0, false);

    // Defect B: Steward holds a foreign child mapping into a Leaf VM before
    // RESET_STEWARD. wipeGuestRam must revoke foreign maps first so Leaf's
    // pages are not deducted from Steward's quota or zeroed.
    const leaf = try stw.createChild(false, .riscv64, 1);
    defer leaf.deinit();
    try stw.setQuota(.{ .target_cid = leaf.local_cid, .max_ram_pages = 8 });
    const leaf_pg = try physmem.allocPage();
    try leaf.space.map(entry_gpa, leaf_pg, physmem.PageSize, rw);
    physmem.decrementPageRef(leaf_pg);
    leaf.consumeQuota(1, 0);
    const leaf_msg = "LEAF-VM-PRIVATE-PAGE-MUST-SURVIVE";
    try leaf.space.copyToGuest(entry_gpa, leaf_msg);

    // Map leaf's page into Steward's DIOSIX_CHILD_MEM_BASE aperture via SBI.
    var stw_vc = vcore.VirtualCore.init(0, stw, entry_gpa, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const map_gpa = sbi_core.DIOSIX_CHILD_MEM_BASE;
    try stw.space.writeGuestStruct(sbi.MapChildMemArgs, entry_gpa + 0x100, .{
        .child_id = leaf.local_cid,
        .child_gpa = entry_gpa,
        .parent_gpa = map_gpa,
        .size = physmem.PageSize,
        .flags = 0,
    });
    ctx[@backingInt(arch.Register.a7)] = sbi.EXT.DIOSIX;
    ctx[@backingInt(arch.Register.a6)] = sbi.DIOSIX.MAP_CHILD_MEM;
    ctx[@backingInt(arch.Register.a0)] = entry_gpa + 0x100;
    sbi_core.handle(&stw_vc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[@backingInt(arch.Register.a0)]);
    try t.expectEqual(@as(usize, 1), stw.active_foreign_maps.load(.acquire));
    try t.expectEqual(@as(usize, 1), leaf.foreign_mapped_pages.load(.acquire));

    const stw_used_before = stw.quotas.used_ram_pages;
    const root_used_before = root.quotas.used_ram_pages;

    try failover.resetSteward(stw, 0);

    try t.expectEqual(@as(usize, 0), stw.active_foreign_maps.load(.acquire));
    try t.expectEqual(@as(usize, 0), leaf.foreign_mapped_pages.load(.acquire));
    try t.expectError(
        error.TranslationFailed,
        stw.space.translateGPA(map_gpa),
    );
    try t.expectEqual(stw_used_before, stw.quotas.used_ram_pages);
    try t.expectEqual(root_used_before, root.quotas.used_ram_pages);
    var leaf_got: [leaf_msg.len]u8 = undefined;
    try leaf.space.copyFromGuest(&leaf_got, entry_gpa);
    try t.expectEqualStrings(leaf_msg, &leaf_got);

    // Defect A: Concurrent unsealed captureStewardGolden vs resetSteward must
    // serialize via golden_busy with zero UAF, zero MappingOverlap, and valid
    // SHA-384 digest.
    const Race = struct {
        g: *guest_mod.Guest,
        go: *std.atomic.Value(bool),
        failed: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    };
    var go = std.atomic.Value(bool).init(false);
    var race = Race{ .g = stw, .go = &go };
    const CapWorker = struct {
        fn run(r: *Race) void {
            while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
            for (0..6) |_| {
                golden.captureStewardGolden(r.g, entry_gpa, 0, false) catch {
                    r.failed.store(true, .release);
                };
            }
        }
    };
    const ResetWorker = struct {
        fn run(r: *Race) void {
            while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
            for (0..6) |_| {
                failover.resetSteward(r.g, 0) catch {
                    r.failed.store(true, .release);
                };
            }
        }
    };
    const th_cap = try std.Thread.spawn(.{}, CapWorker.run, .{&race});
    const th_rst = try std.Thread.spawn(.{}, ResetWorker.run, .{&race});
    go.store(true, .release);
    th_cap.join();
    th_rst.join();

    try t.expect(!race.failed.load(.acquire));
    try t.expect(golden.verifyGoldenDigest(&stw.golden_image));
    var stw_got: [gold_msg.len]u8 = undefined;
    try stw.space.copyFromGuest(&stw_got, entry_gpa);
    try t.expectEqualStrings(gold_msg, &stw_got);
}
