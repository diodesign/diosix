// Unit tests for foreign RAM mapping/unmapping barriers & SMP revocation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../../hardware/native/cpu/riscv64/sv39x4.zig");
const pcore = @import("../../../pcore.zig");
const vcore = @import("../../../vcore.zig");
const guest = @import("../../../guest.zig");
const physmem = @import("../../../physmem.zig");
const sbi_core = @import("../../../sbi.zig");
const child_mem = @import("../child_mem.zig");
const interface = @import("interface").sbi;

test "DSX-001: revokeParentForeignMaps services shootdowns while waiting" {
    const testing = std.testing;

    riscv.initMockHardware();
    pcore.resetForTest();
    defer {
        riscv.initMockHardware();
        pcore.resetForTest();
    }

    var phys_test = try physmem.initForTest(testing.allocator, 256);
    defer phys_test.deinit();

    const my_ctx = riscv.getCPUContext();
    pcore.registerStaticCore(0, 0, my_ctx);

    const parent = try guest.createGuest(
        testing.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer parent.deinit();

    // Simulate a remote hart in handleMapChildMem rolling back via
    // invalidateRemoteStage2Tlbs() while we wait in revokeParentForeignMaps.
    _ = parent.in_flight_foreign_maps.fetchAdd(1, .acq_rel);
    const Shared = struct {
        parent_g: *guest.Guest,
        ctx: *riscv.CpuContext,
        gen: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        revoked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    };
    var shared = Shared{ .parent_g = parent, .ctx = my_ctx };
    const Worker = struct {
        fn run(st: *Shared) void {
            const gen = pcore.tlb_shootdown_gen.fetchAdd(1, .acq_rel) + 1;
            st.gen.store(gen, .release);
            st.ctx.markGstageDirty();
            while (pcore.getTlbAckGen(st.ctx).load(.acquire) < gen) {
                std.atomic.spinLoopHint();
            }
            std.debug.assert(!st.revoked.load(.acquire));
            _ = st.parent_g.in_flight_foreign_maps.fetchSub(1, .acq_rel);
        }
    };
    const thr = try std.Thread.spawn(.{}, Worker.run, .{&shared});
    child_mem.revokeParentForeignMaps(parent, null);
    shared.revoked.store(true, .release);
    thr.join();

    const expected_gen = shared.gen.load(.acquire);
    try testing.expect(expected_gen > 0);
    try testing.expect(
        pcore.getTlbAckGen(my_ctx).load(.acquire) >= expected_gen,
    );
    try testing.expectEqual(
        @as(u32, 0),
        parent.in_flight_foreign_maps.load(.acquire),
    );
}

test "DSX-001: concurrent revokeParentForeignMaps(C1) vs MAP_CHILD_MEM(C2)" {
    const testing = std.testing;
    const alloc = testing.allocator;

    riscv.initMockHardware();
    pcore.resetForTest();
    defer {
        riscv.initMockHardware();
        pcore.resetForTest();
    }

    var phys_test = try physmem.initForTest(alloc, 256);
    defer phys_test.deinit();

    const my_ctx = riscv.getCPUContext();
    pcore.registerStaticCore(0, 0, my_ctx);

    const parent = try guest.createGuest(
        alloc,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer parent.deinit();
    parent.quotas.max_ram_pages = 128;

    const p_pg = try physmem.allocPage();
    try parent.space.map(
        0x8000_0000,
        p_pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(p_pg);

    const c1 = try parent.createChild(false, .riscv64, 1);
    defer c1.deinit();
    c1.is_confidential = true;
    c1.space.setRangeSize(16 * physmem.PageSize);
    c1.quotas.max_ram_pages = 16;

    const c2 = try parent.createChild(false, .riscv64, 1);
    defer c2.deinit();
    c2.is_confidential = true;
    c2.space.setRangeSize(16 * physmem.PageSize);
    c2.quotas.max_ram_pages = 16;

    const map_gpa = sbi_core.DIOSIX_CHILD_MEM_BASE;
    var vc0 = vcore.VirtualCore.init(0, parent, 0x8000_0000, 0, .normal);
    var ctx0: riscv.ThreadContext = @splat(0);
    try parent.space.writeGuestStruct(
        interface.MapChildMemArgs,
        0x8000_0000,
        .{
            .child_id = c1.local_cid,
            .child_gpa = c1.space.base_gpa,
            .parent_gpa = map_gpa,
            .size = physmem.PageSize,
            .flags = 0,
        },
    );
    child_mem.handleMapChildMem(&vc0, &ctx0, parent, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), ctx0[sbi_core.A0_REG]);
    try testing.expectEqual(
        @as(usize, 1),
        c1.foreign_mapped_pages.load(.acquire),
    );

    try parent.space.writeGuestStruct(
        interface.MapChildMemArgs,
        0x8000_0100,
        .{
            .child_id = c2.local_cid,
            .child_gpa = c2.space.base_gpa,
            .parent_gpa = map_gpa,
            .size = physmem.PageSize,
            .flags = 0,
        },
    );

    // Register remote core 1 so revokeParentForeignMaps(parent, c1) pauses
    // inside parent.space.unmap() after clearing C1's PTE and before zeroing
    // counters, reproducing the multi-vCPU sibling MAP_CHILD_MEM(C2) race.
    @memset(std.mem.asBytes(&pcore.static_contexts[1]), 0);
    pcore.registerStaticCore(1, 1, &pcore.static_contexts[1]);
    defer pcore.resetForTest();

    const gen_before = pcore.tlb_shootdown_gen.load(.acquire);
    const Shared = struct {
        parent_g: *guest.Guest,
        gen_before: u64,
        map_started: std.atomic.Value(bool) = .init(false),
        map_done: std.atomic.Value(bool) = .init(false),
        done_during_revoke: std.atomic.Value(bool) = .init(false),
        ctx2: riscv.ThreadContext = @splat(0),
    };
    var shared = Shared{ .parent_g = parent, .gen_before = gen_before };

    const Workers = struct {
        fn mapC2(st: *Shared) void {
            while (pcore.tlb_shootdown_gen.load(.acquire) <= st.gen_before) {
                std.atomic.spinLoopHint();
            }
            var vc1 = vcore.VirtualCore.init(
                1,
                st.parent_g,
                0x8000_0000,
                0,
                .normal,
            );
            st.map_started.store(true, .release);
            child_mem.handleMapChildMem(
                &vc1,
                &st.ctx2,
                st.parent_g,
                0x8000_0100,
            );
            st.map_done.store(true, .release);
        }
        fn ackCore1(st: *Shared) void {
            while (!st.map_started.load(.acquire)) std.atomic.spinLoopHint();
            for (0..50_000) |_| std.atomic.spinLoopHint();
            st.done_during_revoke.store(st.map_done.load(.acquire), .release);
            pcore.acknowledgeCoreShootdown(&pcore.static_contexts[1]);
        }
    };

    const t_map = try std.Thread.spawn(.{}, Workers.mapC2, .{&shared});
    const t_ack = try std.Thread.spawn(.{}, Workers.ackCore1, .{&shared});
    c1.confidential_locking.store(true, .seq_cst);
    child_mem.revokeParentForeignMaps(parent, c1);
    t_map.join();
    t_ack.join();

    pcore.resetForTest();
    pcore.registerStaticCore(0, 0, my_ctx);

    try testing.expect(!shared.done_during_revoke.load(.acquire));
    try testing.expectEqual(@as(usize, 0), shared.ctx2[sbi_core.A0_REG]);
    try testing.expectEqual(
        @as(usize, 1),
        c2.foreign_mapped_pages.load(.acquire),
    );
    try testing.expectEqual(
        @as(usize, 1),
        parent.active_foreign_maps.load(.acquire),
    );
    try testing.expectEqual(
        @as(u32, 0),
        parent.foreign_revoke_in_progress.load(.acquire),
    );
    _ = try parent.space.translateGPAWritable(map_gpa);

    // Subsequent START(C2) must observe C2's preserved counts and unmap C2.
    c2.confidential_locking.store(true, .seq_cst);
    child_mem.revokeParentForeignMaps(parent, c2);
    try testing.expectError(
        error.TranslationFailed,
        parent.space.translateGPA(map_gpa),
    );
    try testing.expectEqual(
        @as(usize, 0),
        c2.foreign_mapped_pages.load(.acquire),
    );
    try testing.expectEqual(
        @as(usize, 0),
        parent.active_foreign_maps.load(.acquire),
    );
}

test "MAP_CHILD_MEM READ_ONLY_NO_ALLOC maps RO/COW/zero without quota" {
    const testing = std.testing;
    const alloc = testing.allocator;

    riscv.initMockHardware();
    pcore.resetForTest();
    defer {
        riscv.initMockHardware();
        pcore.resetForTest();
    }

    var phys_test = try physmem.initForTest(alloc, 256);
    defer phys_test.deinit();

    const my_ctx = riscv.getCPUContext();
    pcore.registerStaticCore(0, 0, my_ctx);

    const parent = try guest.createGuest(
        alloc,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer parent.deinit();
    parent.quotas.max_ram_pages = 128;

    const p_pg = try physmem.allocPage();
    try parent.space.map(
        0x8000_0000,
        p_pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(p_pg);

    const child = try parent.createChild(false, .riscv64, 1);
    defer child.deinit();
    const base = child.space.base_gpa;
    child.space.setRangeSize(4 * physmem.PageSize);
    child.quotas.max_ram_pages = 2;

    const rw_pg = try physmem.allocPage();
    try child.space.map(
        base,
        rw_pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(rw_pg);
    try child.space.copyToGuest(base, "RW_MAGIC");

    const ro_pg = try physmem.allocPage();
    try child.space.map(
        base + physmem.PageSize,
        ro_pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_ro_user | sv39x4.PTEFlags.cow,
    );
    physmem.decrementPageRef(ro_pg);
    @memcpy(@as([*]u8, @ptrFromInt(ro_pg))[0..8], "RO_COW_!");
    child.consumeQuota(2, 0);
    const used_before = child.quotas.used_ram_pages;
    try testing.expectEqual(@as(usize, 2), used_before);

    const map_gpa = sbi_core.DIOSIX_CHILD_MEM_BASE;
    var vc = vcore.VirtualCore.init(0, parent, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);

    // Conflicting WRITE | READ_ONLY_NO_ALLOC must fail with INVALID_PARAM.
    try parent.space.writeGuestStruct(
        interface.MapChildMemArgs,
        0x8000_0000,
        .{
            .child_id = child.local_cid,
            .child_gpa = base,
            .parent_gpa = map_gpa,
            .size = 3 * physmem.PageSize,
            .flags = interface.MapChildMemFlags.WRITE |
                interface.MapChildMemFlags.READ_ONLY_NO_ALLOC,
        },
    );
    child_mem.handleMapChildMem(&vc, &ctx, parent, 0x8000_0000);
    try testing.expectEqual(
        @as(usize, @bitCast(sbi_core.SBI_ERR_INVALID_PARAM)),
        ctx[sbi_core.A0_REG],
    );

    // READ | READ_ONLY_NO_ALLOC across RW + RO/COW + unmapped hole succeeds.
    try parent.space.writeGuestStruct(
        interface.MapChildMemArgs,
        0x8000_0000,
        .{
            .child_id = child.local_cid,
            .child_gpa = base,
            .parent_gpa = map_gpa,
            .size = 3 * physmem.PageSize,
            .flags = interface.MapChildMemFlags.READ |
                interface.MapChildMemFlags.READ_ONLY_NO_ALLOC,
        },
    );
    child_mem.handleMapChildMem(&vc, &ctx, parent, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try testing.expectEqual(used_before, child.quotas.used_ram_pages);
    try testing.expectError(
        error.TranslationFailed,
        child.space.translateGPA(base + 2 * physmem.PageSize),
    );

    var buf: [8]u8 = undefined;
    try parent.space.copyFromGuest(&buf, map_gpa);
    try testing.expectEqualStrings("RW_MAGIC", &buf);
    try parent.space.copyFromGuest(&buf, map_gpa + physmem.PageSize);
    try testing.expectEqualStrings("RO_COW_!", &buf);
    try parent.space.copyFromGuest(&buf, map_gpa + 2 * physmem.PageSize);
    const zeros: [8]u8 = @splat(0);
    try testing.expectEqualSlices(u8, &zeros, &buf);
    try testing.expectError(
        error.AccessDenied,
        parent.space.translateGPAWritable(map_gpa),
    );

    const zero_hpa = try physmem.getSharedZeroPage();
    try testing.expectEqual(@as(u32, 2), physmem.getPageRef(zero_hpa));

    try parent.space.writeGuestStruct(
        interface.UnmapChildMemArgs,
        0x8000_0100,
        .{ .parent_gpa = map_gpa, .size = 3 * physmem.PageSize },
    );
    child_mem.handleUnmapChildMem(&vc, &ctx, parent, 0x8000_0100);
    try testing.expectEqual(@as(usize, 0), ctx[sbi_core.A0_REG]);
    try testing.expectEqual(@as(u32, 1), physmem.getPageRef(zero_hpa));

    // Confidential child (locked at START) must still return SBI_ERR_DENIED.
    child.is_confidential = true;
    child.confidential_locking.store(true, .seq_cst);
    child_mem.handleMapChildMem(&vc, &ctx, parent, 0x8000_0000);
    try testing.expectEqual(
        @as(usize, @bitCast(sbi_core.SBI_ERR_DENIED)),
        ctx[sbi_core.A0_REG],
    );
}
