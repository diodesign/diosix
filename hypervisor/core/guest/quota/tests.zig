// Unit tests for guest quota management, manifest, VMID guard, & SMP SET_QUOTA.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../../physmem.zig");
const scheduler = @import("../../scheduler.zig");
const guest_mod = @import("../../guest.zig");
const manifest_mod = @import("../manifest.zig");
const quota_mod = @import("../quota.zig");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
const sbi = @import("interface").sbi;

test "guest quota management, H-mode OOM, PMP, manifest, and VMID guard" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const allocator = testing.allocator;

    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys_test = try physmem.initForTest(allocator, 4096);
    defer phys_test.deinit();

    const parent = try guest_mod.createGuest(
        allocator,
        true,
        true,
        null,
        0,
        0,
        0x1000000,
        .riscv64,
    );
    defer parent.deinit();
    parent.quotas.max_ram_pages = 3072;
    _ = try parent.addVcore(0, 0, 0, .normal, null);

    const child = try parent.createChild(false, .riscv64, 1);
    defer child.deinit();

    // 1. Grant child 1 80% pCPU and 1024 pages RAM quota with 2048 pages
    // logical RAM (H-mode overprovisioning).
    try parent.setQuota(.{
        .target_cid = 2,
        .max_ram_pages = 1024,
        .max_vcpus = 2,
        .max_child_depth = 4,
        .max_descendants = 10,
        .pcpu_quota_pct = 80,
        .logical_ram_pages = 2048,
    });
    try testing.expectEqual(@as(usize, 1024), child.quotas.max_ram_pages);
    try testing.expectEqual(@as(usize, 2), child.quotas.max_vcpus);
    try testing.expectEqual(@as(u32, 80), child.quotas.pcpu_quota_pct);
    try testing.expectEqual(@as(u32, 80), parent.quotas.delegated_pcpu_pct);
    try testing.expectEqual(
        @as(usize, 1024),
        parent.quotas.delegated_ram_pages,
    );
    try testing.expectEqual(
        @as(usize, 2048 * physmem.PageSize),
        child.space.range_size,
    );

    // Exceeding 90% pCPU cap on a child is denied.
    try testing.expectError(
        error.AccessDenied,
        parent.setQuota(.{
            .target_cid = 2,
            .max_ram_pages = 1024,
            .pcpu_quota_pct = 95,
        }),
    );

    // 2. Dial child 1 down to 50% pCPU, freeing 40% for another child.
    try parent.setQuota(.{
        .target_cid = 2,
        .max_ram_pages = 1024,
        .pcpu_quota_pct = 50,
    });
    try testing.expectEqual(@as(u32, 50), parent.quotas.delegated_pcpu_pct);

    try child.setQuota(.{
        .target_cid = sbi.CID_SELF,
        .max_ram_pages = 512,
        .max_vcpus = 2,
        .max_child_depth = 2,
        .max_descendants = 5,
    });
    try testing.expectEqual(@as(usize, 512), child.quotas.max_ram_pages);
    try testing.expectEqual(@as(usize, 2), child.quotas.max_vcpus);
    try testing.expectError(
        error.AccessDenied,
        child.setQuota(.{
            .target_cid = sbi.CID_SELF,
            .max_vcpus = 1,
        }),
    );

    try testing.expectError(
        error.AccessDenied,
        child.setQuota(.{
            .target_cid = sbi.CID_PARENT,
            .max_ram_pages = 100,
            .max_vcpus = 1,
            .max_child_depth = 1,
            .max_descendants = 1,
        }),
    );

    const sample_manifest = "[vm]\nname = \"test-child\"\ncid = 2\n";
    try child.setManifest(sample_manifest);
    var read_buf: [64]u8 = undefined;
    const mlen = child.readManifest(&read_buf).?;
    try testing.expectEqualStrings(sample_manifest, read_buf[0..mlen]);
    try testing.expectEqual(@as(usize, 1), child.quotas.used_ram_pages);

    try testing.expect(!child.checkQuota(std.math.maxInt(usize), 1, 1));
    try testing.expect(!child.checkQuota(1, std.math.maxInt(usize), 1));

    const parent_base_ram = parent.quotas.used_ram_pages;
    const child_base_ram = child.quotas.used_ram_pages;
    try testing.expect(child.checkRamQuota(100));
    try testing.expect(!child.checkRamQuota(600));
    child.consumeQuota(100, 0);
    try testing.expectEqual(child_base_ram + 100, child.quotas.used_ram_pages);
    const exp_ram = parent_base_ram + 100;
    try testing.expectEqual(exp_ram, parent.quotas.used_ram_pages);

    // 3. Dialing child's RAM quota below in-use memory (100 pages -> 64 pages)
    // triggers child_memory_pressure event and OOM termination.
    try parent.setQuota(.{
        .target_cid = 2,
        .max_ram_pages = 64,
    });
    try testing.expectEqual(
        guest_mod.GuestLifecycleState.dying,
        child.loadState(),
    );
    const ev = parent.events.pop().?;
    try testing.expectEqual(
        @backingInt(sbi.EventType.child_memory_pressure),
        ev.event_type,
    );
    child.releaseQuota(100, 0);

    // 4. PMP-based child fails immediately on creation if logical RAM > quota.
    const pmp_child = try parent.createChild(false, .riscv64, 1);
    defer pmp_child.deinit();
    pmp_child.space.mode = .pmp_fallback;
    try testing.expectError(
        error.AccessDenied,
        parent.setQuota(.{
            .target_cid = pmp_child.local_cid,
            .max_ram_pages = 512,
            .logical_ram_pages = 1024,
        }),
    );
    pmp_child.terminateWithCode(0);

    // 5. DSX-003 VMID lifetime guard: terminateWithCode retains VMID until
    // destroyStorage (refcount == 0); double deinit does not free reused VMID.
    const child1 = try parent.createChild(false, .riscv64, 0);
    const vmid1 = child1.vmid;
    try testing.expect(vmid1 != 0);
    child1.terminateWithCode(0);
    try testing.expect(quota_mod.isVmidAllocated(vmid1));
    child1.deinit();
    try testing.expect(!quota_mod.isVmidAllocated(vmid1));

    const child2 = try parent.createChild(false, .riscv64, 0);
    defer child2.deinit();
    try testing.expectEqual(vmid1, child2.vmid);
    try testing.expect(quota_mod.isVmidAllocated(child2.vmid));

    // 6. VirtIO DMA write/read to unmapped demand-paged child DRAM allocates
    // and accounts physical pages within guest RAM bounds.
    child2.space.base_gpa = 0xe000_0000;
    child2.space.range_size = 0x0040_0000;
    if (child2.space.paging) |*pt| {
        pt.root_base_gpa = 0xe000_0000;
        pt.root_range_size = 0x0040_0000;
    }
    const used_before = child2.quotas.used_ram_pages;
    try testing.expect(
        manifest_mod.guestWriteMemory(child2, 0xe001_0000, "DMA-DEMAND-OK"),
    );
    try testing.expectEqual(
        used_before + sv39x4.MEGAPAGE_PAGES,
        child2.quotas.used_ram_pages,
    );
    var dma_out: [13]u8 = undefined;
    try testing.expect(
        manifest_mod.guestReadMemory(child2, 0xe001_0000, &dma_out),
    );
    try testing.expectEqualStrings("DMA-DEMAND-OK", &dma_out);

    const used_mid = child2.quotas.used_ram_pages;
    child2.quotas.max_ram_pages = used_mid + 1;
    try testing.expect(
        manifest_mod.guestWriteMemory(child2, 0xe021_0000, "DMA-4K-OK"),
    );
    try testing.expectEqual(used_mid + 1, child2.quotas.used_ram_pages);
    try testing.expect(
        !manifest_mod.guestWriteMemory(child2, 0xe022_0000, "QUOTA"),
    );
    try testing.expect(
        !manifest_mod.guestWriteMemory(child2, 0xe080_0000, "OOB"),
    );
}

test "DSX-029: SMP concurrent SET_QUOTA prevents RAM/pCPU overcommit" {
    const t = std.testing;
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();

    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    const parent = try guest_mod.createGuest(
        t.allocator,
        true,
        true,
        null,
        0,
        0,
        0,
        .riscv64,
    );
    defer parent.deinit();
    parent.quotas.max_ram_pages = 100;
    parent.quotas.pcpu_quota_pct = 100;

    const c1 = try parent.createChild(false, .riscv64, 1);
    defer c1.deinit();
    const c2 = try parent.createChild(false, .riscv64, 1);
    defer c2.deinit();

    const Race = struct {
        go: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        p: *guest_mod.Guest,
        cid1: usize,
        cid2: usize,
        ok: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    };
    var race = Race{ .p = parent, .cid1 = c1.local_cid, .cid2 = c2.local_cid };
    const Worker = struct {
        fn run(r: *Race, cid: usize) void {
            while (!r.go.load(.acquire)) std.atomic.spinLoopHint();
            var i: usize = 0;
            while (i < 16) : (i += 1) {
                if (r.p.setQuota(.{
                    .target_cid = cid,
                    .max_ram_pages = 60,
                    .pcpu_quota_pct = 60,
                })) |_| {
                    _ = r.ok.fetchAdd(1, .acq_rel);
                } else |_| {}
            }
        }
    };
    const th1 = try std.Thread.spawn(.{}, Worker.run, .{ &race, race.cid1 });
    const th2 = try std.Thread.spawn(.{}, Worker.run, .{ &race, race.cid2 });
    race.go.store(true, .release);
    th1.join();
    th2.join();

    // Parent delegates at most 100 RAM pages and 90% pCPU: one child wins 60%
    // and the other keeps its initial 20% default (60 + 20 = 80 <= 90).
    try t.expectEqual(@as(usize, 60), parent.quotas.delegated_ram_pages);
    try t.expect(parent.quotas.delegated_pcpu_pct <= 90);
    try t.expectEqual(
        c1.quotas.committed_ram_pages + c2.quotas.committed_ram_pages,
        parent.quotas.delegated_ram_pages,
    );
    try t.expectEqual(
        c1.quotas.pcpu_quota_pct + c2.quotas.pcpu_quota_pct,
        parent.quotas.delegated_pcpu_pct,
    );
}

test "DSX-072: manifest router self-promo, quota cap, jail, logical RAM" {
    const t = std.testing;
    const vcore = @import("../../vcore.zig");
    const sbi_core = @import("../../sbi.zig");
    const arch = @import("interface").riscv;

    riscv.initMockHardware();
    scheduler.init();
    scheduler.initCpu();
    quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(t.allocator, 256);
    defer phys.deinit();

    const rw = sv39x4.PTEFlags.leaf_rw_user;
    const root = try guest_mod.createGuest(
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
    const rp = try physmem.allocPage();
    try root.space.map(0x8000_0000, rp, physmem.PageSize, rw);
    physmem.decrementPageRef(rp);

    // 1. Trusted child SET_MANIFEST(CID_SELF) cannot self-promote to router.
    const child = try root.createChild(true, .riscv64, 1);
    defer child.deinit();
    child.quotas.max_ram_pages = 8;
    const cp = try physmem.allocPage();
    try child.space.map(0x8000_0000, cp, physmem.PageSize, rw);
    physmem.decrementPageRef(cp);

    const promo = "# diosix-net-mode: router\n# diosix-net-ip: 10.0.0.1\n";
    try child.space.copyToGuest(0x8000_0200, promo);
    try child.space.writeGuestStruct(sbi.ManifestArgs, 0x8000_0000, .{
        .target_cid = sbi.CID_SELF,
        .data_ptr = 0x8000_0200,
        .max_len = promo.len,
    });
    var c_vc = vcore.VirtualCore.init(0, child, 0x8000_0000, 0, .normal);
    var r_vc = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var ctx: riscv.ThreadContext = @splat(0);
    const a0_i = @backingInt(arch.Register.a0);
    const a6_i = @backingInt(arch.Register.a6);
    const a7_i = @backingInt(arch.Register.a7);
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    const inv_param: usize = @bitCast(sbi_core.SBI_ERR_INVALID_PARAM);

    ctx[a7_i] = sbi.EXT.DIOSIX;
    ctx[a6_i] = sbi.DIOSIX.SET_MANIFEST;
    ctx[a0_i] = 0x8000_0000;
    sbi_core.handle(&c_vc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[a0_i]);
    try t.expect(!child.isNetRouter());
    try t.expectEqual(@as(u32, 0), child.getNetAssignedIpv4());

    // Parent setting child's manifest DOES apply router policy.
    try root.space.copyToGuest(0x8000_0200, promo);
    try root.space.writeGuestStruct(sbi.ManifestArgs, 0x8000_0000, .{
        .target_cid = child.local_cid,
        .data_ptr = 0x8000_0200,
        .max_len = promo.len,
    });
    ctx[a0_i] = 0x8000_0000;
    sbi_core.handle(&r_vc, &ctx);
    try t.expectEqual(@as(usize, 0), ctx[a0_i]);
    try t.expect(child.isNetRouter());
    try t.expectEqual(@as(u32, 0x0a00_0001), child.getNetAssignedIpv4());

    // 2. Oversized manifest (> 64 KiB) rejected with INVALID_PARAM.
    try root.space.writeGuestStruct(sbi.ManifestArgs, 0x8000_0000, .{
        .target_cid = child.local_cid,
        .data_ptr = 0x8000_0200,
        .max_len = guest_mod.MAX_MANIFEST_SIZE_BYTES + 1,
    });
    ctx[a0_i] = 0x8000_0000;
    sbi_core.handle(&r_vc, &ctx);
    try t.expectEqual(inv_param, ctx[a0_i]);

    // 3. Jailed parent denied across all 5 SBI handlers.
    guest_mod.containment_mod.setGuestContainmentMode(root, .jail);
    defer guest_mod.containment_mod.setGuestContainmentMode(root, .normal);

    ctx[a6_i] = sbi.DIOSIX.SET_MANIFEST;
    ctx[a0_i] = 0x8000_0000;
    sbi_core.handle(&r_vc, &ctx);
    try t.expectEqual(denied, ctx[a0_i]);

    ctx[a6_i] = sbi.DIOSIX.SET_NET_POLICY;
    ctx[a0_i] = child.local_cid;
    ctx[@backingInt(arch.Register.a1)] = 0;
    ctx[@backingInt(arch.Register.a2)] = 0;
    sbi_core.handle(&r_vc, &ctx);
    try t.expectEqual(denied, ctx[a0_i]);

    ctx[a6_i] = sbi.DIOSIX.CONSOLE_READ;
    ctx[a0_i] = 0x8000_0000;
    sbi_core.handle(&r_vc, &ctx);
    try t.expectEqual(denied, ctx[a0_i]);

    ctx[a6_i] = sbi.DIOSIX.CONSOLE_WRITE;
    ctx[a0_i] = 0x8000_0000;
    sbi_core.handle(&r_vc, &ctx);
    try t.expectEqual(denied, ctx[a0_i]);

    ctx[a6_i] = sbi.DIOSIX.NET_RECV;
    ctx[a0_i] = 0x8000_0000;
    ctx[@backingInt(arch.Register.a1)] = 64;
    sbi_core.handle(&r_vc, &ctx);
    try t.expectEqual(denied, ctx[a0_i]);

    // 4. Unbounded logical_ram_pages rejected before colliding with aperture.
    const c_bound = try root.createChild(false, .riscv64, 1);
    defer c_bound.deinit();
    const orig_sz = c_bound.space.range_size;
    try t.expectError(
        error.InvalidParam,
        root.setQuota(.{
            .target_cid = c_bound.local_cid,
            .logical_ram_pages = std.math.maxInt(u64),
        }),
    );
    const over_aperture = (sbi_core.DIOSIX_CHILD_MEM_BASE -
        c_bound.space.base_gpa) / physmem.PageSize + 1;
    try t.expectError(
        error.InvalidParam,
        root.setQuota(.{
            .target_cid = c_bound.local_cid,
            .logical_ram_pages = over_aperture,
        }),
    );
    try t.expectEqual(orig_sz, c_bound.space.range_size);
}

test "DSX-029: concurrent SET_QUOTA identity RAM resize cannot double-release" {
    const t = std.testing;
    const alloc = t.allocator;
    riscv.initMockHardware();
    guest_mod.quota_mod.resetGuestManagerForTest();
    var phys = try physmem.initForTest(alloc, 256);
    defer phys.deinit();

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

    const child = try root.createChild(false, .riscv64, 1);
    defer child.deinit();
    child.is_dma_trusted = true;

    try root.setQuota(.{ .target_cid = child.local_cid, .max_ram_pages = 4 });
    try t.expectEqual(@as(usize, 4), child.quotas.used_ram_pages);
    try t.expectEqual(@as(usize, 4), root.quotas.used_ram_pages);

    // Atomic claim: calling releaseIdentityRam twice returns 4 then 0.
    try t.expectEqual(@as(usize, 4), child.space.releaseIdentityRam());
    try t.expectEqual(@as(usize, 0), child.space.releaseIdentityRam());
    child.releaseQuota(4, 0);
    try t.expectEqual(@as(usize, 0), child.quotas.used_ram_pages);
    try t.expectEqual(@as(usize, 0), root.quotas.used_ram_pages);

    // Concurrent SET_QUOTA resizes from 2 threads preserve exact quota.
    try root.setQuota(.{ .target_cid = child.local_cid, .max_ram_pages = 4 });
    const Ctx = struct {
        parent: *guest_mod.Guest,
        cid: usize,
        size: u64,
        go: *std.atomic.Value(bool),
    };
    var go = std.atomic.Value(bool).init(false);
    const Worker = struct {
        fn run(c: Ctx) void {
            while (!c.go.load(.acquire)) std.atomic.spinLoopHint();
            for (0..8) |_| {
                c.parent.setQuota(.{
                    .target_cid = c.cid,
                    .max_ram_pages = c.size,
                }) catch {};
            }
        }
    };
    const t1 = try std.Thread.spawn(
        .{},
        Worker.run,
        .{Ctx{ .parent = root, .cid = child.local_cid, .size = 8, .go = &go }},
    );
    const t2 = try std.Thread.spawn(
        .{},
        Worker.run,
        .{Ctx{ .parent = root, .cid = child.local_cid, .size = 2, .go = &go }},
    );
    go.store(true, .release);
    t1.join();
    t2.join();

    const final_pages = child.space.allocated_pages;
    try t.expect(final_pages == 8 or final_pages == 2);
    try t.expectEqual(final_pages, child.quotas.used_ram_pages);
    try t.expectEqual(final_pages, root.quotas.used_ram_pages);
}
