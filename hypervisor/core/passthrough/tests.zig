// Unit tests for MMIO passthrough, DMA-trust gate, IOMMU, & PLIC delegation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../physmem.zig");
const guest_mod = @import("../guest.zig");
const vcore = @import("../vcore.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const interface = @import("interface").sbi;
const sbi_core = @import("../sbi.zig");
const charter = @import("../sbi/charter.zig");
const lifecycle_sbi = @import("../sbi/diosix/lifecycle.zig");
const passthrough = @import("../passthrough.zig");
const plic = passthrough.plic;

const VIRT_PLIC_BASE: u64 = 0x0c00_0000;

test "passthrough: DMA-trust gate, exclusions, QUERY_RAM, and reuse" {
    const testing = std.testing;
    const alloc = testing.allocator;
    passthrough.resetForTest();
    defer passthrough.resetForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(alloc, 256);
    defer phys_test.deinit();

    const parent = try guest_mod.createGuest(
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
    const p_page = try physmem.allocPage();
    try parent.space.map(
        0x8000_0000,
        p_page,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(p_page);

    var pvc = vcore.VirtualCore.init(0, parent, 0x8000_0000, 0, .normal);
    var tctx: riscv.ThreadContext = @splat(0);
    const child = try parent.createChild(false, .riscv64, 1);
    defer child.deinit();
    parent.quotas.max_ram_pages = 256;

    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    var bad_args = interface.MapChildMmioArgs{
        .child_id = child.local_cid,
        .host_pa = 0x8000_0000,
        .child_gpa = 0x3000_0000,
        .size = 0x1000,
        .flags = interface.MmioPassFlags.READ_ONLY,
    };
    try parent.space.writeGuestStruct(
        interface.MapChildMmioArgs,
        0x8000_0000,
        bad_args,
    );
    passthrough.handleMapChildMmio(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(denied, tctx[sbi_core.A0_REG]);

    // DSX-005: Both writable and READ_ONLY MMIO require child.is_dma_trusted
    // when no hardware IOMMU is active.
    var mmio_args = interface.MapChildMmioArgs{
        .child_id = child.local_cid,
        .host_pa = 0x3000_0000,
        .child_gpa = 0x3000_0000,
        .size = 0x2000,
        .flags = 0,
    };
    try parent.space.writeGuestStruct(
        interface.MapChildMmioArgs,
        0x8000_0000,
        mmio_args,
    );
    passthrough.handleMapChildMmio(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(denied, tctx[sbi_core.A0_REG]);

    mmio_args.flags = interface.MmioPassFlags.READ_ONLY;
    try parent.space.writeGuestStruct(
        interface.MapChildMmioArgs,
        0x8000_0000,
        mmio_args,
    );
    passthrough.handleMapChildMmio(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(denied, tctx[sbi_core.A0_REG]);

    child.is_dma_trusted = true;
    passthrough.handleMapChildMmio(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), tctx[sbi_core.A0_REG]);

    bad_args = .{
        .child_id = child.local_cid,
        .host_pa = 0x5000_0000,
        .child_gpa = VIRT_PLIC_BASE,
        .size = 0x1000,
        .flags = interface.MmioPassFlags.READ_ONLY,
    };
    try parent.space.writeGuestStruct(
        interface.MapChildMmioArgs,
        0x8000_0000,
        bad_args,
    );
    passthrough.handleMapChildMmio(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(denied, tctx[sbi_core.A0_REG]);

    try parent.setQuota(.{
        .target_cid = child.local_cid,
        .max_ram_pages = 4,
    });
    mmio_args = .{
        .child_id = child.local_cid,
        .flags = interface.MmioPassFlags.QUERY_RAM,
    };
    try parent.space.writeGuestStruct(
        interface.MapChildMmioArgs,
        0x8000_0000,
        mmio_args,
    );
    passthrough.handleMapChildMmio(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), tctx[sbi_core.A0_REG]);
    const q = try parent.space.readGuestStruct(
        interface.MapChildMmioArgs,
        0x8000_0000,
    );
    try testing.expect(q.host_pa != 0);
    if (q.host_pa + q.size <= sv39x4.MAX_GPA) {
        try testing.expectEqual(q.child_gpa, q.host_pa);
    } else {
        try testing.expectEqual(@as(u64, 0x8000_0000), q.child_gpa);
    }
    try testing.expectEqual(@as(u64, 4 * physmem.PageSize), q.size);

    mmio_args = .{
        .child_id = child.local_cid,
        .host_pa = 0x4000_0000,
        .child_gpa = 0x4000_0000,
        .size = 0x2000,
        .flags = interface.MmioPassFlags.DMA_TRUSTED,
    };
    try parent.space.writeGuestStruct(
        interface.MapChildMmioArgs,
        0x8000_0000,
        mmio_args,
    );
    passthrough.handleMapChildMmio(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), tctx[sbi_core.A0_REG]);

    const child2 = try parent.createChild(false, .riscv64, 1);
    defer child2.deinit();
    child2.is_dma_trusted = true;
    mmio_args.child_id = child2.local_cid;
    try parent.space.writeGuestStruct(
        interface.MapChildMmioArgs,
        0x8000_0000,
        mmio_args,
    );
    passthrough.handleMapChildMmio(&pvc, &tctx, 0x8000_0000);
    const busy: usize = @bitCast(sbi_core.SBI_ERR_ALREADY_AVAILABLE);
    try testing.expectEqual(busy, tctx[sbi_core.A0_REG]);

    passthrough.releaseAllForGuest(child);
    try parent.space.writeGuestStruct(
        interface.MapChildMmioArgs,
        0x8000_0000,
        mmio_args,
    );
    passthrough.handleMapChildMmio(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), tctx[sbi_core.A0_REG]);

    child2.is_confidential = true;
    child2.findVcore(0).?.setState(.ready);
    mmio_args.flags = interface.MmioPassFlags.QUERY_RAM;
    try parent.space.writeGuestStruct(
        interface.MapChildMmioArgs,
        0x8000_0000,
        mmio_args,
    );
    passthrough.handleMapChildMmio(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(denied, tctx[sbi_core.A0_REG]);
}

test "DSX-004: DROP_TRUST revokes MMIO, IRQ, QUERY_RAM, and RUN(DMA_TRUSTED)" {
    const testing = std.testing;
    const alloc = testing.allocator;
    passthrough.resetForTest();
    defer passthrough.resetForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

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
    const pg = try physmem.allocPage();
    try root.space.map(
        0x8000_0000,
        pg,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(pg);
    var rvc = vcore.VirtualCore.init(0, root, 0x8000_0000, 0, .normal);
    var tctx: riscv.ThreadContext = @splat(0);
    const child = try root.createChild(false, .riscv64, 1);
    defer child.deinit();
    child.is_dma_trusted = true;

    // Permanently revoke Root trust via dropTrust().
    root.dropTrust();
    try testing.expect(!root.loadTrusted());
    try testing.expect(!root.loadCanDelegatePassthrough());

    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);

    // 1. MAP_CHILD_MMIO denied.
    try root.space.writeGuestStruct(interface.MapChildMmioArgs, 0x8000_0000, .{
        .child_id = child.local_cid,
        .host_pa = 0x4000_0000,
        .child_gpa = 0x4000_0000,
        .size = 0x1000,
        .flags = interface.MmioPassFlags.DMA_TRUSTED,
    });
    passthrough.handleMapChildMmio(&rvc, &tctx, 0x8000_0000);
    try testing.expectEqual(denied, tctx[sbi_core.A0_REG]);

    // 2. QUERY_RAM HPA disclosure denied.
    try root.space.writeGuestStruct(interface.MapChildMmioArgs, 0x8000_0000, .{
        .child_id = child.local_cid,
        .flags = interface.MmioPassFlags.QUERY_RAM,
    });
    passthrough.handleMapChildMmio(&rvc, &tctx, 0x8000_0000);
    try testing.expectEqual(denied, tctx[sbi_core.A0_REG]);

    // 3. DELEGATE_CHILD_IRQ denied.
    try root.space.writeGuestStruct(
        interface.DelegateChildIrqArgs,
        0x8000_0000,
        .{ .child_id = child.local_cid, .phys_irq = 32, .virt_irq = 32 },
    );
    plic.handleDelegateChildIrq(&rvc, &tctx, 0x8000_0000);
    try testing.expectEqual(denied, tctx[sbi_core.A0_REG]);

    // 4. RUN(DMA_TRUSTED) denied.
    try root.space.writeGuestStruct(interface.RunArgs, 0x8000_0000, .{
        .child_id = 0,
        .elf_ptr = 0,
        .elf_size = 0,
        .dtb_ptr = 0,
        .dtb_size = 0,
        .flags = interface.RunFlags.DMA_TRUSTED,
        .target_arch = @backingInt(guest_mod.TargetArch.riscv64),
    });
    lifecycle_sbi.handleRun(&rvc, &tctx, root, 0x8000_0000);
    try testing.expectEqual(denied, tctx[sbi_core.A0_REG]);
}

test "passthrough plic: claim, VSEIP injection, EOI, and exclusive release" {
    const testing = std.testing;
    const alloc = testing.allocator;
    plic.resetForTest();
    defer plic.resetForTest();
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    const plic_mem = try alloc.alignedAlloc(u8, .@"4", 0x21_0000);
    defer alloc.free(plic_mem);
    @memset(plic_mem, 0);
    const base = @intFromPtr(plic_mem.ptr);
    plic.setTestPlicBase(base);

    const parent = try guest_mod.createGuest(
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
    const p_page = try physmem.allocPage();
    try parent.space.map(
        0x8000_0000,
        p_page,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(p_page);

    var pvc = vcore.VirtualCore.init(0, parent, 0x8000_0000, 0, .normal);
    var tctx: riscv.ThreadContext = @splat(0);

    const child = try parent.createChild(false, .riscv64, 1);
    defer child.deinit();
    const child2 = try parent.createChild(false, .riscv64, 1);
    defer child2.deinit();

    var irq_args = interface.DelegateChildIrqArgs{
        .child_id = child.local_cid,
        .phys_irq = 32,
        .virt_irq = 0,
    };
    try parent.space.writeGuestStruct(
        interface.DelegateChildIrqArgs,
        0x8000_0000,
        irq_args,
    );
    plic.handleDelegateChildIrq(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), tctx[sbi_core.A0_REG]);
    try testing.expectEqual(@as(usize, 32), tctx[sbi_core.A1_REG]);
    try testing.expect(plic.hasActiveDelegatedIrqs());

    const child_vc = child.findVcore(0).?;
    child_vc.setState(.ready);
    child.pic.write(0x2000 + 1 * 0x80 + 4, 1 << 0);
    child.pic.write(32 * 4, 1);

    const pcpu = riscv.getCPUContext();
    plic.plicRegPtrForTest(base, plic.plicClaimOffForTest(0)).* = 32;
    const ext = plic.handleMachineExternalIrq(pcpu);
    try testing.expect(ext.handled);
    try testing.expect(child_vc.pending_vseip.load(.acquire));
    child_vc.drainPendingVseip();
    try testing.expect(!child_vc.pending_vseip.load(.acquire));
    try testing.expect(
        (child_vc.getNativeMachine().hvip & riscv.HVIP.VSEIP) != 0,
    );
    plic.plicRegPtrForTest(base, plic.plicClaimOffForTest(0)).* = 0;

    plic.maybeNotifyGuestPlicWrite(child, 0x0c20_1004, 32);
    try testing.expectEqual(
        @as(u32, 32),
        plic.plicRegPtrForTest(base, plic.plicClaimOffForTest(0)).*,
    );

    irq_args.child_id = child2.local_cid;
    try parent.space.writeGuestStruct(
        interface.DelegateChildIrqArgs,
        0x8000_0000,
        irq_args,
    );
    plic.handleDelegateChildIrq(&pvc, &tctx, 0x8000_0000);
    const busy: usize = @bitCast(sbi_core.SBI_ERR_ALREADY_AVAILABLE);
    try testing.expectEqual(busy, tctx[sbi_core.A0_REG]);

    plic.releaseGuestIrqs(child.id);
    try testing.expect(!plic.hasActiveDelegatedIrqs());
    plic.handleDelegateChildIrq(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(@as(usize, 0), tctx[sbi_core.A0_REG]);

    child2.is_confidential = true;
    child2.findVcore(0).?.setState(.ready);
    plic.handleDelegateChildIrq(&pvc, &tctx, 0x8000_0000);
    try testing.expectEqual(
        @as(usize, @bitCast(sbi_core.SBI_ERR_DENIED)),
        tctx[sbi_core.A0_REG],
    );
}

test "passthrough plic: dying child TOCTOU and uncommitted active_count" {
    const testing = std.testing;
    const alloc = testing.allocator;
    plic.resetForTest();
    defer plic.resetForTest();
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(alloc, 64);
    defer phys_test.deinit();

    const parent = try guest_mod.createGuest(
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
    const child = try parent.createChild(false, .riscv64, 1);
    defer child.deinit();
    const child2 = try parent.createChild(false, .riscv64, 1);
    defer child2.deinit();

    // Reserve for child, then concurrently commit & release child2.
    const r1 = plic.reserveDelegatedIrqSlot(child.id, child, true, 32, 32);
    try testing.expectEqual(sbi_core.SBI_SUCCESS, r1.err);
    try testing.expect(!plic.hasActiveDelegatedIrqs());

    const r2 = plic.reserveDelegatedIrqSlot(child2.id, child2, true, 33, 33);
    try testing.expectEqual(sbi_core.SBI_SUCCESS, r2.err);
    try testing.expectEqual(
        sbi_core.SBI_SUCCESS,
        plic.commitDelegatedIrqSlot(
            r2.slot_idx,
            child2.id,
            child2,
            true,
            33,
            0,
        ),
    );
    try testing.expect(plic.hasActiveDelegatedIrqs());
    try testing.expect(plic.releaseDelegatedIrqForGuest(child2.id, 33));
    try testing.expect(!plic.hasActiveDelegatedIrqs());

    // Transition child to .dying before commit: must fail closed under lock.
    @atomicStore(guest_mod.GuestState, &child.state, .dying, .release);
    try testing.expectEqual(
        sbi_core.SBI_ERR_DENIED,
        plic.commitDelegatedIrqSlot(r1.slot_idx, child.id, child, true, 32, 0),
    );
    try testing.expect(!plic.hasActiveDelegatedIrqs());

    // Reserve on already-dying child must also fail closed under lock.
    const r_dying = plic.reserveDelegatedIrqSlot(child.id, child, true, 32, 32);
    try testing.expectEqual(sbi_core.SBI_ERR_DENIED, r_dying.err);
    try testing.expect(!plic.hasActiveDelegatedIrqs());
}
