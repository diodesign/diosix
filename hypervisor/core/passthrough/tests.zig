// Unit tests for MMIO passthrough, DMA-trust gate, and PLIC IRQ delegation.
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
const passthrough = @import("../passthrough.zig");
const plic = passthrough.plic;

const VIRT_PLIC_BASE: u64 = 0x0c00_0000;

test "passthrough: DMA-trust gate, exclusions, QUERY_RAM, and reuse" {
    const testing = std.testing;
    const alloc = testing.allocator;
    passthrough.resetForTest();
    defer passthrough.resetForTest();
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
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    try testing.expectEqual(denied, tctx[sbi_core.A0_REG]);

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

    child.is_dma_trusted = true;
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
    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    try testing.expectEqual(denied, tctx[sbi_core.A0_REG]);
}
