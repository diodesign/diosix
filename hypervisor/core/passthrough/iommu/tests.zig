// Unit tests for RISC-V IOMMU policy, FDT allowlist, and DMA role exclusion.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const dt = @import("../../dt.zig");
const boot_policy = @import("../../boot/policy.zig");
const guest_mod = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const passthrough = @import("../../passthrough.zig");
const charter = @import("../../sbi/charter.zig");
const vcore = @import("../../vcore.zig");
const sbi_core = @import("../../sbi.zig");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
const interface = @import("interface").sbi;
const iommu = @import("../iommu.zig");

test "DSX-005: forbidden ECAM/TPM/syscon/IOMMU & non-IOMMU mutual exclusion" {
    const t = std.testing;
    const alloc = t.allocator;

    passthrough.resetForTest();
    defer passthrough.resetForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    const tree = try dt.DeviceTree.init(alloc);
    defer tree.deinit();
    const P = dt.DeviceTreeProperty;
    try tree.editProperty("/soc", "#address-cells", try P.fromU32(alloc, 2));
    try tree.editProperty("/soc", "#size-cells", try P.fromU32(alloc, 2));
    try tree.editProperty(
        "/soc/pcie@30000000",
        "compatible",
        try P.fromText(alloc, "pci-host-ecam-generic"),
    );
    try tree.editProperty(
        "/soc/pcie@30000000",
        "reg",
        try P.fromMultiU64(alloc, &.{ 0x3000_0000, 0x1000_0000 }),
    );
    try tree.editProperty(
        "/soc/iommu@20000000",
        "compatible",
        try P.fromText(alloc, "riscv,iommu"),
    );
    try tree.editProperty(
        "/soc/iommu@20000000",
        "reg",
        try P.fromMultiU64(alloc, &.{ 0x2000_0000, 0x1000 }),
    );
    try tree.editProperty(
        "/soc/syscon@100000",
        "compatible",
        try P.fromText(alloc, "syscon"),
    );
    try tree.editProperty(
        "/soc/syscon@100000",
        "reg",
        try P.fromMultiU64(alloc, &.{ 0x10_0000, 0x1000 }),
    );
    try tree.editProperty(
        "/soc/iopmp@21000000",
        "compatible",
        try P.fromText(alloc, "riscv,iopmp"),
    );
    try tree.editProperty(
        "/soc/iopmp@21000000",
        "reg",
        try P.fromMultiU64(alloc, &.{ 0x2100_0000, 0x1000 }),
    );
    try tree.editProperty(
        "/soc/net@60000000",
        "compatible",
        try P.fromText(alloc, "virtio,mmio"),
    );
    try tree.editProperty(
        "/soc/net@60000000",
        "reg",
        try P.fromMultiU64(alloc, &.{ 0x6000_0000, 0x1000 }),
    );
    const saved_iommu = riscv.iommu_base;
    defer {
        riscv.iommu_base = saved_iommu;
        sv39x4.policy.resetHostMmioDenylist();
    }
    try boot_policy.discoverHostPeripherals(tree);
    iommu.initHardwareIommu();
    try t.expectEqual(@as(?usize, 0x2000_0000), riscv.iommu_base);
    try t.expect(!iommu.hostHasHardwareIommu());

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
    const dma_child = try root.createChild(false, .riscv64, 1);
    defer dma_child.deinit();
    dma_child.storeDmaTrusted(true);

    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    const forbidden_addrs = [_]u64{
        0x3000_0000,
        iommu.TPM_TIS_MMIO_BASE,
        0x10_0000,
        0x2000_0000,
        0x2100_0000,
        0x7000_0000,
    };
    for (forbidden_addrs) |pa| {
        for ([_]u64{
            interface.MmioPassFlags.DMA_TRUSTED,
            interface.MmioPassFlags.READ_ONLY,
        }) |fl| {
            try root.space.writeGuestStruct(
                interface.MapChildMmioArgs,
                0x8000_0000,
                .{
                    .child_id = dma_child.local_cid,
                    .host_pa = pa,
                    .child_gpa = 0x5000_0000,
                    .size = 0x1000,
                    .flags = fl,
                },
            );
            passthrough.handleMapChildMmio(&rvc, &tctx, 0x8000_0000);
            try t.expectEqual(denied, tctx[sbi_core.A0_REG]);
        }
    }

    const conf = try root.createChild(false, .riscv64, 1);
    defer conf.deinit();
    conf.storeConfidential(true);
    try t.expect(!iommu.isDmaPassthroughPermitted(root));
    try root.space.writeGuestStruct(interface.MapChildMmioArgs, 0x8000_0000, .{
        .child_id = dma_child.local_cid,
        .host_pa = 0x6000_0000,
        .child_gpa = 0x6000_0000,
        .size = 0x1000,
        .flags = interface.MmioPassFlags.DMA_TRUSTED,
    });
    passthrough.handleMapChildMmio(&rvc, &tctx, 0x8000_0000);
    try t.expectEqual(denied, tctx[sbi_core.A0_REG]);

    iommu.setHardwareIommuActiveForTest(true);
    try t.expect(iommu.isDmaPassthroughPermitted(root));
    passthrough.handleMapChildMmio(&rvc, &tctx, 0x8000_0000);
    try t.expectEqual(@as(usize, 0), tctx[sbi_core.A0_REG]);
}

test "IOMMU: seal barrier + hasUnisolatedDmaGuest drains tryCommitGuestRoles" {
    const t = std.testing;
    const alloc = t.allocator;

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
    const child = try root.createChild(false, .riscv64, 1);
    defer child.deinit();

    const Shared = struct {
        go: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        dma_committed: std.atomic.Value(bool) =
            std.atomic.Value(bool).init(false),
        seal_allowed: std.atomic.Value(bool) =
            std.atomic.Value(bool).init(false),
        root: *guest_mod.Guest,
        child: *guest_mod.Guest,
    };

    for (0..64) |_| {
        charter.resetCharterForTest();
        child.storeDmaTrusted(false);
        var sh = Shared{ .root = root, .child = child };
        const DmaWorker = struct {
            fn run(s: *Shared) void {
                while (!s.go.load(.acquire)) std.atomic.spinLoopHint();
                const ok = iommu.tryCommitGuestRoles(
                    s.root,
                    s.child,
                    true,
                    false,
                    false,
                    false,
                    false,
                );
                s.dma_committed.store(ok, .release);
            }
        };
        const SealWorker = struct {
            fn run(s: *Shared) void {
                while (!s.go.load(.acquire)) std.atomic.spinLoopHint();
                charter.beginSealBarrier();
                const blocked = iommu.hasUnisolatedDmaGuest(s.root);
                if (blocked) {
                    charter.endSealBarrier();
                }
                // On !blocked, keep the seal barrier active (modeling
                // transition to sealed Charter before endSealBarrier).
                s.seal_allowed.store(!blocked, .release);
            }
        };
        const t1 = try std.Thread.spawn(.{}, DmaWorker.run, .{&sh});
        const t2 = try std.Thread.spawn(.{}, SealWorker.run, .{&sh});
        sh.go.store(true, .release);
        t1.join();
        t2.join();
        // Mutual exclusion: DMA_TRUSTED commit and seal barrier pass must
        // never both succeed on the same iteration.
        try t.expect(
            !(sh.dma_committed.load(.acquire) and
                sh.seal_allowed.load(.acquire)),
        );
    }
}

test "DSX-005 / GAP-012: MMIO map cannot race past DMA drop and seal" {
    const t = std.testing;
    const alloc = t.allocator;

    passthrough.resetForTest();
    defer passthrough.resetForTest();
    charter.resetCharterForTest();
    defer charter.resetCharterForTest();
    riscv.initMockHardware();

    var phys_test = try physmem.initForTest(alloc, 256);
    defer phys_test.deinit();

    const tree = try dt.DeviceTree.init(alloc);
    defer tree.deinit();
    const P = dt.DeviceTreeProperty;
    try tree.editProperty("/soc", "#address-cells", try P.fromU32(alloc, 2));
    try tree.editProperty("/soc", "#size-cells", try P.fromU32(alloc, 2));
    const mmio_pa: u64 = 0x6000_0000;
    try tree.editProperty(
        "/soc/net@60000000",
        "compatible",
        try P.fromText(alloc, "virtio,mmio"),
    );
    try tree.editProperty(
        "/soc/net@60000000",
        "reg",
        try P.fromMultiU64(alloc, &.{ mmio_pa, 0x1000 }),
    );
    defer sv39x4.policy.resetHostMmioDenylist();
    try boot_policy.discoverHostPeripherals(tree);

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
    const vc = try root.addVcore(0, 0x8000_0000, 0, .normal, null);
    const child = try root.createChild(false, .riscv64, 1);
    defer child.deinit();

    const arg_page = try physmem.allocPage();
    const arg_gpa: u64 = 0x8010_0000;
    try root.space.map(
        arg_gpa,
        arg_page,
        physmem.PageSize,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    physmem.decrementPageRef(arg_page);
    const args_ptr: *interface.MapChildMmioArgs = @ptrFromInt(arg_page);
    args_ptr.* = .{
        .child_id = child.local_cid,
        .flags = interface.MmioPassFlags.DMA_TRUSTED,
        .host_pa = mmio_pa,
        .child_gpa = 0x3000_0000,
        .size = 0x1000,
    };

    const Shared = struct {
        go: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        seal_allowed: std.atomic.Value(bool) =
            std.atomic.Value(bool).init(false),
        root: *guest_mod.Guest,
        vc: *vcore.VirtualCore,
        child: *guest_mod.Guest,
        arg_gpa: u64,
    };

    for (0..64) |_| {
        passthrough.releaseAllForGuest(child);
        charter.resetCharterForTest();
        child.storeDmaTrusted(true);
        var sh = Shared{
            .root = root,
            .vc = vc,
            .child = child,
            .arg_gpa = arg_gpa,
        };
        const MapWorker = struct {
            fn run(s: *Shared) void {
                while (!s.go.load(.acquire)) std.atomic.spinLoopHint();
                var tctx: riscv.ThreadContext = @splat(0);
                passthrough.handleMapChildMmio(
                    s.vc,
                    &tctx,
                    @intCast(s.arg_gpa),
                );
            }
        };
        const DropSealWorker = struct {
            fn run(s: *Shared) void {
                while (!s.go.load(.acquire)) std.atomic.spinLoopHint();
                _ = iommu.tryCommitGuestRoles(
                    s.root,
                    s.child,
                    false,
                    false,
                    false,
                    false,
                    false,
                );
                passthrough.releaseAllForGuest(s.child);
                charter.beginSealBarrier();
                defer charter.endSealBarrier();
                const blocked = iommu.hasUnisolatedDmaGuest(s.root);
                s.seal_allowed.store(!blocked, .release);
            }
        };
        const t1 = try std.Thread.spawn(.{}, MapWorker.run, .{&sh});
        const t2 = try std.Thread.spawn(.{}, DropSealWorker.run, .{&sh});
        sh.go.store(true, .release);
        t1.join();
        t2.join();
        // Mutual exclusion: a passed seal barrier must NEVER coexist with a
        // live mapped host MMIO passthrough region.
        if (sh.seal_allowed.load(.acquire)) {
            try t.expect(!passthrough.hasAnyMappedMmioRegions());
        }
    }
    passthrough.releaseAllForGuest(child);
}
