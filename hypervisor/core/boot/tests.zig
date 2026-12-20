// Unit tests for multi-string FDT peripheral discovery & MMIO classification.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const dt = @import("../dt.zig");
const physmem = @import("../physmem.zig");
const guest_mod = @import("../guest.zig");
const vcore = @import("../vcore.zig");
const passthrough = @import("../passthrough.zig");
const sbi_core = @import("../sbi.zig");
const charter = @import("../sbi/charter.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const interface = @import("interface").sbi;
const policy = @import("policy.zig");

test "DSX-005: multi-string NUL-separated compatible properties fail closed" {
    const t = std.testing;
    const alloc = t.allocator;
    const P = dt.DeviceTreeProperty;

    const saved_u = riscv.uart_base;
    const saved_sh = riscv.uart_reg_shift;
    const saved_w = riscv.uart_reg_io_width;
    const saved_sf = riscv.uart_is_sifive;
    const saved_iommu = riscv.iommu_base;
    const saved_iommu_sz = riscv.iommu_size;
    const saved_plic = riscv.plic_base;
    const saved_plic_sz = riscv.plic_size;
    passthrough.resetForTest();
    charter.resetCharterForTest();
    riscv.initMockHardware();
    defer {
        riscv.uart_base = saved_u;
        riscv.uart_reg_shift = saved_sh;
        riscv.uart_reg_io_width = saved_w;
        riscv.uart_is_sifive = saved_sf;
        riscv.iommu_base = saved_iommu;
        riscv.iommu_size = saved_iommu_sz;
        riscv.plic_base = saved_plic;
        riscv.plic_size = saved_plic_sz;
        passthrough.resetForTest();
        charter.resetCharterForTest();
        sv39x4.policy.resetHostMmioDenylist();
    }

    var phys_test = try physmem.initForTest(alloc, 128);
    defer phys_test.deinit();

    const tree = try dt.DeviceTree.init(alloc);
    defer tree.deinit();
    try tree.editProperty("/soc", "#address-cells", try P.fromU32(alloc, 2));
    try tree.editProperty("/soc", "#size-cells", try P.fromU32(alloc, 2));

    const Node = struct { path: []const u8, compat: []const u8, base: u64 };
    const nodes = [_]Node{
        .{
            .path = "/soc/syscrg@13020000",
            .compat = "starfive,jh7110-syscrg\x00syscon\x00",
            .base = 0x1302_0000,
        },
        .{
            .path = "/soc/bridge@30000000",
            .compat = "vendor,bridge\x00pci-host-ecam-generic\x00",
            .base = 0x3000_0000,
        },
        .{
            .path = "/soc/ctrl@20000000",
            .compat = "vendor,ctrl\x00riscv,iommu\x00",
            .base = 0x2000_0000,
        },
        .{
            .path = "/soc/guard@21000000",
            .compat = "vendor,guard\x00riscv,iopmp\x00",
            .base = 0x2100_0000,
        },
        .{
            .path = "/soc/intc@0c000000",
            .compat = "vendor,chip-intc\x00riscv,plic0\x00",
            .base = 0x0c00_0000,
        },
        .{
            .path = "/soc/con@10000000",
            .compat = "starfive,jh7110-uart\x00snps,dw-apb-uart\x00",
            .base = 0x1000_0000,
        },
        .{
            .path = "/soc/empty@22000000",
            .compat = "\x00\x00",
            .base = 0x2200_0000,
        },
        .{
            .path = "/soc/nic@60000000",
            .compat = "vendor,nic\x00virtio,mmio\x00",
            .base = 0x6000_0000,
        },
    };
    for (nodes) |n| {
        try tree.editProperty(n.path, "compatible", try P.fromBytes(
            alloc,
            n.compat,
        ));
        try tree.editProperty(n.path, "reg", try P.fromMultiU64(
            alloc,
            &.{ n.base, 0x1000 },
        ));
    }
    try tree.editProperty(
        "/chosen",
        "stdout-path",
        try P.fromText(alloc, "/soc/con@10000000:115200n8"),
    );

    try policy.discoverHostPeripherals(tree);

    try t.expectEqual(@as(?usize, 0x2000_0000), riscv.iommu_base);
    try t.expectEqual(@as(?usize, 0x0c00_0000), riscv.plic_base);
    try t.expectEqual(@as(?usize, 0x1000_0000), riscv.uart_base);
    try t.expectEqual(@as(u3, 2), riscv.uart_reg_shift);
    try t.expectEqual(@as(u8, 4), riscv.uart_reg_io_width);
    try t.expect(sv39x4.policy.isHostDeniedMmio(0x1302_0000, 0x1000));
    try t.expect(sv39x4.policy.isHostDeniedMmio(0x2100_0000, 0x1000));
    try t.expect(!passthrough.iommu.isAllowedByFdtAllowlist(
        0x2200_0000,
        0x1000,
    ));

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

    const denied: usize = @bitCast(sbi_core.SBI_ERR_DENIED);
    const forbidden = [_]u64{
        0x1302_0000, // starfive,jh7110-syscrg\0syscon\0
        0x3000_0000, // vendor,bridge\0pci-host-ecam-generic\0
        0x2000_0000, // vendor,ctrl\0riscv,iommu\0
        0x2100_0000, // vendor,guard\0riscv,iopmp\0
        0x0c00_0000, // vendor,chip-intc\0riscv,plic0\0
        0x1000_0000, // starfive,jh7110-uart\0snps,dw-apb-uart\0
    };
    for (forbidden) |pa| {
        try t.expect(!passthrough.iommu.isAllowedByFdtAllowlist(pa, 0x1000));
        try t.expect(passthrough.iommu.overlapsRegisteredForbidden(pa, 0x1000));
        for ([_]u64{
            interface.MmioPassFlags.DMA_TRUSTED,
            interface.MmioPassFlags.READ_ONLY,
        }) |fl| {
            try root.space.writeGuestStruct(
                interface.MapChildMmioArgs,
                0x8000_0000,
                .{
                    .child_id = child.local_cid,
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

    // Benign multi-string peripheral remains assignable.
    try t.expect(passthrough.iommu.isAllowedByFdtAllowlist(
        0x6000_0000,
        0x1000,
    ));
    try root.space.writeGuestStruct(interface.MapChildMmioArgs, 0x8000_0000, .{
        .child_id = child.local_cid,
        .host_pa = 0x6000_0000,
        .child_gpa = 0x6000_0000,
        .size = 0x1000,
        .flags = interface.MmioPassFlags.DMA_TRUSTED,
    });
    passthrough.handleMapChildMmio(&rvc, &tctx, 0x8000_0000);
    try t.expectEqual(@as(usize, 0), tctx[sbi_core.A0_REG]);
}
