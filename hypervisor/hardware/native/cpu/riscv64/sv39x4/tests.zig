// Unit tests for SV39x4 Stage-2 fault policy, critical MMIO & PLIC shielding.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../../../../../core/physmem.zig");
const riscv = @import("../mod.zig");
const sv = @import("../sv39x4.zig");
const fault = @import("fault.zig");

const PageTable = sv.PageTable;
const PTEFlags = sv.PTEFlags;

test "sv39x4/fault: rejects missing permission on valid read-only leaf" {
    const testing = std.testing;
    var phys_test = try physmem.initForTest(testing.allocator, 128);
    defer phys_test.deinit();

    var pt = try PageTable.init(0, 0, 0);
    defer pt.deinit();

    const ro_hpa = try physmem.allocPage();
    defer physmem.decrementPageRef(ro_hpa);
    const ro_gpa: usize = 0x3000;
    try pt.mapPage(ro_gpa, ro_hpa, PTEFlags.leaf_ro_user, false);
    try testing.expectError(
        error.AccessDenied,
        pt.resolveFaultPages(ro_gpa, false, PTEFlags.write, false),
    );
    try testing.expectEqual(
        @as(usize, 0),
        try pt.resolveFaultPages(ro_gpa, false, PTEFlags.read, false),
    );
}

test "sv39x4/fault: denies critical MMIO & non-passthrough trusted MMIO" {
    const testing = std.testing;
    var phys_test = try physmem.initForTest(testing.allocator, 128);
    defer phys_test.deinit();

    const saved_clint = riscv.clint_base;
    const saved_clint_sz = riscv.clint_size;
    const saved_test = riscv.test_device_base;
    const saved_test_sz = riscv.test_device_size;
    const saved_iommu = riscv.iommu_base;
    const saved_iommu_sz = riscv.iommu_size;
    const saved_plic = riscv.plic_base;
    const saved_plic_sz = riscv.plic_size;
    const saved_uart = riscv.uart_base;
    defer {
        riscv.clint_base = saved_clint;
        riscv.clint_size = saved_clint_sz;
        riscv.test_device_base = saved_test;
        riscv.test_device_size = saved_test_sz;
        riscv.iommu_base = saved_iommu;
        riscv.iommu_size = saved_iommu_sz;
        riscv.plic_base = saved_plic;
        riscv.plic_size = saved_plic_sz;
        riscv.uart_base = saved_uart;
        fault.resetHostMmioAllowlist();
        fault.resetHostMmioDenylist();
        fault.resetHostPlicContextMap();
    }

    riscv.clint_base = 0x0200_0000;
    riscv.clint_size = 0x1_0000;
    riscv.test_device_base = 0x0010_0000;
    riscv.test_device_size = 0x1000;
    riscv.iommu_base = 0x0301_0000;
    riscv.iommu_size = 0x1000;
    riscv.plic_base = 0x0c00_0000;
    riscv.plic_size = 0x0400_0000;
    riscv.uart_base = 0x1000_0000;

    fault.setHostMmioAllowlist(&.{
        .{ .base = 0x1000_1000, .size = 0x8000 },
        .{ .base = 0x0c00_0000, .size = 0x0400_0000 },
    });

    var pt = try PageTable.init(0x8000_0000, 0, 0x100_0000);
    defer pt.deinit();

    // Critical host MMIO denied unconditionally even for trusted mapPage and
    // passthrough Root VM faults.
    for ([_]usize{
        0x0200_0000, // CLINT MSIP
        0x0200_4000, // CLINT MTIMECMP
        0x0010_0000, // SiFive test/reset finisher
        0x0301_0000, // Host IOMMU
        0x1000_0000, // Host UART
        0x0c20_0000, // PLIC M-mode context 0
    }) |crit_pa| {
        try testing.expectError(
            error.AccessDenied,
            pt.mapPage(crit_pa, crit_pa, PTEFlags.leaf_rw_user, true),
        );
        try testing.expectError(
            error.AccessDenied,
            pt.resolveFaultPagesWithPolicy(
                crit_pa,
                true,
                true,
                PTEFlags.read,
                false,
            ),
        );
    }

    // Megapage overlapping CLINT or PLIC M-mode context is also denied.
    try testing.expectError(
        error.AccessDenied,
        pt.mapMegapage(0x0200_0000, 0x0200_0000, PTEFlags.leaf_rw_user, true),
    );
    try testing.expectError(
        error.AccessDenied,
        pt.mapMegapage(0x0c20_0000, 0x0c20_0000, PTEFlags.leaf_rw_user, true),
    );

    // Non-passthrough trusted child VM cannot fault-map allowlisted MMIO.
    try testing.expectError(
        error.AccessDenied,
        pt.resolveFaultPages(0x1000_1000, true, PTEFlags.read, false),
    );
    try testing.expectError(
        error.AccessDenied,
        pt.resolveFaultPagesWithPolicy(
            0x1000_1000,
            true,
            false,
            PTEFlags.read,
            false,
        ),
    );

    // Unlisted MMIO below ram_base is denied even for passthrough Root VM.
    try testing.expectError(
        error.AccessDenied,
        pt.resolveFaultPagesWithPolicy(
            0x3000_0000,
            true,
            true,
            PTEFlags.read,
            false,
        ),
    );

    // Allowlisted non-critical peripheral & PLIC S-mode context succeed for
    // passthrough Root VM.
    try testing.expectEqual(
        @as(usize, 1),
        try pt.resolveFaultPagesWithPolicy(
            0x1000_1000,
            true,
            true,
            PTEFlags.read,
            false,
        ),
    );
    try testing.expectEqual(
        @as(usize, 1),
        try pt.resolveFaultPagesWithPolicy(
            0x0c20_1000,
            true,
            true,
            PTEFlags.read,
            false,
        ),
    );
}

test "DSX-010: asymmetric FU740/JH7110 PLIC M/S contexts & platform denylist" {
    const testing = std.testing;
    var phys_test = try physmem.initForTest(testing.allocator, 128);
    defer phys_test.deinit();

    const saved_plic = riscv.plic_base;
    const saved_plic_sz = riscv.plic_size;
    defer {
        riscv.plic_base = saved_plic;
        riscv.plic_size = saved_plic_sz;
        fault.resetHostMmioAllowlist();
        fault.resetHostMmioDenylist();
        fault.resetHostPlicContextMap();
    }

    riscv.plic_base = 0x0c00_0000;
    riscv.plic_size = 0x0400_0000;
    fault.setHostMmioAllowlist(&.{
        .{ .base = 0x0c00_0000, .size = 0x0400_0000 },
        .{ .base = 0x0100_0000, .size = 0x10_0000 },
    });
    // FU740 / JH7110 layout: M-mode = 0,1,3,5,7; S-mode = 2,4,6,8.
    fault.setHostPlicSContexts(&.{ 2, 4, 6, 8 });
    // Excluded syscon/wdt/tpm/iopmp windows registered in Stage-2 denylist.
    fault.setHostMmioDenylist(&.{
        .{ .base = 0x0100_0000, .size = 0x1000 }, // syscon
        .{ .base = 0x0103_0000, .size = 0x1000 }, // watchdog
        .{ .base = 0x0104_0000, .size = 0x1000 }, // riscv,iopmp
    });
    fault.addHostDeniedMmio(0xfed4_0000, 0x5000); // TPM 2.0 TIS

    var pt = try PageTable.init(0x8000_0000, 0, 0x100_0000);
    defer pt.deinit();

    // Every asymmetric M-mode context (0, 1, 3, 5, 7) AND unmapped ctx 9
    // must be blocked unconditionally.
    for ([_]usize{ 0, 1, 3, 5, 7, 9 }) |m_ctx| {
        const pa = 0x0c20_0000 + m_ctx * 0x1000;
        try testing.expect(fault.isHostPlicMModeContext(pa, 0x1000));
        try testing.expectError(
            error.AccessDenied,
            pt.resolveFaultPagesWithPolicy(
                pa,
                true,
                true,
                PTEFlags.read,
                false,
            ),
        );
    }

    // Every asymmetric S-mode context (2, 4, 6, 8) must succeed for Root VM.
    for ([_]usize{ 2, 4, 6, 8 }) |s_ctx| {
        const pa = 0x0c20_0000 + s_ctx * 0x1000;
        try testing.expect(!fault.isHostPlicMModeContext(pa, 0x1000));
        try testing.expectEqual(
            @as(usize, 1),
            try pt.resolveFaultPagesWithPolicy(
                pa,
                true,
                true,
                PTEFlags.read,
                false,
            ),
        );
    }

    // Denylisted syscon/watchdog/iopmp/tpm are blocked even if overlapping
    // a broader allowlist region.
    for ([_]usize{
        0x0100_0000,
        0x0103_0000,
        0x0104_0000,
        0xfed4_0000,
    }) |pa| {
        try testing.expect(fault.isHostCriticalMmio(pa, 0x1000));
        try testing.expectError(
            error.AccessDenied,
            pt.mapPage(pa, pa, PTEFlags.leaf_rw_user, true),
        );
        try testing.expectError(
            error.AccessDenied,
            pt.resolveFaultPagesWithPolicy(
                pa,
                true,
                true,
                PTEFlags.read,
                false,
            ),
        );
    }
}

test "sv39x4: mapPage rejects MAX_HPA, bad flags, and permission mismatch" {
    const testing = std.testing;
    var phys_test = try physmem.initForTest(testing.allocator, 1088);
    defer phys_test.deinit();

    var pt = try PageTable.init(0, 0, 0);
    defer pt.deinit();

    const hpa = try physmem.allocPage();
    defer physmem.decrementPageRef(hpa);

    // Gap 1: Reject hpa >= MAX_HPA (56-bit PA limit).
    try testing.expectError(
        sv.SV39x4Error.InvalidAddress,
        pt.mapPage(0x1000, sv.MAX_HPA, PTEFlags.leaf_rw_user, true),
    );
    try testing.expectError(
        sv.SV39x4Error.InvalidAddress,
        pt.mapMegapage(0x20_0000, sv.MAX_HPA, PTEFlags.leaf_rw_user, true),
    );

    // Gap 2: Reject high-bit PPN injection, rwx == 0, and reserved W && !R.
    try testing.expectError(
        sv.SV39x4Error.InvalidFlags,
        pt.mapPage(
            0x1000,
            hpa,
            PTEFlags.leaf_rw_user | (@as(u64, 1) << sv.PTE_PPN_SHIFT),
            false,
        ),
    );
    try testing.expectError(
        sv.SV39x4Error.InvalidFlags,
        pt.mapPage(0x1000, hpa, PTEFlags.valid | PTEFlags.user, false),
    );
    try testing.expectError(
        sv.SV39x4Error.InvalidFlags,
        pt.mapPage(0x1000, hpa, PTEFlags.write | PTEFlags.valid, false),
    );
    try testing.expectError(
        sv.SV39x4Error.InvalidFlags,
        pt.mapMegapage(0x20_0000, hpa & ~sv.MEGAPAGE_OFFSET_MASK, 0, true),
    );

    // Gap 3: L0 same-HPA permission mismatch raises MappingOverlap without
    // mutating existing permissions; identical permissions stay idempotent.
    const gpa: usize = 0x4000;
    try pt.mapPage(gpa, hpa, PTEFlags.leaf_rw_user, false);
    const before_pte = try pt.walkRead(gpa);
    try pt.mapPage(gpa, hpa, PTEFlags.leaf_rw_user, false);
    try testing.expectEqual(before_pte, try pt.walkRead(gpa));
    try testing.expectError(
        sv.SV39x4Error.MappingOverlap,
        pt.mapPage(gpa, hpa, PTEFlags.leaf_ro_user, false),
    );
    try testing.expectEqual(before_pte, try pt.walkRead(gpa));

    // Reverse: RO -> RW remap also raises MappingOverlap.
    const gpa_ro: usize = 0x5000;
    try pt.mapPage(gpa_ro, hpa, PTEFlags.leaf_ro_user, false);
    const ro_pte = try pt.walkRead(gpa_ro);
    try testing.expectError(
        sv.SV39x4Error.MappingOverlap,
        pt.mapPage(gpa_ro, hpa, PTEFlags.leaf_rw_user, false),
    );
    try testing.expectEqual(ro_pte, try pt.walkRead(gpa_ro));

    // Gap 3 on Level-1 megapage: sub-page remap with mismatched permissions
    // raises MappingOverlap; matching permissions remain idempotent.
    const aligned_hpa = try physmem.allocContiguousPages(sv.MEGAPAGE_PAGES);
    defer for (0..sv.MEGAPAGE_PAGES) |idx| {
        physmem.decrementPageRef(aligned_hpa + (idx * physmem.PageSize));
    };
    const mg_gpa: usize = 0xe000_0000;
    try pt.mapMegapage(mg_gpa, aligned_hpa, PTEFlags.leaf_rw_user, false);
    try pt.mapPage(
        mg_gpa + 0x1000,
        aligned_hpa + 0x1000,
        PTEFlags.leaf_rw_user,
        false,
    );
    try testing.expectError(
        sv.SV39x4Error.MappingOverlap,
        pt.mapPage(
            mg_gpa + 0x1000,
            aligned_hpa + 0x1000,
            PTEFlags.leaf_ro_user,
            false,
        ),
    );
}

test "Sv39x4 resolveFaultPages 2 MiB anonymous demand paging and fallback" {
    const testing = std.testing;
    var phys_test = try physmem.initForTest(testing.allocator, 2048);
    defer phys_test.deinit();

    const initial_free = physmem.phys_mem_state.free_pages;
    {
        var pt = try sv.PageTable.init(0x8000_0000, 0, 0x40_0000);
        defer pt.deinit();

        const rw_p = sv.PTEFlags.read | sv.PTEFlags.write;
        const mapped_2m = try pt.resolveFaultPages(
            0x8005_4000,
            false,
            rw_p,
            true,
        );
        try testing.expectEqual(sv.MEGAPAGE_PAGES, mapped_2m);
        const leaf_2m = try pt.walkLeaf(0x8005_4000);
        try testing.expectEqual(sv.MEGAPAGE_OFFSET_MASK, leaf_2m.page_mask);

        const mapped_a = try pt.resolveFaultPages(
            0x8020_4000,
            false,
            rw_p,
            false,
        );
        try testing.expectEqual(@as(usize, 1), mapped_a);
        const mapped_b = try pt.resolveFaultPages(
            0x8020_8000,
            false,
            rw_p,
            true,
        );
        try testing.expectEqual(@as(usize, 1), mapped_b);
        const leaf_4k = try pt.walkLeaf(0x8020_8000);
        try testing.expectEqual(physmem.PageSize - 1, leaf_4k.page_mask);
        _ = try pt.walkLeaf(0x8020_4000);
    }
    try testing.expectEqual(initial_free, physmem.phys_mem_state.free_pages);
}
