// Dynamic Hardware Probing and Discovery Layer.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const fdt = @import("fdt.zig");
const clint = @import("drivers/clint.zig");
const riscv = @import("cpu/riscv64/mod.zig");
const sv39x4 = @import("cpu/riscv64/sv39x4.zig");

pub const HostHardware = struct {
    ram_base: u64,
    ram_size: u64,
    uart_base: ?usize,
    uart_size: usize = fdt.DEFAULT_UART_SIZE,
    uart_reg_shift: u3 = 0,
    uart_reg_io_width: u8 = 1,
    uart_is_sifive: bool = false,
    clint_base: ?usize,
    clint_size: usize = fdt.DEFAULT_CLINT_SIZE,
    plic_base: ?usize,
    plic_size: usize = fdt.DEFAULT_PLIC_SIZE,
    plic_s_ctx_bitmap: [fdt.PLIC_CTX_BITMAP_WORDS]u64 = @splat(0),
    plic_ctx_map_valid: bool = false,
    test_device_base: ?usize = null,
    test_device_size: usize = fdt.DEFAULT_TEST_SIZE,
    iommu_base: ?usize = null,
    iommu_size: usize = fdt.DEFAULT_IOMMU_SIZE,
    mmio_allowlist: [fdt.MAX_MMIO_REGIONS]fdt.MmioRegion = @splat(.{
        .base = 0,
        .size = 0,
    }),
    mmio_allowlist_count: usize = 0,
    mmio_denylist: [fdt.MAX_MMIO_REGIONS]fdt.MmioRegion = @splat(.{
        .base = 0,
        .size = 0,
    }),
    mmio_denylist_count: usize = 0,
};

pub const DEFAULT_RAM_BASE: u64 = fdt.DEFAULT_RAM_BASE;
pub const DEFAULT_RAM_SIZE: u64 = fdt.DEFAULT_RAM_SIZE;
pub const DEFAULT_UART_BASE: usize = fdt.DEFAULT_UART_BASE;
pub const DEFAULT_CLINT_BASE: usize = fdt.DEFAULT_CLINT_BASE;
pub const DEFAULT_PLIC_BASE: usize = fdt.DEFAULT_PLIC_BASE;
pub const DEFAULT_TEST_BASE: usize = fdt.DEFAULT_TEST_BASE;

pub const DEFAULT_HOST_HARDWARE = HostHardware{
    .ram_base = DEFAULT_RAM_BASE,
    .ram_size = DEFAULT_RAM_SIZE,
    .uart_base = DEFAULT_UART_BASE,
    .clint_base = DEFAULT_CLINT_BASE,
    .plic_base = DEFAULT_PLIC_BASE,
    .test_device_base = DEFAULT_TEST_BASE,
};

comptime {
    std.debug.assert(
        fdt.MAX_MMIO_REGIONS == sv39x4.policy.MAX_HOST_MMIO_REGIONS,
    );
}

/// Clamps an MMIO region count to the shared FDT and Stage-2 policy capacity.
pub fn clampRegionCount(raw: usize) usize {
    const cap: usize = @min(
        fdt.MAX_MMIO_REGIONS,
        sv39x4.policy.MAX_HOST_MMIO_REGIONS,
    );
    return @min(raw, cap);
}

/// Converts parsed FDT `SystemHardwareInfo` into a `HostHardware` record.
pub fn fromHardwareInfo(info: fdt.SystemHardwareInfo) HostHardware {
    return HostHardware{
        .ram_base = info.ram_base,
        .ram_size = info.ram_size,
        .uart_base = info.uart_base,
        .uart_size = info.uart_size,
        .uart_reg_shift = info.uart_reg_shift,
        .uart_reg_io_width = info.uart_reg_io_width,
        .uart_is_sifive = info.uart_is_sifive,
        .clint_base = info.clint_base,
        .clint_size = info.clint_size,
        .plic_base = info.plic_base,
        .plic_size = info.plic_size,
        .plic_s_ctx_bitmap = info.plic_s_ctx_bitmap,
        .plic_ctx_map_valid = info.plic_ctx_map_valid,
        .test_device_base = info.test_device_base,
        .test_device_size = info.test_device_size,
        .iommu_base = info.iommu_base,
        .iommu_size = info.iommu_size,
        .mmio_allowlist = info.mmio_allowlist,
        .mmio_allowlist_count = info.mmio_allowlist_count,
        .mmio_denylist = info.mmio_denylist,
        .mmio_denylist_count = info.mmio_denylist_count,
    };
}

/// Publishes discovered hardware bases and Stage-2 MMIO/PLIC shielding tables.
pub fn applyHostHardware(hw: HostHardware) HostHardware {
    if (hw.clint_base) |c| clint.init(c);

    riscv.uart_base = hw.uart_base;
    riscv.uart_size = hw.uart_size;
    riscv.uart_reg_shift = hw.uart_reg_shift;
    riscv.uart_reg_io_width = hw.uart_reg_io_width;
    riscv.uart_is_sifive = hw.uart_is_sifive;
    riscv.clint_base = hw.clint_base;
    riscv.clint_size = hw.clint_size;
    riscv.plic_base = hw.plic_base;
    riscv.plic_size = hw.plic_size;
    riscv.test_device_base = hw.test_device_base;
    riscv.test_device_size = hw.test_device_size;
    riscv.iommu_base = hw.iommu_base;
    riscv.iommu_size = hw.iommu_size;

    var sv_regions: [sv39x4.policy.MAX_HOST_MMIO_REGIONS]sv39x4.MmioRegion =
        undefined;
    const count = clampRegionCount(hw.mmio_allowlist_count);
    for (0..count) |i| {
        sv_regions[i] = .{
            .base = hw.mmio_allowlist[i].base,
            .size = hw.mmio_allowlist[i].size,
        };
    }
    sv39x4.policy.setHostMmioAllowlist(sv_regions[0..count]);
    const deny_cnt = clampRegionCount(hw.mmio_denylist_count);
    for (0..deny_cnt) |i| {
        sv_regions[i] = .{
            .base = hw.mmio_denylist[i].base,
            .size = hw.mmio_denylist[i].size,
        };
    }
    sv39x4.policy.setHostMmioDenylist(sv_regions[0..deny_cnt]);
    if (hw.plic_ctx_map_valid) {
        sv39x4.policy.setHostPlicSContextBitmap(hw.plic_s_ctx_bitmap);
    } else {
        sv39x4.policy.resetHostPlicContextMap();
    }
    return hw;
}

/// Probes an optional FDT byte pointer directly, falling back fail-closed to
/// `DEFAULT_HOST_HARDWARE` when null or malformed.
pub fn probeFromPointer(dtb_ptr: ?[*]const u8) HostHardware {
    const hw = blk: {
        const ptr = dtb_ptr orelse break :blk DEFAULT_HOST_HARDWARE;
        const info = fdt.parseHardwareInfo(ptr) catch {
            break :blk DEFAULT_HOST_HARDWARE;
        };
        break :blk fromHardwareInfo(info);
    };
    return applyHostHardware(hw);
}

pub fn probe(fdt_paddr: usize) HostHardware {
    const dtb_ptr: ?[*]const u8 = if (fdt_paddr == 0)
        null
    else
        @ptrFromInt(fdt_paddr);
    return probeFromPointer(dtb_ptr);
}

test "discovery probe fallback on null FDT address" {
    std.testing.refAllDecls(@This());
    _ = fdt;
    _ = clint;
    defer {
        riscv.uart_base = null;
        riscv.uart_size = fdt.DEFAULT_UART_SIZE;
        riscv.uart_reg_shift = 0;
        riscv.uart_reg_io_width = 1;
        riscv.uart_is_sifive = false;
        riscv.clint_base = null;
        riscv.clint_size = fdt.DEFAULT_CLINT_SIZE;
        riscv.plic_base = null;
        riscv.plic_size = fdt.DEFAULT_PLIC_SIZE;
        riscv.test_device_base = null;
        riscv.test_device_size = fdt.DEFAULT_TEST_SIZE;
        riscv.iommu_base = null;
        riscv.iommu_size = fdt.DEFAULT_IOMMU_SIZE;
        clint.base_address = null;
        sv39x4.policy.resetHostMmioAllowlist();
        sv39x4.policy.resetHostMmioDenylist();
        sv39x4.policy.resetHostPlicContextMap();
    }
    const hw = probe(0);
    try std.testing.expectEqual(DEFAULT_RAM_BASE, hw.ram_base);
    try std.testing.expectEqual(DEFAULT_RAM_SIZE, hw.ram_size);
    try std.testing.expectEqual(@as(?usize, DEFAULT_UART_BASE), hw.uart_base);
    try std.testing.expectEqual(@as(?usize, DEFAULT_CLINT_BASE), hw.clint_base);
    try std.testing.expectEqual(@as(?usize, DEFAULT_PLIC_BASE), hw.plic_base);
    try std.testing.expectEqual(
        @as(?usize, DEFAULT_TEST_BASE),
        hw.test_device_base,
    );
    try std.testing.expectEqual(
        @as(?usize, DEFAULT_CLINT_BASE),
        clint.base_address,
    );
}
