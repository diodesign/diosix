// Shared platform fixture and constants for Sv39x4 and M-mode proofs.
//
// Parameterized by `hv` so `proofs/models` stays decoupled from hypervisor
// imports while providing a single canonical multi-bank platform map.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

pub fn Platform(comptime hv: type) type {
    const physmem = hv.physmem;
    const riscv = hv.riscv;
    const sv39x4 = hv.sv39x4;

    return struct {
        pub const PAGE_OFFSET_MASK: usize =
            (@as(usize, 1) << sv39x4.PAGE_SHIFT) - 1;
        pub const MAX_HPA_56BIT: usize = @as(usize, 1) << 56;
        pub const HGATP_PPN_MASK: u64 =
            (@as(u64, 1) << sv39x4.HGATP_VMID_SHIFT) - 1;
        pub const HGATP_VMID_MASK: u64 =
            @as(u64, 0xffff) << sv39x4.HGATP_VMID_SHIFT;
        pub const HGATP_MODE_MASK: u64 =
            @as(u64, 0xf) << sv39x4.HGATP_MODE_SHIFT;

        pub const PROOF_HV_BASE: usize = 0x8000_0000;
        pub const PROOF_HV_SIZE: usize = 0x20_0000;
        pub const PROOF_META_BASE: usize = 0x8020_0000;
        pub const PROOF_META_SIZE: usize = 0x2_0000;
        pub const PROOF_CARVEOUT_SIZE: usize = 0x22_0000;
        pub const PROOF_RAM_BASE: usize = 0x8022_0000;
        pub const PROOF_BANK0_SIZE: usize = 0x07de_0000;
        pub const PROOF_HOLE_BASE: usize = 0x8800_0000;
        pub const PROOF_HOLE_END: usize = 0x8900_0000;
        pub const PROOF_BANK1_SIZE: usize = 0x0700_0000;
        pub const PROOF_RAM_SIZE: usize = 0x0fde_0000;
        pub const PROOF_UART_BASE: usize = 0x1000_0000;
        pub const PROOF_CLINT_BASE: usize = 0x0200_0000;
        pub const PROOF_FINISHER_BASE: usize = 0x0010_0000;
        pub const PROOF_IOMMU_BASE: usize = 0x0301_0000;
        pub const PROOF_PLIC_BASE: usize = 0x0c00_0000;
        pub const PROOF_PLIC_SIZE: usize = 0x0400_0000;

        pub fn setupProofPlatform(deny_base: ?usize) void {
            physmem.phys_mem_state = .{
                .has_h_extension = true,
                .region_count = 2,
                .ram_base = PROOF_RAM_BASE,
                .ram_size = PROOF_RAM_SIZE,
                .hv_region = .{ .base = PROOF_HV_BASE, .size = PROOF_HV_SIZE },
                .meta_region = .{
                    .base = PROOF_META_BASE,
                    .size = PROOF_META_SIZE,
                },
                .mmode_carveout = .{
                    .base = PROOF_HV_BASE,
                    .size = PROOF_CARVEOUT_SIZE,
                },
            };
            physmem.phys_mem_state.regions[0] = .{
                .base = PROOF_RAM_BASE,
                .size = PROOF_BANK0_SIZE,
            };
            physmem.phys_mem_state.regions[1] = .{
                .base = PROOF_HOLE_END,
                .size = PROOF_BANK1_SIZE,
            };

            riscv.uart_base = PROOF_UART_BASE;
            riscv.uart_size = 0x1000;
            riscv.clint_base = PROOF_CLINT_BASE;
            riscv.clint_size = 0x1_0000;
            riscv.test_device_base = PROOF_FINISHER_BASE;
            riscv.test_device_size = 0x1000;
            riscv.iommu_base = PROOF_IOMMU_BASE;
            riscv.iommu_size = 0x1000;
            riscv.plic_base = PROOF_PLIC_BASE;
            riscv.plic_size = PROOF_PLIC_SIZE;
            sv39x4.fault.resetHostPlicContextMap();
            if (deny_base) |db| {
                sv39x4.fault.setHostMmioDenylist(
                    &.{.{ .base = db, .size = 0x1000 }},
                );
            } else {
                sv39x4.fault.resetHostMmioDenylist();
            }
        }
    };
}
