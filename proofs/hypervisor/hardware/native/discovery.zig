// Formal verification proofs for host hardware probing, FDT fallback, and
// Stage-2 MMIO/PLIC shielding installation
// (`hypervisor/hardware/native/discovery.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const clint = hv.clint;
const discovery = hv.discovery;
const fdt = hv.fdt;
const hal = hv.hal;
const riscv = hv.riscv;
const sv39x4 = hv.sv39x4;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

fn writeBeU32(buf: []u8, off: usize, v: u32) void {
    buf[off + 0] = @truncate(v >> 24);
    buf[off + 1] = @truncate(v >> 16);
    buf[off + 2] = @truncate(v >> 8);
    buf[off + 3] = @truncate(v);
}

pub export fn proof_discovery_probe_null() void {
    hal.proof.initHavoc();
    clint.base_address = null;

    const hw = discovery.probe(0);
    ziguard.assert(
        hw.ram_base == discovery.DEFAULT_RAM_BASE and
            hw.ram_size == discovery.DEFAULT_RAM_SIZE and
            hw.uart_base == discovery.DEFAULT_UART_BASE and
            hw.clint_base == discovery.DEFAULT_CLINT_BASE and
            hw.plic_base == discovery.DEFAULT_PLIC_BASE and
            hw.test_device_base == discovery.DEFAULT_TEST_BASE and
            !hw.plic_ctx_map_valid and
            hw.mmio_allowlist_count == 0 and hw.mmio_denylist_count == 0,
        "INV-DSC-001: probe(0) returns exact DEFAULT_HOST_HARDWARE fallback",
    );
    ziguard.assert(
        clint.base_address == discovery.DEFAULT_CLINT_BASE and
            riscv.uart_base == discovery.DEFAULT_UART_BASE and
            riscv.clint_base == discovery.DEFAULT_CLINT_BASE and
            riscv.plic_base == discovery.DEFAULT_PLIC_BASE and
            riscv.test_device_base == discovery.DEFAULT_TEST_BASE and
            riscv.iommu_base == null,
        "INV-DSC-001: probe(0) initializes CLINT driver and riscv MMIO globals",
    );
    ziguard.assert(
        sv39x4.policy.isHostClint(discovery.DEFAULT_CLINT_BASE, 0x1000) and
            sv39x4.policy.isHostTestFinisher(
                discovery.DEFAULT_TEST_BASE,
                0x1000,
            ),
        "INV-DSC-001: probe(0) shields host CLINT and test finisher in Stage-2",
    );

    const ctx_idx = ziguard.anyRange(u6, 0, 3);
    const ctx_addr = discovery.DEFAULT_PLIC_BASE +
        sv39x4.policy.PLIC_CONTEXT_BASE +
        (@as(usize, ctx_idx) * sv39x4.policy.PLIC_CONTEXT_STRIDE);
    const shielded = sv39x4.policy.isHostPlicMModeContext(ctx_addr, 0x1000);
    ziguard.assert(
        shielded == ((ctx_idx & 1) == 0),
        "INV-DSC-001: probe(0) resets PLIC context map to even-context parity",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(shielded);
    ziguard.cover(!shielded);
}

fn makeMinimalFdt(magic: u32, totalsize: u32) [48]u8 {
    var dtb: [48]u8 = @splat(0);
    writeBeU32(&dtb, 0, magic);
    writeBeU32(&dtb, 4, totalsize);
    writeBeU32(&dtb, 8, 40);
    writeBeU32(&dtb, 12, 44);
    writeBeU32(&dtb, 16, 40);
    writeBeU32(&dtb, 20, 17);
    writeBeU32(&dtb, 24, 16);
    writeBeU32(&dtb, 32, 4);
    writeBeU32(&dtb, 36, 4);
    writeBeU32(&dtb, 40, fdt.FDT_END);
    dtb[44] = 'x';
    return dtb;
}

pub export fn proof_discovery_probe_fdt() void {
    hal.proof.initHavoc();
    clint.base_address = null;

    // Distinct concrete blobs let CBMC constant-fold each FDT error path
    // (`BadMagic`, `TruncatedHeader`, `CorruptStructure`) and the valid
    // minimal `FDT_END` blob without cross-tainting the byte array.
    var dtb_bad_magic = makeMinimalFdt(0xdead_beef, 48);
    var dtb_trunc = makeMinimalFdt(fdt.FDT_MAGIC, 20);
    var dtb_corrupt = makeMinimalFdt(fdt.FDT_MAGIC, 44);
    var dtb_ok = makeMinimalFdt(fdt.FDT_MAGIC, 48);

    const case_id = ziguard.anyRange(u8, 0, 3);
    const hw = switch (case_id) {
        0 => discovery.probeFromPointer(&dtb_bad_magic),
        1 => discovery.probeFromPointer(&dtb_trunc),
        2 => discovery.probeFromPointer(&dtb_corrupt),
        else => discovery.probeFromPointer(&dtb_ok),
    };

    if (case_id < 3) {
        ziguard.assert(
            hw.ram_base == discovery.DEFAULT_RAM_BASE and
                hw.ram_size == discovery.DEFAULT_RAM_SIZE and
                hw.uart_base == discovery.DEFAULT_UART_BASE and
                hw.clint_base == discovery.DEFAULT_CLINT_BASE and
                hw.plic_base == discovery.DEFAULT_PLIC_BASE and
                hw.test_device_base == discovery.DEFAULT_TEST_BASE and
                !hw.plic_ctx_map_valid,
            "INV-DSC-001: malformed FDT falls back to DEFAULT_HOST_HARDWARE",
        );
        ziguard.assert(
            clint.base_address == discovery.DEFAULT_CLINT_BASE and
                sv39x4.policy.isHostClint(discovery.DEFAULT_CLINT_BASE, 0x1000),
            "INV-DSC-001: malformed FDT fallback installs CLINT Stage-2 guard",
        );
    } else {
        ziguard.assert(
            hw.ram_base == fdt.DEFAULT_RAM_BASE and
                hw.ram_size == fdt.DEFAULT_RAM_SIZE and
                hw.uart_base == null and hw.clint_base == null and
                hw.mmio_allowlist_count == 0 and hw.mmio_denylist_count == 0,
            "INV-DSC-001: valid empty FDT keeps parsed info without fallback",
        );
    }

    ziguard.assert(
        riscv.uart_base == hw.uart_base and
            riscv.clint_base == hw.clint_base and
            riscv.plic_base == hw.plic_base and
            riscv.test_device_base == hw.test_device_base and
            riscv.iommu_base == hw.iommu_base,
        "INV-DSC-001: probeFromPointer synchronizes all riscv MMIO globals",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(case_id == 0);
    ziguard.cover(case_id == 1);
    ziguard.cover(case_id == 2);
    ziguard.cover(case_id == 3);
}

pub export fn proof_discovery_apply_hardware_bounds() void {
    hal.proof.initHavoc();

    // 1. Total region count clamping across full 64-bit usize domain.
    const raw_cnt = ziguard.any(usize);
    const clamped = discovery.clampRegionCount(raw_cnt);
    ziguard.assert(
        clamped <= fdt.MAX_MMIO_REGIONS and
            clamped <= sv39x4.policy.MAX_HOST_MMIO_REGIONS,
        "INV-DSC-002: clampRegionCount never exceeds FDT or Stage-2 capacity",
    );
    if (raw_cnt <= fdt.MAX_MMIO_REGIONS) {
        ziguard.assert(
            clamped == raw_cnt,
            "INV-DSC-002: clampRegionCount preserves in-range region counts",
        );
    } else {
        ziguard.assert(
            clamped == fdt.MAX_MMIO_REGIONS,
            "INV-DSC-002: clampRegionCount saturates oversize counts at cap",
        );
    }

    // 2. Field fidelity and Stage-2 shielding via applyHostHardware.
    var info = fdt.SystemHardwareInfo{};
    info.ram_base = ziguard.any(u64);
    info.ram_size = ziguard.any(u64);
    const has_clint = ziguard.any(bool);
    const has_iommu = ziguard.any(bool);
    info.clint_base = if (has_clint) 0x0200_0000 else null;
    info.iommu_base = if (has_iommu) 0x0300_0000 else null;
    info.plic_base = 0x0c00_0000;
    info.plic_size = fdt.DEFAULT_PLIC_SIZE;
    info.uart_base = 0x1000_0000;
    info.test_device_base = 0x0010_0000;
    info.plic_ctx_map_valid = ziguard.any(bool);
    info.plic_s_ctx_bitmap[0] = ziguard.any(u64);

    const allow_cnt = ziguard.anyRange(usize, 0, 2);
    const deny_cnt = ziguard.anyRange(usize, 0, 2);
    info.mmio_allowlist_count = allow_cnt;
    info.mmio_denylist_count = deny_cnt;
    info.mmio_allowlist[0] = .{ .base = 0x3000_0000, .size = 0x2000 };
    info.mmio_allowlist[1] = .{ .base = 0x3100_0000, .size = 0x1000 };
    info.mmio_denylist[0] = .{ .base = 0x2000_0000, .size = 0x1000 };
    info.mmio_denylist[1] = .{ .base = 0x2100_0000, .size = 0x1000 };

    clint.base_address = null;
    const hw = discovery.fromHardwareInfo(info);
    const out = discovery.applyHostHardware(hw);

    ziguard.assert(
        out.ram_base == info.ram_base and out.ram_size == info.ram_size and
            out.clint_base == info.clint_base and
            out.iommu_base == info.iommu_base and
            out.plic_ctx_map_valid == info.plic_ctx_map_valid,
        "INV-DSC-002: fromHardwareInfo and applyHostHardware preserve fields",
    );
    if (has_clint) {
        ziguard.assert(
            clint.base_address == info.clint_base and
                sv39x4.policy.isHostClint(0x0200_0000, 0x1000),
            "INV-DSC-003: non-null CLINT base configures driver & guard",
        );
    } else {
        ziguard.assert(
            clint.base_address == null and
                !sv39x4.policy.isHostClint(0x0200_0000, 0x1000),
            "INV-DSC-003: null CLINT base leaves clint driver uninitialized",
        );
    }
    ziguard.assert(
        sv39x4.policy.isHostIommu(0x0300_0000, 0x1000) == has_iommu,
        "INV-DSC-003: IOMMU base controls Stage-2 IOMMU shield exactly",
    );
    if (deny_cnt >= 1) {
        ziguard.assert(
            sv39x4.policy.isHostDeniedMmio(0x2000_0000, 0x1000) and
                sv39x4.policy.isHostCriticalMmio(0x2000_0000, 0x1000),
            "INV-DSC-003: FDT denylist regions become Stage-2 critical MMIO",
        );
    } else {
        ziguard.assert(
            !sv39x4.policy.isHostDeniedMmio(0x2000_0000, 0x1000),
            "INV-DSC-003: empty denylist clears prior denied MMIO regions",
        );
    }

    const ctx_idx = ziguard.anyRange(u6, 0, 3);
    const ctx_addr = 0x0c00_0000 + sv39x4.policy.PLIC_CONTEXT_BASE +
        (@as(usize, ctx_idx) * sv39x4.policy.PLIC_CONTEXT_STRIDE);
    const shielded = sv39x4.policy.isHostPlicMModeContext(ctx_addr, 0x1000);
    if (info.plic_ctx_map_valid) {
        const bit_set = (info.plic_s_ctx_bitmap[0] &
            (@as(u64, 1) << ctx_idx)) != 0;
        ziguard.assert(
            shielded == !bit_set,
            "INV-DSC-003: valid PLIC map shields non-S-mode contexts exactly",
        );
    } else {
        ziguard.assert(
            shielded == ((ctx_idx & 1) == 0),
            "INV-DSC-003: invalid PLIC map falls back to even-context parity",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(raw_cnt > fdt.MAX_MMIO_REGIONS);
    ziguard.cover(has_clint and has_iommu);
    ziguard.cover(!has_clint and !has_iommu);
    ziguard.cover(deny_cnt >= 1 and allow_cnt >= 1);
    ziguard.cover(info.plic_ctx_map_valid and shielded);
    ziguard.cover(info.plic_ctx_map_valid and !shielded);
    ziguard.cover(!info.plic_ctx_map_valid and shielded);
    ziguard.cover(!info.plic_ctx_map_valid and !shielded);
}
