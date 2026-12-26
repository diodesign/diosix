// Unit tests for Sv32 34-bit superpage PAs, MMIO superpages, non-leaf
// reserved bits, leaf A/D management, and mstatus.MPRV enforcement.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("interface").riscv;
const bus_mod = @import("../devices/bus.zig");
const vuart_mod = @import("../devices/vuart.zig");
const vtimer_mod = @import("../devices/vtimer.zig");
const vpic_mod = @import("../devices/vpic.zig");
const softtlb_mod = @import("../softtlb.zig");

const SoftTlb = softtlb_mod.SoftTlb;
const PTE = softtlb_mod.PTE;

test "Sv32 4 MiB superpage preserves 34-bit PA and maps MMIO accurately" {
    const testing = std.testing;
    var ram: [8192]u8 align(4096) = @splat(0);
    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var bus = bus_mod.Bus{ .uart = &uart, .timer = &timer, .pic = &pic };

    var tlb = SoftTlb.init(0x8000_0000, @intFromPtr(&ram), ram.len);
    tlb.satp = (1 << softtlb_mod.SV32_SATP_MODE_SHIFT) | 0x80000;
    tlb.privilege_mode = riscv.PRIV_SUPERVISOR;
    const root_pt: [*]u32 = @ptrCast(@alignCast(&ram[0]));

    // 1. 34-bit PA >= 4 GiB (0x1_8000_0000 -> ppn1 = 0x600) MUST fault, never
    //    truncate to 0x8000_0000!
    const vpn1_hi34: usize = 0x4000_0000 >> softtlb_mod.SV32_VPN1_SHIFT;
    root_pt[vpn1_hi34] =
        (0x600 << softtlb_mod.SV32_PPN1_PTE_SHIFT) | PTE.V | PTE.R | PTE.W;
    try testing.expectEqual(
        @as(?usize, null),
        tlb.translateFull(0x4000_1000, false, false, &bus),
    );

    // 2. MMIO superpage at PA 0x1000_0000 (ppn1 = 0x40) maps UART directly
    //    without OR-ing guest_gpa_base, and unmapped offset in same superpage
    //    still faults.
    const vpn1_mmio: usize = 0x4040_0000 >> softtlb_mod.SV32_VPN1_SHIFT;
    root_pt[vpn1_mmio] =
        (0x40 << softtlb_mod.SV32_PPN1_PTE_SHIFT) | PTE.V | PTE.R | PTE.W;
    try testing.expectEqual(
        @as(?usize, 0x1000_0000),
        tlb.translateFull(0x4040_0000, false, false, &bus),
    );
    try testing.expect(tlb.getDirectMappingRegion(0x4040_0000) == null);
    try testing.expectEqual(
        @as(?usize, null),
        tlb.translateFull(0x4050_0000, false, false, &bus),
    );
}

test "Sv32 rejects reserved non-leaf U/A/D and updates leaf A/D bits" {
    const testing = std.testing;
    var ram: [12288]u8 align(4096) = @splat(0);
    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var bus = bus_mod.Bus{ .uart = &uart, .timer = &timer, .pic = &pic };

    var tlb = SoftTlb.init(0x8000_0000, @intFromPtr(&ram), ram.len);
    tlb.satp = (1 << softtlb_mod.SV32_SATP_MODE_SHIFT) | 0x80000;
    tlb.privilege_mode = riscv.PRIV_SUPERVISOR;
    const root_pt: [*]u32 = @ptrCast(@alignCast(&ram[0]));
    const l0_pt: [*]u32 = @ptrCast(@alignCast(&ram[4096]));

    l0_pt[0] = (0x80002 << softtlb_mod.SV32_PPN_SHIFT) | PTE.V | PTE.R | PTE.W;

    // Reserved U, A, or D bits on non-leaf PTE must fault.
    for ([_]u32{ PTE.U, PTE.A, PTE.D }) |bad_bit| {
        root_pt[1] = (0x80001 << softtlb_mod.SV32_PPN_SHIFT) | PTE.V | bad_bit;
        try testing.expectEqual(
            @as(?usize, null),
            tlb.translateFull(0x0040_0000, false, false, &bus),
        );
    }

    // Valid non-leaf PTE: read sets leaf A (leaves D=0 and caches read-only).
    root_pt[1] = (0x80001 << softtlb_mod.SV32_PPN_SHIFT) | PTE.V;
    const hpa_r = tlb.translateFull(0x0040_0000, false, false, &bus);
    try testing.expectEqual(@as(?usize, @intFromPtr(&ram[8192])), hpa_r);
    try testing.expect((l0_pt[0] & PTE.A) != 0);
    try testing.expect((l0_pt[0] & PTE.D) == 0);
    // Write must miss fast TLB (D was 0) and set D=1 on full walk.
    try testing.expectEqual(
        @as(?usize, null),
        tlb.translateFast(0x0040_0000, true, false),
    );
    const hpa_w = tlb.translateFull(0x0040_0000, true, false, &bus);
    try testing.expectEqual(@as(?usize, @intFromPtr(&ram[8192])), hpa_w);
    try testing.expect((l0_pt[0] & PTE.D) != 0);
}

test "SoftTlb enforces mstatus.MPRV for M-mode loads/stores only" {
    const testing = std.testing;
    var ram: [12288]u8 align(4096) = @splat(0);
    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var bus = bus_mod.Bus{ .uart = &uart, .timer = &timer, .pic = &pic };

    var tlb = SoftTlb.init(0x8000_0000, @intFromPtr(&ram), ram.len);
    const root_pt: [*]u32 = @ptrCast(@alignCast(&ram[0]));
    const l0_pt: [*]u32 = @ptrCast(@alignCast(&ram[4096]));
    // Map VA 0x0040_0000 -> PA 0x8000_2000 (S-mode only, U=0).
    root_pt[1] = (0x80001 << softtlb_mod.SV32_PPN_SHIFT) | PTE.V;
    l0_pt[0] = (0x80002 << softtlb_mod.SV32_PPN_SHIFT) |
        PTE.V | PTE.R | PTE.W | PTE.A | PTE.D;

    const satp = (1 << softtlb_mod.SV32_SATP_MODE_SHIFT) | 0x80000;
    const mprv_s: u32 = @truncate(
        riscv.MSTATUS.MPRV | riscv.MSTATUS.MPP_SUPERVISOR,
    );
    _ = tlb.syncCpuState(satp, riscv.PRIV_MACHINE, mprv_s);

    // Data load in M-mode with MPRV=1, MPP=S uses Sv32 translation!
    try testing.expectEqual(
        @as(?usize, @intFromPtr(&ram[8192])),
        tlb.translateFull(0x0040_0000, false, false, &bus),
    );
    // Instruction fetch in M-mode ignores MPRV (uses physical bare mode).
    try testing.expectEqual(
        @as(?usize, @intFromPtr(&ram[0])),
        tlb.translateFull(0x8000_0000, false, true, &bus),
    );
    // With MPRV=1, MPP=U, S-mode page (U=0) must fault on data load.
    const mprv_u: u32 = @truncate(riscv.MSTATUS.MPRV);
    _ = tlb.syncCpuState(satp, riscv.PRIV_MACHINE, mprv_u);
    try testing.expectEqual(
        @as(?usize, null),
        tlb.translateFull(0x0040_0000, false, false, &bus),
    );
}

test "GAP-116: strict bare-mode bounds raise access faults for OOB addresses" {
    const testing = std.testing;
    var ram: [8192]u8 align(4096) = @splat(0);
    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var bus = bus_mod.Bus{ .uart = &uart, .timer = &timer, .pic = &pic };

    var tlb = SoftTlb.init(0x8000_0000, @intFromPtr(&ram), ram.len);
    tlb.satp = 0; // Bare mode.
    tlb.privilege_mode = riscv.PRIV_SUPERVISOR;

    const inst_af: u32 = @backingInt(riscv.Cause.instruction_access);
    const load_af: u32 = @backingInt(riscv.Cause.load_access);
    const store_af: u32 = @backingInt(riscv.Cause.store_access);
    const inst_pf: u32 = @backingInt(riscv.Cause.instruction_page_fault);
    const load_pf: u32 = @backingInt(riscv.Cause.load_page_fault);
    const store_pf: u32 = @backingInt(riscv.Cause.store_page_fault);

    // 1. Valid RAM [0x8000_0000, 0x8000_2000) succeeds for write/read/fetch.
    try testing.expectEqual(
        @as(?u32, null),
        tlb.writeU32(0x8000_0000, 0x0015_0513, &bus),
    );
    const rd_ram = tlb.readU32(0x8000_0000, &bus);
    try testing.expectEqual(@as(?u32, null), rd_ram.trap);
    try testing.expectEqual(@as(u32, 0x0015_0513), rd_ram.val);
    const ft_ram = tlb.fetchU32(0x8000_0000, &bus);
    try testing.expectEqual(@as(?u32, null), ft_ram.trap);
    try testing.expectEqual(@as(u32, 0x0015_0513), ft_ram.val);

    // 2. Registered MMIO ranges succeed in bare mode.
    for ([_]u32{
        bus_mod.MMIO_UART_BASE,
        bus_mod.MMIO_VIRTIO_BASE,
        bus_mod.MMIO_CLINT_BASE,
        bus_mod.MMIO_PLIC_BASE,
        bus_mod.MMIO_RTC_BASE,
    }) |mmio_addr| {
        const res = tlb.readU32(mmio_addr, &bus);
        try testing.expectEqual(@as(?u32, null), res.trap);
    }

    // 3. Out-of-bounds addresses (< guest_gpa_base non-MMIO, >= ram_end,
    //    and legacy >= 0xc000_0000 aliases) raise RISC-V access faults.
    const oob_addrs = [_]u32{
        0x0000_0000,
        0x0000_1000,
        0x4000_1000,
        0x7fff_f000,
        0x8000_2000,
        0xc000_0000,
        0xc000_1000,
        0xffff_f000,
    };
    for (oob_addrs) |addr| {
        try testing.expectEqual(
            @as(?u32, inst_af),
            tlb.fetchU32(addr, &bus).trap,
        );
        try testing.expectEqual(
            @as(?u32, load_af),
            tlb.readU32(addr, &bus).trap,
        );
        try testing.expectEqual(
            @as(?u32, store_af),
            tlb.writeU32(addr, 0x1234_5678, &bus),
        );
        try testing.expectEqual(
            @as(?u32, store_af),
            tlb.amoU32(addr, 1, .add, &bus).trap,
        );
        try testing.expectEqual(
            @as(?u32, load_af),
            tlb.lrU32(addr, 0, &bus).trap,
        );
        try testing.expectEqual(
            @as(?u32, store_af),
            tlb.scU32(addr, 1, 0, &bus).trap,
        );
    }

    // 4. Sv32 paged mode still raises page faults on unmapped virtual pages.
    const satp = (1 << softtlb_mod.SV32_SATP_MODE_SHIFT) | 0x80000;
    _ = tlb.syncCpuState(satp, riscv.PRIV_SUPERVISOR, 0);
    try testing.expectEqual(
        @as(?u32, inst_pf),
        tlb.fetchU32(0xc000_1000, &bus).trap,
    );
    try testing.expectEqual(
        @as(?u32, load_pf),
        tlb.readU32(0xc000_1000, &bus).trap,
    );
    try testing.expectEqual(
        @as(?u32, store_pf),
        tlb.writeU32(0xc000_1000, 0xdead_beef, &bus),
    );
}
