// RISC-V Machine-mode (M-mode) and Hypervisor-extension (H-mode) CSR helpers.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const interface = @import("interface").riscv;

const is_test = builtin.is_test;

pub const PrivilegeMode = interface.PrivilegeMode;
pub const IsaExtension = interface.IsaExtension;
pub const MSTATUS = interface.MSTATUS;

// RISC-V 64-bit MXL bit for MISA.
pub const MISA_MXL_64: usize = IsaExtension.MXL_64;

// Mock CSR state for host unit tests.
pub var test_mstatus: usize = 0;
pub var test_mcause: usize = 0;
pub var test_mepc: usize = 0;
pub var test_mtval: usize = 0;
pub var test_mie: usize = 0;
pub var test_mip: usize = 0;
pub var test_misa: usize =
    MISA_MXL_64 | IsaExtension.h | IsaExtension.gc | IsaExtension.v;
pub var test_hstatus: usize = 0;
pub var test_hgatp: usize = 0;
pub var test_menvcfg: usize = 0;
pub var test_henvcfg: usize = 0;
pub var test_hfence_gvma_all_count: usize = 0;
pub var test_hfence_gvma_vmid_count: usize = 0;
pub var test_hfence_gvma_gpa_count: usize = 0;
pub var test_fence_i_count: usize = 0;
pub var hgatp_vmid_max: u16 = 4095;

pub fn resetMockCsrs() void {
    if (!is_test) return;
    test_mstatus = 0;
    test_mcause = 0;
    test_mepc = 0;
    test_mtval = 0;
    test_mie = 0;
    test_mip = 0;
    test_misa = MISA_MXL_64 | IsaExtension.h | IsaExtension.gc | IsaExtension.v;
    test_hstatus = 0;
    test_hgatp = 0;
    test_menvcfg = 0;
    test_henvcfg = 0;
    test_hfence_gvma_all_count = 0;
    test_hfence_gvma_vmid_count = 0;
    test_hfence_gvma_gpa_count = 0;
    test_fence_i_count = 0;
    hgatp_vmid_max = 4095;
}

// ---- M-mode CSRs ----

pub inline fn readMcause() usize {
    if (is_test) return test_mcause;
    return asm volatile ("csrr %[ret], mcause"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn fence() void {
    if (is_test) return;
    asm volatile ("fence rw, rw");
}

pub inline fn flushIcache() void {
    if (is_test) {
        test_fence_i_count += 1;
        return;
    }
    asm volatile ("fence.i");
}

pub inline fn readMepc() usize {
    if (is_test) return test_mepc;
    return asm volatile ("csrr %[ret], mepc"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn writeMepc(val: usize) void {
    if (is_test) {
        test_mepc = val;
        return;
    }
    asm volatile ("csrw mepc, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readMvendorid() usize {
    if (is_test) return 0;
    return asm volatile ("csrr %[ret], mvendorid"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn readMarchid() usize {
    if (is_test) return 0;
    return asm volatile ("csrr %[ret], marchid"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn readMimpid() usize {
    if (is_test) return 0;
    return asm volatile ("csrr %[ret], mimpid"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn readMtval() usize {
    if (is_test) return test_mtval;
    return asm volatile ("csrr %[ret], mtval"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn readMstatus() usize {
    if (is_test) return test_mstatus;
    return asm volatile ("csrr %[ret], mstatus"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn writeMstatus(val: usize) void {
    if (is_test) {
        test_mstatus = val;
        return;
    }
    asm volatile ("csrw mstatus, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readMhartid() usize {
    if (is_test) return 0;
    return asm volatile ("csrr %[ret], mhartid"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn writeMscratch(val: usize) void {
    if (is_test) return;
    asm volatile ("csrw mscratch, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readMie() usize {
    if (is_test) return test_mie;
    return asm volatile ("csrr %[ret], mie"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn writeMie(val: usize) void {
    if (is_test) {
        test_mie = val;
        return;
    }
    asm volatile ("csrw mie, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readMip() usize {
    if (is_test) return test_mip;
    return asm volatile ("csrr %[ret], mip"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn writeMip(val: usize) void {
    if (is_test) {
        test_mip = val;
        return;
    }
    asm volatile ("csrw mip, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readMisa() usize {
    if (is_test) return test_misa;
    return asm volatile ("csrr %[ret], misa"
        : [ret] "=r" (-> usize),
    );
}

pub fn hasHExtension() bool {
    const misa = readMisa();
    if (misa == 0) return false;
    return (misa & IsaExtension.h) != 0;
}

pub fn getPreviousPrivilege() PrivilegeMode {
    const mstatus = readMstatus();
    const raw_mpp = (mstatus & MSTATUS.MPP_MASK) >> MSTATUS.MPP_SHIFT;
    return std.enums.fromInt(PrivilegeMode, raw_mpp) orelse .user;
}

pub inline fn writeMcounteren(val: usize) void {
    if (is_test) return;
    asm volatile ("csrw mcounteren, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readMenvcfg() usize {
    if (is_test) return test_menvcfg;
    return asm volatile ("csrr %[ret], menvcfg"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn writeMenvcfg(val: usize) void {
    if (is_test) {
        test_menvcfg = val;
        return;
    }
    asm volatile ("csrw menvcfg, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readMedeleg() usize {
    if (is_test) return 0;
    return asm volatile ("csrr %[ret], medeleg"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn writeMedeleg(val: usize) void {
    if (is_test) return;
    asm volatile ("csrw medeleg, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readMideleg() usize {
    if (is_test) return 0;
    return asm volatile ("csrr %[ret], mideleg"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn writeMideleg(val: usize) void {
    if (is_test) return;
    asm volatile ("csrw mideleg, %[val]"
        :
        : [val] "r" (val),
    );
}

pub inline fn readMtval2() usize {
    if (is_test) return 0;
    return asm volatile ("csrr %[ret], 0x34b"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn readMtinst() usize {
    if (is_test) return 0;
    return asm volatile ("csrr %[ret], 0x34a"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn readMstateen0() usize {
    if (is_test) return 0;
    return asm volatile ("csrr %[ret], 0x30c"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn writeMstateen0(val: usize) void {
    if (is_test) return;
    asm volatile ("csrw 0x30c, %[val]"
        :
        : [val] "r" (val),
    );
}

// ---- H-extension CSRs & Hypervisor Virtual-Machine Load Instructions ----

pub const hmode = @import("csr/hmode.zig");

pub const readHstatus = hmode.readHstatus;
pub const writeHstatus = hmode.writeHstatus;
pub const writeHcounteren = hmode.writeHcounteren;
pub const readHenvcfg = hmode.readHenvcfg;
pub const writeHenvcfg = hmode.writeHenvcfg;
pub const readHgatp = hmode.readHgatp;
pub const writeHgatp = hmode.writeHgatp;
pub const hfenceGvma = hmode.hfenceGvma;
pub const hfenceGvmaVmid = hmode.hfenceGvmaVmid;
pub const hfenceGvmaGpaVmid = hmode.hfenceGvmaGpaVmid;
pub const readHedeleg = hmode.readHedeleg;
pub const writeHedeleg = hmode.writeHedeleg;
pub const readHideleg = hmode.readHideleg;
pub const writeHideleg = hmode.writeHideleg;
pub const readHvip = hmode.readHvip;
pub const writeHvip = hmode.writeHvip;
pub const readHtval = hmode.readHtval;
pub const readHtinst = hmode.readHtinst;
pub const writeHstateen0 = hmode.writeHstateen0;
pub const hlv_w = hmode.hlv_w;
pub const hlv_wu = hmode.hlv_wu;
pub const hlv_hu = hmode.hlv_hu;
pub const hlvx_hu = hmode.hlvx_hu;
pub const hlvx_wu = hmode.hlvx_wu;
pub const hlv_bu = hmode.hlv_bu;
pub const hlv_d = hmode.hlv_d;

test "M-mode and H-extension mock CSR read/write and privilege decoding" {
    _ = @import("csr/hmode.zig");
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    resetMockCsrs();
    defer resetMockCsrs();

    try testing.expect(hasHExtension());
    writeMstatus(@as(usize, 1) << MSTATUS.MPP_SHIFT);
    try testing.expectEqual(PrivilegeMode.supervisor, getPreviousPrivilege());
    writeMstatus(@as(usize, 2) << MSTATUS.MPP_SHIFT);
    try testing.expectEqual(PrivilegeMode.user, getPreviousPrivilege());

    writeMepc(0x80200000);
    try testing.expectEqual(@as(usize, 0x80200000), readMepc());

    writeHgatp(0x8000_0000_0008_2edc);
    try testing.expectEqual(@as(usize, 0x8000_0000_0008_2edc), readHgatp());
}
