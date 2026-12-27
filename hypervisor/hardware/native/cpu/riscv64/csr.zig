// RISC-V Machine-mode (M-mode) and Hypervisor-extension (H-mode) CSR helpers.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../../../core/hal.zig");
const interface = @import("interface").riscv;

pub const PrivilegeMode = interface.PrivilegeMode;
pub const IsaExtension = interface.IsaExtension;
pub const MSTATUS = interface.MSTATUS;

// RISC-V 64-bit MXL bit for MISA.
pub const MISA_MXL_64: usize = IsaExtension.MXL_64;

// Zero-sized in .native/.proof; retained in .mock for existing CSR tests.
pub var test_fence_i_count: if (hal.backend == .mock) usize else u0 = 0;

// ---- M-mode CSRs ----

pub inline fn readMcause() usize {
    return hal.readMcause();
}

pub inline fn fence() void {
    hal.fence();
}

pub inline fn flushIcache() void {
    hal.flushIcache();
    if (comptime hal.backend == .mock) test_fence_i_count += 1;
}

pub inline fn readMepc() usize {
    return hal.readMepc();
}

pub inline fn writeMepc(val: usize) void {
    hal.writeMepc(val);
}

pub inline fn readMvendorid() usize {
    return hal.readMvendorid();
}

pub inline fn readMarchid() usize {
    return hal.readMarchid();
}

pub inline fn readMimpid() usize {
    return hal.readMimpid();
}

pub inline fn readMtval() usize {
    return hal.readMtval();
}

pub inline fn readMstatus() usize {
    return hal.readMstatus();
}

pub inline fn writeMstatus(val: usize) void {
    hal.writeMstatus(val);
}

pub inline fn readMhartid() usize {
    return hal.readMhartid();
}

pub inline fn writeMscratch(val: usize) void {
    hal.writeMscratch(val);
}

pub inline fn readMie() usize {
    return hal.readMie();
}

pub inline fn writeMie(val: usize) void {
    hal.writeMie(val);
}

pub inline fn readMip() usize {
    return hal.readMip();
}

pub inline fn writeMip(val: usize) void {
    hal.writeMip(val);
}

pub inline fn readMisa() usize {
    return hal.readMisa();
}

pub const hasHExtension = hal.hasHExtension;

pub fn getPreviousPrivilege() PrivilegeMode {
    const mstatus = readMstatus();
    const raw_mpp = (mstatus & MSTATUS.MPP_MASK) >> MSTATUS.MPP_SHIFT;
    return std.enums.fromInt(PrivilegeMode, raw_mpp) orelse .user;
}

pub inline fn writeMcounteren(val: usize) void {
    hal.writeMcounteren(val);
}

pub inline fn readMenvcfg() usize {
    return hal.readMenvcfg();
}

pub inline fn writeMenvcfg(val: usize) void {
    hal.writeMenvcfg(val);
}

pub inline fn readMedeleg() usize {
    return hal.readMedeleg();
}

pub inline fn writeMedeleg(val: usize) void {
    hal.writeMedeleg(val);
}

pub inline fn readMideleg() usize {
    return hal.readMideleg();
}

pub inline fn writeMideleg(val: usize) void {
    hal.writeMideleg(val);
}

pub inline fn readMtval2() usize {
    return hal.readMtval2();
}

pub inline fn readMtinst() usize {
    return hal.readMtinst();
}

pub inline fn readMstateen0() usize {
    return hal.readMstateen0();
}

pub inline fn writeMstateen0(val: usize) void {
    hal.writeMstateen0(val);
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
    hal.mock.reset();
    defer hal.mock.reset();

    try testing.expect(hasHExtension());
    writeMstatus(@as(usize, 1) << MSTATUS.MPP_SHIFT);
    try testing.expectEqual(PrivilegeMode.supervisor, getPreviousPrivilege());
    writeMstatus(@as(usize, 2) << MSTATUS.MPP_SHIFT);
    try testing.expectEqual(PrivilegeMode.user, getPreviousPrivilege());

    writeMepc(0x8020_0000);
    try testing.expectEqual(@as(usize, 0x8020_0000), readMepc());

    writeHgatp(0x8000_0000_0008_2edc);
    try testing.expectEqual(@as(usize, 0x8000_0000_0008_2edc), readHgatp());
}
