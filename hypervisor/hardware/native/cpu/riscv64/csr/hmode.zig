// RISC-V Hypervisor-extension (H-mode) CSRs and Virtual-Machine Load Helpers.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../../../../core/hal.zig");

pub inline fn readHstatus() usize {
    return hal.readHstatus();
}

pub inline fn writeHstatus(val: usize) void {
    hal.writeHstatus(val);
}

pub inline fn writeHcounteren(val: usize) void {
    hal.writeHcounteren(val);
}

pub inline fn readHenvcfg() usize {
    return hal.readHenvcfg();
}

pub inline fn writeHenvcfg(val: usize) void {
    hal.writeHenvcfg(val);
}

pub inline fn readHgatp() usize {
    return hal.readHgatp();
}

pub inline fn writeHgatp(val: usize) void {
    hal.writeHgatp(val);
}

pub inline fn hfenceGvma() void {
    hal.hfenceGvma();
}

/// Invalidates Stage-2 TLB entries for a specific hardware `vmid`.
pub inline fn hfenceGvmaVmid(vmid: u16) void {
    hal.hfenceGvmaVmid(vmid);
}

/// Invalidates Stage-2 TLB entries for a specific `gpa` and hardware `vmid`.
pub inline fn hfenceGvmaGpaVmid(gpa: usize, vmid: u16) void {
    hal.hfenceGvmaGpaVmid(gpa, vmid);
}

pub inline fn readHedeleg() usize {
    return hal.readHedeleg();
}

pub inline fn writeHedeleg(val: usize) void {
    hal.writeHedeleg(val);
}

pub inline fn readHideleg() usize {
    return hal.readHideleg();
}

pub inline fn writeHideleg(val: usize) void {
    hal.writeHideleg(val);
}

pub inline fn readHvip() usize {
    return hal.readHvip();
}

pub inline fn writeHvip(val: usize) void {
    hal.writeHvip(val);
}

pub inline fn readHtval() usize {
    return hal.readHtval();
}

pub inline fn readHtinst() usize {
    return hal.readHtinst();
}

pub inline fn writeHstateen0(val: usize) void {
    hal.writeHstateen0(val);
}

pub inline fn hlv_w(ptr: usize) u32 {
    if (comptime hal.backend != .native) return 0;
    var val: u32 = 0;
    asm volatile (
        \\ .attribute arch, "rv64gc_zicsr_h"
        \\ hlv.w %[val], (%[ptr])
        : [val] "=r" (val),
        : [ptr] "r" (ptr),
    );
    return val;
}

pub inline fn hlv_wu(ptr: usize) u32 {
    if (comptime hal.backend != .native) return 0;
    var val: u32 = 0;
    asm volatile (
        \\ .attribute arch, "rv64gc_zicsr_h"
        \\ hlv.wu %[val], (%[ptr])
        : [val] "=r" (val),
        : [ptr] "r" (ptr),
    );
    return val;
}

pub inline fn hlv_hu(ptr: usize) u16 {
    if (comptime hal.backend != .native) return 0;
    var val: u16 = 0;
    asm volatile (
        \\ .attribute arch, "rv64gc_zicsr_h"
        \\ hlv.hu %[val], (%[ptr])
        : [val] "=r" (val),
        : [ptr] "r" (ptr),
    );
    return val;
}

pub inline fn hlvx_hu(ptr: usize) u16 {
    if (comptime hal.backend != .native) return 0;
    var val: u16 = 0;
    asm volatile (
        \\ .attribute arch, "rv64gc_zicsr_h"
        \\ hlvx.hu %[val], (%[ptr])
        : [val] "=r" (val),
        : [ptr] "r" (ptr),
    );
    return val;
}

pub inline fn hlvx_wu(ptr: usize) u32 {
    if (comptime hal.backend != .native) return 0;
    var val: u32 = 0;
    asm volatile (
        \\ .attribute arch, "rv64gc_zicsr_h"
        \\ hlvx.wu %[val], (%[ptr])
        : [val] "=r" (val),
        : [ptr] "r" (ptr),
    );
    return val;
}

pub inline fn hlv_bu(ptr: usize) u8 {
    if (comptime hal.backend != .native) return 0;
    var val: u8 = 0;
    asm volatile (
        \\ .attribute arch, "rv64gc_zicsr_h"
        \\ hlv.bu %[val], (%[ptr])
        : [val] "=r" (val),
        : [ptr] "r" (ptr),
    );
    return val;
}

pub inline fn hlv_d(ptr: usize) u64 {
    if (comptime hal.backend != .native) return 0;
    var val: u64 = 0;
    asm volatile (
        \\ .attribute arch, "rv64gc_zicsr_h"
        \\ hlv.d %[val], (%[ptr])
        : [val] "=r" (val),
        : [ptr] "r" (ptr),
    );
    return val;
}

test "H-extension CSR helpers and virtual load stubs" {
    std.testing.refAllDecls(@This());
    hal.mock.reset();
    defer hal.mock.reset();

    writeHstatus(0x180);
    try std.testing.expectEqual(@as(usize, 0x180), readHstatus());
    try std.testing.expectEqual(@as(u32, 0), hlv_wu(0));
}
