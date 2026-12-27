// Native RISC-V M-mode / H-mode HAL backend (inline CSR, fence, and PMP asm).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv_isa = @import("interface").riscv;
const hal = @import("../hal.zig");

comptime {
    if (hal.backend != .native) {
        @compileError("hal/native.zig may only be compiled in .native builds");
    }
}

const PmpIndex = hal.PmpIndex;
const ENTRIES_PER_PMPCFG: usize = 8;
const PMPCFG_ENTRY_BITS: usize = 8;
const PMPCFG_ENTRY_MASK: usize = 0xff;

// Boot-probed maximum hardware VMID value supported by `hgatp`.
var hgatp_vmid_max: u16 = 0;

inline fn csrr(comptime csr: []const u8, comptime T: type) T {
    return asm volatile ("csrr %[ret], " ++ csr
        : [ret] "=r" (-> T),
    );
}

inline fn csrw(comptime csr: []const u8, val: anytype) void {
    asm volatile ("csrw " ++ csr ++ ", %[val]"
        :
        : [val] "r" (val),
    );
}

// ---- IRQs & Spin ----

pub inline fn disableInterrupts() usize {
    return asm volatile ("csrrci %[ret], mstatus, 0x8"
        : [ret] "=r" (-> usize),
    );
}

pub inline fn restoreInterrupts(prev: usize) void {
    if ((prev & riscv_isa.MSTATUS.MIE) != 0) {
        asm volatile ("csrsi mstatus, 0x8");
    }
}

pub inline fn spinLoopHint() void {
    std.atomic.spinLoopHint();
}

// ---- Capabilities & VMID ----

pub inline fn readMisa() usize {
    return csrr("misa", usize);
}

pub inline fn getHgatpVmidMax() u16 {
    return @atomicLoad(u16, &hgatp_vmid_max, .acquire);
}

pub inline fn setHgatpVmidMax(val: u16) void {
    @atomicStore(u16, &hgatp_vmid_max, val, .release);
}

// ---- M-mode CSRs ----

pub inline fn readMstatus() usize {
    return csrr("mstatus", usize);
}

pub inline fn writeMstatus(val: usize) void {
    csrw("mstatus", val);
}

pub inline fn readMepc() usize {
    return csrr("mepc", usize);
}

pub inline fn writeMepc(val: usize) void {
    csrw("mepc", val);
}

pub inline fn readMcause() usize {
    return csrr("mcause", usize);
}

pub inline fn readMtval() usize {
    return csrr("mtval", usize);
}

pub inline fn readMie() usize {
    return csrr("mie", usize);
}

pub inline fn writeMie(val: usize) void {
    csrw("mie", val);
}

pub inline fn readMip() usize {
    return csrr("mip", usize);
}

pub inline fn writeMip(val: usize) void {
    csrw("mip", val);
}

pub inline fn readMhartid() usize {
    return csrr("mhartid", usize);
}

pub inline fn writeMscratch(val: usize) void {
    csrw("mscratch", val);
}

pub inline fn readMenvcfg() usize {
    return csrr("menvcfg", usize);
}

pub inline fn writeMenvcfg(val: usize) void {
    csrw("menvcfg", val);
}

pub inline fn writeMcounteren(val: usize) void {
    csrw("mcounteren", val);
}

pub inline fn readMedeleg() usize {
    return csrr("medeleg", usize);
}

pub inline fn writeMedeleg(val: usize) void {
    csrw("medeleg", val);
}

pub inline fn readMideleg() usize {
    return csrr("mideleg", usize);
}

pub inline fn writeMideleg(val: usize) void {
    csrw("mideleg", val);
}

pub inline fn readMtval2() usize {
    return csrr("0x34b", usize);
}

pub inline fn readMtinst() usize {
    return csrr("0x34a", usize);
}

pub inline fn readMstateen0() usize {
    return csrr("0x30c", usize);
}

pub inline fn writeMstateen0(val: usize) void {
    csrw("0x30c", val);
}

pub inline fn readMvendorid() usize {
    return csrr("mvendorid", usize);
}

pub inline fn readMarchid() usize {
    return csrr("marchid", usize);
}

pub inline fn readMimpid() usize {
    return csrr("mimpid", usize);
}

// ---- H-extension CSRs ----

pub inline fn readHstatus() usize {
    return csrr("hstatus", usize);
}

pub inline fn writeHstatus(val: usize) void {
    csrw("hstatus", val);
}

pub inline fn writeHcounteren(val: usize) void {
    csrw("hcounteren", val);
}

pub inline fn readHenvcfg() usize {
    return csrr("henvcfg", usize);
}

pub inline fn writeHenvcfg(val: usize) void {
    csrw("henvcfg", val);
}

pub inline fn readHgatp() usize {
    return csrr("hgatp", usize);
}

pub inline fn writeHgatp(val: usize) void {
    csrw("hgatp", val);
}

pub inline fn readHedeleg() usize {
    return csrr("hedeleg", usize);
}

pub inline fn writeHedeleg(val: usize) void {
    csrw("hedeleg", val);
}

pub inline fn readHideleg() usize {
    return csrr("hideleg", usize);
}

pub inline fn writeHideleg(val: usize) void {
    csrw("hideleg", val);
}

pub inline fn readHvip() usize {
    return csrr("hvip", usize);
}

pub inline fn writeHvip(val: usize) void {
    csrw("hvip", val);
}

pub inline fn readHtval() usize {
    return csrr("htval", usize);
}

pub inline fn readHtinst() usize {
    return csrr("htinst", usize);
}

pub inline fn writeHstateen0(val: usize) void {
    csrw("0x60c", val);
}

// ---- VS-mode & S-mode CSRs ----

pub inline fn readVsstatus() u64 {
    return csrr("vsstatus", u64);
}

pub inline fn writeVsstatus(val: u64) void {
    csrw("vsstatus", val);
}

pub inline fn readSstatus() u64 {
    return csrr("sstatus", u64);
}

pub inline fn writeSstatus(val: u64) void {
    csrw("sstatus", val);
}

pub inline fn readSenvcfg() u64 {
    return csrr("0x10a", u64);
}

pub inline fn writeSenvcfg(val: u64) void {
    csrw("0x10a", val);
}

// ---- Time & Fences ----

pub inline fn readTime() u64 {
    return asm volatile ("rdtime %[ret]"
        : [ret] "=r" (-> u64),
    );
}

pub inline fn fence() void {
    asm volatile ("fence rw, rw" ::: .{ .memory = true });
}

pub inline fn flushIcache() void {
    asm volatile ("fence.i" ::: .{ .memory = true });
}

pub inline fn hfenceGvma() void {
    asm volatile ("hfence.gvma" ::: .{ .memory = true });
}

pub inline fn hfenceGvmaVmidRaw(vmid: u16) void {
    asm volatile ("hfence.gvma zero, %[vmid]"
        :
        : [vmid] "r" (@as(usize, vmid)),
        : .{ .memory = true });
}

pub inline fn hfenceGvmaGpaVmidRaw(gpa: usize, vmid: u16) void {
    asm volatile ("hfence.gvma %[gpa_s2], %[vmid]"
        :
        : [gpa_s2] "r" (gpa >> 2),
          [vmid] "r" (@as(usize, vmid)),
        : .{ .memory = true });
}

pub inline fn sfenceVma() void {
    asm volatile ("sfence.vma" ::: .{ .memory = true });
}

// ---- PMP Registers ----

pub inline fn clearAllPmp() void {
    asm volatile ("csrw pmpcfg0, zero");
    asm volatile ("csrw pmpcfg2, zero");
    inline for (0..16) |i| {
        const reg = comptime std.fmt.comptimePrint("pmpaddr{d}", .{i});
        asm volatile ("csrw " ++ reg ++ ", zero");
    }
}

pub inline fn writePmpAddr(index: PmpIndex, value: usize) void {
    switch (index) {
        inline 0...15 => |i| {
            const reg = comptime std.fmt.comptimePrint("pmpaddr{d}", .{i});
            csrw(reg, value);
        },
    }
}

pub inline fn writePmpCfg(index: PmpIndex, cfg: u8) void {
    const idx: usize = index;
    const reg_index = idx / ENTRIES_PER_PMPCFG;
    const byte_pos: u6 =
        @intCast((idx % ENTRIES_PER_PMPCFG) * PMPCFG_ENTRY_BITS);
    const mask = ~(@as(usize, PMPCFG_ENTRY_MASK) << byte_pos);
    const value = @as(usize, cfg) << byte_pos;

    if (reg_index == 0) {
        csrw("pmpcfg0", (csrr("pmpcfg0", usize) & mask) | value);
    } else {
        csrw("pmpcfg2", (csrr("pmpcfg2", usize) & mask) | value);
    }
}
