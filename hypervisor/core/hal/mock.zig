// Thread-safe host unit-test HAL backend (.mock).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv_isa = @import("interface").riscv;
const hal = @import("../hal.zig");

comptime {
    if (hal.backend != .mock) {
        @compileError("hal/mock.zig may only be compiled in .mock builds");
    }
}

const PmpIndex = hal.PmpIndex;

pub const MISA_MXL_64: usize = riscv_isa.IsaExtension.MXL_64;
pub const DEFAULT_MOCK_MISA: usize = MISA_MXL_64 |
    riscv_isa.IsaExtension.h |
    riscv_isa.IsaExtension.gc |
    riscv_isa.IsaExtension.v;

const PMP_ADDR_NAPOT_ALL: usize = std.math.maxInt(usize);
const PMP_CFG_MODE_MASK: u8 = 0x18;
const PMP_CFG_NAPOT: u8 = 0x18;
const PMP_CFG_RWX_MASK: u8 = 0x07;

pub const MockState = struct {
    mstatus: usize = 0,
    mcause: usize = 0,
    mepc: usize = 0,
    mtval: usize = 0,
    mie: usize = 0,
    mip: usize = 0,
    misa: usize = DEFAULT_MOCK_MISA,
    hstatus: usize = 0,
    hgatp: usize = 0,
    menvcfg: usize = 0,
    henvcfg: usize = 0,
    vsstatus: u64 = 0,
    sstatus: u64 = 0,
    senvcfg: u64 = 0,
    hgatp_vmid_max: u16 = 4095,
    time: u64 = 0,
    irq_disable_count: std.atomic.Value(usize) = .init(0),
    irq_restore_count: std.atomic.Value(usize) = .init(0),
    hfence_gvma_all_count: std.atomic.Value(usize) = .init(0),
    hfence_gvma_vmid_count: std.atomic.Value(usize) = .init(0),
    hfence_gvma_gpa_count: std.atomic.Value(usize) = .init(0),
    sfence_vma_count: std.atomic.Value(usize) = .init(0),
    fence_i_count: std.atomic.Value(usize) = .init(0),
    pmp_apply_count: std.atomic.Value(usize) = .init(0),
    pmp_addr: [16]std.atomic.Value(usize) = @splat(.init(0)),
    pmp_cfg: [16]std.atomic.Value(u8) = @splat(.init(0)),
};

pub var state: MockState = .{};

pub fn reset() void {
    state = .{};
}

pub fn pmpApplyCount() usize {
    return state.pmp_apply_count.load(.acquire);
}

/// Inspects actual shadow PMP registers written by the real PMP encoder.
pub fn pmpHasAllMemRwx() bool {
    for (0..16) |i| {
        const cfg = state.pmp_cfg[i].load(.acquire);
        const addr = state.pmp_addr[i].load(.acquire);
        if (addr == PMP_ADDR_NAPOT_ALL and
            (cfg & PMP_CFG_MODE_MASK) == PMP_CFG_NAPOT and
            (cfg & PMP_CFG_RWX_MASK) != 0)
        {
            return true;
        }
    }
    return false;
}

// ---- IRQs & Spin ----

pub inline fn disableInterrupts() usize {
    _ = state.irq_disable_count.fetchAdd(1, .acq_rel);
    return 0;
}

pub inline fn restoreInterrupts(_: usize) void {
    _ = state.irq_restore_count.fetchAdd(1, .acq_rel);
}

pub inline fn spinLoopHint() void {
    std.atomic.spinLoopHint();
}

// ---- Capabilities & VMID ----

pub inline fn readMisa() usize {
    return state.misa;
}

pub inline fn getHgatpVmidMax() u16 {
    return state.hgatp_vmid_max;
}

pub inline fn setHgatpVmidMax(val: u16) void {
    state.hgatp_vmid_max = val;
}

// ---- M-mode CSRs ----

pub inline fn readMstatus() usize {
    return state.mstatus;
}
pub inline fn writeMstatus(val: usize) void {
    state.mstatus = val;
}
pub inline fn readMepc() usize {
    return state.mepc;
}
pub inline fn writeMepc(val: usize) void {
    state.mepc = val;
}
pub inline fn readMcause() usize {
    return state.mcause;
}
pub inline fn readMtval() usize {
    return state.mtval;
}
pub inline fn readMie() usize {
    return state.mie;
}
pub inline fn writeMie(val: usize) void {
    state.mie = val;
}
pub inline fn readMip() usize {
    return state.mip;
}
pub inline fn writeMip(val: usize) void {
    state.mip = val;
}
pub inline fn readMhartid() usize {
    return 0;
}
pub inline fn writeMscratch(_: usize) void {}
pub inline fn readMenvcfg() usize {
    return state.menvcfg;
}
pub inline fn writeMenvcfg(val: usize) void {
    state.menvcfg = val;
}
pub inline fn writeMcounteren(_: usize) void {}
pub inline fn readMedeleg() usize {
    return 0;
}
pub inline fn writeMedeleg(_: usize) void {}
pub inline fn readMideleg() usize {
    return 0;
}
pub inline fn writeMideleg(_: usize) void {}
pub inline fn readMtval2() usize {
    return 0;
}
pub inline fn readMtinst() usize {
    return 0;
}
pub inline fn readMstateen0() usize {
    return 0;
}
pub inline fn writeMstateen0(_: usize) void {}
pub inline fn readMvendorid() usize {
    return 0;
}
pub inline fn readMarchid() usize {
    return 0;
}
pub inline fn readMimpid() usize {
    return 0;
}

// ---- H-extension CSRs ----

pub inline fn readHstatus() usize {
    return state.hstatus;
}
pub inline fn writeHstatus(val: usize) void {
    state.hstatus = val;
}
pub inline fn writeHcounteren(_: usize) void {}
pub inline fn readHenvcfg() usize {
    return state.henvcfg;
}
pub inline fn writeHenvcfg(val: usize) void {
    state.henvcfg = val;
}
pub inline fn readHgatp() usize {
    return state.hgatp;
}
pub inline fn writeHgatp(val: usize) void {
    state.hgatp = val;
}
pub inline fn readHedeleg() usize {
    return 0;
}
pub inline fn writeHedeleg(_: usize) void {}
pub inline fn readHideleg() usize {
    return 0;
}
pub inline fn writeHideleg(_: usize) void {}
pub inline fn readHvip() usize {
    return 0;
}
pub inline fn writeHvip(_: usize) void {}
pub inline fn readHtval() usize {
    return 0;
}
pub inline fn readHtinst() usize {
    return 0;
}
pub inline fn writeHstateen0(_: usize) void {}

// ---- VS-mode & S-mode CSRs ----

pub inline fn readVsstatus() u64 {
    return state.vsstatus;
}
pub inline fn writeVsstatus(val: u64) void {
    state.vsstatus = val;
}
pub inline fn readSstatus() u64 {
    return state.sstatus;
}
pub inline fn writeSstatus(val: u64) void {
    state.sstatus = val;
}
pub inline fn readSenvcfg() u64 {
    return state.senvcfg;
}
pub inline fn writeSenvcfg(val: u64) void {
    state.senvcfg = val;
}

// ---- Time & Fences ----

pub inline fn readTime() u64 {
    return state.time;
}

pub inline fn fence() void {}

pub inline fn flushIcache() void {
    _ = state.fence_i_count.fetchAdd(1, .acq_rel);
}

pub inline fn hfenceGvma() void {
    _ = state.hfence_gvma_all_count.fetchAdd(1, .acq_rel);
}

pub inline fn hfenceGvmaVmidRaw(_: u16) void {
    _ = state.hfence_gvma_vmid_count.fetchAdd(1, .acq_rel);
}

pub inline fn hfenceGvmaGpaVmidRaw(_: usize, _: u16) void {
    _ = state.hfence_gvma_gpa_count.fetchAdd(1, .acq_rel);
}

pub inline fn sfenceVma() void {
    _ = state.sfence_vma_count.fetchAdd(1, .acq_rel);
}

// ---- PMP Registers ----

pub inline fn clearAllPmp() void {
    for (0..16) |i| {
        state.pmp_addr[i].store(0, .release);
        state.pmp_cfg[i].store(0, .release);
    }
    _ = state.pmp_apply_count.fetchAdd(1, .acq_rel);
}

pub inline fn writePmpAddr(index: PmpIndex, value: usize) void {
    state.pmp_addr[index].store(value, .release);
}

pub inline fn writePmpCfg(index: PmpIndex, cfg: u8) void {
    state.pmp_cfg[index].store(cfg, .release);
}

test "hal/mock atomic shadow counters and PMP inspection" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    reset();
    defer reset();

    try t.expectEqual(@as(usize, 0), pmpApplyCount());
    clearAllPmp();
    try t.expectEqual(@as(usize, 1), pmpApplyCount());
    try t.expect(!pmpHasAllMemRwx());

    writePmpAddr(3, PMP_ADDR_NAPOT_ALL);
    writePmpCfg(3, PMP_CFG_NAPOT); // deny-all -> rwx == 0
    try t.expect(!pmpHasAllMemRwx());

    writePmpCfg(3, PMP_CFG_NAPOT | 0x1);
    try t.expect(pmpHasAllMemRwx());
}
