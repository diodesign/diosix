// Comptime 3-backend Hardware Abstraction Layer (native, mock, proof).
//
// Zero runtime indirection: backend selection is resolved at compile time
// solely from `root.diosix_proof_harness` and `builtin.is_test`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const root = @import("root");
const riscv_isa = @import("interface").riscv;

pub const Backend = enum { native, mock, proof };
pub const PmpIndex = u4; // Hardware PMP entries 0..15 enforced by type.

pub const backend: Backend = blk: {
    if (@hasDecl(root, "diosix_proof_harness")) {
        const flag = root.diosix_proof_harness;
        if (@TypeOf(flag) != bool) {
            @compileError("root.diosix_proof_harness must be comptime bool");
        }
        if (flag) {
            if (builtin.is_test) {
                @compileError(
                    "diosix_proof_harness cannot be set in unit tests",
                );
            }
            break :blk .proof;
        }
    }
    if (builtin.is_test) break :blk .mock;
    break :blk .native;
};

comptime {
    if (backend == .proof and @hasDecl(root, "main")) {
        @compileError("HAL: root exporting main cannot enable proof backend");
    }
    const is_freestanding_exe =
        builtin.os.tag == .freestanding and builtin.output_mode == .Exe;
    if (is_freestanding_exe and backend != .native) {
        @compileError("HAL: freestanding hypervisor image must use .native");
    }
    if (builtin.object_format == .c and backend == .native) {
        @compileError(
            "HAL: -ofmt=c proof roots reaching HAL must set " ++
                "diosix_proof_harness = true",
        );
    }
}

// Private comptime switch: Zig evaluates ONLY the active prong, so
// `hal/proof.zig` is never parsed in `vmdiosix` or `diosix-unit-tests`.
const impl = switch (backend) {
    .native => @import("hal/native.zig"),
    .mock => @import("hal/mock.zig"),
    .proof => @import("hal/proof.zig"),
};

// Safe under `std.testing.refAllDecls(@This())`: inactive backends resolve to
// empty `struct {}`, never `@compileError(...)`.
pub const mock = if (backend == .mock) impl else struct {};
pub const proof = if (backend == .proof) impl else struct {};

// ---- IRQs & Spin ----

pub inline fn disableInterrupts() usize {
    return impl.disableInterrupts();
}

pub inline fn restoreInterrupts(prev: usize) void {
    impl.restoreInterrupts(prev);
}

pub inline fn spinLoopHint() void {
    impl.spinLoopHint();
}

// ---- Capabilities & VMID ----

pub inline fn readMisa() usize {
    return impl.readMisa();
}

pub inline fn hasHExtension() bool {
    const misa = readMisa();
    return misa != 0 and (misa & riscv_isa.IsaExtension.h) != 0;
}

pub inline fn getHgatpVmidMax() u16 {
    return impl.getHgatpVmidMax();
}

pub inline fn setHgatpVmidMax(val: u16) void {
    impl.setHgatpVmidMax(val);
}

// ---- M-mode CSRs ----

pub inline fn readMstatus() usize {
    return impl.readMstatus();
}
pub inline fn writeMstatus(val: usize) void {
    impl.writeMstatus(val);
}
pub inline fn readMepc() usize {
    return impl.readMepc();
}
pub inline fn writeMepc(val: usize) void {
    impl.writeMepc(val);
}
pub inline fn readMcause() usize {
    return impl.readMcause();
}
pub inline fn readMtval() usize {
    return impl.readMtval();
}
pub inline fn readMie() usize {
    return impl.readMie();
}
pub inline fn writeMie(val: usize) void {
    impl.writeMie(val);
}
pub inline fn readMip() usize {
    return impl.readMip();
}
pub inline fn writeMip(val: usize) void {
    impl.writeMip(val);
}
pub inline fn readMhartid() usize {
    return impl.readMhartid();
}
pub inline fn writeMscratch(val: usize) void {
    impl.writeMscratch(val);
}
pub inline fn readMenvcfg() usize {
    return impl.readMenvcfg();
}
pub inline fn writeMenvcfg(val: usize) void {
    impl.writeMenvcfg(val);
}
pub inline fn writeMcounteren(val: usize) void {
    impl.writeMcounteren(val);
}
pub inline fn readMedeleg() usize {
    return impl.readMedeleg();
}
pub inline fn writeMedeleg(val: usize) void {
    impl.writeMedeleg(val);
}
pub inline fn readMideleg() usize {
    return impl.readMideleg();
}
pub inline fn writeMideleg(val: usize) void {
    impl.writeMideleg(val);
}
pub inline fn readMtval2() usize {
    return impl.readMtval2();
}
pub inline fn readMtinst() usize {
    return impl.readMtinst();
}
pub inline fn readMstateen0() usize {
    return impl.readMstateen0();
}
pub inline fn writeMstateen0(val: usize) void {
    impl.writeMstateen0(val);
}
pub inline fn readMvendorid() usize {
    return impl.readMvendorid();
}
pub inline fn readMarchid() usize {
    return impl.readMarchid();
}
pub inline fn readMimpid() usize {
    return impl.readMimpid();
}

// ---- H-extension CSRs ----

pub inline fn readHstatus() usize {
    return impl.readHstatus();
}
pub inline fn writeHstatus(val: usize) void {
    impl.writeHstatus(val);
}
pub inline fn writeHcounteren(val: usize) void {
    impl.writeHcounteren(val);
}
pub inline fn readHenvcfg() usize {
    return impl.readHenvcfg();
}
pub inline fn writeHenvcfg(val: usize) void {
    impl.writeHenvcfg(val);
}
pub inline fn readHgatp() usize {
    return impl.readHgatp();
}
pub inline fn writeHgatp(val: usize) void {
    impl.writeHgatp(val);
}
pub inline fn readHedeleg() usize {
    return impl.readHedeleg();
}
pub inline fn writeHedeleg(val: usize) void {
    impl.writeHedeleg(val);
}
pub inline fn readHideleg() usize {
    return impl.readHideleg();
}
pub inline fn writeHideleg(val: usize) void {
    impl.writeHideleg(val);
}
pub inline fn readHvip() usize {
    return impl.readHvip();
}
pub inline fn writeHvip(val: usize) void {
    impl.writeHvip(val);
}
pub inline fn readHtval() usize {
    return impl.readHtval();
}
pub inline fn readHtinst() usize {
    return impl.readHtinst();
}
pub inline fn writeHstateen0(val: usize) void {
    impl.writeHstateen0(val);
}

// ---- VS-mode & S-mode CSRs ----

pub inline fn readVsstatus() u64 {
    return impl.readVsstatus();
}
pub inline fn writeVsstatus(val: u64) void {
    impl.writeVsstatus(val);
}
pub inline fn readSstatus() u64 {
    return impl.readSstatus();
}
pub inline fn writeSstatus(val: u64) void {
    impl.writeSstatus(val);
}
pub inline fn readSenvcfg() u64 {
    return impl.readSenvcfg();
}
pub inline fn writeSenvcfg(val: u64) void {
    impl.writeSenvcfg(val);
}

// ---- Time & Ordering Fences ----

pub inline fn readTime() u64 {
    return impl.readTime();
}
pub inline fn fence() void {
    impl.fence();
}
pub inline fn flushIcache() void {
    impl.flushIcache();
}

// ---- TLB Fences (single-source vmid == 0 fallback) ----

pub inline fn hfenceGvma() void {
    impl.hfenceGvma();
}

pub inline fn hfenceGvmaVmid(vmid: u16) void {
    if (vmid == 0) {
        impl.hfenceGvma();
        return;
    }
    impl.hfenceGvmaVmidRaw(vmid);
}

pub inline fn hfenceGvmaGpaVmid(gpa: usize, vmid: u16) void {
    if (vmid == 0) {
        impl.hfenceGvma();
        return;
    }
    impl.hfenceGvmaGpaVmidRaw(gpa, vmid);
}

pub inline fn sfenceVma() void {
    impl.sfenceVma();
}

// ---- PMP Registers ----

pub inline fn clearAllPmp() void {
    impl.clearAllPmp();
}

pub inline fn writePmpAddr(index: PmpIndex, value: usize) void {
    impl.writePmpAddr(index, value);
}

pub inline fn writePmpCfg(index: PmpIndex, cfg: u8) void {
    impl.writePmpCfg(index, cfg);
}

// ---- Remote Stage-2 Shootdown Witness (.proof only) ----

pub const notifyRemoteStage2Shootdown =
    if (backend == .proof) impl.notifyRemoteStage2Shootdown else struct {};

test "HAL selects .mock backend in unit tests and tracks shadow state" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    comptime std.debug.assert(backend == .mock);
    mock.reset();
    defer mock.reset();

    try t.expect(hasHExtension());
    try t.expectEqual(@as(u16, 4095), getHgatpVmidMax());
    setHgatpVmidMax(127);
    try t.expectEqual(@as(u16, 127), getHgatpVmidMax());

    const prev = disableInterrupts();
    restoreInterrupts(prev);
    try t.expectEqual(
        @as(usize, 1),
        mock.state.irq_disable_count.load(.acquire),
    );
    try t.expectEqual(
        @as(usize, 1),
        mock.state.irq_restore_count.load(.acquire),
    );

    hfenceGvmaVmid(0);
    try t.expectEqual(
        @as(usize, 1),
        mock.state.hfence_gvma_all_count.load(.acquire),
    );
    hfenceGvmaVmid(7);
    try t.expectEqual(
        @as(usize, 1),
        mock.state.hfence_gvma_vmid_count.load(.acquire),
    );

    clearAllPmp();
    try t.expect(!mock.pmpHasAllMemRwx());
    writePmpAddr(0, std.math.maxInt(usize));
    writePmpCfg(0, 0x1f);
    try t.expect(mock.pmpHasAllMemRwx());
}
