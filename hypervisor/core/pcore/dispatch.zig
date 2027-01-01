// Physical CPU core IPI signaling, Stage-2 TLB shootdowns, and core parking.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../atomic.zig");
const hal = @import("../hal.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");
const pcore = @import("../pcore.zig");
pub const switch_mod = @import("dispatch/switch.zig");

const SHOOTDOWN_IPI_RETRY_SPINS: usize = 4096;
pub const HOST_CLINT_PROTECT_BYTES = switch_mod.HOST_CLINT_PROTECT_BYTES;
pub const buildHModePmpShield = switch_mod.buildHModePmpShield;
pub const contextSwitchWith = switch_mod.contextSwitchWith;
pub const contextSwitch = switch_mod.contextSwitch;

pub var tlb_shootdown_lock = atomic.SpinLock.init();
pub var test_ipi_sent_count: usize = 0;
pub var test_ipi_target_mask: u64 = 0;

pub fn resetTestIpiCounters() void {
    if (!builtin.is_test) return;
    test_ipi_sent_count = 0;
    test_ipi_target_mask = 0;
}

const ProdDispatchOps = struct {
    pub fn currentCore() *riscv.CpuContext {
        return pcore.this();
    }
    pub fn ringHartIpi(hw_hart: usize) bool {
        if (riscv.CLINT.msip(hw_hart)) |ptr| {
            ptr.* = 1;
            return true;
        }
        return false;
    }
    pub fn applyActivePmpIfFallback(ctx: *riscv.CpuContext) void {
        if (ctx.loadActiveVcore()) |opaque_vc| {
            const vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
            vc.guest.space.applyPmpIfFallback();
        }
    }
    pub fn shouldSkipEmulationRunner(ctx: *riscv.CpuContext) bool {
        return !builtin.is_test and
            @atomicLoad(bool, &ctx.in_emulation_runner, .acquire);
    }
    pub fn onShootdownSpin(_: usize) void {
        std.atomic.spinLoopHint();
    }
    pub fn onParkSpin(_: usize) void {
        riscv.setTimer(riscv.readTime() +| riscv.TIMESLICE_TICKS);
        riscv.pause();
    }
};

/// Sends an IPI to `cpu_id` (suppressing self-IPI and falling back to
/// broadcast on unknown core or missing CLINT MSIP register).
pub fn sendIpiToCpuWith(comptime Ops: type, cpu_id: usize) void {
    const my_hart = Ops.currentCore().hardware_hart_id;
    if (pcore.fromId(cpu_id)) |ctx| {
        const hw_hart = ctx.hardware_hart_id;
        if (hw_hart == my_hart) return;
        if (Ops.ringHartIpi(hw_hart)) return;
    }
    broadcastIpiWith(Ops);
}

pub fn sendIpiToCpu(cpu_id: usize) void {
    if (comptime hal.backend == .proof) return;
    if (builtin.is_test) {
        test_ipi_sent_count += 1;
        if (cpu_id < 64) {
            test_ipi_target_mask |= (@as(u64, 1) << @intCast(cpu_id));
        }
        return;
    }
    sendIpiToCpuWith(ProdDispatchOps, cpu_id);
}

/// Broadcasts an IPI to every registered static and dynamic remote core.
pub fn broadcastIpiWith(comptime Ops: type) void {
    const my_hart = Ops.currentCore().hardware_hart_id;
    for (&pcore.core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx.hardware_hart_id != my_hart) {
                _ = Ops.ringHartIpi(ctx.hardware_hart_id);
            }
        }
    }
    const flags = pcore.table_lock.lock();
    defer pcore.table_lock.unlock(flags);
    for (&pcore.core_table) |*row| {
        var cur = row.dynamic_head;
        while (cur) |node| : (cur = node.next) {
            if (node.hart_id != my_hart) _ = Ops.ringHartIpi(node.hart_id);
        }
    }
}

pub fn broadcastIpi() void {
    if (comptime hal.backend == .proof) return;
    if (builtin.is_test) {
        test_ipi_sent_count += 1;
        test_ipi_target_mask = std.math.maxInt(u64);
        return;
    }
    broadcastIpiWith(ProdDispatchOps);
}

/// Flushes local Stage-2 TLB (or reloads active guest PMP rules in
/// `.pmp_fallback` mode) and monotonically advances `ctx`'s acknowledged gen.
pub fn acknowledgeCoreShootdownWith(
    comptime Ops: type,
    ctx: *riscv.CpuContext,
) bool {
    const target_gen = pcore.tlb_shootdown_gen.load(.acquire);
    const dirty = ctx.takeGstageDirty();
    const ack_ptr = pcore.getTlbAckGen(ctx);
    const acked = ack_ptr.load(.acquire);
    if (dirty or acked < target_gen) {
        if (riscv.hasHExtension()) {
            riscv.hfenceGvma();
        } else {
            Ops.applyActivePmpIfFallback(ctx);
            riscv.sfenceVma();
        }
        ack_ptr.store(@max(acked, target_gen), .release);
        return true;
    }
    return false;
}

pub fn acknowledgeCoreShootdownChecked(ctx: *riscv.CpuContext) bool {
    return acknowledgeCoreShootdownWith(ProdDispatchOps, ctx);
}

pub fn acknowledgeCoreShootdown(ctx: *riscv.CpuContext) void {
    _ = acknowledgeCoreShootdownChecked(ctx);
}

pub fn serviceLocalStage2Shootdown() void {
    _ = acknowledgeCoreShootdownChecked(pcore.this());
}

pub fn serviceLocalStage2ShootdownChecked() bool {
    return acknowledgeCoreShootdownChecked(pcore.this());
}

fn markOtherCoresDirty(my_ctx: *riscv.CpuContext) void {
    for (&pcore.core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx != my_ctx and
                !@atomicLoad(bool, &ctx.is_parked, .acquire))
            {
                ctx.markGstageDirty();
            }
        }
    }
    const flags = pcore.table_lock.lock();
    defer pcore.table_lock.unlock(flags);
    for (&pcore.core_table) |*row| {
        var cur = row.dynamic_head;
        while (cur) |node| : (cur = node.next) {
            if (&node.context != my_ctx and
                !@atomicLoad(bool, &node.context.is_parked, .acquire))
            {
                node.context.markGstageDirty();
            }
        }
    }
}

fn isCoreFlushedWith(
    comptime Ops: type,
    ctx: *riscv.CpuContext,
    gen: u64,
) bool {
    if (@atomicLoad(bool, &ctx.is_parked, .acquire)) return true;
    if (Ops.shouldSkipEmulationRunner(ctx)) return true;
    return pcore.getTlbAckGen(ctx).load(.acquire) >= gen;
}

fn allOtherCoresFlushedWith(
    comptime Ops: type,
    my_ctx: *riscv.CpuContext,
    gen: u64,
) bool {
    for (&pcore.core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx != my_ctx and !isCoreFlushedWith(Ops, ctx, gen)) {
                return false;
            }
        }
    }
    const flags = pcore.table_lock.lock();
    defer pcore.table_lock.unlock(flags);
    for (&pcore.core_table) |*row| {
        var cur = row.dynamic_head;
        while (cur) |node| : (cur = node.next) {
            if (&node.context != my_ctx and
                !isCoreFlushedWith(Ops, &node.context, gen))
            {
                return false;
            }
        }
    }
    return true;
}

fn nextShootdownGen() u64 {
    if (comptime hal.backend == .proof) {
        const cur = pcore.tlb_shootdown_gen.load(.acquire);
        const next = cur +| 1;
        pcore.tlb_shootdown_gen.store(next, .release);
        return next;
    }
    var cur = pcore.tlb_shootdown_gen.load(.acquire);
    while (cur < std.math.maxInt(u64)) {
        const next = cur + 1;
        if (pcore.tlb_shootdown_gen.cmpxchgStrong(
            cur,
            next,
            .acq_rel,
            .acquire,
        )) |obs| {
            cur = obs;
            continue;
        }
        return next;
    }
    return std.math.maxInt(u64);
}

/// Synchronous generation-barrier Stage-2 TLB shootdown parameterized over
/// operations for CBMC barrier and lock-symmetry verification.
pub fn invalidateRemoteStage2TlbsWith(comptime Ops: type) void {
    var lock_flags: usize = 0;
    while (true) {
        _ = acknowledgeCoreShootdownWith(Ops, Ops.currentCore());
        if (tlb_shootdown_lock.tryLock()) |flags| {
            lock_flags = flags;
            break;
        }
        Ops.onShootdownSpin(0);
    }
    defer tlb_shootdown_lock.unlock(lock_flags);

    const my_ctx = Ops.currentCore();
    const gen = nextShootdownGen();
    if (riscv.hasHExtension()) {
        riscv.hfenceGvma();
    } else {
        riscv.sfenceVma();
    }
    _ = my_ctx.takeGstageDirty();
    pcore.getTlbAckGen(my_ctx).store(gen, .release);

    if (pcore.countOnline() <= 1) return;

    markOtherCoresDirty(my_ctx);
    broadcastIpiWith(Ops);

    var spins: usize = 0;
    while (!allOtherCoresFlushedWith(Ops, my_ctx, gen)) {
        spins +%= 1;
        if ((spins % SHOOTDOWN_IPI_RETRY_SPINS) == 0) broadcastIpiWith(Ops);
        Ops.onShootdownSpin(spins);
    }
}

/// Performs a synchronous generation-barrier Stage-2 TLB shootdown across all
/// online non-parked harts. Callers must NOT hold `GuestSpace.lock` or any
/// spinlock that a remote hart could contend on before returning from M-mode.
pub fn invalidateRemoteStage2Tlbs() void {
    if (comptime hal.backend == .proof) {
        hal.notifyRemoteStage2Shootdown();
        return;
    }
    invalidateRemoteStage2TlbsWith(ProdDispatchOps);
}

pub fn hasIdleOtherCoreWith(comptime Ops: type) bool {
    const my_hart = Ops.currentCore().hardware_hart_id;
    for (&pcore.core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx.hardware_hart_id != my_hart and
                ctx.loadActiveVcore() == null) return true;
        }
    }
    const flags = pcore.table_lock.lock();
    defer pcore.table_lock.unlock(flags);
    for (&pcore.core_table) |*row| {
        var cur = row.dynamic_head;
        while (cur) |node| : (cur = node.next) {
            if (node.hart_id != my_hart and
                node.context.loadActiveVcore() == null) return true;
        }
    }
    return false;
}

pub fn hasIdleOtherCore() bool {
    if (builtin.is_test) return false;
    return hasIdleOtherCoreWith(ProdDispatchOps);
}

pub fn wakeIdleCoresWith(comptime Ops: type) void {
    const my_hart = Ops.currentCore().hardware_hart_id;
    for (&pcore.core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx.hardware_hart_id != my_hart and
                ctx.loadActiveVcore() == null)
            {
                _ = Ops.ringHartIpi(ctx.hardware_hart_id);
            }
        }
    }
    const flags = pcore.table_lock.lock();
    defer pcore.table_lock.unlock(flags);
    for (&pcore.core_table) |*row| {
        var cur = row.dynamic_head;
        while (cur) |node| : (cur = node.next) {
            if (node.hart_id != my_hart and
                node.context.loadActiveVcore() == null)
            {
                _ = Ops.ringHartIpi(node.hart_id);
            }
        }
    }
}

pub fn wakeIdleCores() void {
    if (comptime hal.backend == .proof) return;
    if (builtin.is_test) return;
    wakeIdleCoresWith(ProdDispatchOps);
}

pub fn parkOtherCoresWith(comptime Ops: type, max_spins: usize) void {
    pcore.host_stopping.store(true, .release);
    broadcastIpiWith(Ops);
    if (pcore.countOnline() <= 1) return;

    const my_ctx = Ops.currentCore();
    var spins: usize = 0;
    while (spins < max_spins) : (spins += 1) {
        var all_parked = true;
        for (&pcore.core_table) |*row| {
            if (row.static_ptr) |ctx| {
                if (ctx != my_ctx and
                    !@atomicLoad(bool, &ctx.is_parked, .acquire))
                {
                    all_parked = false;
                    break;
                }
            }
        }
        if (all_parked) {
            const flags = pcore.table_lock.lock();
            for (&pcore.core_table) |*row| {
                var cur = row.dynamic_head;
                while (cur) |node| : (cur = node.next) {
                    if (&node.context != my_ctx and
                        !@atomicLoad(bool, &node.context.is_parked, .acquire))
                    {
                        all_parked = false;
                        break;
                    }
                }
                if (!all_parked) break;
            }
            pcore.table_lock.unlock(flags);
        }
        if (all_parked) return;
        if (spins > 0 and spins % 10_000 == 0) broadcastIpiWith(Ops);
        Ops.onParkSpin(spins);
    }
}

pub fn parkOtherCores() void {
    const max_spins: usize = if (builtin.is_test) 1_000 else 100_000_000;
    parkOtherCoresWith(ProdDispatchOps, max_spins);
}

test "pcore/dispatch module declarations" {
    _ = switch_mod;
    _ = @import("tests.zig");
    std.testing.refAllDecls(@This());
}
