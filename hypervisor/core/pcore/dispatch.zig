// Physical CPU core IPI signaling, parking, and virtual core context switch.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("../atomic.zig");
const hal = @import("../hal.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const pmp = @import("../../hardware/native/cpu/riscv64/pmp.zig");
const vcore = @import("../vcore.zig");
const physmem = @import("../physmem.zig");
const pcore = @import("../pcore.zig");

const SHOOTDOWN_IPI_RETRY_SPINS: usize = 4096;
const HOST_CLINT_PROTECT_BYTES: usize = 0x1_0000;

var tlb_shootdown_lock = atomic.SpinLock.init();
pub var test_ipi_sent_count: usize = 0;
pub var test_ipi_target_mask: u64 = 0;

pub fn resetTestIpiCounters() void {
    if (!builtin.is_test) return;
    test_ipi_sent_count = 0;
    test_ipi_target_mask = 0;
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
    if (pcore.fromId(cpu_id)) |ctx| {
        const hw_hart = ctx.hardware_hart_id;
        if (hw_hart != pcore.this().hardware_hart_id) {
            if (riscv.CLINT.msip(hw_hart)) |ptr| {
                ptr.* = 1;
                return;
            }
        } else return;
    }
    broadcastIpi();
}

pub fn broadcastIpi() void {
    if (comptime hal.backend == .proof) return;
    if (builtin.is_test) {
        test_ipi_sent_count += 1;
        test_ipi_target_mask = std.math.maxInt(u64);
        return;
    }
    const my_hart = pcore.this().hardware_hart_id;

    for (&pcore.core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx.hardware_hart_id != my_hart) {
                if (riscv.CLINT.msip(ctx.hardware_hart_id)) |ptr| ptr.* = 1;
            }
        }
    }

    const flags = pcore.table_lock.lock();
    defer pcore.table_lock.unlock(flags);

    for (&pcore.core_table) |*row| {
        var cur = row.dynamic_head;
        while (cur) |node| : (cur = node.next) {
            if (node.hart_id != my_hart) {
                if (riscv.CLINT.msip(node.hart_id)) |ptr| ptr.* = 1;
            }
        }
    }
}

/// Flushes local Stage-2 TLB (or reloads active guest PMP rules in
/// `.pmp_fallback` mode) and advances `ctx`'s acknowledged generation.
pub fn acknowledgeCoreShootdownChecked(ctx: *riscv.CpuContext) bool {
    const target_gen = pcore.tlb_shootdown_gen.load(.acquire);
    const dirty = ctx.takeGstageDirty();
    const ack_ptr = pcore.getTlbAckGen(ctx);
    const acked = ack_ptr.load(.acquire);
    if (dirty or acked < target_gen) {
        if (riscv.hasHExtension()) {
            riscv.hfenceGvma();
        } else {
            if (ctx.loadActiveVcore()) |opaque_vc| {
                const vc: *vcore.VirtualCore = @ptrCast(@alignCast(opaque_vc));
                vc.guest.space.applyPmpIfFallback();
            }
            riscv.sfenceVma();
        }
        ack_ptr.store(target_gen, .release);
        return true;
    }
    return false;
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

fn isCoreFlushed(ctx: *riscv.CpuContext, gen: u64) bool {
    if (@atomicLoad(bool, &ctx.is_parked, .acquire)) return true;
    if (!builtin.is_test and
        @atomicLoad(bool, &ctx.in_emulation_runner, .acquire))
    {
        return true;
    }
    return pcore.getTlbAckGen(ctx).load(.acquire) >= gen;
}

fn allOtherCoresFlushed(my_ctx: *riscv.CpuContext, gen: u64) bool {
    for (&pcore.core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx != my_ctx and !isCoreFlushed(ctx, gen)) return false;
        }
    }
    const flags = pcore.table_lock.lock();
    defer pcore.table_lock.unlock(flags);
    for (&pcore.core_table) |*row| {
        var cur = row.dynamic_head;
        while (cur) |node| : (cur = node.next) {
            if (&node.context != my_ctx and
                !isCoreFlushed(&node.context, gen)) return false;
        }
    }
    return true;
}

/// Performs a synchronous generation-barrier Stage-2 TLB shootdown across all
/// online non-parked harts. Callers must NOT hold `GuestSpace.lock` or any
/// spinlock that a remote hart could contend on before returning from M-mode.
pub fn invalidateRemoteStage2Tlbs() void {
    if (comptime hal.backend == .proof) {
        hal.notifyRemoteStage2Shootdown();
        return;
    }
    var lock_flags: usize = 0;
    while (true) {
        serviceLocalStage2Shootdown();
        if (tlb_shootdown_lock.tryLock()) |flags| {
            lock_flags = flags;
            break;
        }
        std.atomic.spinLoopHint();
    }
    defer tlb_shootdown_lock.unlock(lock_flags);

    const my_ctx = pcore.this();
    const gen = pcore.tlb_shootdown_gen.fetchAdd(1, .acq_rel) + 1;
    if (riscv.hasHExtension()) {
        riscv.hfenceGvma();
    } else {
        riscv.sfenceVma();
    }
    _ = my_ctx.takeGstageDirty();
    pcore.getTlbAckGen(my_ctx).store(gen, .release);

    if (pcore.countOnline() <= 1) return;

    markOtherCoresDirty(my_ctx);
    broadcastIpi();

    var spins: usize = 0;
    while (!allOtherCoresFlushed(my_ctx, gen)) {
        spins +%= 1;
        if ((spins % SHOOTDOWN_IPI_RETRY_SPINS) == 0) {
            broadcastIpi();
        }
        std.atomic.spinLoopHint();
    }
}

pub fn hasIdleOtherCore() bool {
    if (builtin.is_test) return false;
    const my_hart = pcore.this().hardware_hart_id;
    for (&pcore.core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx.hardware_hart_id != my_hart and
                ctx.loadActiveVcore() == null)
            {
                return true;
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
                return true;
            }
        }
    }
    return false;
}

pub fn wakeIdleCores() void {
    if (comptime hal.backend == .proof) return;
    if (builtin.is_test) return;
    const my_hart = pcore.this().hardware_hart_id;

    for (&pcore.core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx.hardware_hart_id != my_hart and
                ctx.loadActiveVcore() == null)
            {
                if (riscv.CLINT.msip(ctx.hardware_hart_id)) |ptr| ptr.* = 1;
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
                if (riscv.CLINT.msip(node.hart_id)) |ptr| ptr.* = 1;
            }
        }
    }
}

pub fn parkOtherCores() void {
    pcore.host_stopping.store(true, .release);
    broadcastIpi();
    if (pcore.countOnline() <= 1) return;

    const my_ctx = pcore.this();
    const max_spins: usize = if (builtin.is_test) 1_000 else 100_000_000;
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
        if (spins % 10_000 == 0) broadcastIpi();
        riscv.setTimer(riscv.readTime() +| riscv.TIMESLICE_TICKS);
        riscv.pause();
    }
}

/// Builds the defense-in-depth PMP rule table active in H-extension mode:
/// denies all M-mode private regions (`hv_region`, `meta_region`, dynamic
/// slabs), physical host UART, and CLINT before permitting Stage-2-checked
/// physical access.
pub fn buildHModePmpShield(out: *[pmp.MAX_REGIONS]pmp.Region) usize {
    var priv_raw: [3]physmem.Region = undefined;
    const priv_cnt = physmem.collectMmodePrivateRegions(&priv_raw);
    var priv_spans: [3]pmp.shield.Span = undefined;
    for (0..priv_cnt) |i| {
        priv_spans[i] = .{ .base = priv_raw[i].base, .size = priv_raw[i].size };
    }
    const uart_span: ?pmp.shield.Span = if (physmem.hostUartRegion()) |u_reg|
        .{ .base = u_reg.base, .size = u_reg.size }
    else
        null;
    const clint_span: ?pmp.shield.Span = if (riscv.clint_base) |clint| blk: {
        const clint_sz = if (riscv.clint_size >= pmp.PMP_GRANULE_BYTES and
            (riscv.clint_size & pmp.PMP_ALIGN_MASK) == 0)
            riscv.clint_size
        else
            HOST_CLINT_PROTECT_BYTES;
        break :blk .{ .base = clint, .size = clint_sz };
    } else null;
    return pmp.shield.buildHModeShield(
        priv_spans[0..priv_cnt],
        uart_span,
        clint_span,
        out,
    );
}

fn applyHModePmpShield() void {
    var regs: [pmp.MAX_REGIONS]pmp.Region = undefined;
    const cnt = buildHModePmpShield(&regs);
    pmp.applyRegions(regs[0..cnt], false, false);
}

pub fn contextSwitch(to_vcore: *vcore.VirtualCore) void {
    const cpu = pcore.this();
    const disp_time = riscv.readTime();
    if (cpu.loadActiveVcore()) |active| {
        if (@intFromPtr(active) == @intFromPtr(to_vcore) and
            to_vcore.getRunningCpu() == cpu.cpu_core_id)
        {
            @atomicStore(
                vcore.VirtualCoreState,
                &to_vcore.state,
                .running,
                .seq_cst,
            );
            if (@atomicLoad(
                u64,
                &to_vcore.last_dispatched_time,
                .monotonic,
            ) == 0) {
                @atomicStore(
                    u64,
                    &to_vcore.last_dispatched_time,
                    disp_time,
                    .monotonic,
                );
            }
            to_vcore.drainPendingVseip();
            to_vcore.servicePendingGuestFences();
            return;
        }
    }
    if ((@intFromPtr(to_vcore) & (@alignOf(vcore.VirtualCore) - 1)) != 0) {
        @import("../debug.zig").printf(
            "!!! contextSwitch given misaligned to_vcore 0x{x}\n",
            .{@intFromPtr(to_vcore)},
        );
    }
    cpu.storeActiveVcore(to_vcore);
    to_vcore.setRunningCpu(cpu.cpu_core_id);
    @atomicStore(vcore.VirtualCoreState, &to_vcore.state, .running, .seq_cst);
    @atomicStore(u64, &to_vcore.last_dispatched_time, disp_time, .monotonic);

    if (to_vcore.guest.space.mode == .h_paging and
        to_vcore.exec_path == .native)
    {
        applyHModePmpShield();
    }

    to_vcore.guest.space.apply(to_vcore.guest.vmid);
    to_vcore.drainPendingVseip();
    to_vcore.servicePendingGuestFences();
    if (to_vcore.exec_path == .emulated) {
        to_vcore.context[@backingInt(riscv.Register.tp)] = @intFromPtr(cpu);
        to_vcore.context[@backingInt(riscv.Register.a0)] =
            @intFromPtr(to_vcore);
    }
}

test "pcore/dispatch module declarations" {
    _ = @import("tests.zig");
    std.testing.refAllDecls(@This());
}
