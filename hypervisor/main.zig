// Diosix hypervisor entry point and main initialization loop.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const hal = @import("core/hal.zig");
const xint = @import("hardware/native/cpu/riscv64/xint.zig");
const debug = @import("core/debug.zig");
const alloc_mod = @import("core/alloc.zig");
const riscv = @import("hardware/native/cpu/riscv64/mod.zig");
const dt = @import("core/dt.zig");
const physmem = @import("core/physmem.zig");
const scheduler = @import("core/scheduler.zig");
const guest = @import("core/guest.zig");
const vcore = @import("core/vcore.zig");
const pcore = @import("core/pcore.zig");
const boot = @import("core/boot.zig");
const status = @import("core/status.zig");
const config = @import("config");

// Hardware probing & emulation modules.
pub const discovery = @import("hardware/native/discovery.zig");
pub const fdt = @import("hardware/native/fdt.zig");
pub const emulation = @import("emulation");

extern fn hw_pmp_init() void;

// Gate in entry.s (.data) released by boot CPU (ID 0) once setup completes.
extern var boot_prep_done: u32;
extern var dyn_boot_lock: u32;

var test_boot_prep_done: if (hal.backend == .mock) u32 else u0 = 0;
var test_dyn_boot_lock: if (hal.backend == .mock) u32 else u0 = 0;

comptime {
    if (!builtin.is_test and hal.backend != .proof) {
        std.debug.assert(hal.backend == .native);
    }
    if (hal.backend == .mock) {
        @export(
            &test_boot_prep_done,
            .{ .name = "boot_prep_done", .linkage = .strong },
        );
        @export(
            &test_dyn_boot_lock,
            .{ .name = "dyn_boot_lock", .linkage = .strong },
        );
    }
}

var dyn_slab_heap = alloc_mod.HeapAllocator{
    .first = undefined,
    .free_size = 0,
    .inuse_size = 0,
};

pub const DispatchAction = enum {
    parked,
    ran_native,
    ran_emulated,
    idled,
};

/// Computes the wraparound-safe next M-mode timer deadline before entering a
/// native or emulated vCore. Never wraps past `maxInt(u64)` or arms a past
/// deadline (`<= now`).
pub fn computeDispatchTimer(
    now: u64,
    timer_scheduled: bool,
    timer_target: u64,
    is_emulated: bool,
    emu_time_offset: u64,
    sstc_enabled: bool,
    vstimecmp: u64,
) u64 {
    var timeslice_target: u64 = now +| riscv.TIMESLICE_TICKS;
    if (timer_scheduled) {
        const host_target = if (is_emulated)
            timer_target +| emu_time_offset
        else
            timer_target;
        if (host_target > now and host_target < timeslice_target) {
            timeslice_target = host_target;
        }
    }
    if (!is_emulated and sstc_enabled) {
        if (vstimecmp > now and
            vstimecmp != 0 and
            vstimecmp != riscv.TIMER_INFINITY and
            vstimecmp < timeslice_target)
        {
            timeslice_target = vstimecmp;
        }
    }
    return timeslice_target;
}

/// Parameterized per-hart initialization orchestration (cores 0..31 static slab
/// and cores 32+ dynamic slab, boot CPU handoff, and gate release ordering).
pub fn initCoreWith(
    comptime Ops: type,
    cpu_core_id: usize,
    fdt_paddr: usize,
) ?Ops.CpuHandle {
    const hw_hartid = Ops.readMhartid();
    const is_boot_cpu = (cpu_core_id == 0);

    if (is_boot_cpu) {
        Ops.probeDiscovery(fdt_paddr);
    }

    Ops.pmpInit();

    var cpu_ctx: Ops.CpuHandle = undefined;
    if (cpu_core_id < pcore.TABLE_ROWS) {
        cpu_ctx = Ops.prepareStaticContext(cpu_core_id, hw_hartid);
        Ops.registerStaticCore(cpu_core_id, hw_hartid, cpu_ctx);
        Ops.initStaticHeap(cpu_ctx) catch return null;
    } else {
        cpu_ctx = Ops.registerDynamicCore(cpu_core_id, hw_hartid) catch |e| {
            Ops.releaseDynBootLock();
            Ops.logDynAllocFailure(cpu_core_id, @errorName(e));
            return null;
        };
        Ops.publishDynamicCoreTp(cpu_ctx);
        Ops.releaseDynBootLock();
    }

    Ops.initXint();
    Ops.initSchedulerCpu();

    if (is_boot_cpu) {
        Ops.clearHostStopping();
        Ops.bootCpuInit(cpu_ctx, fdt_paddr) catch |err| {
            Ops.logBootInitFailure(cpu_core_id, @errorName(err));
            return null;
        };

        const dyn_reg = Ops.getDynSlabRegion();
        const use_dyn_slab = dyn_reg.size > 0 and
            Ops.tryInitDynSlabHeap(dyn_reg.base, dyn_reg.size);
        Ops.setDynamicHeapReady(cpu_ctx, use_dyn_slab);
        Ops.releaseBootPrepDone();
    }

    Ops.initCpuFeatures();
    return cpu_ctx;
}

/// Executes one iteration of the M-mode dispatch loop: shutdown parking,
/// scheduling, timer programming, native/emulated vCore entry, or WFI idle.
pub fn dispatchStepWith(comptime Ops: type) DispatchAction {
    if (Ops.isHostStopping()) {
        Ops.clearLocalMsip();
        Ops.writeMie(0);
        Ops.markParked();
        return .parked;
    }

    if (Ops.loadActiveVcore() == null) {
        Ops.schedule();
    }

    if (Ops.loadActiveVcore()) |vc| {
        const now = Ops.readTime();
        Ops.maybeEmitStatus(now);
        const timer_info = Ops.readVcoreTimerInfo(vc);
        const target = computeDispatchTimer(
            now,
            timer_info.timer_scheduled,
            timer_info.timer_target,
            timer_info.is_emulated,
            timer_info.emu_time_offset,
            timer_info.sstc_enabled,
            timer_info.vstimecmp,
        );
        Ops.setTimer(Ops.clampTimer(target));

        if (!timer_info.is_emulated) {
            Ops.syncNativeHgatp(vc);
            Ops.clearLocalMsip();
            Ops.serviceLocalStage2Shootdown();
            Ops.drainPendingVseip(vc);
            Ops.servicePendingGuestFences(vc);
            Ops.restoreFpAndVectorState(vc);
            Ops.setInMMode(false);
            Ops.runNativeVcore(vc);
            return .ran_native;
        } else {
            Ops.setInMMode(true);
            Ops.setInEmulationRunner(true);
            Ops.runEmulatedVcore(vc);
            return .ran_emulated;
        }
    } else {
        Ops.maybeEmitStatus(Ops.readTime());
        Ops.setTimer(Ops.clampTimer(riscv.TIMER_INFINITY));
        Ops.pause();
        Ops.clearLocalMsipIfNonZero();
        Ops.serviceLocalStage2Shootdown();
        return .idled;
    }
}

/// Crash-safe panic handler body: releases console locks strictly before
/// formatting the panic diagnostic so panicking harts never self-deadlock.
pub fn handlePanicWith(
    comptime Ops: type,
    message: []const u8,
    return_address: ?usize,
) void {
    Ops.releaseLocksForCrash();
    Ops.reportPanic(message, return_address orelse 0);
}

pub const VcoreTimerInfo = struct {
    timer_scheduled: bool,
    timer_target: u64,
    is_emulated: bool,
    emu_time_offset: u64,
    sstc_enabled: bool,
    vstimecmp: u64,
};

const ProdMainOps = struct {
    pub const CpuHandle = *riscv.CpuContext;
    pub const VcoreHandle = *vcore.VirtualCore;

    pub fn readMhartid() usize {
        return riscv.readMhartid();
    }
    pub fn probeDiscovery(fdt_paddr: usize) void {
        _ = discovery.probe(fdt_paddr);
    }
    pub fn pmpInit() void {
        hw_pmp_init();
    }
    pub fn prepareStaticContext(
        cpu_core_id: usize,
        hw_hartid: usize,
    ) *riscv.CpuContext {
        const cpu_ctx = riscv.getCPUContext();
        @memset(
            @as([*]u8, @ptrCast(cpu_ctx))[0..@sizeOf(riscv.CpuContext)],
            0,
        );
        cpu_ctx.last_timer_val = riscv.TIMER_INFINITY;
        cpu_ctx.cpu_core_id = cpu_core_id;
        cpu_ctx.hardware_hart_id = hw_hartid;
        cpu_ctx.in_m_mode = true;
        return cpu_ctx;
    }
    pub fn registerStaticCore(
        cpu_core_id: usize,
        hw_hartid: usize,
        cpu_ctx: *riscv.CpuContext,
    ) void {
        pcore.registerStaticCore(cpu_core_id, hw_hartid, cpu_ctx);
    }
    pub fn initStaticHeap(cpu_ctx: *riscv.CpuContext) !void {
        try cpu_ctx.allocator.init(
            riscv.getCPUHeapBase(),
            riscv.getCPUHeapSize(),
        );
    }
    pub fn registerDynamicCore(
        cpu_core_id: usize,
        hw_hartid: usize,
    ) !*riscv.CpuContext {
        return try pcore.registerDynamicCore(cpu_core_id, hw_hartid);
    }
    pub fn publishDynamicCoreTp(cpu_ctx: *riscv.CpuContext) void {
        riscv.setTp(@intFromPtr(cpu_ctx));
        riscv.writeMscratch(@intFromPtr(cpu_ctx));
    }
    pub fn releaseDynBootLock() void {
        @atomicStore(u32, &dyn_boot_lock, 0, .release);
    }
    pub fn logDynAllocFailure(cpu_core_id: usize, err_name: []const u8) void {
        debug.printf(
            "Physical CPU ID {} failed dynamic allocation: {s}\n",
            .{ cpu_core_id, err_name },
        );
    }
    pub fn initXint() void {
        xint.init();
    }
    pub fn initSchedulerCpu() void {
        scheduler.initCpu();
    }
    pub fn clearHostStopping() void {
        pcore.host_stopping.store(false, .release);
    }
    pub fn bootCpuInit(cpu_ctx: *riscv.CpuContext, fdt_paddr: usize) !void {
        const dtb = @as([*]u8, @ptrFromInt(fdt_paddr));
        try boot.bootCpuInit(cpu_ctx.allocator.allocator(), dtb);
    }
    pub fn logBootInitFailure(cpu_core_id: usize, err_name: []const u8) void {
        debug.printf(
            "Boot CPU core {} failed to initialize, reason: {s}\n",
            .{ cpu_core_id, err_name },
        );
    }
    pub fn getDynSlabRegion() physmem.Region {
        return physmem.getDynSlabRegion();
    }
    pub fn tryInitDynSlabHeap(base: usize, size: usize) bool {
        dyn_slab_heap.init(base, size) catch return false;
        return true;
    }
    pub fn setDynamicHeapReady(
        cpu_ctx: *riscv.CpuContext,
        use_dyn_slab: bool,
    ) void {
        const alloc = if (use_dyn_slab)
            dyn_slab_heap.allocator()
        else
            cpu_ctx.allocator.allocator();
        pcore.setDynamicHeapReady(alloc);
    }
    pub fn releaseBootPrepDone() void {
        @atomicStore(u32, &boot_prep_done, 1, .release);
    }
    pub fn initCpuFeatures() void {
        xint.initCpuFeatures();
    }
    pub fn isHostStopping() bool {
        return pcore.host_stopping.load(.acquire);
    }
    pub fn clearLocalMsip() void {
        if (riscv.CLINT.msip(pcore.this().hardware_hart_id)) |ptr| ptr.* = 0;
    }
    pub fn clearLocalMsipIfNonZero() void {
        if (riscv.CLINT.msip(pcore.this().hardware_hart_id)) |ptr| {
            if (ptr.* != 0) ptr.* = 0;
        }
    }
    pub fn writeMie(val: usize) void {
        riscv.writeMie(val);
    }
    pub fn markParked() void {
        @atomicStore(bool, &pcore.this().is_parked, true, .release);
    }
    pub fn loadActiveVcore() ?*vcore.VirtualCore {
        const raw = pcore.this().loadActiveVcore() orelse return null;
        return @ptrCast(@alignCast(raw));
    }
    pub fn schedule() void {
        scheduler.schedule();
    }
    pub fn readTime() u64 {
        return riscv.readTime();
    }
    pub fn maybeEmitStatus(now: u64) void {
        status.maybeEmit(now);
    }
    pub fn readVcoreTimerInfo(vc: *vcore.VirtualCore) VcoreTimerInfo {
        const is_emu = (vc.exec_path == .emulated);
        const off: u64 = if (is_emu)
            if (vc.exec_path.emulated.vcpu) |v|
                @atomicLoad(u64, &v.time_offset, .acquire)
            else
                vc.guest.emu_time_offset.load(.acquire)
        else
            0;
        const vstc: u64 = if (!is_emu)
            vc.getNativeGuestState().vstimecmp
        else
            0;
        return .{
            .timer_scheduled = vc.timer_scheduled,
            .timer_target = vc.timer_target,
            .is_emulated = is_emu,
            .emu_time_offset = off,
            .sstc_enabled = !config.legacy_cpu and riscv.riscv_supports_sstc,
            .vstimecmp = vstc,
        };
    }
    pub fn clampTimer(target: u64) u64 {
        return status.clampTimer(target);
    }
    pub fn setTimer(target: u64) void {
        riscv.setTimer(target);
    }
    pub fn syncNativeHgatp(vc: *vcore.VirtualCore) void {
        if (vc.guest.space.mode == .h_paging) {
            const hgatp_val = if (vc.guest.space.paging) |*p|
                p.hgatp(vc.guest.vmid)
            else
                0;
            if (vc.getNativeMachine().hgatp != hgatp_val) {
                vc.getNativeMachine().hgatp = hgatp_val;
            }
        }
    }
    pub fn serviceLocalStage2Shootdown() void {
        pcore.serviceLocalStage2Shootdown();
    }
    pub fn drainPendingVseip(vc: *vcore.VirtualCore) void {
        vc.drainPendingVseip();
    }
    pub fn servicePendingGuestFences(vc: *vcore.VirtualCore) void {
        vc.servicePendingGuestFences();
    }
    pub fn restoreFpAndVectorState(vc: *vcore.VirtualCore) void {
        xint.state.restoreFpAndVectorState(vc);
    }
    pub fn setInMMode(val: bool) void {
        pcore.this().in_m_mode = val;
    }
    pub fn setInEmulationRunner(val: bool) void {
        @atomicStore(bool, &pcore.this().in_emulation_runner, val, .release);
    }
    pub fn runNativeVcore(vc: *vcore.VirtualCore) void {
        pcore.hw_run_vcore(
            vc.getNativeContext(),
            vc.getNativeMachine(),
            vc.getNativeGuestState(),
        );
    }
    pub fn runEmulatedVcore(vc: *vcore.VirtualCore) void {
        @import("core/emulation.zig").emulatedRunnerSMode(vc);
    }
    pub fn pause() void {
        riscv.pause();
    }
    pub fn releaseLocksForCrash() void {
        debug.releaseLocksForCrash();
    }
    pub fn reportPanic(message: []const u8, ret_addr: usize) void {
        debug.printf("\n\nPanic! {s} at 0x{x}\n", .{ message, ret_addr });
    }
};

/// Thread-safe entry point for the hypervisor.
/// cpu_core_id: Sequential internal CPU ID (0..N-1) assigned in entry.s.
/// fdt_paddr: Physical address of the host FDT/DTB blob (valid on CPU 0).
pub fn mainEntry(cpu_core_id: usize, fdt_paddr: usize) callconv(.c) void {
    _ = initCoreWith(ProdMainOps, cpu_core_id, fdt_paddr) orelse return;
    while (true) {
        if (dispatchStepWith(ProdMainOps) == .parked) {
            while (true) riscv.pause();
        }
    }
}

comptime {
    if (hal.backend != .proof) {
        @export(&mainEntry, .{ .name = "main", .linkage = .strong });
    }
}

pub fn panic(
    message: []const u8,
    _: ?*std.builtin.StackTrace,
    return_address: ?usize,
) noreturn {
    handlePanicWith(ProdMainOps, message, return_address);
    while (true) {}
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("interface");
    _ = @import("emulation");
    _ = @import("core/alloc.zig");
    _ = @import("core/atomic.zig");
    _ = @import("core/hal.zig");
    _ = @import("core/physmem/window.zig");
    _ = @import("core/dsa.zig");
    _ = @import("core/drivers.zig");
    _ = @import("core/guest/dtb.zig");
    _ = @import("core/loader.zig");
    _ = @import("core/vm.zig");
    _ = @import("core/sbi.zig");
    _ = @import("core/emulation.zig");
    _ = debug;
    _ = boot;
    _ = status;
    _ = dt;
    _ = guest;
    _ = vcore;
    _ = scheduler;
    _ = pcore;
    _ = physmem;
    _ = xint;
    _ = riscv;
    _ = discovery;
    _ = fdt;
    _ = @import("hardware/native/drivers/clint.zig");
    _ = @import("hardware/emulation/arch/riscv32/mod.zig");
    _ = @import("core/passthrough.zig");
}
