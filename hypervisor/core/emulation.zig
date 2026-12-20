// Native freestanding dynamic recompiler integration for Diosix hypervisor.
//
// Manages virtual core emulation loops, hardware device MMIO dispatch,
// and execution preemption using the native Zig dynamic recompiler.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("atomic.zig");
const vcore = @import("vcore.zig");
const guest = @import("guest.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const debug = @import("debug.zig");
const pcore = @import("pcore.zig");
const gdb_stub = @import("gdb/stub.zig");
const emulation_native = @import("emulation");
pub const VCpu = emulation_native.VCpu;
pub const SoftTlb = emulation_native.SoftTlb;
pub const Engine = emulation_native.Engine;
const rv32_arch = @import("../hardware/emulation/arch/riscv32/mod.zig");
const sbi = @import("sbi.zig");
const config = @import("config");

/// 8 MiB code buffer size per emulated vcore.
const JIT_CODE_BUFFER_SIZE: usize = 8 * 1024 * 1024;
pub const MAX_EMULATED_VCORES: usize =
    if (builtin.is_test)
        4
    else if (@hasDecl(config, "max_emulated_vcores"))
        @max(1, @as(usize, config.max_emulated_vcores))
    else
        16;
pub const INSTRUCTION_BATCH_SIZE: usize =
    if (@hasDecl(config, "instruction_batch_size"))
        @max(1, @as(usize, config.instruction_batch_size))
    else
        2_000_000;
const DELEGATE_ALL_MASK: u32 = 0xffff;
const DEFAULT_MISA_RV32: u32 =
    riscv.IsaExtension.MXL_32 | @as(u32, @truncate(riscv.IsaExtension.gc));
const SAFETY_WAKE_TICKS: u64 = 10_000;
const DEFAULT_INSN_BUDGET: usize = INSTRUCTION_BATCH_SIZE;

comptime {
    std.debug.assert(MAX_EMULATED_VCORES > 0 and INSTRUCTION_BATCH_SIZE > 0);
}

var jit_buffer_pools: [MAX_EMULATED_VCORES][JIT_CODE_BUFFER_SIZE]u8 = undefined;
var vcpu_pools: [MAX_EMULATED_VCORES]VCpu = undefined;
var softtlb_pools: [MAX_EMULATED_VCORES]emulation_native.SoftTlb = undefined;
var bus_pools: [MAX_EMULATED_VCORES]emulation_native.Bus = undefined;
var engine_pools: [MAX_EMULATED_VCORES]Engine = undefined;

pub const EmulatedSlot = struct {
    guest_id: usize = 0,
    vcore_id: usize = 0,
    in_use: bool = false,
};

var emulated_slots: [MAX_EMULATED_VCORES]EmulatedSlot = @splat(.{});
var emulated_slots_lock = atomic.SpinLock.init();

pub var global_insn_count = std.atomic.Value(u64).init(0);
pub var global_wfi_count = std.atomic.Value(u64).init(0);
pub var global_ecall_count = std.atomic.Value(u64).init(0);
pub var global_yield_count = std.atomic.Value(u64).init(0);
pub var last_telemetry_time = std.atomic.Value(u64).init(0);

/// Initialize native dynamic recompiler instance for virtual core.
pub fn init(vc: *vcore.VirtualCore) !void {
    if (vc.exec_path != .emulated) return error.InvalidExecPath;
    const em = &vc.exec_path.emulated;
    if (em.target_arch == .aarch64 or em.target_arch == .x86_64) {
        return error.UnsupportedGuestArchitecture;
    }
    if (em.vcpu != null and em.engine != null) return;

    const lock_state = emulated_slots_lock.lock();
    defer emulated_slots_lock.unlock(lock_state);

    var assigned_slot: ?usize = null;
    for (&emulated_slots, 0..) |slot, i| {
        if (slot.in_use and slot.guest_id == vc.guest_id and
            slot.vcore_id == vc.id)
        {
            assigned_slot = i;
            break;
        }
    }
    if (assigned_slot == null) {
        for (&emulated_slots, 0..) |*slot, i| {
            if (!slot.in_use) {
                slot.* = .{
                    .guest_id = vc.guest_id,
                    .vcore_id = vc.id,
                    .in_use = true,
                };
                assigned_slot = i;
                break;
            }
        }
    }

    const vcore_idx = assigned_slot orelse return error.OutOfEmulatedVcoreSlots;
    const vcpu_ptr = &vcpu_pools[vcore_idx];
    const softtlb_ptr = &softtlb_pools[vcore_idx];
    const bus_ptr = &bus_pools[vcore_idx];
    const engine_ptr = &engine_pools[vcore_idx];

    std.crypto.secureZero(u8, std.mem.asBytes(vcpu_ptr));
    std.crypto.secureZero(u8, std.mem.asBytes(bus_ptr));
    vcpu_ptr.id = vc.id;
    vcpu_ptr.privilege_mode = riscv.PrivilegeMode.PRIV_SUPERVISOR;
    vcpu_ptr.medeleg = DELEGATE_ALL_MASK;
    vcpu_ptr.mideleg = DELEGATE_ALL_MASK;
    vcpu_ptr.vstimecmp = riscv.TIMER_INFINITY;
    vcpu_ptr.misa = DEFAULT_MISA_RV32;

    if (vc.id == 0) {
        const t0 = emulation_native.vcpu.readHostTime();
        vc.guest.emu_time_offset.store(t0, .release);
        vc.guest.timer.setTimeOffset(t0);
        vcpu_ptr.time_offset = t0;
        vcpu_ptr.pc = @truncate(em.entry);
        vcpu_ptr.setReg(@backingInt(riscv.Register.a0), @truncate(vc.id));
        vcpu_ptr.setReg(@backingInt(riscv.Register.a1), @truncate(em.dtb));
        vcpu_ptr.running = true;
        if (vc.guest.uart.out_ctx_fn == null and
            vc.guest.uart.out_fn == null)
        {
            vc.guest.uart.out_ctx = vc.guest;
            vc.guest.uart.out_ctx_fn = guest.Guest.guestUartOutputCtx;
        }
        vc.guest.uart.guest_id = vc.guest_id;
    } else {
        vcpu_ptr.time_offset = vc.guest.emu_time_offset.load(.acquire);
        vcpu_ptr.running = false;
    }

    softtlb_ptr.initOnPtr(
        vc.guest.space.base_gpa,
        vc.guest.space.base_hpa,
        vc.guest.space.range_size,
    );
    softtlb_ptr.setReservationTable(&vc.guest.reservations);
    vcpu_ptr.setReservationTable(&vc.guest.reservations);
    bus_ptr.uart = &vc.guest.uart;
    bus_ptr.timer = &vc.guest.timer;
    bus_ptr.pic = &vc.guest.pic;
    bus_ptr.vsock = &vc.guest.vsock;
    bus_ptr.blk = &vc.guest.blk;
    bus_ptr.net = &vc.guest.net_dev;
    engine_ptr.initOnPtr(
        &jit_buffer_pools[vcore_idx],
        vcpu_ptr,
        softtlb_ptr,
        bus_ptr,
    );
    if (em.target_arch == .riscv32 and vc.id == 0) {
        rv32_arch.initRegisters(vcpu_ptr, em.entry, em.dtb, 0);
    }
    em.vcpu = vcpu_ptr;
    em.engine = engine_ptr;
    em.slot_idx = vcore_idx;
}

/// Release emulated vcore slot and scrub engine, JIT, vCPU, and TLB pools.
pub fn deinit(vc: *vcore.VirtualCore) void {
    if (vc.exec_path != .emulated) return;
    const em = &vc.exec_path.emulated;
    const lock_state = emulated_slots_lock.lock();
    defer emulated_slots_lock.unlock(lock_state);

    for (&emulated_slots, 0..) |*slot, i| {
        if (slot.in_use and slot.guest_id == vc.guest_id and
            slot.vcore_id == vc.id)
        {
            var scrub_len: usize = 0;
            if (em.engine) |eng| {
                scrub_len = @min(
                    @max(eng.cache.code_offset, eng.cache.max_written_offset),
                    JIT_CODE_BUFFER_SIZE,
                );
                eng.tlb.flush();
                eng.cache.flush();
            }
            if (scrub_len > 0) {
                std.crypto.secureZero(u8, jit_buffer_pools[i][0..scrub_len]);
                riscv.flushIcache();
            }
            std.crypto.secureZero(u8, std.mem.asBytes(&vcpu_pools[i]));
            std.crypto.secureZero(u8, std.mem.asBytes(&softtlb_pools[i]));
            std.crypto.secureZero(u8, std.mem.asBytes(&bus_pools[i]));
            slot.* = .{};
            break;
        }
    }
    em.vcpu = null;
    em.engine = null;
    em.slot_idx = null;
}

/// Stop execution of emulated vcore.
pub fn stop(vc: *vcore.VirtualCore) void {
    if (vc.exec_path != .emulated) return;
    vc.exec_path.emulated.preempt_pending.store(true, .release);
}

/// Deterministic preemption check for emulated vCores running under MIE=0.
pub fn shouldYieldEmulatedSlice(
    vc: *vcore.VirtualCore,
    force_yield: bool,
    now: u64,
) bool {
    if (force_yield) return true;
    if (pcore.host_stopping.load(.acquire)) return true;
    if (vc.getGuest().loadState() != .valid) return true;
    const post_state = vc.getState();
    if (post_state == .blocked or post_state == .stopped) return true;
    if (vc.exec_path == .emulated) {
        if (vc.exec_path.emulated.preempt_pending.swap(false, .acq_rel)) {
            return true;
        }
    }
    const last_disp = @atomicLoad(u64, &vc.last_dispatched_time, .acquire);
    if (now >= last_disp and (now -| last_disp) >= riscv.TIMESLICE_TICKS) {
        return true;
    }
    if (!@import("scheduler.zig").isWithinPcpuQuota(vc.guest, now)) {
        return true;
    }
    return false;
}

pub fn emulatedRunnerSMode(initial_vc: *vcore.VirtualCore) callconv(.c) void {
    const scheduler = @import("scheduler.zig");
    const xint = @import("../hardware/native/cpu/riscv64/xint.zig");
    var current_vc: ?*vcore.VirtualCore = initial_vc;
    while (true) {
        if (pcore.host_stopping.load(.acquire)) {
            xint.parkStoppingCore(pcore.this());
        }
        if (current_vc) |vc| {
            if (vc.exec_path != .emulated) {
                pcore.this().in_emulation_runner = false;
                pcore.contextSwitch(vc);
                return;
            }
            const cur_state = vc.getState();
            if (cur_state == .blocked or cur_state == .stopped) {
                pcore.this().active_vcore = null;
                vc.setRunningCpu(null);
                if (!@atomicLoad(bool, &vc.wfi_blocked, .seq_cst) and
                    vc.getState() == .ready)
                {
                    scheduler.queue(vc);
                }
                current_vc = scheduler.pickNext();
                if (current_vc) |next_vc| pcore.contextSwitch(next_vc);
                continue;
            }

            const force_yield = run(vc);
            pcore.serviceLocalStage2Shootdown();
            if (pcore.host_stopping.load(.acquire)) {
                xint.parkStoppingCore(pcore.this());
            }
            if (shouldYieldEmulatedSlice(vc, force_yield, riscv.readTime())) {
                scheduler.yield(vc);
                if (pcore.this().active_vcore) |act| {
                    current_vc = @ptrCast(@alignCast(act));
                } else {
                    current_vc = scheduler.pickNext();
                    if (current_vc) |next_vc| pcore.contextSwitch(next_vc);
                }
            }
        } else {
            const pcpu = pcore.this();
            const now = riscv.readTime();
            var min_target: u64 = riscv.TIMER_INFINITY;
            const b_emu_prev = pcpu.blocked_lock.lock();
            var it = pcpu.blocked_queue.start;
            while (it) |node| {
                const next_it = node.next;
                const vc: *vcore.VirtualCore =
                    @ptrCast(@alignCast(node.contents));
                if (!@atomicLoad(bool, &vc.wfi_blocked, .acquire)) {
                    pcpu.blocked_queue.remove(node);
                    vc.setBlockedCpu(null);
                    it = next_it;
                    continue;
                }
                var wake = false;
                if (@atomicRmw(bool, &vc.pending_ipi, .Xchg, false, .acq_rel)) {
                    wake = true;
                    if (vc.exec_path == .emulated) {
                        if (vc.exec_path.emulated.vcpu) |v| {
                            v.setMipBit(sbi.MIP_SSIP_BIT);
                        }
                    }
                } else if (vc.exec_path == .emulated and
                    vc.exec_path.emulated.vcpu != null)
                {
                    const v = vc.exec_path.emulated.vcpu.?;
                    const vtimecmp = v.vstimecmp;
                    const mtimecmp = if (vc.exec_path.emulated.engine) |eng|
                        eng.bus.timer.getMtimecmp(vc.id)
                    else
                        riscv.TIMER_INFINITY;
                    const guest_target: u64 = @min(vtimecmp, mtimecmp);
                    if (guest_target != riscv.TIMER_INFINITY) {
                        const cur_guest_time = v.readGuestTime();
                        if (cur_guest_time >= guest_target) {
                            wake = true;
                            v.setMipBit(sbi.MIP_STIP_BIT);
                        } else {
                            const host_target = guest_target +| v.time_offset;
                            if (host_target < min_target) {
                                min_target = host_target;
                            }
                        }
                    }
                } else if (vc.timer_scheduled and
                    vc.timer_target != riscv.TIMER_INFINITY)
                {
                    if (now >= vc.timer_target) {
                        wake = true;
                        vc.timer_scheduled = false;
                    } else if (vc.timer_target < min_target) {
                        min_target = vc.timer_target;
                    }
                }
                if (wake) {
                    pcpu.blocked_queue.remove(node);
                    vc.setBlockedCpu(null);
                    @atomicStore(bool, &vc.wfi_blocked, false, .seq_cst);
                    vc.setState(.ready);
                    if (current_vc == null) {
                        pcore.contextSwitch(vc);
                        current_vc = vc;
                    } else {
                        scheduler.queue(vc);
                    }
                }
                it = next_it;
            }
            pcpu.blocked_lock.unlock(b_emu_prev);

            if (current_vc == null) {
                if (pcore.host_stopping.load(.acquire)) {
                    xint.parkStoppingCore(pcpu);
                }
                riscv.setTimer(now +| SAFETY_WAKE_TICKS);
                riscv.pause();
                if (pcore.host_stopping.load(.acquire)) {
                    xint.parkStoppingCore(pcpu);
                }
                if (riscv.CLINT.msip(pcpu.hardware_hart_id)) |ptr| {
                    if (ptr.* != 0) ptr.* = 0;
                }
                pcore.serviceLocalStage2Shootdown();
                if (pcore.this().active_vcore) |act| {
                    const act_vc: *vcore.VirtualCore =
                        @ptrCast(@alignCast(act));
                    const st = act_vc.getState();
                    if (!@atomicLoad(bool, &act_vc.wfi_blocked, .acquire) and
                        st != .blocked and st != .stopped)
                    {
                        current_vc = act_vc;
                    }
                }
                if (current_vc == null) {
                    current_vc = scheduler.pickNext();
                    if (current_vc) |next_vc| pcore.contextSwitch(next_vc);
                }
            }
        }
    }
}

/// Run native dynamic recompiler execution loop for virtual core.
pub fn run(vc: *vcore.VirtualCore) bool {
    init(vc) catch |e| {
        debug.printf("Native dynarec init failed: {s}\n", .{@errorName(e)});
        vc.guest.terminateWithCode(1);
        return true;
    };

    if (vc.exec_path != .emulated) return true;
    if (pcore.host_stopping.load(.acquire) or
        vc.getGuest().loadState() != .valid)
    {
        return true;
    }
    const em = &vc.exec_path.emulated;
    const vcpu_ptr = em.vcpu.?;
    const engine_ptr = em.engine.?;
    if (em.preempt_pending.load(.acquire)) return true;

    const now = riscv.readTime();
    vc.virtual_time = now;
    const last_disp = @atomicLoad(u64, &vc.last_dispatched_time, .acquire);
    if (last_disp != 0 and now >= last_disp and
        (now -| last_disp) >= riscv.TIMESLICE_TICKS)
    {
        return true;
    }
    const remaining = if (last_disp != 0 and now >= last_disp)
        riscv.TIMESLICE_TICKS -| (now -| last_disp)
    else
        riscv.TIMESLICE_TICKS;
    const host_t = emulation_native.vcpu.readHostTime();
    vcpu_ptr.slice_deadline = @max(@as(u64, 1), host_t +| remaining);
    gdb_stub.stub.setActiveVcore(vc);

    if (@atomicRmw(bool, &vc.pending_ipi, .Xchg, false, .acq_rel)) {
        vcpu_ptr.setMipBit(sbi.MIP_SSIP_BIT);
    }

    const insns_before = engine_ptr.total_insn_count;
    const exit_reason = engine_ptr.run(vcpu_ptr, DEFAULT_INSN_BUDGET);
    const insns_delta = engine_ptr.total_insn_count -% insns_before;
    _ = global_insn_count.fetchAdd(insns_delta, .monotonic);

    switch (exit_reason) {
        .wfi => _ = global_wfi_count.fetchAdd(1, .monotonic),
        .ecall => _ = global_ecall_count.fetchAdd(1, .monotonic),
        .yield, .normal => _ = global_yield_count.fetchAdd(1, .monotonic),
        else => {},
    }

    em.exit_count += 1;

    switch (exit_reason) {
        .normal => return false,
        .yield => return true,
        .wfi => {
            _ = @import("scheduler.zig").recordActiveRuntime(vc);
            vc.setState(.blocked);
            vc.last_queued_time = riscv.readTime();
            const pcpu = pcore.this();
            const b_wfi_emu_prev = pcpu.blocked_lock.lock();
            const vc_st = vc.getState();
            const g_st = vc.getGuest().loadState();
            if (vc_st == .stopped or g_st != .valid) {
                pcpu.blocked_lock.unlock(b_wfi_emu_prev);
                return true;
            }
            vc.blocked_node.contents = vc;
            pcpu.blocked_queue.pushStart(&vc.blocked_node);
            vc.setBlockedCpu(pcpu.cpu_core_id);
            @atomicStore(bool, &vc.wfi_blocked, true, .seq_cst);
            pcpu.blocked_lock.unlock(b_wfi_emu_prev);
            return true;
        },
        .page_fault, .illegal_instruction, .unhandled => {
            debug.printf(
                "FAULT EXIT: {s} pc=0x{x} fpc=0x{x} cause={} val=0x{x}\n",
                .{
                    @tagName(exit_reason),
                    vcpu_ptr.pc,
                    engine_ptr.last_fault_pc,
                    engine_ptr.last_fault_cause,
                    engine_ptr.last_fault_val,
                },
            );
            vc.guest.terminateWithCode(1);
            return true;
        },
        .ecall => {
            var context: riscv.ThreadContext = undefined;
            inline for (0..32) |i| context[i] = @truncate(vcpu_ptr.regs[i]);
            sbi.handle(vc, &context);
            inline for (0..32) |i| vcpu_ptr.regs[i] = context[i];
            return vc.getGuest().loadState() != .valid;
        },
    }
}

pub fn testSlotBus(idx: usize) *emulation_native.Bus {
    comptime std.debug.assert(builtin.is_test);
    return &bus_pools[idx];
}

pub fn testSlotVcpu(idx: usize) *VCpu {
    comptime std.debug.assert(builtin.is_test);
    return &vcpu_pools[idx];
}

pub fn testSlotJitBuf(idx: usize) []u8 {
    comptime std.debug.assert(builtin.is_test);
    return &jit_buffer_pools[idx];
}

test "emulation core and security suite" {
    std.testing.refAllDecls(@This());
    _ = @import("emulation/tests.zig");
}
