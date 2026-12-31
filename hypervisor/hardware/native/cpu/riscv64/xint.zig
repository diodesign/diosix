// High-level exception and interrupt (xint) handling on RISC-V.
//
// Copyright (c) 2024-2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const debug = @import("../../../../core/debug.zig");
const hal = @import("../../../../core/hal.zig");
const riscv = @import("mod.zig");
const pcore = @import("../../../../core/pcore.zig");
const sbi = @import("../../../../core/sbi.zig");
const vcore = @import("../../../../core/vcore.zig");
const scheduler = @import("../../../../core/scheduler.zig");
const config = @import("config");

pub const csr_emu = @import("xint/csr.zig");
pub const exception = @import("xint/exception.zig");
pub const interrupt = @import("xint/interrupt.zig");
pub const state = @import("xint/state.zig");

pub const parkStoppingCore = state.parkStoppingCore;
pub const saveGuestStateFromHardware = state.saveGuestStateFromHardware;
pub const runIdleLoop = state.runIdleLoop;
pub const checkIdleVCoreWake = state.checkIdleVCoreWake;
pub const syncGuestStateToHardware = state.syncGuestStateToHardware;

extern fn hw_xint_init() void;

/// Configure M-mode trap delegation, interrupt enables, counter access, and
/// `mstatus` trap controls on the calling CPU core.
pub fn configureTrapCsrs() void {
    // Keep physical interrupts in M-mode so the hypervisor can handle core
    // wakeups and virtual interrupt injection.
    riscv.writeMideleg(0);
    riscv.writeMie(riscv.MIE.ALL_PHYSICAL);
    riscv.writeMcounteren(riscv.MCOUNTEREN.DEFAULT_COUNTERS);

    // Enable physical Vector (VS) and Floating-point (FS) extensions (Dirty)
    // and set TW so VS-mode WFI traps to M-mode.
    var mstatus = riscv.readMstatus();
    mstatus |= riscv.MSTATUS.VS_DIRTY | riscv.MSTATUS.FS_DIRTY;
    mstatus |= riscv.MSTATUS.TW;
    riscv.writeMstatus(mstatus);
}

/// Initialize hardware-dependent xint handling on the calling CPU core.
pub fn init() void {
    hw_xint_init();
    configureTrapCsrs();
}

/// Configure environment and state enables on the calling CPU core once
/// global probed feature flags are initialized and stable.
pub fn initCpuFeatures() void {
    if (config.legacy_cpu) return;

    var envcfg_val: usize = riscv.ENVCFG.CACHE_OPS_ALL;
    if (riscv.riscv_supports_sstc) {
        envcfg_val |= riscv.ENVCFG.STCE;
    }

    if (riscv.riscv_supports_smstateen) {
        var guest_stateen = riscv.STATEEN.BASE_FEATURES;
        if (!riscv.riscv_guest_vs_supported) {
            guest_stateen &= ~@as(usize, riscv.STATEEN.V);
        }
        if (!riscv.riscv_guest_fs_supported) {
            guest_stateen &= ~@as(usize, riscv.STATEEN.FCSR);
        }
        if (riscv.hasHExtension()) {
            riscv.writeMstateen0(
                riscv.STATEEN.BASE_FEATURES | riscv.STATEEN.SE0,
            );
            riscv.writeHstateen0(guest_stateen);
        } else {
            riscv.writeMstateen0(guest_stateen | riscv.STATEEN.SE0);
        }
    }

    if (envcfg_val != 0) {
        riscv.writeMenvcfg(envcfg_val);
        if (riscv.hasHExtension()) {
            riscv.writeHenvcfg(envcfg_val);
        }
    }

    if (!config.legacy_cpu and riscv.riscv_supports_sstc) {
        riscv.writeStimecmp(riscv.TIMER_INFINITY);
    }

    // Delegate virtual supervisor interrupts (VSSIP, VSTIP, VSEIP) to VS-mode
    // while keeping physical interrupts in M-mode.
    const current_mideleg = riscv.readMideleg();
    const virt_sip_mask =
        riscv.HVIP.VSSIP | riscv.HVIP.VSTIP | riscv.HVIP.VSEIP;
    const phys_sip_mask = riscv.MIP.SSIP | riscv.MIP.STIP | riscv.MIP.SEIP;
    riscv.writeMideleg((current_mideleg & ~phys_sip_mask) | virt_sip_mask);
}

pub const Type = enum {
    exception,
    interrupt,
};

pub const Severity = enum {
    fatal,
    non_fatal,
};

pub const Cause = riscv.Cause;

pub const IRQ = struct {
    severity: Severity,
    privilege_mode: riscv.PrivilegeMode,
    irq_type: Type,
    cause: Cause,
    pc: usize,
    sp: usize,
    val: usize,
};

pub const MAX_TRAP_LOGS: usize = 100;
pub const TRAP_LOOP_WARN_THRESHOLD: usize = 2;
pub const TRAP_LOOP_HARD_LIMIT: usize = 64;

pub const TrapLoopAction = enum {
    none,
    warn,
    terminate_guest,
};

/// Decode raw trap CSRs into a classified `IRQ` record.
pub fn decodeIrq(
    mcause: usize,
    mepc: usize,
    sp: usize,
    mtval: usize,
    prev_priv: riscv.PrivilegeMode,
) IRQ {
    const is_interrupt = (mcause & Cause.INTERRUPT_BIT) != 0;
    const cause_type: Type = if (is_interrupt) .interrupt else .exception;
    return IRQ{
        .severity = if (cause_type == .interrupt) .non_fatal else .fatal,
        .privilege_mode = prev_priv,
        .irq_type = cause_type,
        .cause = riscv.toCause(mcause),
        .pc = mepc,
        .sp = sp,
        .val = mtval,
    };
}

/// Returns true iff `cause` is one of the four architectural ECALL traps.
pub fn isEcallCause(cause: Cause) bool {
    return switch (cause) {
        .virtual_supervisor_environment_call,
        .supervisor_environment_call,
        .user_environment_call,
        .machine_environment_call,
        => true,
        else => false,
    };
}

/// Returns true iff an active M-mode hardware probe may recover from a
/// synchronous non-ECALL M-mode fault (never swallows guest or IRQ traps).
pub fn shouldRecoverMachineProbe(
    probing_active: bool,
    prev_priv: riscv.PrivilegeMode,
    mcause: usize,
) bool {
    if (!probing_active or prev_priv != .machine) return false;
    return (mcause & Cause.INTERRUPT_BIT) == 0 and
        riscv.toCause(mcause) != .machine_environment_call;
}

/// Returns the RISC-V instruction byte length (2 or 4) from its low parcel.
pub fn probeStepBytes(parcel: u16) usize {
    return if ((parcel & riscv.Instr.INSN_32BIT_MASK) ==
        riscv.Instr.INSN_32BIT_MASK)
        riscv.Instr.INSN_SIZE_BYTES
    else
        riscv.Instr.PARCEL_ALIGN_MASK;
}

/// Updates per-core trap-loop counters and returns whether to warn or kill
/// a looping guest while keeping `trap_loop_count <= TRAP_LOOP_HARD_LIMIT`
/// and `trap_count <= MAX_TRAP_LOGS`.
pub fn stepTrapLoop(
    cpu: *riscv.CpuContext,
    irq: IRQ,
    active_stopped: bool,
) TrapLoopAction {
    const is_ecall = isEcallCause(irq.cause);
    const is_interrupt = irq.irq_type == .interrupt;
    var action: TrapLoopAction = .none;

    if (irq.privilege_mode != .machine and
        !active_stopped and
        !is_ecall and
        !is_interrupt and
        cpu.last_trap_pc == irq.pc and
        cpu.last_trap_val == irq.val)
    {
        cpu.trap_loop_count += 1;
        if (cpu.trap_loop_count > TRAP_LOOP_HARD_LIMIT) {
            action = .terminate_guest;
            cpu.trap_loop_count = 0;
        } else if (cpu.trap_loop_count > TRAP_LOOP_WARN_THRESHOLD) {
            action = .warn;
        }
    } else {
        cpu.last_trap_pc = irq.pc;
        cpu.last_trap_val = irq.val;
        if (!is_ecall and !is_interrupt) {
            cpu.trap_loop_count = 0;
        }
    }

    if (cpu.trap_count < MAX_TRAP_LOGS) {
        cpu.trap_count += 1;
    }
    return action;
}

/// Decides whether the trap exit path must invoke `scheduler.schedule()`.
pub fn shouldRescheduleAfterTrap(
    is_stopped: bool,
    woke_blocked: bool,
    run_queue_count: usize,
    has_host_passthrough: bool,
    now: u64,
    last_dispatched: u64,
) bool {
    const local_waiting = run_queue_count > 0 and !has_host_passthrough;
    const slice_expired = (now -% last_dispatched) >= riscv.TIMESLICE_TICKS;
    return is_stopped or woke_blocked or local_waiting or slice_expired;
}

/// Decode `mcause` and return an `IRQ` structure.
fn dispatch(context: *riscv.ThreadContext) IRQ {
    const mcause = riscv.readMcause();
    const mepc = riscv.readMepc();
    const sp = context[@backingInt(riscv.Register.sp)];
    const mtval = riscv.readMtval();
    const irq = decodeIrq(
        mcause,
        mepc,
        sp,
        mtval,
        riscv.getPreviousPrivilege(),
    );

    if (irq.cause == .unknown) {
        debug.printf(
            "!!! UNKNOWN TRAP on Core {}: mcause=0x{x} mtval=0x{x} " ++
                "mepc=0x{x} mstatus=0x{x}\n",
            .{
                pcore.this().cpu_core_id,
                mcause,
                mtval,
                mepc,
                riscv.readMstatus(),
            },
        );
    }

    const cpu = pcore.this();
    var active_stopped = false;
    if (cpu.loadActiveVcore()) |vc_raw| {
        const vc_chk: *vcore.VirtualCore = @ptrCast(@alignCast(vc_raw));
        if (vc_chk.getState() == .stopped or
            vc_chk.getGuest().loadState() != .valid)
        {
            vc_chk.setState(.stopped);
            active_stopped = true;
        }
    }

    switch (stepTrapLoop(cpu, irq, active_stopped)) {
        .terminate_guest => {
            debug.printf(
                "!!! TRAP LOOP EXCEEDED HARD LIMIT on Core {}: pc=0x{x} " ++
                    "cause={s} — terminating guest\n",
                .{ cpu.cpu_core_id, irq.pc, @tagName(irq.cause) },
            );
            if (cpu.loadActiveVcore()) |vc_raw| {
                const vc_term: *vcore.VirtualCore =
                    @ptrCast(@alignCast(vc_raw));
                if (!vc_term.getGuest().hasHostPassthrough()) {
                    const g = vc_term.getGuest();
                    if (g.isActiveRoot()) {
                        sbi.terminateOrRestart(g, 1);
                    } else {
                        g.terminate();
                        vc_term.setState(.stopped);
                    }
                }
            }
        },
        .warn => {
            debug.printf(
                "!!! LOOP DETECTED on Core {}: pc=0x{x} cause={s} count={}\n",
                .{
                    cpu.cpu_core_id,
                    irq.pc,
                    @tagName(irq.cause),
                    cpu.trap_loop_count,
                },
            );
        },
        .none => {},
    }

    return irq;
}

/// Centralized high-level entry point for handling exceptions and interrupts.
pub export fn xint_handler(context: *riscv.ThreadContext) void {
    if (comptime hal.backend != .native) return;

    const pcpu = pcore.this();
    pcpu.in_m_mode = true;

    if (pcpu.probing_active) {
        const mcause = riscv.readMcause();
        if (shouldRecoverMachineProbe(
            pcpu.probing_active,
            riscv.getPreviousPrivilege(),
            mcause,
        )) {
            pcpu.probe_failed = true;
            const mepc = riscv.readMepc();
            const parcel = @as(*align(2) const u16, @ptrFromInt(mepc)).*;
            riscv.writeMepc(mepc + probeStepBytes(parcel));
            return;
        }
    }

    if (pcore.host_stopping.load(.acquire)) {
        parkStoppingCore(pcpu);
    }

    const irq = dispatch(context);

    const is_guest = irq.privilege_mode != .machine;
    if (is_guest) {
        if (pcpu.loadActiveVcore()) |vc_raw| {
            const vc: *vcore.VirtualCore = @ptrCast(@alignCast(vc_raw));
            saveGuestStateFromHardware(vc, context, irq.pc);
        }
    }

    _ = interrupt.clearClaimedExternalIrq(pcpu);

    var skip_guest_exception = false;
    if (is_guest) {
        if (pcpu.loadActiveVcore()) |vc_raw| {
            const vc: *vcore.VirtualCore = @ptrCast(@alignCast(vc_raw));
            if (vc.getState() == .stopped or
                vc.getGuest().loadState() != .valid)
            {
                vc.setState(.stopped);
                skip_guest_exception = true;
            }
        }
    }

    switch (irq.irq_type) {
        .exception => {
            if (!skip_guest_exception) {
                exception.handleException(irq, context);
            }
        },
        .interrupt => interrupt.handleInterrupt(irq, context),
    }

    if (!is_guest and pcpu.probe_failed) {
        return;
    }

    if (is_guest) {
        if (pcpu.loadActiveVcore()) |vc_raw| {
            const vc: *vcore.VirtualCore = @ptrCast(@alignCast(vc_raw));
            var next_timer: u64 = riscv.TIMER_INFINITY;
            const woke_blocked =
                interrupt.wakeExpiredBlockedVCores(pcpu, &next_timer);
            const is_stopped = vc.getState() == .stopped or
                vc.getGuest().loadState() != .valid;
            if (is_stopped) vc.setState(.stopped);
            if (shouldRescheduleAfterTrap(
                is_stopped,
                woke_blocked,
                @atomicLoad(usize, &pcpu.run_queue_count, .acquire),
                vc.guest.hasHostPassthrough(),
                riscv.readTime(),
                @atomicLoad(u64, &vc.last_dispatched_time, .monotonic),
            )) {
                scheduler.schedule();
            }
        }
    }

    if (pcpu.loadActiveVcore() == null) {
        runIdleLoop(pcpu);
    }

    if (pcpu.loadActiveVcore()) |vc_raw| {
        const vc: *vcore.VirtualCore = @ptrCast(@alignCast(vc_raw));
        @memcpy(context, vc.getNativeContext());
        pcore.contextSwitch(vc);

        if (vc.exec_path == .native) {
            syncGuestStateToHardware(vc);
        } else if (vc.exec_path == .emulated) {
            vc.getNativeMachine().mstatus =
                state.fp.sanitizeGuestMstatus(vc.getNativeMachine().mstatus);
            riscv.writeMstatus(vc.getNativeMachine().mstatus);
            riscv.writeMepc(vc.getNativeMachine().mepc);
            state.restoreFpAndVectorState(vc);
        }
        pcpu.in_m_mode = false;
    }
}

test {
    std.testing.refAllDecls(@This());
    _ = csr_emu;
    _ = exception;
    _ = interrupt;
    _ = state;
}
