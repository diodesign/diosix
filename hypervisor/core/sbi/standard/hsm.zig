// Standard RISC-V SBI Hart State Management (HSM) extension handler.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../../vcore.zig");
const scheduler = @import("../../scheduler.zig");
const pcore = @import("../../pcore.zig");
const glue = @import("../../emulation.zig");
const sbi_core = @import("../../sbi.zig");
const interface = @import("interface").sbi;
const arch = @import("interface").riscv;

pub const HSM_SUSPEND_NON_RETENTIVE_BIT: usize = 0x8000_0000;

/// Maps a vCore lifecycle state to its RISC-V SBI HSM status code.
pub fn vcoreStateToHsmStatus(state: vcore.VirtualCoreState) usize {
    return switch (state) {
        .ready, .running => interface.HSM.STATUS_STARTED,
        .blocked => interface.HSM.STATUS_SUSPENDED,
        .stopped => interface.HSM.STATUS_STOPPED,
    };
}

/// Validates an SBI `HART_SUSPEND` `suspend_type` argument.
pub fn classifySuspendType(suspend_type: usize) isize {
    if ((suspend_type & HSM_SUSPEND_NON_RETENTIVE_BIT) != 0) {
        return interface.ERR_NOT_SUPPORTED;
    }
    if (suspend_type != 0) return interface.ERR_INVALID_PARAM;
    return interface.SUCCESS;
}

/// Standard SBI `HSM.HART_SUSPEND` handler parameterized over operations so
/// CBMC proves type validation, `mepc` advancement, lock symmetry, stopped/
/// dying abort safety, and lost-wakeup-free WFI sleep re-check.
pub fn handleHartSuspendWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    suspend_type: usize,
) void {
    if (!Ops.isEmulated(vc)) {
        Ops.advanceMepcOnly(vc, sbi_core.ECALL_INSTRUCTION_SIZE_BYTES);
    }
    const kind_rc = classifySuspendType(suspend_type);
    if (kind_rc != interface.SUCCESS) {
        if (!Ops.isEmulated(vc)) Ops.commitMepc(vc);
        Ops.setResult(vc, ctx, kind_rc, 0);
        return;
    }

    Ops.setResult(vc, ctx, interface.SUCCESS, 0);
    if (Ops.hasPendingSuspendWakeup(vc)) {
        if (!Ops.isEmulated(vc)) Ops.commitMepc(vc);
        return;
    }

    {
        const tok = Ops.lockBlockedQueue();
        defer Ops.unlockBlockedQueue(tok);
        if (Ops.getState(vc) == .stopped or !Ops.isGuestValid(vc)) return;
        Ops.enqueueWfiBlocked(vc);
    }
    if (Ops.hasPendingSuspendWakeup(vc)) {
        if (Ops.tryWake(vc)) Ops.queueVcore(vc);
    }
    Ops.yieldVcore(vc);
}

/// Standard SBI Hart State Management dispatcher parameterized over ops so
/// CBMC proves atomic `.stopped -> .blocked -> .ready` CAS, alignment/ID
/// validation, rollback on guest death or emulation init error, lock symmetry,
/// and exact status/stop/suspend semantics.
pub fn handleHsmWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    function: usize,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    switch (function) {
        interface.HSM.HART_START => {
            if ((a1 & 1) != 0) {
                Ops.setResult(vc, ctx, interface.ERR_INVALID_ADDRESS, 0);
                return;
            }
            const target_vc = Ops.findGuestVcore(vc, a0) orelse {
                Ops.setResult(vc, ctx, interface.ERR_INVALID_PARAM, 0);
                return;
            };
            // Atomically claim `.stopped -> .blocked` so concurrent HART_START
            // callers cannot race and corrupt target_vc state.
            if (!Ops.casStoppedToBlocked(target_vc)) {
                Ops.setResult(vc, ctx, interface.ERR_ALREADY_AVAILABLE, 0);
                return;
            }
            if (!Ops.isGuestValid(vc)) {
                Ops.setState(target_vc, .stopped);
                Ops.setResult(vc, ctx, interface.ERR_DENIED, 0);
                return;
            }
            if (Ops.isEmulated(target_vc)) {
                Ops.configureEmulatedStart(target_vc, a0, a1, a2) catch {
                    Ops.setState(target_vc, .stopped);
                    Ops.setResult(vc, ctx, interface.ERR_FAILED, 0);
                    return;
                };
            } else {
                Ops.configureNativeStart(target_vc, a1, a2);
            }
            const queued = blk: {
                const tok = Ops.lockLifecycle(vc);
                defer Ops.unlockLifecycle(vc, tok);
                if (!Ops.isGuestValid(vc)) {
                    if (Ops.isEmulated(target_vc)) {
                        Ops.rollbackEmulatedRunning(target_vc);
                    }
                    Ops.setState(target_vc, .stopped);
                    break :blk false;
                }
                Ops.setState(target_vc, .ready);
                Ops.queueVcore(target_vc);
                break :blk true;
            };
            if (!queued) {
                Ops.setResult(vc, ctx, interface.ERR_DENIED, 0);
                return;
            }
            Ops.wakeIdleCores();
            Ops.setResult(vc, ctx, interface.SUCCESS, 0);
        },
        interface.HSM.HART_STOP => {
            if (!Ops.isEmulated(vc)) {
                Ops.advanceMepcOnly(vc, sbi_core.ECALL_INSTRUCTION_SIZE_BYTES);
            } else {
                Ops.rollbackEmulatedRunning(vc);
            }
            Ops.setResult(vc, ctx, interface.SUCCESS, 0);
            Ops.setState(vc, .stopped);
            Ops.yieldVcore(vc);
        },
        interface.HSM.HART_SUSPEND => handleHartSuspendWith(Ops, vc, ctx, a0),
        interface.HSM.HART_GET_STATUS => {
            if (Ops.findGuestVcore(vc, a0)) |target_vc| {
                const status = vcoreStateToHsmStatus(Ops.getState(target_vc));
                Ops.setResult(vc, ctx, interface.SUCCESS, status);
            } else {
                Ops.setResult(vc, ctx, interface.ERR_INVALID_PARAM, 0);
            }
        },
        else => Ops.setResult(vc, ctx, interface.ERR_NOT_SUPPORTED, 0),
    }
}

fn hasPendingSuspendWakeup(vc: *vcore.VirtualCore) bool {
    if (@atomicLoad(bool, &vc.pending_ipi, .acquire)) return true;
    if (vc.pending_vseip.load(.acquire)) return true;
    if (vc.guest.pic.hasDeliverableIrqForHart(vc.id)) return true;
    if (vc.exec_path == .emulated) {
        if (vc.exec_path.emulated.vcpu) |v| {
            const mip_mask: u32 = @truncate(
                arch.MIP.SSIP | arch.MIP.STIP | arch.MIP.SEIP,
            );
            if ((v.getMip() & mip_mask) != 0) return true;
            const mtimecmp = if (vc.exec_path.emulated.engine) |eng|
                eng.bus.timer.getMtimecmp(vc.id)
            else
                riscv.TIMER_INFINITY;
            const guest_target: u64 = @min(v.vstimecmp, mtimecmp);
            if (guest_target != riscv.TIMER_INFINITY and
                v.readGuestTime() >= guest_target)
            {
                return true;
            }
        }
        return false;
    }
    if (vc.timer_scheduled and riscv.readTime() >= vc.timer_target) return true;
    const hvip = vc.getNativeMachine().hvip;
    const mask = riscv.HVIP.VSSIP | riscv.HVIP.VSTIP | riscv.HVIP.VSEIP;
    if ((hvip & mask) != 0) return true;
    return false;
}

const NativeHsmOps = struct {
    pub const VCorePtr = *vcore.VirtualCore;
    pub const CtxPtr = *riscv.ThreadContext;
    const V = VCorePtr;

    pub const setResult = sbi_core.setResult;
    pub const hasPendingSuspendWakeup =
        @import("hsm.zig").hasPendingSuspendWakeup;
    pub fn isEmulated(vc: V) bool {
        return vc.exec_path == .emulated;
    }
    pub fn advanceMepcOnly(vc: V, delta: usize) void {
        vc.getNativeMachine().mepc += delta;
    }
    pub fn commitMepc(vc: V) void {
        riscv.writeMepc(vc.getNativeMachine().mepc);
    }
    pub fn getState(vc: V) vcore.VirtualCoreState {
        return vc.getState();
    }
    pub fn setState(vc: V, st: vcore.VirtualCoreState) void {
        vc.setState(st);
    }
    pub fn isGuestValid(vc: V) bool {
        return vc.getGuest().loadState() == .valid;
    }
    pub fn lockBlockedQueue() usize {
        return pcore.this().blocked_lock.lock();
    }
    pub fn unlockBlockedQueue(tok: usize) void {
        pcore.this().blocked_lock.unlock(tok);
    }
    pub fn enqueueWfiBlocked(vc: V) void {
        const pc = pcore.this();
        vc.setState(.blocked);
        @atomicStore(u64, &vc.last_queued_time, riscv.readTime(), .release);
        vc.blocked_node.contents = @ptrCast(vc);
        pc.blocked_queue.pushEnd(&vc.blocked_node);
        vc.setBlockedCpu(pc.cpu_core_id);
        @atomicStore(bool, &vc.wfi_blocked, true, .seq_cst);
    }
    pub fn tryWake(vc: V) bool {
        return vc.tryWake();
    }
    pub const queueVcore = scheduler.queue;
    pub const yieldVcore = scheduler.yield;
    pub const wakeIdleCores = pcore.wakeIdleCores;
    pub fn findGuestVcore(vc: V, hid: usize) ?V {
        return vc.getGuest().findVcore(hid);
    }
    pub fn casStoppedToBlocked(vc: V) bool {
        return @cmpxchgStrong(
            vcore.VirtualCoreState,
            &vc.state,
            .stopped,
            .blocked,
            .acq_rel,
            .acquire,
        ) == null;
    }
    pub fn configureEmulatedStart(
        target_vc: V,
        a0: usize,
        a1: usize,
        a2: usize,
    ) anyerror!void {
        target_vc.exec_path.emulated.entry = a1;
        if (target_vc.exec_path.emulated.vcpu == null) {
            try glue.init(target_vc);
        }
        if (target_vc.exec_path.emulated.vcpu) |tv| {
            tv.pc = @truncate(a1);
            tv.setReg(@backingInt(arch.Register.a0), a0);
            tv.setReg(@backingInt(arch.Register.a1), a2);
            tv.privilege_mode = arch.PRIV_SUPERVISOR;
            tv.satp = 0;
            tv.medeleg = 0xffff;
            tv.mideleg = 0xffff;
            tv.mstatus = (1 << riscv.SSTATUS.SPP_SHIFT) | riscv.SSTATUS.SPIE;
            tv.vstimecmp = riscv.TIMER_INFINITY;
            tv.clearMipBit(sbi_core.MIP_STIP_BIT);
            tv.clearMipBit(sbi_core.MIP_SSIP_BIT);
            tv.running = true;
        }
    }
    pub fn rollbackEmulatedRunning(target_vc: V) void {
        if (target_vc.exec_path.emulated.vcpu) |tv| tv.running = false;
    }
    pub fn configureNativeStart(target_vc: V, a1: usize, a2: usize) void {
        target_vc.configureNativeState(a1, a2);
    }
    pub fn lockLifecycle(vc: V) usize {
        return vc.getGuest().lifecycle_lock.lock();
    }
    pub fn unlockLifecycle(vc: V, tok: usize) void {
        vc.getGuest().lifecycle_lock.unlock(tok);
    }
};

pub fn handleHSM(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    function: usize,
    a0: usize,
    a1: usize,
    a2: usize,
) void {
    handleHsmWith(NativeHsmOps, vc, context, function, a0, a1, a2);
}

test "sbi/standard/hsm module declarations" {
    std.testing.refAllDecls(@This());
}
