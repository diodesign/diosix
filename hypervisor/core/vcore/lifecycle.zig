// Virtual CPU core lifecycle operations: reset, zeroizing teardown, VSEIP
// draining, pending guest fence service, and WFI wake state machine.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("../vcore.zig");

const VirtualCore = vcore.VirtualCore;
const VirtualCoreState = vcore.VirtualCoreState;
const NO_CPU = vcore.NO_CPU;

fn zeroWords(ptr: anytype) void {
    const bytes = std.mem.asBytes(ptr);
    comptime std.debug.assert((bytes.len % @sizeOf(u64)) == 0);
    const words: []u64 = @alignCast(std.mem.bytesAsSlice(u64, bytes));
    std.crypto.secureZero(u64, words);
}

pub fn resetWith(
    self: *VirtualCore,
    comptime Ops: type,
    entry: usize,
    dtb: usize,
) void {
    @atomicStore(VirtualCoreState, &self.state, .stopped, .seq_cst);
    @atomicStore(bool, &self.wfi_blocked, false, .seq_cst);
    self.pending_vseip.store(false, .release);
    self.pending_vfence.store(false, .release);
    self.pending_fence_i.store(false, .release);
    @atomicStore(bool, &self.is_queued, false, .release);
    self.setInRunTree(false);
    @atomicStore(usize, &self.queued_cpu_id, NO_CPU, .release);
    self.setRunningCpu(null);
    self.setBlockedCpu(null);
    @atomicStore(u64, &self.active_ticks, 0, .monotonic);
    @atomicStore(u64, &self.wait_ticks, 0, .monotonic);
    @atomicStore(u64, &self.last_queued_time, 0, .monotonic);
    @atomicStore(u64, &self.runqueue_entered_at, 0, .release);
    @atomicStore(u64, &self.last_dispatched_time, 0, .monotonic);
    @atomicStore(u64, &self.virtual_time, 0, .monotonic);
    self.timer_scheduled = false;
    self.timer_target = 0;
    @atomicStore(bool, &self.pending_ipi, false, .release);
    self.context = @splat(0);

    if (self.exec_path == .native) {
        self.exec_path.native.siselect = 0;
        self.configureNativeStateRaw(Ops.guestHgatp(self.guest), entry, dtb);
    } else {
        Ops.deinitEmulated(self);
        const e = &self.exec_path.emulated;
        e.entry = entry;
        e.dtb = dtb;
        e.exit_count = 0;
        e.preempt_pending.store(false, .release);
        self.configureEmulatedCpuContext();
    }
}

pub fn deinitWith(self: *VirtualCore, comptime Ops: type) void {
    @atomicStore(VirtualCoreState, &self.state, .stopped, .seq_cst);
    _ = @atomicRmw(bool, &self.wfi_blocked, .Xchg, false, .seq_cst);
    self.pending_vseip.store(false, .release);

    if (Ops.shouldWaitTeardown()) {
        if (self.getBlockedCpu()) |home_cpu| {
            if (Ops.pcoreFromId(home_cpu)) |cpu| {
                const prev = cpu.blocked_lock.lock();
                if (self.getBlockedCpu() == home_cpu) {
                    cpu.blocked_queue.remove(&self.blocked_node);
                    self.setBlockedCpu(null);
                }
                cpu.blocked_lock.unlock(prev);
            } else {
                self.setBlockedCpu(null);
            }
        }
        const my_cpu = Ops.currentCpuId();
        var spins: usize = 0;
        while (self.getRunningCpu()) |run_cpu| {
            if (run_cpu == my_cpu) break;
            Ops.serviceLocalShootdown();
            if ((spins % 1024) == 0) Ops.sendIpiToCpu(run_cpu);
            spins +%= 1;
            Ops.onDeinitSpin(self, spins);
        }
        while (@atomicLoad(bool, &self.is_queued, .acquire)) {
            Ops.serviceLocalShootdown();
            spins +%= 1;
            Ops.onDeinitSpin(self, spins);
        }
    }

    switch (self.exec_path) {
        .emulated => |*e| {
            Ops.deinitEmulated(self);
            e.vcpu = null;
            e.engine = null;
            e.slot_idx = null;
        },
        else => {},
    }
    // DSX-073: Scrub guest registers, FPU, vector, and CSR state.
    zeroWords(&self.context);
    zeroWords(&self.machine);
    zeroWords(&self.guest_state);
    zeroWords(&self.fp_state);
    zeroWords(&self.vec_state);
}

/// Folds remote `pending_vseip` into `hvip` on the owning hart (GAP-008).
pub fn drainPendingVseipWith(self: *VirtualCore, comptime Ops: type) void {
    if (self.exec_path != .native) return;
    const fold_vseip = if (Ops.guestHasHostPassthrough(self.guest))
        self.pending_vseip.load(.acquire)
    else
        self.pending_vseip.swap(false, .acq_rel);
    if (fold_vseip) {
        const v = self.getNativeMachine().hvip | riscv.HVIP.VSEIP;
        self.getNativeMachine().hvip = v;
        if (riscv.hasHExtension()) riscv.writeHvip(v);
    }
}

/// Executes any queued VS-stage TLB (`hfence.vvma`/`sfence.vma`) or
/// instruction-cache (`fence.i`) fence for this vCore (DSX-074).
pub fn servicePendingGuestFencesWith(
    self: *VirtualCore,
    comptime Ops: type,
) void {
    const need_vvma = self.pending_vfence.swap(false, .acq_rel);
    const need_fi = self.pending_fence_i.swap(false, .acq_rel);
    if (!need_vvma and !need_fi) return;
    if (self.exec_path == .emulated) {
        Ops.flushEmulatedEngine(self);
        return;
    }
    if (need_vvma) Ops.execHfenceVvma();
    if (need_fi) Ops.execFenceI();
}

pub fn tryWakeWith(self: *VirtualCore, comptime Ops: type) bool {
    const old = @cmpxchgStrong(
        bool,
        &self.wfi_blocked,
        true,
        false,
        .seq_cst,
        .seq_cst,
    );
    if (old != null) return false;

    if (self.getBlockedCpu()) |home_cpu| {
        if (Ops.pcoreFromId(home_cpu)) |home_pcpu| {
            const prev = home_pcpu.blocked_lock.lock();
            if (self.getBlockedCpu() == home_cpu) {
                home_pcpu.blocked_queue.remove(&self.blocked_node);
                self.setBlockedCpu(null);
            }
            home_pcpu.blocked_lock.unlock(prev);
        } else {
            self.setBlockedCpu(null);
        }
    }
    if (!Ops.guestIsValid(self.guest)) {
        @atomicStore(VirtualCoreState, &self.state, .stopped, .seq_cst);
        return false;
    }
    var cur_st = @atomicLoad(VirtualCoreState, &self.state, .seq_cst);
    while (true) {
        if (cur_st == .stopped) return false;
        if (cur_st == .ready) break;
        if (@cmpxchgStrong(
            VirtualCoreState,
            &self.state,
            cur_st,
            .ready,
            .seq_cst,
            .seq_cst,
        )) |obs| {
            cur_st = obs;
            continue;
        }
        break;
    }
    if (self.exec_path == .emulated) {
        const host_time = Ops.readTime();
        var cur_vt = @atomicLoad(u64, &self.virtual_time, .monotonic);
        while (host_time > cur_vt) {
            if (@cmpxchgStrong(
                u64,
                &self.virtual_time,
                cur_vt,
                host_time,
                .acq_rel,
                .monotonic,
            )) |obs| {
                cur_vt = obs;
                continue;
            }
            break;
        }
    }
    return true;
}
