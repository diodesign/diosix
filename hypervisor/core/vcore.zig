// Virtual CPU core management.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const dsa = @import("dsa.zig");
const guest = @import("guest.zig");
const pcore = @import("pcore.zig");
const physmem = @import("physmem.zig");
const native_emu = @import("emulation");
const glue = @import("emulation.zig");

pub const VirtualCoreID = usize;
pub const NO_CPU: usize = std.math.maxInt(usize);
pub var test_hfence_vvma_count: usize = 0;
pub var test_fence_i_count: usize = 0;

pub const Priority = enum { high, normal };
pub const VirtualCoreState = enum {
    running,
    ready,
    stopped,
    blocked,

    pub const uninitialized = VirtualCoreState.stopped;
};
pub const VirtualCoreType = enum { native, emulated };

pub const WEIGHT_HIGH: u32 = 2048;
pub const WEIGHT_NORMAL: u32 = 1024;

pub const HEDELEG_GUEST_DELEGATE: usize = riscv.HEDELEG_DELEGATED;
pub const HIDELEG_VS_INTERRUPTS: usize = riscv.HIDELEG_DELEGATED;

pub fn compareSchedulerVcores(a: *VirtualCore, b: *VirtualCore) i8 {
    if (a == b) return 0;
    const va = @atomicLoad(u64, &a.vruntime, .monotonic);
    const vb = @atomicLoad(u64, &b.vruntime, .monotonic);
    if (va != vb) {
        return if (va < vb) -1 else 1;
    }
    if (a.guest_id != b.guest_id) {
        return if (a.guest_id < b.guest_id) -1 else 1;
    }
    if (a.id != b.id) {
        return if (a.id < b.id) -1 else 1;
    }
    return if (@intFromPtr(a) < @intFromPtr(b)) -1 else 1;
}

pub const SchedulerTree = dsa.RedBlackTree(
    *VirtualCore,
    compareSchedulerVcores,
);

// Represents a virtual CPU core's context and state.
pub const VirtualCore = struct {
    id: VirtualCoreID,
    guest: *guest.Guest,
    guest_id: usize,
    state: VirtualCoreState = .stopped,
    context: riscv.ThreadContext = @splat(0),
    machine: riscv.MachineState = undefined,
    guest_state: riscv.GuestState = undefined,
    fp_state: riscv.FpState = .{},
    vec_state: riscv.VectorState = .{},

    exec_path: union(VirtualCoreType) {
        native: struct {
            required_extensions: usize,
            siselect: usize,
        },
        emulated: struct {
            vcpu: ?*native_emu.VCpu = null,
            engine: ?*native_emu.Engine = null,
            slot_idx: ?usize = null,
            target_arch: guest.TargetArch,
            entry: usize,
            dtb: usize,
            exit_count: u64 = 0,
            preempt_pending: std.atomic.Value(bool) =
                std.atomic.Value(bool).init(false),
        },
    } = undefined,

    timer_scheduled: bool = false,
    timer_target: u64 = 0,
    virtual_time: u64 = 0,
    running_cpu_id: usize = NO_CPU,
    wfi_blocked: bool = false,
    pending_ipi: bool = false,
    pending_vseip: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    pending_vfence: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    pending_fence_i: std.atomic.Value(bool) =
        std.atomic.Value(bool).init(false),
    is_queued: bool = false,
    in_run_tree: bool = false,
    queued_cpu_id: usize = NO_CPU,
    blocked_cpu_id: usize = NO_CPU,

    priority: Priority,
    vruntime: u64 = 0,
    weight: u32,
    last_queued_time: u64 = 0,
    runqueue_entered_at: u64 = 0,
    last_dispatched_time: u64 = 0,
    active_ticks: u64 = 0,
    wait_ticks: u64 = 0,

    scheduler_node: SchedulerTree.Node = undefined,
    blocked_node: dsa.LinkedList(*anyopaque).Node = undefined,
    lookup_next: ?*VirtualCore = null,

    fn readHostGp() usize {
        var hypervisor_gp: usize = 0;
        if (comptime !builtin.is_test) {
            asm volatile ("mv %[g], gp"
                : [g] "=r" (hypervisor_gp),
            );
        }
        return hypervisor_gp;
    }

    pub fn configureNativeState(
        self: *VirtualCore,
        entry: usize,
        arg1: usize,
    ) void {
        const hgatp_val = if (self.guest.space.mode == .h_paging)
            (if (self.guest.space.paging) |*p|
                p.hgatp(self.guest.vmid)
            else
                0)
        else
            0;
        const fs_bits: u64 = if (riscv.riscv_guest_fs_supported)
            riscv.MSTATUS.FS_DIRTY
        else
            0;
        self.machine = .{
            .mepc = entry,
            .mstatus = riscv.MSTATUS.MPP_SUPERVISOR | riscv.MSTATUS.MPIE |
                riscv.MSTATUS.MPV | fs_bits,
            .hstatus = riscv.HSTATUS.SPV | riscv.HSTATUS.SPVP,
            .hgatp = hgatp_val,
            .hedeleg = HEDELEG_GUEST_DELEGATE,
            .hideleg = HIDELEG_VS_INTERRUPTS,
            .hvip = 0,
        };
        self.guest_state = std.mem.zeroes(riscv.GuestState);
        self.guest_state.vsstatus = riscv.SSTATUS.SPIE | fs_bits;
        self.guest_state.vstimecmp = riscv.TIMER_INFINITY;
        self.guest_state.vsenvcfg =
            riscv.ENVCFG.STCE | riscv.ENVCFG.CACHE_OPS_ALL;
        self.context[@backingInt(riscv.Register.a0)] = self.id;
        self.context[@backingInt(riscv.Register.a1)] = arg1;
        self.fp_state = .{};
        self.vec_state = .{};
    }

    fn configureEmulatedCpuContext(self: *VirtualCore) void {
        self.machine = std.mem.zeroes(riscv.MachineState);
        self.guest_state = std.mem.zeroes(riscv.GuestState);
        self.guest_state.vstimecmp = riscv.TIMER_INFINITY;
        self.fp_state = .{};
        self.vec_state = .{};
        self.context[@backingInt(riscv.Register.gp)] = readHostGp();
        self.context[@backingInt(riscv.Register.a0)] = @intFromPtr(self);
    }

    pub fn initChecked(
        id: VirtualCoreID,
        parent: *guest.Guest,
        entry: usize,
        dtb: usize,
        priority: Priority,
    ) !VirtualCore {
        var vc = VirtualCore{
            .id = id,
            .guest = parent,
            .guest_id = parent.id,
            .priority = priority,
            .weight = if (priority == .high) WEIGHT_HIGH else WEIGHT_NORMAL,
        };

        if (parent.target_arch == .riscv64) {
            vc.exec_path = .{ .native = .{
                .siselect = 0,
                .required_extensions = riscv.IsaExtension.i,
            } };
            vc.configureNativeState(entry, dtb);
        } else {
            vc.configureEmulatedCpuContext();
            vc.exec_path = .{ .emulated = .{
                .vcpu = null,
                .engine = null,
                .target_arch = parent.target_arch,
                .entry = entry,
                .dtb = dtb,
            } };
        }

        vc.scheduler_node = .{ .contents = undefined };
        return vc;
    }

    pub fn init(
        id: VirtualCoreID,
        parent: *guest.Guest,
        entry: usize,
        dtb: usize,
        priority: Priority,
    ) VirtualCore {
        return initChecked(id, parent, entry, dtb, priority) catch
            @panic("Failed to initialize VirtualCore");
    }

    pub inline fn getState(self: *const VirtualCore) VirtualCoreState {
        return @atomicLoad(VirtualCoreState, &self.state, .seq_cst);
    }

    pub inline fn setState(self: *VirtualCore, st: VirtualCoreState) void {
        @atomicStore(VirtualCoreState, &self.state, st, .seq_cst);
    }

    pub inline fn getRunningCpu(self: *const VirtualCore) ?usize {
        const cpu = @atomicLoad(usize, &self.running_cpu_id, .seq_cst);
        return if (cpu == NO_CPU) null else cpu;
    }

    pub inline fn setRunningCpu(self: *VirtualCore, cpu: ?usize) void {
        const val: usize = cpu orelse NO_CPU;
        @atomicStore(usize, &self.running_cpu_id, val, .seq_cst);
    }

    pub inline fn getBlockedCpu(self: *const VirtualCore) ?usize {
        const cpu = @atomicLoad(usize, &self.blocked_cpu_id, .acquire);
        return if (cpu == NO_CPU) null else cpu;
    }

    pub inline fn setBlockedCpu(self: *VirtualCore, cpu: ?usize) void {
        const val: usize = cpu orelse NO_CPU;
        @atomicStore(usize, &self.blocked_cpu_id, val, .release);
    }

    pub inline fn isInRunTree(self: *const VirtualCore) bool {
        return @atomicLoad(bool, &self.in_run_tree, .acquire);
    }

    pub inline fn setInRunTree(self: *VirtualCore, in_tree: bool) void {
        @atomicStore(bool, &self.in_run_tree, in_tree, .release);
    }

    pub fn reset(self: *VirtualCore, entry: usize, dtb: usize) void {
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
        @atomicStore(u64, &self.last_dispatched_time, 0, .monotonic);
        self.timer_scheduled = false;
        self.timer_target = 0;
        @atomicStore(bool, &self.pending_ipi, false, .release);
        self.context = @splat(0);

        if (self.exec_path == .native) {
            self.configureNativeState(entry, dtb);
        } else {
            glue.deinit(self);
            const e = &self.exec_path.emulated;
            e.entry = entry;
            e.dtb = dtb;
            e.exit_count = 0;
            e.preempt_pending.store(false, .release);
            self.configureEmulatedCpuContext();
        }
    }

    pub fn deinit(self: *VirtualCore) void {
        @atomicStore(VirtualCoreState, &self.state, .stopped, .seq_cst);
        _ = @atomicRmw(bool, &self.wfi_blocked, .Xchg, false, .seq_cst);
        self.pending_vseip.store(false, .release);

        if (!builtin.is_test) {
            if (self.getBlockedCpu()) |home_cpu| {
                if (pcore.fromId(home_cpu)) |cpu| {
                    const prev = cpu.blocked_lock.lock();
                    if (self.getBlockedCpu() == home_cpu) {
                        cpu.blocked_queue.remove(&self.blocked_node);
                        self.setBlockedCpu(null);
                    }
                    cpu.blocked_lock.unlock(prev);
                }
            }
            const my_cpu = riscv.getCPUContext().cpu_core_id;
            var spins: usize = 0;
            while (self.getRunningCpu()) |run_cpu| {
                if (run_cpu == my_cpu) break;
                pcore.serviceLocalStage2Shootdown();
                if ((spins % 1024) == 0) pcore.sendIpiToCpu(run_cpu);
                spins +%= 1;
                std.atomic.spinLoopHint();
            }
            while (@atomicLoad(bool, &self.is_queued, .acquire)) {
                pcore.serviceLocalStage2Shootdown();
                std.atomic.spinLoopHint();
            }
        }

        switch (self.exec_path) {
            .emulated => |*e| {
                glue.deinit(self);
                e.vcpu = null;
                e.engine = null;
                e.slot_idx = null;
            },
            else => {},
        }
        // DSX-073: Scrub guest registers, FPU, vector, and CSR state.
        std.crypto.secureZero(u8, std.mem.asBytes(&self.context));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.machine));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.guest_state));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.fp_state));
        std.crypto.secureZero(u8, std.mem.asBytes(&self.vec_state));
    }

    pub fn requiredExtensions(self: *const VirtualCore) usize {
        return if (self.exec_path == .native)
            self.exec_path.native.required_extensions
        else
            0;
    }
    pub fn getNativeSiselect(self: *VirtualCore) *usize {
        return &self.exec_path.native.siselect;
    }
    pub inline fn getNativeContext(self: *VirtualCore) *riscv.ThreadContext {
        return &self.context;
    }
    pub inline fn getNativeMachine(self: *VirtualCore) *riscv.MachineState {
        return &self.machine;
    }
    pub inline fn getNativeGuestState(self: *VirtualCore) *riscv.GuestState {
        return &self.guest_state;
    }
    pub fn getGuest(self: *VirtualCore) *guest.Guest {
        return self.guest;
    }

    /// Folds remote `pending_vseip` into `hvip` on the owning hart (GAP-008).
    pub fn drainPendingVseip(self: *VirtualCore) void {
        if (self.exec_path != .native) return;
        const fold_vseip = if (self.guest.hasHostPassthrough())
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
    pub fn servicePendingGuestFences(self: *VirtualCore) void {
        const need_vvma = self.pending_vfence.swap(false, .acq_rel);
        const need_fi = self.pending_fence_i.swap(false, .acq_rel);
        if (!need_vvma and !need_fi) return;
        if (self.exec_path == .emulated) {
            if (self.exec_path.emulated.engine) |eng| {
                eng.tlb.flush();
                eng.cache.flush();
            }
            return;
        }
        if (need_vvma) {
            if (builtin.is_test) {
                test_hfence_vvma_count += 1;
            } else if (riscv.hasHExtension()) {
                asm volatile ("hfence.vvma");
            } else {
                riscv.sfenceVma();
            }
        }
        if (need_fi) {
            if (builtin.is_test) {
                test_fence_i_count += 1;
            } else {
                riscv.csr.flushIcache();
            }
        }
    }
    pub fn tryWake(self: *VirtualCore) bool {
        const old = @cmpxchgStrong(
            bool,
            &self.wfi_blocked,
            true,
            false,
            .seq_cst,
            .seq_cst,
        );
        if (old == null) {
            if (self.getBlockedCpu()) |home_cpu| {
                if (pcore.fromId(home_cpu)) |home_pcpu| {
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
            if (@atomicLoad(guest.GuestState, &self.guest.state, .acquire) !=
                .valid)
            {
                @atomicStore(VirtualCoreState, &self.state, .stopped, .seq_cst);
                return false;
            }
            @atomicStore(VirtualCoreState, &self.state, .ready, .seq_cst);
            if (self.exec_path == .emulated) {
                const host_time = riscv.readTime();
                const cur_vt = @atomicLoad(u64, &self.virtual_time, .monotonic);
                if (host_time > cur_vt) {
                    @atomicStore(
                        u64,
                        &self.virtual_time,
                        host_time,
                        .monotonic,
                    );
                }
            }
            return true;
        }
        return false;
    }
};

test "virtual core initialization and emulated state cleanup" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const id: VirtualCoreID = 42;
    var phys_test = try physmem.initForTest(alloc, 2048);
    defer phys_test.deinit();
    const parent =
        try guest.createGuest(alloc, false, false, null, 0, 0, 0, .riscv64);
    defer parent.deinit();
    const vc = try VirtualCore.initChecked(id, parent, 0x8000, 0x9000, .normal);
    try t.expectEqual(id, vc.id);
    try t.expectEqual(parent.id, vc.guest_id);
    try t.expectEqual(@as(usize, 0x8000), vc.machine.mepc);
    const a1_i = @backingInt(riscv.Register.a1);
    const a0_i = @backingInt(riscv.Register.a0);
    try t.expectEqual(@as(usize, 0x9000), vc.context[a1_i]);
    try t.expectEqual(id, vc.context[a0_i]);
    try t.expectEqual(@as(u32, 1024), vc.weight);
    try t.expectEqual(@as(u64, 0), vc.vruntime);
    const base: usize = 0x80000000;
    const emu_guest = try guest.createGuest(
        alloc,
        false,
        false,
        null,
        base,
        base,
        0x1000,
        .riscv32,
    );
    defer emu_guest.deinit();
    const free_before = physmem.getFreeRamBytes();
    var emu_vc =
        try VirtualCore.initChecked(0, emu_guest, 0x8000, 0x9000, .normal);
    try t.expectEqual(free_before, physmem.getFreeRamBytes());
    // DSX-073: VirtualCore.deinit() zeroes all register & FP/vec state.
    emu_vc.context[5] = 0xfeed_face_dead_beef;
    emu_vc.fp_state.fregs[0] = 0x1122_3344_5566_7788;
    @memset(&emu_vc.vec_state.vregs, 0xaa);
    emu_vc.guest_state.vsscratch = 0x9988_7766;
    emu_vc.deinit();
    try t.expectEqual(free_before, physmem.getFreeRamBytes());
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&emu_vc.context), 0));
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&emu_vc.fp_state), 0));
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&emu_vc.vec_state), 0));
    try t.expect(std.mem.allEqual(u8, std.mem.asBytes(&emu_vc.guest_state), 0));
}
