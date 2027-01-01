// Virtual CPU core management.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const hal = @import("hal.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const dsa = @import("dsa.zig");
const guest = @import("guest.zig");
const pcore = @import("pcore.zig");
const native_emu = @import("emulation");
const glue = @import("emulation.zig");
pub const lifecycle = @import("vcore/lifecycle.zig");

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

const ProdVcoreOps = struct {
    pub fn guestHgatp(g: *guest.Guest) u64 {
        if (g.space.mode != .h_paging) return 0;
        if (g.space.paging) |*p| return p.hgatp(g.vmid);
        return 0;
    }
    pub fn guestIsValid(g: *const guest.Guest) bool {
        return @atomicLoad(guest.GuestState, &g.state, .acquire) == .valid;
    }
    pub fn guestHasHostPassthrough(g: *const guest.Guest) bool {
        return g.hasHostPassthrough();
    }
    pub fn deinitEmulated(vc: *VirtualCore) void {
        glue.deinit(vc);
    }
    pub fn shouldWaitTeardown() bool {
        return !builtin.is_test;
    }
    pub fn currentCpuId() usize {
        return riscv.getCPUContext().cpu_core_id;
    }
    pub fn pcoreFromId(cpu_id: usize) ?*riscv.CpuContext {
        return pcore.fromId(cpu_id);
    }
    pub fn serviceLocalShootdown() void {
        pcore.serviceLocalStage2Shootdown();
    }
    pub fn sendIpiToCpu(cpu_id: usize) void {
        pcore.sendIpiToCpu(cpu_id);
    }
    pub fn onDeinitSpin(_: *VirtualCore, _: usize) void {
        std.atomic.spinLoopHint();
    }
    pub fn flushEmulatedEngine(vc: *VirtualCore) void {
        if (vc.exec_path.emulated.engine) |eng| {
            eng.tlb.flush();
            eng.cache.flush();
        }
    }
    pub fn execHfenceVvma() void {
        if (builtin.is_test) {
            test_hfence_vvma_count += 1;
        } else if (riscv.hasHExtension()) {
            if (comptime hal.backend == .native) {
                asm volatile ("hfence.vvma");
            }
        } else {
            riscv.sfenceVma();
        }
    }
    pub fn execFenceI() void {
        if (builtin.is_test) {
            test_fence_i_count += 1;
        } else {
            riscv.csr.flushIcache();
        }
    }
    pub fn readTime() u64 {
        return riscv.readTime();
    }
};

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
        if (comptime hal.backend == .native) {
            asm volatile ("mv %[g], gp"
                : [g] "=r" (hypervisor_gp),
            );
        }
        return hypervisor_gp;
    }

    /// Configures architectural native RISC-V vCore start state with an
    /// explicit `hgatp_val`, scrubbing all GPRs before setting `a0` and `a1`.
    pub fn configureNativeStateRaw(
        self: *VirtualCore,
        hgatp_val: u64,
        entry: usize,
        arg1: usize,
    ) void {
        const fs_bits: u64 = if (riscv.riscv_guest_fs_supported)
            riscv.MSTATUS.FS_DIRTY
        else
            0;
        self.context = @splat(0);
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

    pub fn configureNativeState(
        self: *VirtualCore,
        entry: usize,
        arg1: usize,
    ) void {
        self.configureNativeStateRaw(
            ProdVcoreOps.guestHgatp(self.guest),
            entry,
            arg1,
        );
    }

    pub fn configureEmulatedCpuContext(self: *VirtualCore) void {
        self.context = @splat(0);
        self.machine = std.mem.zeroes(riscv.MachineState);
        self.guest_state = std.mem.zeroes(riscv.GuestState);
        self.guest_state.vstimecmp = riscv.TIMER_INFINITY;
        self.fp_state = .{};
        self.vec_state = .{};
        self.context[@backingInt(riscv.Register.gp)] = readHostGp();
        self.context[@backingInt(riscv.Register.a0)] = @intFromPtr(self);
    }

    /// Initializes a VirtualCore without dereferencing a full `guest.Guest`
    /// struct so CBMC can prove native & emulated initialization directly.
    pub fn initRaw(
        id: VirtualCoreID,
        parent: *guest.Guest,
        guest_id: usize,
        target_arch: guest.TargetArch,
        hgatp_val: u64,
        entry: usize,
        dtb: usize,
        priority: Priority,
    ) VirtualCore {
        var vc = VirtualCore{
            .id = id,
            .guest = parent,
            .guest_id = guest_id,
            .priority = priority,
            .weight = if (priority == .high) WEIGHT_HIGH else WEIGHT_NORMAL,
        };

        if (target_arch == .riscv64) {
            vc.exec_path = .{ .native = .{
                .siselect = 0,
                .required_extensions = riscv.IsaExtension.i,
            } };
            vc.configureNativeStateRaw(hgatp_val, entry, dtb);
        } else {
            vc.configureEmulatedCpuContext();
            vc.exec_path = .{ .emulated = .{
                .vcpu = null,
                .engine = null,
                .target_arch = target_arch,
                .entry = entry,
                .dtb = dtb,
            } };
        }

        vc.scheduler_node = .{ .contents = undefined };
        return vc;
    }

    pub fn initChecked(
        id: VirtualCoreID,
        parent: *guest.Guest,
        entry: usize,
        dtb: usize,
        priority: Priority,
    ) !VirtualCore {
        return initRaw(
            id,
            parent,
            parent.id,
            parent.target_arch,
            ProdVcoreOps.guestHgatp(parent),
            entry,
            dtb,
            priority,
        );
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

    pub fn resetWith(
        self: *VirtualCore,
        comptime Ops: type,
        entry: usize,
        dtb: usize,
    ) void {
        lifecycle.resetWith(self, Ops, entry, dtb);
    }

    pub fn reset(self: *VirtualCore, entry: usize, dtb: usize) void {
        lifecycle.resetWith(self, ProdVcoreOps, entry, dtb);
    }

    pub fn deinitWith(self: *VirtualCore, comptime Ops: type) void {
        lifecycle.deinitWith(self, Ops);
    }

    pub fn deinit(self: *VirtualCore) void {
        lifecycle.deinitWith(self, ProdVcoreOps);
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

    pub fn drainPendingVseipWith(self: *VirtualCore, comptime Ops: type) void {
        lifecycle.drainPendingVseipWith(self, Ops);
    }

    pub fn drainPendingVseip(self: *VirtualCore) void {
        lifecycle.drainPendingVseipWith(self, ProdVcoreOps);
    }

    pub fn servicePendingGuestFencesWith(
        self: *VirtualCore,
        comptime Ops: type,
    ) void {
        lifecycle.servicePendingGuestFencesWith(self, Ops);
    }

    pub fn servicePendingGuestFences(self: *VirtualCore) void {
        lifecycle.servicePendingGuestFencesWith(self, ProdVcoreOps);
    }

    pub fn tryWakeWith(self: *VirtualCore, comptime Ops: type) bool {
        return lifecycle.tryWakeWith(self, Ops);
    }

    pub fn tryWake(self: *VirtualCore) bool {
        return lifecycle.tryWakeWith(self, ProdVcoreOps);
    }
};

test "vcore module declarations" {
    _ = lifecycle;
    _ = @import("vcore/tests.zig");
    std.testing.refAllDecls(@This());
}
