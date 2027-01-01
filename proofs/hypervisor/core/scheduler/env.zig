// Shared lightweight symbolic scheduler environment and 2-slot ordered
// runqueue model for scheduler engine proofs
// (`hypervisor/core/scheduler/engine.zig`, INV-SCH-006..009).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const guest = hv.guest;
const vcore = hv.vcore;
const engine = hv.scheduler_engine;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const VCoreState = vcore.VirtualCoreState;

pub const MockSchedVcore = struct {
    id: usize = 0,
    guest: *guest.Guest = undefined,
    guest_id: usize = 0,
    state: VCoreState = .ready,
    exec_path: vcore.VirtualCoreType = .native,
    required_ext: usize = riscv.IsaExtension.i,
    running_cpu_id: usize = vcore.NO_CPU,
    wfi_blocked: bool = false,
    is_queued: bool = false,
    in_run_tree: bool = false,
    queued_cpu_id: usize = vcore.NO_CPU,
    vruntime: u64 = 0,
    last_queued_time: u64 = 0,
    runqueue_entered_at: u64 = 0,
    last_dispatched_time: u64 = 0,
    wait_ticks: u64 = 0,

    pub inline fn getState(self: *const MockSchedVcore) VCoreState {
        return @atomicLoad(VCoreState, &self.state, .seq_cst);
    }
    pub inline fn setState(self: *MockSchedVcore, st: VCoreState) void {
        @atomicStore(VCoreState, &self.state, st, .seq_cst);
    }
    pub inline fn getRunningCpu(self: *const MockSchedVcore) ?usize {
        const cpu = @atomicLoad(usize, &self.running_cpu_id, .seq_cst);
        return if (cpu == vcore.NO_CPU) null else cpu;
    }
    pub inline fn setRunningCpu(self: *MockSchedVcore, cpu: ?usize) void {
        const v = cpu orelse vcore.NO_CPU;
        @atomicStore(usize, &self.running_cpu_id, v, .seq_cst);
    }
    pub inline fn isInRunTree(self: *const MockSchedVcore) bool {
        return @atomicLoad(bool, &self.in_run_tree, .acquire);
    }
    pub inline fn setInRunTree(self: *MockSchedVcore, in_tree: bool) void {
        @atomicStore(bool, &self.in_run_tree, in_tree, .release);
    }
    pub fn requiredExtensions(self: *const MockSchedVcore) usize {
        return if (self.exec_path == .native) self.required_ext else 0;
    }
};

pub const MockSchedCpu = struct {
    cpu_core_id: usize = 0,
    hardware_hart_id: usize = 0,
    run_queue_count: usize = 0,
    active_vcore: ?*anyopaque = null,
    trap_count: usize = 0,
    in_emulation_runner: bool = false,

    pub inline fn loadActiveVcore(self: *const MockSchedCpu) ?*anyopaque {
        return @atomicLoad(?*anyopaque, &self.active_vcore, .acquire);
    }
    pub inline fn storeActiveVcore(self: *MockSchedCpu, vc: ?*anyopaque) void {
        @atomicStore(?*anyopaque, &self.active_vcore, vc, .release);
    }
};

fn compareMockVcores(a: *const MockSchedVcore, b: *const MockSchedVcore) i8 {
    if (a.id == b.id) return 0;
    if (a.vruntime != b.vruntime) return if (a.vruntime < b.vruntime) -1 else 1;
    if (a.guest_id != b.guest_id) return if (a.guest_id < b.guest_id) -1 else 1;
    return if (a.id < b.id) -1 else 1;
}

const EMPTY_SLOT: u8 = 0xff;

fn nodeById(id: u8) ?*MockOrderedTree.Node {
    if (id == 0) return &sched_node0;
    if (id == 1) return &sched_node1;
    return null;
}

// Loop-free exact 2-slot ascending-order runqueue model matching
// `vcore.compareSchedulerVcores` (RedBlackTree itself is exhaustively proved
// in `mmode-rbtree-{insert,remove}`). Uses small integer slot IDs so CBMC
// never bit-blasts symbolic pointer equalities in propositional reduction.
pub const MockOrderedTree = struct {
    pub const Node = struct {
        contents: *MockSchedVcore = undefined,
    };
    slots: [2]u8 = .{ EMPTY_SLOT, EMPTY_SLOT },
    len: usize = 0,

    pub fn init(self: *MockOrderedTree) void {
        self.slots = .{ EMPTY_SLOT, EMPTY_SLOT };
        self.len = 0;
    }

    pub fn insert(self: *MockOrderedTree, node: *Node) void {
        const nid: u8 = @intCast(node.contents.id);
        ziguard.assert(self.len < 2, "INV-SCH-006: mock tree capacity");
        if (self.len == 0) {
            self.slots[0] = nid;
            self.len = 1;
        } else {
            const s0 = self.slots[0];
            ziguard.assert(
                s0 != nid,
                "INV-SCH-007: duplicate node insert into run tree",
            );
            const s0_vc = schedVcAt(s0);
            if (compareMockVcores(node.contents, s0_vc) < 0) {
                self.slots[0] = nid;
                self.slots[1] = s0;
            } else {
                self.slots[1] = nid;
            }
            self.len = 2;
        }
    }

    pub fn remove(self: *MockOrderedTree, node: *Node) void {
        const nid: u8 = @intCast(node.contents.id);
        if (self.len >= 1 and self.slots[0] == nid) {
            self.slots[0] = self.slots[1];
            self.slots[1] = EMPTY_SLOT;
            self.len -= 1;
        } else if (self.len >= 2 and self.slots[1] == nid) {
            self.slots[1] = EMPTY_SLOT;
            self.len -= 1;
        } else {
            ziguard.assert(false, "INV-SCH-007: remove of absent node");
        }
    }

    pub fn findMin(self: *const MockOrderedTree) ?*Node {
        return nodeById(self.slots[0]);
    }

    pub fn findNext(self: *const MockOrderedTree, node: *Node) ?*Node {
        const nid: u8 = @intCast(node.contents.id);
        if (self.slots[0] == nid) return nodeById(self.slots[1]);
        return null;
    }
};

pub const MockSchedState = engine.SchedulerStateOf(MockOrderedTree);

pub const MockSchedGuest = struct {
    valid: bool = true,
    host_passthrough: bool = false,
    within_quota: bool = true,
};

pub var sg: [2]MockSchedGuest = .{ .{}, .{} };
var sg_anchors: [2]u64 align(@alignOf(guest.Guest)) = .{ 0, 0 };
pub var sched_vc0: MockSchedVcore = .{};
pub var sched_vc1: MockSchedVcore = .{};
var sched_node0: MockOrderedTree.Node = .{};
var sched_node1: MockOrderedTree.Node = .{};
pub fn schedVcAt(idx: usize) *MockSchedVcore {
    return if (idx == 0) &sched_vc0 else &sched_vc1;
}
pub fn guestPtr(idx: usize) *guest.Guest {
    return @ptrCast(&sg_anchors[idx]);
}
pub fn mockOf(g: *const guest.Guest) *MockSchedGuest {
    if (g == guestPtr(0)) return &sg[0];
    if (g == guestPtr(1)) return &sg[1];
    ziguard.assert(false, "INV-SCH-006: unknown guest pointer");
    unreachable;
}

pub const SchedEnv = struct {
    gstate: MockSchedState = .{},
    min_vr: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    qhint: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    local_tree: MockOrderedTree = .{},
    remote_tree: MockOrderedTree = .{},
    local_cpu: MockSchedCpu = .{},
    remote_cpu: MockSchedCpu = .{ .cpu_core_id = 1, .hardware_hart_id = 1 },
    now: u64 = 100,
    misa: usize = riscv.IsaExtension.i,
    idle_other: bool = false,
    global_locked: bool = false,
    run_locked: bool = false,
    wake_calls: u8 = 0,
    ipi_calls: u8 = 0,
    last_ipi_cpu: usize = vcore.NO_CPU,
    account_calls: u8 = 0,
    account_while_running_ok: bool = true,
    ctx_switch_calls: u8 = 0,
    last_switched: ?*MockSchedVcore = null,
    emu_runner_calls: u8 = 0,
};

pub var state: SchedEnv = .{};

pub const MockScanOps = struct {
    pub const Tree = MockOrderedTree;
    pub const VCore = MockSchedVcore;
    pub const Cpu = MockSchedCpu;

    pub fn isGuestValid(g: *const guest.Guest) bool {
        return mockOf(g).valid;
    }
    pub fn enforcePassthroughAffinity(_: *const guest.Guest) bool {
        return false;
    }
    pub fn hasKnownHartId(_: usize) bool {
        return false;
    }
    pub fn onlineCoreCount() usize {
        return 2;
    }
    pub fn isWithinQuotaForScan(g: *guest.Guest, _: u64) bool {
        return mockOf(g).within_quota;
    }
};

pub const LocalTargetMode = enum { none, self, remote };

pub fn MockSchedOpsOf(
    comptime target_mode: LocalTargetMode,
    comptime race_invalidate: bool,
) type {
    return struct {
        pub const ScanOps = MockScanOps;
        pub const VCore = MockSchedVcore;
        pub const Cpu = MockSchedCpu;

        pub fn isGuestValid(g: *const guest.Guest) bool {
            return mockOf(g).valid;
        }
        pub fn guestHasHostPassthrough(g: *const guest.Guest) bool {
            return mockOf(g).host_passthrough;
        }
        pub fn minVruntime() *std.atomic.Value(u64) {
            return &state.min_vr;
        }
        pub fn queuedHint() *std.atomic.Value(usize) {
            return &state.qhint;
        }
        pub fn readTime() u64 {
            return state.now;
        }
        pub fn readMisa() usize {
            return state.misa;
        }
        pub fn currentCore() *MockSchedCpu {
            return &state.local_cpu;
        }
        pub fn pcoreFromId(id: usize) ?*MockSchedCpu {
            if (id == state.local_cpu.cpu_core_id) return &state.local_cpu;
            if (comptime target_mode == .remote) {
                if (id == state.remote_cpu.cpu_core_id) {
                    return &state.remote_cpu;
                }
            }
            return null;
        }
        pub fn selectLocalTarget(
            _: *MockSchedVcore,
            pc: *MockSchedCpu,
        ) ?*MockSchedCpu {
            return switch (target_mode) {
                .none => null,
                .self => pc,
                .remote => &state.remote_cpu,
            };
        }
        pub fn lockRun(_: *MockSchedCpu) usize {
            ziguard.assert(!state.run_locked, "INV-SCH-006: rec run_lock");
            state.run_locked = true;
            if (race_invalidate) {
                sg[0].valid = false;
                sg[1].valid = false;
            }
            return 0;
        }
        pub fn unlockRun(_: *MockSchedCpu, _: usize) void {
            ziguard.assert(state.run_locked, "INV-SCH-006: bad unlockRun");
            state.run_locked = false;
        }
        pub fn getRunTree(pc: *MockSchedCpu) *MockOrderedTree {
            if (comptime target_mode == .remote) {
                if (pc.cpu_core_id == state.remote_cpu.cpu_core_id) {
                    return &state.remote_tree;
                }
            }
            return &state.local_tree;
        }
        pub fn vcoreNode(vc: *MockSchedVcore) *MockOrderedTree.Node {
            if (vc.id == 0) return &sched_node0;
            if (vc.id == 1) return &sched_node1;
            ziguard.assert(false, "INV-SCH-006: unknown vCore id");
            unreachable;
        }
        pub fn shouldSendRemoteLocalIpi(
            lpc: *MockSchedCpu,
            pc: *MockSchedCpu,
        ) bool {
            return lpc.cpu_core_id != pc.cpu_core_id;
        }
        pub fn sendIpiToCpu(cpu_id: usize) void {
            state.ipi_calls +|= 1;
            state.last_ipi_cpu = cpu_id;
        }
        pub fn lockGlobal() usize {
            ziguard.assert(
                !state.global_locked and !state.run_locked,
                "INV-SCH-006: lock order violation (global beneath run_lock)",
            );
            state.global_locked = true;
            if (race_invalidate) {
                sg[0].valid = false;
                sg[1].valid = false;
            }
            return 0;
        }
        pub fn unlockGlobal(_: usize) void {
            ziguard.assert(
                state.global_locked and !state.run_locked,
                "INV-SCH-006: unlockGlobal while run_lock held or unlocked",
            );
            state.global_locked = false;
        }
        pub fn globalState() *MockSchedState {
            return &state.gstate;
        }
        pub fn shouldWakeRemotePassthrough(
            _: *MockSchedVcore,
            _: *MockSchedCpu,
        ) bool {
            return false;
        }
        pub fn wakeIdleCores() void {
            ziguard.assert(
                !state.global_locked and !state.run_locked,
                "INV-SCH-006: wakeIdleCores called while holding lock",
            );
            state.wake_calls +|= 1;
        }
        pub fn hasIdleOtherCore() bool {
            ziguard.assert(
                !state.global_locked and !state.run_locked,
                "INV-SCH-006: hasIdleOtherCore sampled under lock",
            );
            return state.idle_other;
        }
        pub fn accountRuntime(vc: *MockSchedVcore) void {
            state.account_calls +|= 1;
            if (vc.getRunningCpu() != state.local_cpu.cpu_core_id) {
                state.account_while_running_ok = false;
            }
            vc.vruntime +|= 10;
        }
        pub fn contextSwitch(vc: *MockSchedVcore) void {
            state.ctx_switch_calls +|= 1;
            state.last_switched = vc;
            state.local_cpu.storeActiveVcore(vc);
            vc.setRunningCpu(state.local_cpu.cpu_core_id);
            vc.setState(.running);
        }
        pub fn runEmulatedSMode(_: *MockSchedVcore) void {
            state.emu_runner_calls +|= 1;
        }
        pub fn sameVcore(
            a: *const MockSchedVcore,
            b: *const MockSchedVcore,
        ) bool {
            return a.id == b.id;
        }
    };
}

pub const GlobalOps = MockSchedOpsOf(.none, false);
pub const LocalOps = MockSchedOpsOf(.self, false);
pub const RemoteLocalOps = MockSchedOpsOf(.remote, false);
pub const RaceGlobalOps = MockSchedOpsOf(.none, true);
pub const RaceLocalOps = MockSchedOpsOf(.self, true);
pub fn initEnv() void {
    state = .{};
    sg = .{ .{}, .{} };
}
pub fn initSchedVc(vc: *MockSchedVcore, id: usize, gid: usize, emu: bool) void {
    vc.* = .{
        .id = id,
        .guest = guestPtr(gid),
        .guest_id = gid,
        .exec_path = if (emu) .emulated else .native,
    };
}

pub fn assertConservation() void {
    ziguard.assert(
        !state.global_locked and !state.run_locked,
        "INV-SCH-006: scheduler locks must be released after every operation",
    );
    var queued_cnt: usize = 0;
    var local_cnt: usize = 0;
    var remote_cnt: usize = 0;
    var global_cnt: usize = 0;
    inline for (0..2) |i| {
        const vc = schedVcAt(i);
        const q = vc.is_queued;
        const in_t = vc.isInRunTree();
        ziguard.assert(
            q == in_t,
            "INV-SCH-007: is_queued matches in_run_tree at quiescent boundary",
        );
        ziguard.assert(
            !(q and vc.getRunningCpu() != null),
            "INV-SCH-007: vCore never simultaneously queued and running",
        );
        if (q) {
            queued_cnt += 1;
            if (vc.queued_cpu_id == state.local_cpu.cpu_core_id) {
                local_cnt += 1;
            } else if (vc.queued_cpu_id == state.remote_cpu.cpu_core_id) {
                remote_cnt += 1;
            } else {
                ziguard.assert(
                    vc.queued_cpu_id == vcore.NO_CPU,
                    "INV-SCH-007: global queued vCore has NO_CPU queued_cpu_id",
                );
                global_cnt += 1;
            }
        }
    }
    ziguard.assert(
        state.local_cpu.run_queue_count == local_cnt and
            state.local_tree.len == local_cnt and
            state.remote_cpu.run_queue_count == remote_cnt and
            state.remote_tree.len == remote_cnt and
            state.gstate.global_count == global_cnt and
            state.gstate.run_tree.len == global_cnt and
            local_cnt + remote_cnt + global_cnt == queued_cnt,
        "INV-SCH-007: exact local+remote+global runqueue conservation",
    );
}

pub export fn proof_scheduler_pick_local_fast() void {
    hal.proof.initHavoc();
    initEnv();

    const uq0 = ziguard.any(bool);
    sg[0].within_quota = uq0;
    state.idle_other = ziguard.any(bool);

    // 1. Empty runqueues return null cleanly.
    const empty_pick = engine.pickNextWith(GlobalOps);
    ziguard.assert(
        empty_pick == null,
        "INV-SCH-008: empty runqueues return null",
    );
    assertConservation();

    // 2. Local-only fast path (global_tree empty).
    initSchedVc(&sched_vc0, 0, 0, false);
    sched_vc0.vruntime = ziguard.any(u4);
    engine.enqueueWith(LocalOps, &sched_vc0, false);
    assertConservation();
    state.now +|= 25;

    const picked = engine.pickNextWith(GlobalOps);
    ziguard.assert(
        picked != null and picked.?.id == 0 and
            picked.?.getRunningCpu() == 0 and !picked.?.is_queued and
            !picked.?.isInRunTree(),
        "INV-SCH-008: local-only fast path dispatches local vCore cleanly",
    );
    assertConservation();

    ziguard.cover(uq0);
    ziguard.cover(!uq0);
    ziguard.cover(state.idle_other);
    hal.proof.assertQuiescent();
}
