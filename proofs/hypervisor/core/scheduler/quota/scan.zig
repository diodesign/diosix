// Formal verification proofs for scheduler runqueue tree scanning, CPU
// affinity filtering, strict minimum selection, pruning, and SMP vCPU count
// collection (`hypervisor/core/scheduler/quota/scan.zig`, INV-SCH-003).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const guest = hv.guest;
const pcore = hv.pcore;
const vcore = hv.vcore;
const quota = hv.scheduler_quota;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const MockScanGuest = struct {
    valid: bool = true,
    host_passthrough: bool = false,
    within_quota: bool = true,
};

var scan_guests: [3]MockScanGuest = undefined;
var scan_anchors: [3]u64 align(@alignOf(guest.Guest)) = .{ 0, 0, 0 };

fn anchorGuestPtr(idx: usize) *guest.Guest {
    return @ptrCast(&scan_anchors[idx]);
}

fn anchorToMock(g: *const guest.Guest) *MockScanGuest {
    inline for (0..3) |i| {
        if (g == anchorGuestPtr(i)) return &scan_guests[i];
    }
    ziguard.assert(false, "INV-SCH-003: unknown guest pointer in mock");
    unreachable;
}

const ScanEnv = struct {
    online_cores: usize = 1,
    known_hart_mask: u8 = 0,
    accum_calls: u8 = 0,
};

var senv: ScanEnv = .{};

const MockOrderedTree = struct {
    pub const Node = struct {
        contents: *vcore.VirtualCore = undefined,
    };
    slots: [3]?*Node = @splat(null),
    len: usize = 0,

    pub fn init(self: *MockOrderedTree) void {
        self.slots = @splat(null);
        self.len = 0;
    }

    pub fn insert(self: *MockOrderedTree, node: *Node) void {
        ziguard.assert(self.len < 3, "INV-SCH-003: mock tree capacity");
        inline for (0..3) |i| {
            if (i < self.len) {
                ziguard.assert(
                    self.slots[i] != node,
                    "INV-SCH-003: duplicate node insert into run tree",
                );
            }
        }
        if (self.len == 0) {
            self.slots[0] = node;
            self.len = 1;
        } else if (self.len == 1) {
            const s0 = self.slots[0].?;
            if (vcore.compareSchedulerVcores(node.contents, s0.contents) < 0) {
                self.slots[0] = node;
                self.slots[1] = s0;
            } else {
                self.slots[1] = node;
            }
            self.len = 2;
        } else {
            const s0 = self.slots[0].?;
            const s1 = self.slots[1].?;
            if (vcore.compareSchedulerVcores(node.contents, s0.contents) < 0) {
                self.slots[0] = node;
                self.slots[1] = s0;
                self.slots[2] = s1;
            } else if (vcore.compareSchedulerVcores(
                node.contents,
                s1.contents,
            ) < 0) {
                self.slots[1] = node;
                self.slots[2] = s1;
            } else {
                self.slots[2] = node;
            }
            self.len = 3;
        }
    }

    pub fn remove(self: *MockOrderedTree, node: *Node) void {
        if (self.len >= 1 and self.slots[0] == node) {
            self.slots[0] = self.slots[1];
            self.slots[1] = self.slots[2];
            self.slots[2] = null;
            self.len -= 1;
        } else if (self.len >= 2 and self.slots[1] == node) {
            self.slots[1] = self.slots[2];
            self.slots[2] = null;
            self.len -= 1;
        } else if (self.len >= 3 and self.slots[2] == node) {
            self.slots[2] = null;
            self.len -= 1;
        } else {
            ziguard.assert(false, "INV-SCH-003: remove of absent node");
        }
    }

    pub fn findMin(self: *const MockOrderedTree) ?*Node {
        return self.slots[0];
    }

    pub fn findNext(self: *const MockOrderedTree, node: *Node) ?*Node {
        if (self.slots[0] == node) return self.slots[1];
        if (self.slots[1] == node) return self.slots[2];
        return null;
    }
};

const MockScanOps = struct {
    pub const Tree = MockOrderedTree;
    pub const VCore = vcore.VirtualCore;
    pub const Cpu = riscv.CpuContext;

    pub fn isGuestValid(g: *const guest.Guest) bool {
        return anchorToMock(g).valid;
    }
    pub fn enforcePassthroughAffinity(g: *const guest.Guest) bool {
        return anchorToMock(g).host_passthrough;
    }
    pub fn hasKnownHartId(hart_id: usize) bool {
        return hart_id < 8 and
            (senv.known_hart_mask & (@as(u8, 1) << @intCast(hart_id))) != 0;
    }
    pub fn onlineCoreCount() usize {
        return senv.online_cores;
    }
    pub fn isWithinQuotaForScan(g: *guest.Guest, _: u64) bool {
        return anchorToMock(g).within_quota;
    }
    pub fn onAccumulatePcore(_: *riscv.CpuContext) void {
        // Lock-ordering invariant: table_lock MUST NOT be held when taking
        // run_lock or blocked_lock inside accumulatePcoreCountsWith!
        ziguard.assert(
            pcore.table_lock.lock_value.load(.acquire) == 0,
            "INV-SCH-003: collectVcpuCounts must not hold table_lock on accum",
        );
        senv.accum_calls +|= 1;
    }
};

var dyn_node_36: pcore.DynamicCoreNode = undefined;
var scan_vc0: vcore.VirtualCore = undefined;
var scan_vc1: vcore.VirtualCore = undefined;
var scan_vc2: vcore.VirtualCore = undefined;
var scan_node0: MockOrderedTree.Node = .{};
var scan_node1: MockOrderedTree.Node = .{};
var scan_node2: MockOrderedTree.Node = .{};

fn scanVcAt(comptime idx: usize) *vcore.VirtualCore {
    return switch (idx) {
        0 => &scan_vc0,
        1 => &scan_vc1,
        else => &scan_vc2,
    };
}

fn scanNodeAt(comptime idx: usize) *MockOrderedTree.Node {
    return switch (idx) {
        0 => &scan_node0,
        1 => &scan_node1,
        else => &scan_node2,
    };
}

fn initScanVc(vc: *vcore.VirtualCore, id: usize, gid: usize) void {
    vc.id = id;
    vc.guest = anchorGuestPtr(gid);
    vc.guest_id = gid;
    vc.exec_path = .{ .native = .{
        .required_extensions = riscv.IsaExtension.i,
        .siselect = 0,
    } };
    vc.priority = .normal;
    vc.weight = vcore.WEIGHT_NORMAL;
}

fn specCanRunOnCpu(
    running_cpu: ?usize,
    req_isa: usize,
    misa: usize,
    passthrough: bool,
    vc_id: usize,
    hw_hart: usize,
    cpu_id: usize,
    known_hart_mask: u8,
    online_cores: usize,
) bool {
    if (running_cpu != null) return false;
    if ((req_isa & misa) != req_isa) return false;
    if (passthrough) {
        if (hw_hart == vc_id) return true;
        const known = vc_id < 8 and
            (known_hart_mask & (@as(u8, 1) << @intCast(vc_id))) != 0;
        if (known) return false;
        const online: usize = if (online_cores > 0) online_cores else 1;
        return cpu_id == (vc_id % online);
    }
    return true;
}

fn vcSlotIndex(vc: *const vcore.VirtualCore) usize {
    if (vc == &scan_vc0) return 0;
    if (vc == &scan_vc1) return 1;
    if (vc == &scan_vc2) return 2;
    ziguard.assert(false, "INV-SCH-003: unknown vCore pointer returned");
    unreachable;
}

pub export fn proof_quota_scan_run_tree() void {
    hal.proof.initHavoc();
    senv = .{};

    // 1. decrementRunCount saturates at 0.
    var zero_cnt: usize = 0;
    quota.decrementRunCount(&zero_cnt);
    ziguard.assert(
        zero_cnt == 0,
        "INV-SCH-003: decrementRunCount never underflows at zero",
    );

    // 2. scanRunTreeWith over ordered tree with 3 symbolic vCores.
    senv.online_cores = ziguard.anyRange(usize, 0, 4);
    const eff_online: usize = @max(@as(usize, 1), senv.online_cores);
    senv.known_hart_mask = ziguard.any(u8);

    const pc = pcore.this();
    pc.cpu_core_id = ziguard.anyRange(usize, 0, 3);
    pc.hardware_hart_id = ziguard.anyRange(usize, 0, 3);
    const misa: usize = if (ziguard.any(bool)) riscv.IsaExtension.i else 0;

    var tree: MockOrderedTree = .{};
    tree.init();
    var count: usize = 0;
    var init_states: [3]vcore.VirtualCoreState = undefined;
    var init_run_cpu: [3]?usize = undefined;
    var eligible: [3]bool = undefined;
    var eligible_uq: [3]bool = undefined;
    var saw_rej_running = false;
    var saw_rej_isa = false;
    var saw_rej_hart_pin = false;
    var saw_rej_mod_aff = false;

    inline for (0..3) |i| {
        const vc = scanVcAt(i);
        const nd = scanNodeAt(i);
        scan_guests[i] = .{
            .valid = ziguard.any(bool),
            .host_passthrough = ziguard.any(bool),
            .within_quota = ziguard.any(bool),
        };
        const vid = ziguard.anyRange(usize, 0, 4);
        initScanVc(vc, vid, i);
        vc.vruntime = ziguard.any(u4);
        init_states[i] = ziguard.any(vcore.VirtualCoreState);
        const wfi = ziguard.any(bool);
        init_run_cpu[i] = if (ziguard.any(bool))
            ziguard.anyRange(usize, 0, 3)
        else
            null;
        vc.setState(init_states[i]);
        vc.wfi_blocked = wfi;
        vc.setRunningCpu(init_run_cpu[i]);
        vc.is_queued = true;
        vc.setInRunTree(true);
        vc.queued_cpu_id = pc.cpu_core_id;
        vc.runqueue_entered_at = 100;

        const runnable = init_states[i] != .stopped and
            init_states[i] != .blocked and !wfi and scan_guests[i].valid;
        const req_isa = riscv.IsaExtension.i;
        const known = vid < 8 and
            (senv.known_hart_mask & (@as(u8, 1) << @intCast(vid))) != 0;
        const spec_cpu_ok = specCanRunOnCpu(
            init_run_cpu[i],
            req_isa,
            misa,
            scan_guests[i].host_passthrough,
            vid,
            pc.hardware_hart_id,
            pc.cpu_core_id,
            senv.known_hart_mask,
            senv.online_cores,
        );
        if (runnable) {
            if (init_run_cpu[i] != null) {
                saw_rej_running = true;
            } else if ((req_isa & misa) != req_isa) {
                saw_rej_isa = true;
            } else if (scan_guests[i].host_passthrough and
                pc.hardware_hart_id != vid)
            {
                if (known) {
                    saw_rej_hart_pin = true;
                } else if (pc.cpu_core_id != (vid % eff_online)) {
                    saw_rej_mod_aff = true;
                }
            }
        }
        eligible[i] = runnable and spec_cpu_ok;
        eligible_uq[i] = eligible[i] and scan_guests[i].within_quota;
        nd.* = .{ .contents = vc };
        tree.insert(nd);
        count += 1;
    }

    const scan = quota.scanRunTreeWith(
        MockScanOps,
        &tree,
        &count,
        pc,
        misa,
        500,
    );

    // Independent optimality check: any_node is the strict minimum among all
    // eligible vCores; uq_node is the strict minimum among all eligible UQ.
    const any_elig = eligible[0] or eligible[1] or eligible[2];
    const any_uq = eligible_uq[0] or eligible_uq[1] or eligible_uq[2];
    ziguard.assert(
        (scan.any_node != null) == any_elig and
            (scan.uq_node != null) == any_uq,
        "INV-SCH-003: scan finds any/uq node iff eligible candidates exist",
    );
    if (scan.any_node) |n| {
        const v = n.contents;
        const idx = vcSlotIndex(v);
        ziguard.assert(
            eligible[idx] and
                specCanRunOnCpu(
                    init_run_cpu[idx],
                    riscv.IsaExtension.i,
                    misa,
                    scan_guests[idx].host_passthrough,
                    v.id,
                    pc.hardware_hart_id,
                    pc.cpu_core_id,
                    senv.known_hart_mask,
                    senv.online_cores,
                ),
            "INV-SCH-003: any_node satisfies independent CPU eligibility spec",
        );
        inline for (0..3) |i| {
            if (eligible[i]) {
                ziguard.assert(
                    vcore.compareSchedulerVcores(v, scanVcAt(i)) <= 0,
                    "INV-SCH-003: any_node is minimum order across eligible",
                );
            }
        }
    }
    if (scan.uq_node) |n| {
        const v = n.contents;
        const idx = vcSlotIndex(v);
        ziguard.assert(
            scan.any_node != null and eligible_uq[idx],
            "INV-SCH-003: uq_node satisfies independent UQ eligibility spec",
        );
        inline for (0..3) |i| {
            if (eligible_uq[i]) {
                ziguard.assert(
                    vcore.compareSchedulerVcores(v, scanVcAt(i)) <= 0,
                    "INV-SCH-003: uq_node is minimum order across UQ eligible",
                );
            }
        }
    }
    var live_in_tree: usize = 0;
    inline for (0..3) |i| {
        const vc = scanVcAt(i);
        if (vc.isInRunTree()) live_in_tree += 1;
        if (!vc.isInRunTree()) {
            ziguard.assert(
                !vc.is_queued and
                    vc.runqueue_entered_at == 0 and
                    vc.queued_cpu_id == vcore.NO_CPU,
                "INV-SCH-003: pruned vCore clears queued metadata completely",
            );
            if (init_states[i] == .blocked and scan_guests[i].valid) {
                ziguard.assert(
                    vc.getState() == .blocked,
                    "INV-SCH-003: pruning blocked vCore preserves .blocked",
                );
            }
            if (!scan_guests[i].valid) {
                ziguard.assert(
                    vc.getState() == .stopped,
                    "INV-SCH-003: pruning invalid-guest vCore marks .stopped",
                );
            }
        }
    }
    ziguard.assert(
        count == live_in_tree,
        "INV-SCH-003: scanRunTreeWith conserves exact runqueue count",
    );

    ziguard.cover(scan.uq_node != null);
    ziguard.cover(scan.uq_node == null and scan.any_node != null);
    ziguard.cover(live_in_tree < 3);
    ziguard.cover(saw_rej_running);
    ziguard.cover(saw_rej_isa);
    ziguard.cover(saw_rej_hart_pin);
    ziguard.cover(saw_rej_mod_aff);
    ziguard.cover(senv.online_cores == 0 and saw_rej_mod_aff);
    ziguard.cover(!scan_guests[0].valid and !scanVcAt(0).isInRunTree() and
        init_states[0] != .stopped);
    hal.proof.assertQuiescent();
}

pub export fn proof_quota_collect_vcpu_counts() void {
    hal.proof.initHavoc();
    senv = .{};

    var token: u64 = 0;
    const pc = pcore.this();
    pc.blocked_lock.lock_value.store(0, .release);
    pc.blocked_queue.init();
    pc.storeActiveVcore(&token);
    pc.run_queue_count = ziguard.any(usize);
    const has_sleep0 = ziguard.any(bool);
    const BlockedNode = @TypeOf(pc.blocked_queue).Node;
    var sleep_node0: BlockedNode = .{ .contents = @ptrCast(&token) };
    if (has_sleep0) pc.blocked_queue.pushEnd(&sleep_node0);
    pcore.registerStaticCore(0, 0, pc);

    dyn_node_36.id = 36;
    dyn_node_36.hart_id = 36;
    dyn_node_36.next = null;
    dyn_node_36.heap_mem = &.{};
    dyn_node_36.run_lock.lock_value.store(0, .release);
    dyn_node_36.context.cpu_core_id = 36;
    dyn_node_36.context.hardware_hart_id = 36;
    dyn_node_36.context.blocked_lock.lock_value.store(0, .release);
    dyn_node_36.context.blocked_queue.init();
    dyn_node_36.context.storeActiveVcore(null);
    dyn_node_36.context.run_queue_count = ziguard.any(usize);
    const has_sleep1 = ziguard.any(bool);
    var sleep_node1: BlockedNode = .{ .contents = @ptrCast(&token) };
    if (has_sleep1) dyn_node_36.context.blocked_queue.pushEnd(&sleep_node1);
    pcore.core_table[36 % pcore.TABLE_ROWS].dynamic_head = &dyn_node_36;

    const gwait = ziguard.any(usize);
    const counts = quota.collectVcpuCountsWith(MockScanOps, gwait);
    const exp_wait = gwait +| pc.run_queue_count +|
        dyn_node_36.context.run_queue_count;
    const exp_sleep: usize = @as(usize, @intFromBool(has_sleep0)) +
        @as(usize, @intFromBool(has_sleep1));
    ziguard.assert(
        counts.running == 1 and counts.waiting == exp_wait and
            counts.sleeping == exp_sleep and senv.accum_calls == 2,
        "INV-SCH-003: collectVcpuCounts aggregates static+dyn with saturation",
    );

    pcore.core_table[36 % pcore.TABLE_ROWS].dynamic_head = null;
    ziguard.cover(exp_wait == std.math.maxInt(usize) and exp_sleep == 2);
    ziguard.cover(exp_wait < std.math.maxInt(usize) and exp_sleep == 1);
    hal.proof.assertQuiescent();
}
