// Physical CPU core management.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("hal.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("vcore.zig");
const atomic = @import("atomic.zig");

pub const TABLE_ROWS: usize = 32;
pub const MAX_SYSTEM_CORES: usize = 4096;
pub const DYNAMIC_CORE_STACK_SIZE: usize = if (hal.backend == .proof)
    64
else
    64 * 1024;
pub const DYNAMIC_CORE_HEAP_SIZE: usize = 128 * 1024;
pub const TP_REQUIRED_ALIGNMENT: usize = 16;

pub const DynamicCoreNode = struct {
    xint_stack: [DYNAMIC_CORE_STACK_SIZE / @sizeOf(u64)]u64 = undefined,
    context: riscv.CpuContext,
    id: usize,
    hart_id: usize,
    run_lock: atomic.SpinLock = atomic.SpinLock.init(),
    run_tree: vcore.SchedulerTree = .{},
    tlb_ack_gen: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    heap_mem: []u8,
    next: ?*DynamicCoreNode = null,
};

comptime {
    std.debug.assert(
        @offsetOf(DynamicCoreNode, "context") ==
            @offsetOf(DynamicCoreNode, "xint_stack") + DYNAMIC_CORE_STACK_SIZE,
    );
}

pub const TableRow = struct {
    static_ptr: ?*riscv.CpuContext = null,
    dynamic_head: ?*DynamicCoreNode = null,
};

fn initCoreTable() [TABLE_ROWS]TableRow {
    var table: [TABLE_ROWS]TableRow = undefined;
    for (&table) |*row| row.* = .{};
    return table;
}

// Fixed-length two-column table managing physical CPU core structures:
// Column 1: static pointers for internal IDs 0..31.
// Column 2: linked list heads for dynamic cores (bucket = id % TABLE_ROWS).
pub var core_table: [TABLE_ROWS]TableRow = initCoreTable();
pub var static_contexts: [TABLE_ROWS]riscv.CpuContext = undefined;
pub var static_run_locks: [TABLE_ROWS]atomic.SpinLock =
    @splat(atomic.SpinLock.init());
pub var static_run_trees: [TABLE_ROWS]vcore.SchedulerTree = @splat(.{});
pub var static_tlb_ack_gen: [TABLE_ROWS]std.atomic.Value(u64) =
    @splat(std.atomic.Value(u64).init(0));
pub var tlb_shootdown_gen: std.atomic.Value(u64) =
    std.atomic.Value(u64).init(0);
pub var online_core_count: std.atomic.Value(usize) =
    std.atomic.Value(usize).init(0);
pub var dynamic_heap_ready: std.atomic.Value(bool) =
    std.atomic.Value(bool).init(false);
pub var host_stopping: std.atomic.Value(bool) =
    std.atomic.Value(bool).init(false);
pub var global_allocator: ?std.mem.Allocator = null;
pub var table_lock: atomic.SpinLock = atomic.SpinLock.init();
var dynamic_hart_bits: [MAX_SYSTEM_CORES / 64]std.atomic.Value(u64) =
    @splat(std.atomic.Value(u64).init(0));
pub const dispatch = @import("pcore/dispatch.zig");

fn incOnlineCountSaturating() void {
    if (comptime hal.backend == .proof) {
        const cur = online_core_count.load(.acquire);
        if (cur < std.math.maxInt(usize)) {
            online_core_count.store(cur + 1, .release);
        }
        return;
    }
    var cur = online_core_count.load(.acquire);
    while (cur < std.math.maxInt(usize)) {
        if (online_core_count.cmpxchgStrong(
            cur,
            cur + 1,
            .acq_rel,
            .acquire,
        )) |obs| {
            cur = obs;
            continue;
        }
        return;
    }
}

fn subOnlineCountSaturating(removed: usize) void {
    if (comptime hal.backend == .proof) {
        const cur = online_core_count.load(.acquire);
        if (cur > 0) online_core_count.store(cur -| removed, .release);
        return;
    }
    var cur = online_core_count.load(.acquire);
    while (cur > 0) {
        const next = cur -| removed;
        if (online_core_count.cmpxchgStrong(
            cur,
            next,
            .acq_rel,
            .acquire,
        )) |obs| {
            cur = obs;
            continue;
        }
        return;
    }
}

fn hasDuplicateCoreLocked(id: usize, hart_id: usize) bool {
    for (&core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx.hardware_hart_id == hart_id) return true;
        }
        var cur = row.dynamic_head;
        while (cur) |c| : (cur = c.next) {
            if (c.id == id or c.hart_id == hart_id) return true;
        }
    }
    return false;
}

pub fn getRunLock(ctx: *riscv.CpuContext) *atomic.SpinLock {
    if (ctx.cpu_core_id < TABLE_ROWS) {
        return &static_run_locks[ctx.cpu_core_id];
    }
    const node: *DynamicCoreNode = @fieldParentPtr("context", ctx);
    return &node.run_lock;
}

pub fn getRunTree(ctx: *riscv.CpuContext) *vcore.SchedulerTree {
    if (ctx.cpu_core_id < TABLE_ROWS) {
        return &static_run_trees[ctx.cpu_core_id];
    }
    const node: *DynamicCoreNode = @fieldParentPtr("context", ctx);
    return &node.run_tree;
}

pub fn getTlbAckGen(ctx: *riscv.CpuContext) *std.atomic.Value(u64) {
    if (ctx.cpu_core_id < TABLE_ROWS) {
        return &static_tlb_ack_gen[ctx.cpu_core_id];
    }
    const node: *DynamicCoreNode = @fieldParentPtr("context", ctx);
    return &node.tlb_ack_gen;
}

pub fn setDynamicHeapReady(allocator: std.mem.Allocator) void {
    global_allocator = allocator;
    dynamic_heap_ready.store(true, .release);
}

pub fn isDynamicHeapReady() bool {
    return dynamic_heap_ready.load(.acquire);
}

pub fn registerStaticCore(
    id: usize,
    hart_id: usize,
    ctx: *riscv.CpuContext,
) void {
    if (id >= TABLE_ROWS) return;
    ctx.cpu_core_id = id;
    ctx.hardware_hart_id = hart_id;
    ctx.is_parked = false;
    static_run_locks[id] = atomic.SpinLock.init();
    static_run_trees[id].init();
    static_tlb_ack_gen[id].store(tlb_shootdown_gen.load(.acquire), .release);
    const was_null = (core_table[id].static_ptr == null);
    core_table[id].static_ptr = ctx;
    if (was_null) incOnlineCountSaturating();
}

const ProdDynOps = struct {
    pub fn hasAllocator() bool {
        return global_allocator != null;
    }
    pub fn allocHeap() ![]u8 {
        const allocator = global_allocator orelse return error.HeapNotReady;
        return allocator.alloc(u8, DYNAMIC_CORE_HEAP_SIZE);
    }
    pub fn freeHeap(heap_mem: []u8) void {
        if (global_allocator) |allocator| {
            if (heap_mem.len > 0) allocator.free(heap_mem);
        }
    }
    pub fn createNode() !*DynamicCoreNode {
        const allocator = global_allocator orelse return error.HeapNotReady;
        const node = try allocator.create(DynamicCoreNode);
        @memset(@as([*]u8, @ptrCast(node))[0..@sizeOf(DynamicCoreNode)], 0);
        return node;
    }
    pub fn destroyNode(node: *DynamicCoreNode) void {
        if (global_allocator) |allocator| allocator.destroy(node);
    }
    pub fn initNodeAllocator(
        node: *DynamicCoreNode,
        heap_mem: []u8,
    ) !void {
        try node.context.allocator.init(
            @intFromPtr(heap_mem.ptr),
            heap_mem.len,
        );
    }
};

/// Registers a dynamic physical core (`id` in `TABLE_ROWS..MAX_SYSTEM_CORES`)
/// parameterized over allocation operations so CBMC verifies bounds, cross-
/// bucket duplicate hart rejection, rollback on failure, and lock symmetry.
pub fn registerDynamicCoreWith(
    comptime Ops: type,
    id: usize,
    hart_id: usize,
) !*riscv.CpuContext {
    if (id < TABLE_ROWS) return error.InvalidCoreId;
    if (id >= MAX_SYSTEM_CORES) return error.ExceedsMaxCores;
    if (!Ops.hasAllocator()) return error.HeapNotReady;
    if (fromId(id) != null or fromHartId(hart_id) != null) {
        return error.AlreadyExists;
    }

    const bucket = id % TABLE_ROWS;
    const heap_mem = try Ops.allocHeap();
    errdefer Ops.freeHeap(heap_mem);

    const node = try Ops.createNode();
    errdefer Ops.destroyNode(node);

    node.id = id;
    node.hart_id = hart_id;
    node.run_lock = atomic.SpinLock.init();
    node.run_tree.init();
    node.tlb_ack_gen.store(tlb_shootdown_gen.load(.acquire), .release);
    node.heap_mem = heap_mem;
    node.next = null;

    node.context.cpu_core_id = id;
    node.context.hardware_hart_id = hart_id;
    node.context.last_timer_val = riscv.TIMER_INFINITY;
    node.context.in_m_mode = true;
    node.context.is_parked = false;
    node.context.blocked_lock = atomic.SpinLock.init();
    try Ops.initNodeAllocator(node, heap_mem);

    const flags = table_lock.lock();
    defer table_lock.unlock(flags);

    if (hasDuplicateCoreLocked(id, hart_id)) return error.AlreadyExists;

    node.next = core_table[bucket].dynamic_head;
    core_table[bucket].dynamic_head = node;
    if (hart_id < MAX_SYSTEM_CORES) {
        const bit = @as(u64, 1) << @intCast(hart_id % 64);
        _ = dynamic_hart_bits[hart_id / 64].fetchOr(bit, .release);
    }
    incOnlineCountSaturating();
    return &node.context;
}

pub fn registerDynamicCore(id: usize, hart_id: usize) !*riscv.CpuContext {
    return registerDynamicCoreWith(ProdDynOps, id, hart_id);
}

pub fn this() *riscv.CpuContext {
    return riscv.getCPUContext();
}

pub fn fromId(id: usize) ?*riscv.CpuContext {
    if (id < TABLE_ROWS) return core_table[id].static_ptr;
    if (id >= MAX_SYSTEM_CORES) return null;

    const flags = table_lock.lock();
    defer table_lock.unlock(flags);

    var cur = core_table[id % TABLE_ROWS].dynamic_head;
    while (cur) |node| : (cur = node.next) {
        if (node.id == id) return &node.context;
    }
    return null;
}

/// Lock-free check whether `hart_id` belongs to any registered static or
/// dynamic pCore (safe beneath scheduler `run_lock`, never takes `table_lock`).
pub fn hasKnownHartIdLockFree(hart_id: usize) bool {
    for (&core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx.hardware_hart_id == hart_id) return true;
        }
    }
    if (hart_id < MAX_SYSTEM_CORES) {
        const bit = @as(u64, 1) << @intCast(hart_id % 64);
        return (dynamic_hart_bits[hart_id / 64].load(.acquire) & bit) != 0;
    }
    return false;
}

fn findDynamicHartInRow(
    row: *const TableRow,
    hart_id: usize,
) ?*riscv.CpuContext {
    var cur = row.dynamic_head;
    while (cur) |node| : (cur = node.next) {
        if (node.hart_id == hart_id) return &node.context;
    }
    return null;
}

pub fn fromHartId(hart_id: usize) ?*riscv.CpuContext {
    for (&core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx.hardware_hart_id == hart_id) return ctx;
        }
    }
    const flags = table_lock.lock();
    defer table_lock.unlock(flags);

    for (&core_table) |*row| {
        if (findDynamicHartInRow(row, hart_id)) |ctx| return ctx;
    }
    return null;
}

pub fn isHostTp(tp_val: usize) bool {
    if (tp_val == 0 or tp_val % TP_REQUIRED_ALIGNMENT != 0) return false;
    for (&core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (@intFromPtr(ctx) == tp_val) return true;
        }
    }
    const flags = table_lock.lock();
    defer table_lock.unlock(flags);

    for (&core_table) |*row| {
        var cur = row.dynamic_head;
        while (cur) |node| : (cur = node.next) {
            if (@intFromPtr(&node.context) == tp_val) return true;
        }
    }
    return false;
}

pub fn countOnline() usize {
    return online_core_count.load(.acquire);
}

pub const HeapStats = struct {
    inuse_bytes: usize,
    free_bytes: usize,
};

/// Returns aggregated in-use and free per-CPU heap bytes across all pCores.
pub fn getHeapStats() HeapStats {
    var stats = HeapStats{ .inuse_bytes = 0, .free_bytes = 0 };
    for (&core_table) |*row| {
        if (row.static_ptr) |ctx| {
            const af = ctx.allocator.lock.lock();
            defer ctx.allocator.lock.unlock(af);
            stats.inuse_bytes +|= ctx.allocator.inuse_size;
            stats.free_bytes +|= ctx.allocator.free_size;
        }
    }
    const flags = table_lock.lock();
    defer table_lock.unlock(flags);

    for (&core_table) |*row| {
        var cur = row.dynamic_head;
        while (cur) |node| : (cur = node.next) {
            const af = node.context.allocator.lock.lock();
            defer node.context.allocator.lock.unlock(af);
            stats.inuse_bytes +|= node.context.allocator.inuse_size;
            stats.free_bytes +|= node.context.allocator.free_size;
        }
    }
    return stats;
}

pub fn getTotalFreeHeapBytes() usize {
    return getHeapStats().free_bytes;
}

pub extern fn hw_run_vcore(
    context: *riscv.ThreadContext,
    machine: *const riscv.MachineState,
    guest_state: *const riscv.GuestState,
) noreturn;

pub const current = this;
pub const sendIpiToCpu = dispatch.sendIpiToCpu;
pub const broadcastIpi = dispatch.broadcastIpi;
pub const invalidateRemoteStage2Tlbs = dispatch.invalidateRemoteStage2Tlbs;
pub const serviceLocalStage2Shootdown = dispatch.serviceLocalStage2Shootdown;
pub const serviceLocalStage2ShootdownChecked =
    dispatch.serviceLocalStage2ShootdownChecked;
pub const acknowledgeCoreShootdown = dispatch.acknowledgeCoreShootdown;
pub const buildHModePmpShield = dispatch.buildHModePmpShield;
pub const hasIdleOtherCore = dispatch.hasIdleOtherCore;
pub const wakeIdleCores = dispatch.wakeIdleCores;
pub const parkOtherCores = dispatch.parkOtherCores;
pub const contextSwitch = dispatch.contextSwitch;

/// Frees all dynamic core nodes and clears dynamic hart bitmap using `Ops`.
pub fn deinitDynamicCoresWith(comptime Ops: type) void {
    const flags = table_lock.lock();
    defer table_lock.unlock(flags);
    var removed: usize = 0;
    if (Ops.hasAllocator()) {
        for (&core_table) |*row| {
            var current_node = row.dynamic_head;
            while (current_node) |node| {
                const next = node.next;
                Ops.freeHeap(node.heap_mem);
                Ops.destroyNode(node);
                removed += 1;
                current_node = next;
            }
            row.dynamic_head = null;
        }
    }
    for (&dynamic_hart_bits) |*w| w.store(0, .release);
    if (removed > 0) subOnlineCountSaturating(removed);
}

pub fn deinitDynamicCores() void {
    deinitDynamicCoresWith(ProdDynOps);
}

pub fn resetForTest() void {
    deinitDynamicCores();
    core_table = initCoreTable();
    static_run_trees = @splat(.{});
    static_tlb_ack_gen = @splat(std.atomic.Value(u64).init(0));
    tlb_shootdown_gen.store(0, .seq_cst);
    online_core_count.store(0, .seq_cst);
    dynamic_heap_ready.store(false, .seq_cst);
    host_stopping.store(false, .seq_cst);
    global_allocator = null;
}

test "pcore module declarations" {
    _ = dispatch;
    _ = @import("pcore/tests.zig");
    std.testing.refAllDecls(@This());
}
