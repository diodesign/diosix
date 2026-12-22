// Physical CPU core management.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const vcore = @import("vcore.zig");
const atomic = @import("atomic.zig");

pub const TABLE_ROWS: usize = 32;
pub const MAX_SYSTEM_CORES: usize = 4096;
pub const DYNAMIC_CORE_STACK_SIZE: usize = 64 * 1024;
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
    if (was_null) _ = online_core_count.fetchAdd(1, .release);
}

pub fn registerDynamicCore(id: usize, hart_id: usize) !*riscv.CpuContext {
    if (id >= MAX_SYSTEM_CORES) return error.ExceedsMaxCores;
    const allocator = global_allocator orelse return error.HeapNotReady;
    if (fromId(id) != null or fromHartId(hart_id) != null) {
        return error.AlreadyExists;
    }

    const bucket = id % TABLE_ROWS;
    const heap_mem = try allocator.alloc(u8, DYNAMIC_CORE_HEAP_SIZE);
    errdefer allocator.free(heap_mem);

    const node = try allocator.create(DynamicCoreNode);
    errdefer allocator.destroy(node);
    @memset(@as([*]u8, @ptrCast(node))[0..@sizeOf(DynamicCoreNode)], 0);
    node.id = id;
    node.hart_id = hart_id;
    node.run_lock = atomic.SpinLock.init();
    node.run_tree.init();
    node.tlb_ack_gen.store(tlb_shootdown_gen.load(.acquire), .release);
    node.heap_mem = heap_mem;

    node.context.cpu_core_id = id;
    node.context.hardware_hart_id = hart_id;
    node.context.last_timer_val = riscv.TIMER_INFINITY;
    node.context.in_m_mode = true;
    node.context.is_parked = false;
    node.context.blocked_lock = atomic.SpinLock.init();
    try node.context.allocator.init(@intFromPtr(heap_mem.ptr), heap_mem.len);

    const flags = table_lock.lock();
    defer table_lock.unlock(flags);

    var cur = core_table[bucket].dynamic_head;
    while (cur) |c| : (cur = c.next) {
        if (c.id == id or c.hart_id == hart_id) return error.AlreadyExists;
    }

    node.next = core_table[bucket].dynamic_head;
    core_table[bucket].dynamic_head = node;
    if (hart_id < MAX_SYSTEM_CORES) {
        const bit = @as(u64, 1) << @intCast(hart_id % 64);
        _ = dynamic_hart_bits[hart_id / 64].fetchOr(bit, .release);
    }
    _ = online_core_count.fetchAdd(1, .release);
    return &node.context;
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

pub fn fromHartId(hart_id: usize) ?*riscv.CpuContext {
    for (&core_table) |*row| {
        if (row.static_ptr) |ctx| {
            if (ctx.hardware_hart_id == hart_id) return ctx;
        }
    }
    const flags = table_lock.lock();
    defer table_lock.unlock(flags);

    for (&core_table) |*row| {
        var cur = row.dynamic_head;
        while (cur) |node| : (cur = node.next) {
            if (node.hart_id == hart_id) return &node.context;
        }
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
            stats.inuse_bytes += ctx.allocator.inuse_size;
            stats.free_bytes += ctx.allocator.free_size;
        }
    }
    const flags = table_lock.lock();
    defer table_lock.unlock(flags);

    for (&core_table) |*row| {
        var cur = row.dynamic_head;
        while (cur) |node| : (cur = node.next) {
            const af = node.context.allocator.lock.lock();
            defer node.context.allocator.lock.unlock(af);
            stats.inuse_bytes += node.context.allocator.inuse_size;
            stats.free_bytes += node.context.allocator.free_size;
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

pub fn deinitDynamicCores() void {
    const flags = table_lock.lock();
    defer table_lock.unlock(flags);
    var removed: usize = 0;
    if (global_allocator) |allocator| {
        for (&core_table) |*row| {
            var current_node = row.dynamic_head;
            while (current_node) |node| {
                const next = node.next;
                if (node.heap_mem.len > 0) allocator.free(node.heap_mem);
                allocator.destroy(node);
                removed += 1;
                current_node = next;
            }
            row.dynamic_head = null;
        }
    }
    for (&dynamic_hart_bits) |*w| w.store(0, .release);
    if (removed > 0) _ = online_core_count.fetchSub(removed, .release);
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

fn initStaticTestCore(id: usize, hart_id: usize) void {
    const ptr: [*]u8 = @ptrCast(&static_contexts[id]);
    @memset(ptr[0..@sizeOf(riscv.CpuContext)], 0);
    registerStaticCore(id, hart_id, &static_contexts[id]);
}

test "physical CPU: static cores 0..31 via Column 1 and online_core_count" {
    _ = dispatch;
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    resetForTest();
    defer resetForTest();

    try testing.expectEqual(@as(usize, 0), countOnline());
    for (0..TABLE_ROWS) |id| initStaticTestCore(id, id * 10);

    const core3 = fromId(3);
    try testing.expectEqual(@as(usize, 3), core3.?.cpu_core_id);
    try testing.expectEqual(@as(usize, 30), core3.?.hardware_hart_id);
    try testing.expectEqual(&static_contexts[3], core3.?);

    for (0..TABLE_ROWS) |id| {
        const ctx = fromId(id);
        try testing.expectEqual(id, ctx.?.cpu_core_id);
        try testing.expectEqual(id * 10, ctx.?.hardware_hart_id);
    }
    try testing.expect(fromId(32) == null);
    try testing.expectEqual(@as(usize, 32), countOnline());
}

test "physical CPU: dynamic core 38 allocates into bucket 6 and collisions" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    resetForTest();
    defer resetForTest();

    initStaticTestCore(3, 300);
    try testing.expect(!isDynamicHeapReady());
    try testing.expectError(error.HeapNotReady, registerDynamicCore(38, 380));

    setDynamicHeapReady(testing.allocator);
    try testing.expect(isDynamicHeapReady());

    const core38 = try registerDynamicCore(38, 380);
    try testing.expectEqual(@as(usize, 38), core38.cpu_core_id);
    try testing.expectEqual(@as(usize, 380), core38.hardware_hart_id);
    try testing.expectEqual(@as(usize, 38), core_table[6].dynamic_head.?.id);

    const core70 = try registerDynamicCore(70, 700);
    try testing.expectEqual(core38, fromId(38).?);
    try testing.expectEqual(core70, fromId(70).?);
    try testing.expectEqual(core38, fromHartId(380).?);
    try testing.expectEqual(core70, fromHartId(700).?);
    try testing.expectEqual(@as(usize, 3), fromId(3).?.cpu_core_id);
    try testing.expect(fromHartId(300) != null and fromHartId(999) == null);
    try testing.expectEqual(@as(usize, 3), countOnline());
}

test "physical CPU: scaling up to 4096 cores dynamically" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    resetForTest();
    defer resetForTest();

    setDynamicHeapReady(testing.allocator);
    for (0..TABLE_ROWS) |id| initStaticTestCore(id, id + 1000);

    const target_cores: usize = 512;
    for (TABLE_ROWS..target_cores) |id| {
        _ = try registerDynamicCore(id, id + 1000);
    }
    try testing.expectEqual(target_cores, countOnline());

    for (0..target_cores) |check_id| {
        const ctx = fromId(check_id);
        try testing.expectEqual(check_id, ctx.?.cpu_core_id);
        try testing.expectEqual(ctx.?, fromHartId(check_id + 1000).?);
    }
    try testing.expectError(
        error.ExceedsMaxCores,
        registerDynamicCore(MAX_SYSTEM_CORES, 9999),
    );
}

test "physical CPU: isHostTp, sendIpiToCpu, duplicates, and parkOtherCores" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    resetForTest();
    defer resetForTest();

    setDynamicHeapReady(testing.allocator);
    registerStaticCore(0, 100, riscv.getCPUContext());
    initStaticTestCore(1, 10);
    const dyn_ctx = try registerDynamicCore(40, 400);

    try testing.expect(isHostTp(@intFromPtr(riscv.getCPUContext())));
    try testing.expect(isHostTp(@intFromPtr(dyn_ctx)));
    try testing.expect(!isHostTp(0) and !isHostTp(0x1234));
    try testing.expect(!isHostTp(@intFromPtr(&static_contexts[1]) + 1));

    sendIpiToCpu(0);
    sendIpiToCpu(40);
    sendIpiToCpu(999);

    const err_dup = error.AlreadyExists;
    try testing.expectError(err_dup, registerDynamicCore(40, 401));
    try testing.expectError(err_dup, registerDynamicCore(41, 400));

    static_contexts[1].is_parked = true;
    dyn_ctx.is_parked = true;
    parkOtherCores();
    try testing.expect(host_stopping.load(.acquire));
}

test "DSX-006: non-H shootdown advances tlb_ack_gen and rejects raw dirty" {
    const testing = std.testing;
    riscv.initMockHardware();
    resetForTest();
    defer {
        riscv.initMockHardware();
        resetForTest();
    }

    riscv.csr.test_misa = riscv.csr.MISA_MXL_64 | riscv.IsaExtension.gc;
    try testing.expect(!riscv.hasHExtension());

    registerStaticCore(0, 0, riscv.getCPUContext());
    @memset(std.mem.asBytes(&static_contexts[1]), 0);
    registerStaticCore(1, 1, &static_contexts[1]);

    const Shared = struct {
        gen_before: u64,
        returned: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        sf_before: usize,
        acked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    };
    var shared = Shared{
        .gen_before = tlb_shootdown_gen.load(.acquire),
        .sf_before = riscv.guest_csr.test_sfence_vma_count.load(.acquire),
    };
    const Worker = struct {
        fn run(st: *Shared) void {
            while (tlb_shootdown_gen.load(.acquire) <= st.gen_before) {
                std.atomic.spinLoopHint();
            }
            // Clearing gstage_dirty prematurely must NOT release the barrier
            // before tlb_ack_gen is updated after the fence retires.
            _ = static_contexts[1].takeGstageDirty();
            for (0..500) |_| std.atomic.spinLoopHint();
            std.debug.assert(!st.returned.load(.acquire));
            acknowledgeCoreShootdown(&static_contexts[1]);
            st.acked.store(true, .release);
        }
    };
    const thr = try std.Thread.spawn(.{}, Worker.run, .{&shared});
    invalidateRemoteStage2Tlbs();
    shared.returned.store(true, .release);
    thr.join();

    try testing.expect(shared.acked.load(.acquire));
    try testing.expect(
        riscv.guest_csr.test_sfence_vma_count.load(.acquire) > shared.sf_before,
    );
    try testing.expectEqual(
        tlb_shootdown_gen.load(.acquire),
        getTlbAckGen(&static_contexts[1]).load(.acquire),
    );
}
