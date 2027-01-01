// Formal verification proofs for physical CPU core registry, dynamic core
// allocation rollback, cross-bucket hart uniqueness, host TP validation, and
// saturating heap stats (`hypervisor/core/pcore.zig`, INV-PCR-001..003).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const pcore = hv.pcore;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const POOL_CAP: usize = 2;
var dyn_node_0: pcore.DynamicCoreNode = undefined;
var dyn_node_1: pcore.DynamicCoreNode = undefined;
var heap_buf_0: [64]u8 = undefined;
var heap_buf_1: [64]u8 = undefined;
var static_slot_a: riscv.CpuContext = undefined;
var static_slot_b: riscv.CpuContext = undefined;

fn dynNodeAt(idx: u8) *pcore.DynamicCoreNode {
    return if (idx == 0) &dyn_node_0 else &dyn_node_1;
}

fn heapBufAt(idx: u8) []u8 {
    return if (idx == 0) &heap_buf_0 else &heap_buf_1;
}

const MockDynState = struct {
    has_alloc: bool = true,
    heap_used_mask: u8 = 0,
    node_used_mask: u8 = 0,
    heap_live: u8 = 0,
    node_live: u8 = 0,
    next_heap_slot: u8 = 0,
    next_node_slot: u8 = 0,
};

var mock_dyn: MockDynState = .{};

const MockDynOps = struct {
    pub fn hasAllocator() bool {
        return mock_dyn.has_alloc;
    }
    pub fn allocHeap() ![]u8 {
        if (!mock_dyn.has_alloc) return error.HeapNotReady;
        const i = mock_dyn.next_heap_slot;
        if (i >= POOL_CAP) return error.OutOfMemory;
        mock_dyn.next_heap_slot = i + 1;
        const bit = @as(u8, 1) << @intCast(i);
        mock_dyn.heap_used_mask |= bit;
        mock_dyn.heap_live += 1;
        return heapBufAt(i);
    }
    pub fn freeHeap(heap_mem: []u8) void {
        if (heap_mem.len == 0) return;
        inline for (0..POOL_CAP) |i| {
            if (heap_mem.ptr == heapBufAt(i).ptr) {
                const bit = @as(u8, 1) << @intCast(i);
                ziguard.assert(
                    (mock_dyn.heap_used_mask & bit) != 0,
                    "INV-PCR-002: double-free of dynamic core heap",
                );
                mock_dyn.heap_used_mask &= ~bit;
                mock_dyn.heap_live -= 1;
                return;
            }
        }
        ziguard.assert(false, "INV-PCR-002: unknown heap_mem passed to free");
    }
    pub fn createNode() !*pcore.DynamicCoreNode {
        if (!mock_dyn.has_alloc) return error.HeapNotReady;
        const i = mock_dyn.next_node_slot;
        if (i >= POOL_CAP) return error.OutOfMemory;
        mock_dyn.next_node_slot = i + 1;
        const bit = @as(u8, 1) << @intCast(i);
        mock_dyn.node_used_mask |= bit;
        mock_dyn.node_live += 1;
        const node = dynNodeAt(i);
        node.id = 0;
        node.hart_id = 0;
        node.next = null;
        node.heap_mem = &.{};
        node.context.cpu_core_id = 0;
        node.context.hardware_hart_id = 0;
        node.context.allocator.inuse_size = 0;
        node.context.allocator.free_size = 0;
        node.context.allocator.lock = pcore.table_lock;
        node.context.allocator.lock.lock_value.store(0, .release);
        return node;
    }
    pub fn destroyNode(node: *pcore.DynamicCoreNode) void {
        inline for (0..POOL_CAP) |i| {
            if (node == dynNodeAt(i)) {
                const bit = @as(u8, 1) << @intCast(i);
                ziguard.assert(
                    (mock_dyn.node_used_mask & bit) != 0,
                    "INV-PCR-002: double-destroy of dynamic core node",
                );
                mock_dyn.node_used_mask &= ~bit;
                mock_dyn.node_live -= 1;
                return;
            }
        }
        ziguard.assert(false, "INV-PCR-002: unknown node passed to destroy");
    }
    pub fn initNodeAllocator(
        node: *pcore.DynamicCoreNode,
        heap_mem: []u8,
    ) !void {
        var node_ok = false;
        var heap_ok = false;
        inline for (0..POOL_CAP) |i| {
            const bit = @as(u8, 1) << @intCast(i);
            if (node == dynNodeAt(i) and (mock_dyn.node_used_mask & bit) != 0) {
                node_ok = true;
            }
            if (heap_mem.ptr == heapBufAt(i).ptr and
                heap_mem.len == heapBufAt(i).len and
                (mock_dyn.heap_used_mask & bit) != 0)
            {
                heap_ok = true;
            }
        }
        ziguard.assert(
            node_ok and heap_ok and node.heap_mem.ptr == heap_mem.ptr and
                node.heap_mem.len == heap_mem.len,
            "INV-PCR-001: initNodeAllocator gets live node & matching heap",
        );
    }
};

fn resetStaticSlots() void {
    mock_dyn = .{};
    static_slot_a.cpu_core_id = 0;
    static_slot_a.hardware_hart_id = 0;
    static_slot_a.is_parked = false;
    static_slot_b.cpu_core_id = 0;
    static_slot_b.hardware_hart_id = 0;
    static_slot_b.is_parked = false;
}

pub export fn proof_pcore_static_registry() void {
    hal.proof.initHavoc();
    resetStaticSlots();

    const init_gen: u64 = ziguard.any(u16);
    pcore.tlb_shootdown_gen.store(init_gen, .release);

    // 1. Static core registration: endpoints 0 & 31, idempotency, OOB guard.
    const s_hart: usize = ziguard.any(u6);
    pcore.registerStaticCore(0, s_hart, &static_slot_a);
    pcore.registerStaticCore(0, s_hart, &static_slot_a);
    pcore.registerStaticCore(pcore.TABLE_ROWS - 1, 99, &static_slot_b);
    ziguard.assert(
        pcore.countOnline() == 2 and
            pcore.fromId(0) == &static_slot_a and
            pcore.fromId(pcore.TABLE_ROWS - 1) == &static_slot_b and
            pcore.fromHartId(s_hart) == &static_slot_a and
            pcore.hasKnownHartIdLockFree(s_hart) and
            pcore.isHostTp(@intFromPtr(&static_slot_a)) and
            !pcore.isHostTp(@intFromPtr(&static_slot_a) + 1) and
            !pcore.isHostTp(0) and
            pcore.getRunLock(&static_slot_a) == &pcore.static_run_locks[0] and
            pcore.getRunTree(&static_slot_a) == &pcore.static_run_trees[0] and
            pcore.getTlbAckGen(&static_slot_a) ==
                &pcore.static_tlb_ack_gen[0] and
            pcore.getRunLock(&static_slot_b) ==
                &pcore.static_run_locks[pcore.TABLE_ROWS - 1] and
            pcore.getRunTree(&static_slot_b) ==
                &pcore.static_run_trees[pcore.TABLE_ROWS - 1] and
            pcore.getTlbAckGen(&static_slot_b).load(.acquire) == init_gen,
        "INV-PCR-001: static slots 0 & 31 idempotent reg, TP & accessors exact",
    );
    const oob_id: usize = pcore.TABLE_ROWS + @as(usize, ziguard.any(u3));
    pcore.registerStaticCore(oob_id, 99, &static_slot_b);
    ziguard.assert(
        pcore.countOnline() == 2,
        "INV-PCR-001: OOB static ID does not mutate core table",
    );

    // 2. Out-of-range dynamic core ID guards (rejected before allocation).
    const low_err = pcore.registerDynamicCoreWith(MockDynOps, 0, 70);
    const low_end_err = pcore.registerDynamicCoreWith(
        MockDynOps,
        pcore.TABLE_ROWS - 1,
        71,
    );
    const high_err = pcore.registerDynamicCoreWith(
        MockDynOps,
        pcore.MAX_SYSTEM_CORES,
        72,
    );
    ziguard.assert(
        low_err == error.InvalidCoreId and
            low_end_err == error.InvalidCoreId and
            high_err == error.ExceedsMaxCores and
            pcore.countOnline() == 2 and
            mock_dyn.heap_live == 0 and mock_dyn.node_live == 0,
        "INV-PCR-001: out-of-range dynamic IDs rejected before alloc",
    );

    ziguard.cover(s_hart == 0);
    ziguard.cover(s_hart > 0 and oob_id > pcore.TABLE_ROWS);
    hal.proof.assertQuiescent();
}

fn verifySecondDynamic(comptime id2: usize, hart2: usize) void {
    const is_dup = (id2 == 32) or (hart2 == 10) or (hart2 == 20);
    if (pcore.registerDynamicCoreWith(MockDynOps, id2, hart2)) |ctx2| {
        ziguard.assert(
            !is_dup and pcore.countOnline() == 3 and
                mock_dyn.heap_live == 2 and mock_dyn.node_live == 2 and
                pcore.fromId(id2) == ctx2 and
                pcore.fromHartId(hart2) == ctx2 and
                pcore.hasKnownHartIdLockFree(hart2) and
                pcore.isHostTp(@intFromPtr(ctx2)),
            "INV-PCR-001: distinct dynamic core registers in same/diff bucket",
        );
    } else |err| {
        ziguard.assert(
            is_dup and err == error.AlreadyExists and
                pcore.countOnline() == 2 and
                mock_dyn.heap_live == 1 and mock_dyn.node_live == 1,
            "INV-PCR-002: duplicate ID or cross-bucket hart rejected cleanly",
        );
    }
}

pub export fn proof_pcore_dynamic_collision_and_lookup() void {
    hal.proof.initHavoc();
    resetStaticSlots();

    // Register static core 0 (hart 10) + first dynamic core 32 (hart 20).
    pcore.registerStaticCore(0, 10, &static_slot_a);
    const ctx1 = pcore.registerDynamicCoreWith(MockDynOps, 32, 20) catch
        unreachable;
    const node1: *pcore.DynamicCoreNode = @fieldParentPtr("context", ctx1);
    ziguard.assert(
        pcore.countOnline() == 2 and pcore.fromId(32) == ctx1 and
            pcore.fromHartId(20) == ctx1 and
            pcore.isHostTp(@intFromPtr(ctx1)) and
            pcore.getRunLock(ctx1) == &node1.run_lock and
            pcore.getRunTree(ctx1) == &node1.run_tree and
            pcore.getTlbAckGen(ctx1) == &node1.tlb_ack_gen and
            pcore.hasKnownHartIdLockFree(20),
        "INV-PCR-001: first dynamic core fields, TP, & hart bit exact",
    );

    const case_sel = ziguard.any(u2);
    const hart2: usize = switch (ziguard.any(u2)) {
        0 => 10, // duplicate static hart
        1 => 20, // duplicate dynamic hart (cross-bucket when id2 == 33!)
        2 => 30, // fresh low hart
        3 => 31, // fresh low hart
    };
    if (case_sel == 0) {
        verifySecondDynamic(32, hart2);
    } else if (case_sel == 1) {
        verifySecondDynamic(64, hart2);
    } else {
        verifySecondDynamic(33, hart2);
    }

    ziguard.cover(case_sel == 1 and hart2 == 30);
    ziguard.cover(case_sel >= 2 and hart2 == 20);
    ziguard.cover(case_sel == 0 and hart2 == 30);
    ziguard.cover(case_sel >= 2 and hart2 == 31);
    hal.proof.assertQuiescent();
}

pub export fn proof_pcore_heap_stats_and_accessors() void {
    hal.proof.initHavoc();
    resetStaticSlots();

    const DummyAlloc = struct {
        fn alloc(
            _: *anyopaque,
            _: usize,
            _: std.mem.Alignment,
            _: usize,
        ) ?[*]u8 {
            return null;
        }
        fn resize(
            _: *anyopaque,
            _: []u8,
            _: std.mem.Alignment,
            _: usize,
            _: usize,
        ) bool {
            return false;
        }
        fn remap(
            _: *anyopaque,
            _: []u8,
            _: std.mem.Alignment,
            _: usize,
            _: usize,
        ) ?[*]u8 {
            return null;
        }
        fn free(
            _: *anyopaque,
            _: []u8,
            _: std.mem.Alignment,
            _: usize,
        ) void {}
    };
    const dummy_alloc = std.mem.Allocator{
        .ptr = undefined,
        .vtable = &.{
            .alloc = DummyAlloc.alloc,
            .resize = DummyAlloc.resize,
            .remap = DummyAlloc.remap,
            .free = DummyAlloc.free,
        },
    };
    ziguard.assert(
        !pcore.isDynamicHeapReady(),
        "INV-PCR-003: dynamic heap starts not ready after reset",
    );
    pcore.setDynamicHeapReady(dummy_alloc);
    ziguard.assert(
        pcore.isDynamicHeapReady(),
        "INV-PCR-003: setDynamicHeapReady publishes ready flag",
    );

    const cur = pcore.this();
    cur.allocator.lock.lock_value.store(0, .release);
    cur.allocator.inuse_size = ziguard.any(usize);
    cur.allocator.free_size = ziguard.any(usize);
    pcore.registerStaticCore(0, 0, cur);

    mock_dyn.has_alloc = true;
    const high_hart = ziguard.any(bool);
    const dyn_ctx = if (high_hart)
        (pcore.registerDynamicCoreWith(
            MockDynOps,
            34,
            pcore.MAX_SYSTEM_CORES + 5,
        ) catch unreachable)
    else
        (pcore.registerDynamicCoreWith(MockDynOps, 34, 340) catch unreachable);
    ziguard.assert(
        pcore.hasKnownHartIdLockFree(340) == !high_hart and
            !pcore.hasKnownHartIdLockFree(pcore.MAX_SYSTEM_CORES + 5),
        "INV-PCR-001: lock-free hart bitmap tracks < MAX_SYSTEM_CORES exact",
    );
    dyn_ctx.allocator.inuse_size = ziguard.any(usize);
    dyn_ctx.allocator.free_size = ziguard.any(usize);

    const st = pcore.getHeapStats();
    const exp_inuse = cur.allocator.inuse_size +| dyn_ctx.allocator.inuse_size;
    const exp_free = cur.allocator.free_size +| dyn_ctx.allocator.free_size;
    ziguard.assert(
        st.inuse_bytes == exp_inuse and st.free_bytes == exp_free and
            pcore.getTotalFreeHeapBytes() == exp_free,
        "INV-PCR-003: getHeapStats aggregates static+dynamic with saturation",
    );

    pcore.deinitDynamicCoresWith(MockDynOps);
    ziguard.assert(
        mock_dyn.heap_live == 0 and mock_dyn.node_live == 0 and
            pcore.countOnline() == 1 and !pcore.hasKnownHartIdLockFree(340),
        "INV-PCR-002: deinitDynamicCoresWith frees all & clears hart bit",
    );
    pcore.global_allocator = null;
    pcore.resetForTest();
    ziguard.assert(
        pcore.countOnline() == 0 and !pcore.isDynamicHeapReady(),
        "INV-PCR-003: resetForTest clears online count and heap ready",
    );

    ziguard.cover(
        cur.allocator.inuse_size > 0 and dyn_ctx.allocator.inuse_size > 0,
    );
    ziguard.cover(exp_free == std.math.maxInt(usize));
    ziguard.cover(high_hart);
    hal.proof.assertQuiescent();
}
