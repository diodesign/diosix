// Formal verification proofs for physical CPU core dynamic allocation rollback
// and cross-bucket TOCTOU uniqueness (`hypervisor/core/pcore.zig`,
// INV-PCR-001..002).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const riscv = hv.riscv;
const pcore = hv.pcore;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

var dyn_node_0: pcore.DynamicCoreNode = undefined;
var toctou_racer: pcore.DynamicCoreNode = undefined;
var heap_buf_0: [64]u8 = undefined;
var static_slot_a: riscv.CpuContext = undefined;

const MockRollbackState = struct {
    inject_toctou_dup: bool = false,
    toctou_hart: usize = 0,
    heap_used_mask: u8 = 0,
    node_used_mask: u8 = 0,
    heap_live: u8 = 0,
    node_live: u8 = 0,
};

var mock_rb: MockRollbackState = .{};

fn resetState() void {
    mock_rb = .{};
    static_slot_a.cpu_core_id = 0;
    static_slot_a.hardware_hart_id = 0;
    static_slot_a.is_parked = false;
}

fn RollbackOpsOf(
    comptime has_alloc: bool,
    comptime fail_heap: bool,
    comptime fail_node: bool,
    comptime fail_init: bool,
) type {
    return struct {
        pub fn hasAllocator() bool {
            return has_alloc;
        }
        pub fn allocHeap() ![]u8 {
            if (!has_alloc) return error.HeapNotReady;
            if (fail_heap) return error.OutOfMemory;
            mock_rb.heap_used_mask |= 1;
            mock_rb.heap_live += 1;
            return &heap_buf_0;
        }
        pub fn freeHeap(heap_mem: []u8) void {
            if (heap_mem.len == 0) return;
            ziguard.assert(
                heap_mem.ptr == @as([*]u8, &heap_buf_0) and
                    (mock_rb.heap_used_mask & 1) != 0,
                "INV-PCR-002: double-free or unknown dynamic core heap",
            );
            mock_rb.heap_used_mask &= ~@as(u8, 1);
            mock_rb.heap_live -= 1;
        }
        pub fn createNode() !*pcore.DynamicCoreNode {
            if (!has_alloc) return error.HeapNotReady;
            if (fail_node) return error.OutOfMemory;
            mock_rb.node_used_mask |= 1;
            mock_rb.node_live += 1;
            dyn_node_0.id = 0;
            dyn_node_0.hart_id = 0;
            dyn_node_0.next = null;
            dyn_node_0.heap_mem = &.{};
            dyn_node_0.context.cpu_core_id = 0;
            dyn_node_0.context.hardware_hart_id = 0;
            return &dyn_node_0;
        }
        pub fn destroyNode(node: *pcore.DynamicCoreNode) void {
            ziguard.assert(
                node == &dyn_node_0 and (mock_rb.node_used_mask & 1) != 0,
                "INV-PCR-002: double-destroy or unknown dynamic core node",
            );
            mock_rb.node_used_mask &= ~@as(u8, 1);
            mock_rb.node_live -= 1;
        }
        pub fn initNodeAllocator(
            node: *pcore.DynamicCoreNode,
            heap_mem: []u8,
        ) !void {
            ziguard.assert(
                node == &dyn_node_0 and (mock_rb.node_used_mask & 1) != 0 and
                    heap_mem.ptr == @as([*]u8, &heap_buf_0) and
                    heap_mem.len == heap_buf_0.len and
                    (mock_rb.heap_used_mask & 1) != 0 and
                    node.heap_mem.ptr == heap_mem.ptr and
                    node.heap_mem.len == heap_mem.len,
                "INV-PCR-001: initNodeAllocator gets live node & heap",
            );
            if (fail_init) return error.InvalidHeapSize;
            if (mock_rb.inject_toctou_dup) {
                toctou_racer.id = 33;
                toctou_racer.hart_id = mock_rb.toctou_hart;
                toctou_racer.next = null;
                toctou_racer.heap_mem = &.{};
                pcore.core_table[1].dynamic_head = &toctou_racer;
            }
        }
    };
}

pub export fn proof_pcore_dynamic_rollback() void {
    hal.proof.initHavoc();
    resetState();

    // Dynamic core error guards & errdefer rollback on every failure mode.
    const d_hart: usize = ziguard.any(u6);
    pcore.registerStaticCore(0, 10, &static_slot_a);

    const fail_mode = ziguard.any(u3);
    const res = switch (fail_mode) {
        0 => pcore.registerDynamicCoreWith(
            RollbackOpsOf(false, false, false, false),
            32,
            d_hart,
        ),
        1 => pcore.registerDynamicCoreWith(
            RollbackOpsOf(true, true, false, false),
            32,
            d_hart,
        ),
        2 => pcore.registerDynamicCoreWith(
            RollbackOpsOf(true, false, true, false),
            32,
            d_hart,
        ),
        3 => pcore.registerDynamicCoreWith(
            RollbackOpsOf(true, false, false, true),
            32,
            d_hart,
        ),
        else => pcore.registerDynamicCoreWith(
            RollbackOpsOf(true, false, false, false),
            32,
            d_hart,
        ),
    };

    const dup_static = (d_hart == 10);
    if (res) |ctx| {
        const head = pcore.core_table[0].dynamic_head;
        ziguard.assert(
            fail_mode >= 4 and !dup_static and
                pcore.countOnline() == 2 and
                mock_rb.heap_live == 1 and mock_rb.node_live == 1 and
                head != null and &head.?.context == ctx and
                ctx.cpu_core_id == 32 and ctx.hardware_hart_id == d_hart,
            "INV-PCR-001: dynamic reg succeeds iff all checks & allocs pass",
        );
    } else |err| {
        ziguard.assert(
            pcore.countOnline() == 1 and
                mock_rb.heap_live == 0 and mock_rb.node_live == 0,
            "INV-PCR-002: every failed dynamic reg rolls back cleanly",
        );
        if (fail_mode == 0) {
            ziguard.assert(
                err == error.HeapNotReady,
                "INV-PCR-001: no allocator -> HeapNotReady",
            );
        } else if (dup_static) {
            ziguard.assert(
                err == error.AlreadyExists,
                "INV-PCR-001: duplicate static hart -> AlreadyExists",
            );
        }
    }

    ziguard.cover(fail_mode == 0);
    ziguard.cover(fail_mode == 2 and !dup_static);
    ziguard.cover(fail_mode == 3 and !dup_static);
    ziguard.cover(fail_mode >= 4 and dup_static);
    ziguard.cover(fail_mode >= 4 and !dup_static);
    hal.proof.assertQuiescent();
}

pub export fn proof_pcore_toctou_rollback() void {
    hal.proof.initHavoc();
    resetState();

    // Cross-bucket TOCTOU: racing core 33 (bucket 1) claims the same hart_id
    // between the unlocked pre-check and `table_lock` acquisition for core 32
    // (bucket 0). `hasDuplicateCoreLocked` must reject and errdefer must free.
    pcore.registerStaticCore(0, 10, &static_slot_a);
    const d_hart: usize = 20 + @as(usize, ziguard.any(u4));
    mock_rb.inject_toctou_dup = ziguard.any(bool);
    mock_rb.toctou_hart = d_hart;

    const ToctouOps = RollbackOpsOf(true, false, false, false);
    if (pcore.registerDynamicCoreWith(ToctouOps, 32, d_hart)) |ctx| {
        ziguard.assert(
            !mock_rb.inject_toctou_dup and pcore.countOnline() == 2 and
                mock_rb.heap_live == 1 and mock_rb.node_live == 1 and
                pcore.fromId(32) == ctx,
            "INV-PCR-002: succeeds only when no cross-bucket racer injected",
        );
    } else |err| {
        ziguard.assert(
            mock_rb.inject_toctou_dup and err == error.AlreadyExists and
                pcore.countOnline() == 1 and
                mock_rb.heap_live == 0 and mock_rb.node_live == 0 and
                pcore.core_table[0].dynamic_head == null,
            "INV-PCR-002: cross-bucket TOCTOU rejects & rolls back all allocs",
        );
    }

    pcore.core_table[1].dynamic_head = null;
    ziguard.cover(mock_rb.inject_toctou_dup);
    ziguard.cover(!mock_rb.inject_toctou_dup);
    hal.proof.assertQuiescent();
}
