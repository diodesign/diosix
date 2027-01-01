// Length-segregated typed proof allocator for DeviceTree mutation and OOM
// proofs (`proofs/hypervisor/core/dt/ops.zig`). Each struct growth pair lives
// in a single contiguous array so CBMC's same-object pointer checks in
// `@memmove` remain well-defined across reallocation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const dt = hv.dt;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

var tree_buf: dt.DeviceTree = undefined;
var nodes_pool: [2][2]dt.DeviceTreeNode = undefined;
var nodes_def: [dt.INIT_NODE_CAPACITY]dt.DeviceTreeNode = undefined;
var rsv_pool: [2][dt.INIT_RESERVED_CAPACITY]dt.ReservedMemoryEntry = undefined;
var props_pool: [2][dt.INIT_PROP_CAPACITY]dt.PropertyEntry = undefined;
var props_s_pool: [2][2]dt.PropertyEntry = undefined;

// Role-segregated byte pools: len=1 (prop names), len=2 (paths), len=4 (u32).
const B1_N: usize = 4;
const B2_N: usize = 4;
const B4_N: usize = 4;
var b1_bufs: [B1_N][1]u8 = undefined;
var b2_bufs: [B2_N][2]u8 = undefined;
var b4_bufs: [B4_N][4]u8 = undefined;

pub const TypedAlloc = struct {
    tree_live: bool = false,
    tree_used: bool = false,
    nodes_live: [3]bool = .{ false, false, false },
    nodes_next: usize = 0,
    rsv_live: [2]bool = .{ false, false },
    rsv_next: usize = 0,
    props_live: [2]bool = .{ false, false },
    props_next: usize = 0,
    props_s_live: [2]bool = .{ false, false },
    b1_live: [B1_N]bool = @splat(false),
    b1_next: usize = 0,
    b2_live: [B2_N]bool = @splat(false),
    b2_next: usize = 0,
    b4_live: [B4_N]bool = @splat(false),
    b4_next: usize = 0,

    live_count: usize = 0,
    alloc_calls: usize = 0,
    fail_at: ?usize = null,

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    pub fn allocator(self: *TypedAlloc) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn allocFn(
        ctx: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        _: usize,
    ) ?[*]u8 {
        const self: *TypedAlloc = @ptrCast(@alignCast(ctx));
        const cid = self.alloc_calls;
        self.alloc_calls += 1;
        if (self.fail_at) |fa| {
            if (cid == fa) return null;
        }
        if (alignment == .@"1") {
            if (len == 1 and self.b1_next < B1_N) {
                const i = self.b1_next;
                self.b1_next += 1;
                self.b1_live[i] = true;
                self.live_count += 1;
                return &b1_bufs[i];
            }
            if (len == 2 and self.b2_next < B2_N) {
                const i = self.b2_next;
                self.b2_next += 1;
                self.b2_live[i] = true;
                self.live_count += 1;
                return &b2_bufs[i];
            }
            if (len == 4 and self.b4_next < B4_N) {
                const i = self.b4_next;
                self.b4_next += 1;
                self.b4_live[i] = true;
                self.live_count += 1;
                return &b4_bufs[i];
            }
            return null;
        }
        if (len == @sizeOf(dt.DeviceTree)) {
            if (self.tree_used) return null;
            self.tree_used = true;
            self.tree_live = true;
            self.live_count += 1;
            return @ptrCast(&tree_buf);
        }
        if (len == @sizeOf(dt.PropertyEntry)) {
            if (self.props_s_live[0]) return null;
            self.props_s_live[0] = true;
            self.live_count += 1;
            return @ptrCast(&props_s_pool[0]);
        }
        if (len == 2 * @sizeOf(dt.PropertyEntry)) {
            if (self.props_s_live[1]) return null;
            self.props_s_live[1] = true;
            self.live_count += 1;
            return @ptrCast(&props_s_pool[1]);
        }
        if (len == dt.INIT_PROP_CAPACITY * @sizeOf(dt.PropertyEntry)) {
            if (self.props_next >= 2) return null;
            const i = self.props_next;
            self.props_next += 1;
            self.props_live[i] = true;
            self.live_count += 1;
            return @ptrCast(&props_pool[i]);
        }
        if (len == dt.INIT_NODE_CAPACITY * @sizeOf(dt.DeviceTreeNode)) {
            if (self.nodes_live[2]) return null;
            self.nodes_live[2] = true;
            self.live_count += 1;
            return @ptrCast(&nodes_def);
        }
        if (len == @sizeOf(dt.DeviceTreeNode) or
            len == 2 * @sizeOf(dt.DeviceTreeNode))
        {
            if (self.nodes_next >= 2) return null;
            const i = self.nodes_next;
            self.nodes_next += 1;
            self.nodes_live[i] = true;
            self.live_count += 1;
            return @ptrCast(&nodes_pool[i]);
        }
        if (len == @sizeOf(dt.ReservedMemoryEntry) or
            len == 2 * @sizeOf(dt.ReservedMemoryEntry) or
            len == dt.INIT_RESERVED_CAPACITY * @sizeOf(dt.ReservedMemoryEntry))
        {
            if (self.rsv_next >= 2) return null;
            const i = self.rsv_next;
            self.rsv_next += 1;
            self.rsv_live[i] = true;
            self.live_count += 1;
            return @ptrCast(&rsv_pool[i]);
        }
        return null;
    }

    fn resizeFn(
        _: *anyopaque,
        _: []u8,
        _: std.mem.Alignment,
        _: usize,
        _: usize,
    ) bool {
        return false;
    }

    fn remapFn(
        _: *anyopaque,
        _: []u8,
        _: std.mem.Alignment,
        _: usize,
        _: usize,
    ) ?[*]u8 {
        return null;
    }

    fn freeFn(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        _: usize,
    ) void {
        if (memory.len == 0) return;
        const self: *TypedAlloc = @ptrCast(@alignCast(ctx));
        if (alignment == .@"1") {
            if (memory.len == 1) {
                var ok = false;
                inline for (0..B1_N) |i| {
                    if (memory.ptr == @as([*]u8, &b1_bufs[i])) {
                        ziguard.assert(self.b1_live[i], "INV-DTR-002: b1 once");
                        self.b1_live[i] = false;
                        self.live_count -= 1;
                        ok = true;
                    }
                }
                ziguard.assert(ok, "INV-DTR-002: unknown b1 free");
                return;
            }
            if (memory.len == 2) {
                var ok = false;
                inline for (0..B2_N) |i| {
                    if (memory.ptr == @as([*]u8, &b2_bufs[i])) {
                        ziguard.assert(self.b2_live[i], "INV-DTR-002: b2 once");
                        self.b2_live[i] = false;
                        self.live_count -= 1;
                        ok = true;
                    }
                }
                ziguard.assert(ok, "INV-DTR-002: unknown b2 free");
                return;
            }
            if (memory.len == 4) {
                var ok = false;
                inline for (0..B4_N) |i| {
                    if (memory.ptr == @as([*]u8, &b4_bufs[i])) {
                        ziguard.assert(self.b4_live[i], "INV-DTR-002: b4 once");
                        self.b4_live[i] = false;
                        self.live_count -= 1;
                        ok = true;
                    }
                }
                ziguard.assert(ok, "INV-DTR-002: unknown b4 free");
                return;
            }
            ziguard.assert(false, "INV-DTR-002: unknown byte slice free");
            return;
        }
        if (memory.ptr == @as([*]u8, @ptrCast(&tree_buf))) {
            ziguard.assert(self.tree_live, "INV-DTR-002: DeviceTree once");
            self.tree_live = false;
            self.live_count -= 1;
            return;
        }
        inline for (0..2) |i| {
            if (memory.ptr == @as([*]u8, @ptrCast(&props_s_pool[i]))) {
                ziguard.assert(self.props_s_live[i], "INV-DTR-002: ps once");
                self.props_s_live[i] = false;
                self.live_count -= 1;
                return;
            }
            if (memory.ptr == @as([*]u8, @ptrCast(&props_pool[i]))) {
                ziguard.assert(self.props_live[i], "INV-DTR-002: p once");
                self.props_live[i] = false;
                self.live_count -= 1;
                return;
            }
            if (memory.ptr == @as([*]u8, @ptrCast(&nodes_pool[i]))) {
                ziguard.assert(self.nodes_live[i], "INV-DTR-002: n once");
                self.nodes_live[i] = false;
                self.live_count -= 1;
                return;
            }
            if (memory.ptr == @as([*]u8, @ptrCast(&rsv_pool[i]))) {
                ziguard.assert(self.rsv_live[i], "INV-DTR-002: r once");
                self.rsv_live[i] = false;
                self.live_count -= 1;
                return;
            }
        }
        if (memory.ptr == @as([*]u8, @ptrCast(&nodes_def))) {
            ziguard.assert(self.nodes_live[2], "INV-DTR-002: nodes_def once");
            self.nodes_live[2] = false;
            self.live_count -= 1;
            return;
        }
        ziguard.assert(false, "INV-DTR-002: unknown struct free");
    }

    pub fn assertNoLeaks(self: *const TypedAlloc) void {
        ziguard.assert(
            self.live_count == 0,
            "INV-DTR-002: all allocations freed with zero leaks",
        );
    }
};

fn capOneTree(alloc: std.mem.Allocator, nc: usize) dt.DeviceTree {
    const nodes_mem = alloc.alloc(dt.DeviceTreeNode, 1) catch unreachable;
    const rsv_mem = alloc.alloc(dt.ReservedMemoryEntry, 1) catch unreachable;
    return .{
        .nodes = nodes_mem,
        .node_count = nc,
        .node_capacity = 1,
        .boot_cpu_id = 0,
        .reserved_memory = rsv_mem,
        .reserved_count = 0,
        .reserved_capacity = 1,
        .allocator = alloc,
    };
}

fn checkInitOom(comptime oom_off: usize) void {
    var pa = TypedAlloc{};
    defer pa.assertNoLeaks();
    const alloc = pa.allocator();
    if (comptime (oom_off == 3)) {
        const t = dt.DeviceTree.init(alloc) catch unreachable;
        const cpu_id = ziguard.any(u32);
        t.setBootCpuId(cpu_id);
        ziguard.assert(
            t.node_capacity == dt.INIT_NODE_CAPACITY and
                t.reserved_capacity == dt.INIT_RESERVED_CAPACITY and
                t.boot_cpu_id == cpu_id and t.node_count == 0,
            "INV-DTR-002: DeviceTree.init sets default capacities & cpu_id",
        );
        t.deinit();
        return;
    }
    pa.fail_at = oom_off;
    const res = dt.DeviceTree.initWithCaps(alloc, 1, 1);
    pa.fail_at = null;
    const is_err = if (res) |t| blk: {
        t.deinit();
        break :blk false;
    } else |_| true;
    ziguard.assert(is_err, "INV-DTR-002: initWithCaps OOM rolls back cleanly");
}

fn checkNodeGrowOom(comptime oom_off: usize) void {
    var pa = TypedAlloc{};
    defer pa.assertNoLeaks();
    const alloc = pa.allocator();
    var tree = capOneTree(alloc, 0);

    const seed_v = ziguard.any(u32);
    const sp = dt.DeviceTreeProperty.fromU32(alloc, seed_v) catch unreachable;
    tree.editProperty("/b", "x", sp) catch unreachable;
    const nv = ziguard.any(u32);
    const np = dt.DeviceTreeProperty.fromU32(alloc, nv) catch unreachable;
    pa.fail_at = pa.alloc_calls + oom_off;
    const res = tree.editProperty("/a", "x", np);
    pa.fail_at = null;
    if (comptime (oom_off < 4)) {
        const is_err = if (res) |_| false else |_| true;
        const bv = (tree.getProperty("/b", "x") catch unreachable).asU32() catch
            unreachable;
        ziguard.assert(
            is_err and tree.node_count == 1 and !tree.nodeExists("/a") and
                bv == seed_v,
            "INV-DTR-002: node-grow/insert OOM rolls back cleanly",
        );
    } else {
        res catch unreachable;
        const av = (tree.getProperty("/a", "x") catch unreachable).asU32() catch
            unreachable;
        ziguard.assert(
            tree.node_count == 2 and tree.node_capacity == 2 and av == nv,
            "INV-DTR-002: node-grow insert keeps both nodes sorted",
        );
    }
    tree.deleteNode("/a");
    tree.deleteNode("/b");
    alloc.free(tree.nodes[0..tree.node_capacity]);
    alloc.free(tree.reserved_memory[0..tree.reserved_capacity]);
}

fn checkPropGrowOom(comptime oom_off: usize) void {
    var pa = TypedAlloc{};
    defer pa.assertNoLeaks();
    const alloc = pa.allocator();
    var tree = capOneTree(alloc, 1);

    const seed_v = ziguard.any(u32);
    const p_arr = alloc.alloc(dt.PropertyEntry, 1) catch unreachable;
    const p_path = alloc.alloc(u8, 2) catch unreachable;
    p_path[0] = '/';
    p_path[1] = 'b';
    const p_name = alloc.alloc(u8, 1) catch unreachable;
    p_name[0] = 'x';
    const sp = dt.DeviceTreeProperty.fromU32(alloc, seed_v) catch unreachable;
    p_arr[0] = .{ .name = p_name, .value = sp };
    tree.nodes[0] = .{ .path = p_path, .props = p_arr, .prop_count = 1 };

    const nv = ziguard.any(u32);
    const np = dt.DeviceTreeProperty.fromU32(alloc, nv) catch unreachable;
    pa.fail_at = pa.alloc_calls + oom_off;
    const res = tree.editProperty("/b", "y", np);
    pa.fail_at = null;
    if (comptime (oom_off < 2)) {
        const is_err = if (res) |_| false else |_| true;
        const bv = (tree.getProperty("/b", "x") catch unreachable).asU32() catch
            unreachable;
        ziguard.assert(
            is_err and tree.nodes[0].prop_count == 1 and
                tree.nodes[0].props.len == 1 and bv == seed_v,
            "INV-DTR-002: prop-append/growth OOM preserves node intact",
        );
    } else {
        res catch unreachable;
        const yv = (tree.getProperty("/b", "y") catch unreachable).asU32() catch
            unreachable;
        ziguard.assert(
            tree.nodes[0].prop_count == 2 and
                tree.nodes[0].props.len == 2 and yv == nv,
            "INV-DTR-002: prop array doubles & preserves both entries",
        );
        ziguard.assert(
            tree.deleteProperty("/b", "x") and
                tree.nodes[0].prop_count == 1 and
                ((tree.getProperty("/b", "y") catch unreachable).asU32() catch
                    unreachable) == nv,
            "INV-DTR-002: deleteProperty shifts remaining prop cleanly",
        );
    }
    tree.deleteNode("/b");
    alloc.free(tree.nodes[0..tree.node_capacity]);
    alloc.free(tree.reserved_memory[0..tree.reserved_capacity]);
}

fn checkRsvGrowOom(comptime oom_off: usize) void {
    var pa = TypedAlloc{};
    defer pa.assertNoLeaks();
    const alloc = pa.allocator();
    var tree = capOneTree(alloc, 0);

    const a0 = ziguard.any(u64);
    const s0 = ziguard.any(u64);
    tree.addReservedMemory(a0, s0) catch unreachable;
    const a1 = ziguard.any(u64);
    const s1 = ziguard.any(u64);
    pa.fail_at = pa.alloc_calls + oom_off;
    const res = tree.addReservedMemory(a1, s1);
    pa.fail_at = null;
    if (comptime (oom_off == 0)) {
        const is_err = if (res) |_| false else |_| true;
        ziguard.assert(
            is_err and tree.reserved_count == 1 and
                tree.reserved_memory[0].address == a0 and
                tree.reserved_memory[0].size == s0,
            "INV-DTR-002: addReservedMemory OOM preserves entry 0",
        );
    } else {
        res catch unreachable;
        ziguard.assert(
            tree.reserved_count == 2 and tree.reserved_capacity == 2 and
                tree.reserved_memory[0].address == a0 and
                tree.reserved_memory[1].address == a1,
            "INV-DTR-002: addReservedMemory doubles & preserves entries",
        );
    }
    alloc.free(tree.nodes[0..tree.node_capacity]);
    alloc.free(tree.reserved_memory[0..tree.reserved_capacity]);
}

pub export fn proof_dt_edit_oom_rollback() void {
    const sel = ziguard.anyRange(u4, 0, 8);
    switch (sel) {
        0 => checkInitOom(0),
        1 => checkInitOom(1),
        2 => checkInitOom(2),
        3 => checkInitOom(3),
        4 => checkNodeGrowOom(0),
        5 => checkNodeGrowOom(1),
        6 => checkNodeGrowOom(2),
        7 => checkNodeGrowOom(3),
        8 => checkNodeGrowOom(4),
        else => unreachable,
    }
    ziguard.cover(sel == 0);
    ziguard.cover(sel == 3);
    ziguard.cover(sel == 4);
    ziguard.cover(sel == 8);
}

pub export fn proof_dt_prop_and_rsv_oom() void {
    const sel = ziguard.anyRange(u3, 0, 4);
    switch (sel) {
        0 => checkPropGrowOom(0),
        1 => checkPropGrowOom(1),
        2 => checkPropGrowOom(2),
        3 => checkRsvGrowOom(0),
        4 => checkRsvGrowOom(1),
        else => unreachable,
    }
    ziguard.cover(sel == 0);
    ziguard.cover(sel == 1);
    ziguard.cover(sel == 2);
    ziguard.cover(sel == 3);
    ziguard.cover(sel == 4);
}
