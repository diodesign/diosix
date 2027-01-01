// Formal verification proofs for DeviceTree dynamic mutations, sorted array
// invariants, multi-property append/shift/growth, reserved-memory growth,
// and OOM rollback atomicity (`hypervisor/core/dt.zig`, INV-DTR-002).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const dt = hv.dt;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

// Minimal single-purpose allocator for multi-step `proof_dt_tree_ops_*` so
// CBMC never carries unused OOM/growth pointer-aliasing branches.
var seq_nodes: [2]dt.DeviceTreeNode = undefined;
var seq_props: [2][dt.INIT_PROP_CAPACITY]dt.PropertyEntry = undefined;
var seq_b1: [4][1]u8 = undefined;
var seq_b2: [4][2]u8 = undefined;
var seq_b4: [4][4]u8 = undefined;

const SeqAlloc = struct {
    nodes_live: bool = false,
    props_live: [2]bool = .{ false, false },
    props_next: usize = 0,
    b1_live: [4]bool = @splat(false),
    b1_next: usize = 0,
    b2_live: [4]bool = @splat(false),
    b2_next: usize = 0,
    b4_live: [4]bool = @splat(false),
    b4_next: usize = 0,
    live_count: usize = 0,

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    fn allocator(self: *SeqAlloc) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn allocFn(
        ctx: *anyopaque,
        len: usize,
        alignment: std.mem.Alignment,
        _: usize,
    ) ?[*]u8 {
        const self: *SeqAlloc = @ptrCast(@alignCast(ctx));
        if (alignment == .@"1") {
            if (len == 1 and self.b1_next < 4) {
                const i = self.b1_next;
                self.b1_next += 1;
                self.b1_live[i] = true;
                self.live_count += 1;
                return &seq_b1[i];
            }
            if (len == 2 and self.b2_next < 4) {
                const i = self.b2_next;
                self.b2_next += 1;
                self.b2_live[i] = true;
                self.live_count += 1;
                return &seq_b2[i];
            }
            if (len == 4 and self.b4_next < 4) {
                const i = self.b4_next;
                self.b4_next += 1;
                self.b4_live[i] = true;
                self.live_count += 1;
                return &seq_b4[i];
            }
            return null;
        }
        if (len == 2 * @sizeOf(dt.DeviceTreeNode) and !self.nodes_live) {
            self.nodes_live = true;
            self.live_count += 1;
            return @ptrCast(&seq_nodes);
        }
        if (len == dt.INIT_PROP_CAPACITY * @sizeOf(dt.PropertyEntry) and
            self.props_next < 2)
        {
            const i = self.props_next;
            self.props_next += 1;
            self.props_live[i] = true;
            self.live_count += 1;
            return @ptrCast(&seq_props[i]);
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
        const self: *SeqAlloc = @ptrCast(@alignCast(ctx));
        if (alignment == .@"1") {
            if (memory.len == 1) {
                inline for (0..4) |i| {
                    if (memory.ptr == @as([*]u8, &seq_b1[i])) {
                        ziguard.assert(self.b1_live[i], "INV-DTR-002: b1 once");
                        self.b1_live[i] = false;
                        self.live_count -= 1;
                        return;
                    }
                }
            } else if (memory.len == 2) {
                inline for (0..4) |i| {
                    if (memory.ptr == @as([*]u8, &seq_b2[i])) {
                        ziguard.assert(self.b2_live[i], "INV-DTR-002: b2 once");
                        self.b2_live[i] = false;
                        self.live_count -= 1;
                        return;
                    }
                }
            } else if (memory.len == 4) {
                inline for (0..4) |i| {
                    if (memory.ptr == @as([*]u8, &seq_b4[i])) {
                        ziguard.assert(self.b4_live[i], "INV-DTR-002: b4 once");
                        self.b4_live[i] = false;
                        self.live_count -= 1;
                        return;
                    }
                }
            }
            ziguard.assert(false, "INV-DTR-002: unknown seq byte free");
            return;
        }
        if (memory.ptr == @as([*]u8, @ptrCast(&seq_nodes))) {
            ziguard.assert(self.nodes_live, "INV-DTR-002: seq_nodes once");
            self.nodes_live = false;
            self.live_count -= 1;
            return;
        }
        inline for (0..2) |i| {
            if (memory.ptr == @as([*]u8, @ptrCast(&seq_props[i]))) {
                ziguard.assert(self.props_live[i], "INV-DTR-002: sp once");
                self.props_live[i] = false;
                self.live_count -= 1;
                return;
            }
        }
        ziguard.assert(false, "INV-DTR-002: unknown seq struct free");
    }

    fn assertNoLeaks(self: *const SeqAlloc) void {
        ziguard.assert(
            self.live_count == 0,
            "INV-DTR-002: all seq allocations freed with zero leaks",
        );
    }
};

fn nodePath(idx: u1) []const u8 {
    return if (idx == 0) "/a" else "/b";
}

fn propName(idx: u1) []const u8 {
    return if (idx == 0) "x" else "y";
}

const StepOp = enum(u2) {
    edit_b_x,
    edit_b_y,
    edit_a_x,
    del_op,
};

const SeqFlags = struct {
    saw_append: bool = false,
    saw_overwrite: bool = false,
    saw_shift: bool = false,
    saw_both_nodes: bool = false,
    saw_del_node: bool = false,
};

fn applySeqOp(
    comptime op: StepOp,
    tree: *dt.DeviceTree,
    alloc: @TypeOf(tree.allocator),
    node_live: *[2]bool,
    prop_live: *[2][2]bool,
    prop_val: *[2][2]u32,
    flags: *SeqFlags,
) void {
    switch (op) {
        .edit_b_x => {
            const v = ziguard.any(u32);
            const p = dt.DeviceTreeProperty.fromU32(alloc, v) catch unreachable;
            if (node_live[1] and prop_live[1][0]) flags.saw_overwrite = true;
            tree.editProperty("/b", "x", p) catch unreachable;
            node_live[1] = true;
            prop_live[1][0] = true;
            prop_val[1][0] = v;
        },
        .edit_b_y => {
            const v = ziguard.any(u32);
            const p = dt.DeviceTreeProperty.fromU32(alloc, v) catch unreachable;
            if (node_live[1] and !prop_live[1][1]) flags.saw_append = true;
            tree.editProperty("/b", "y", p) catch unreachable;
            node_live[1] = true;
            prop_live[1][1] = true;
            prop_val[1][1] = v;
        },
        .edit_a_x => {
            const v = ziguard.any(u32);
            const p = dt.DeviceTreeProperty.fromU32(alloc, v) catch unreachable;
            tree.editProperty("/a", "x", p) catch unreachable;
            node_live[0] = true;
            prop_live[0][0] = true;
            prop_val[0][0] = v;
        },
        .del_op => {
            if (prop_live[1][0] and prop_live[1][1]) {
                const rem = tree.deleteProperty("/b", "x");
                ziguard.assert(
                    rem,
                    "INV-DTR-002: deleteProperty shifts remaining prop",
                );
                flags.saw_shift = true;
                prop_live[1][0] = false;
            } else if (node_live[0]) {
                flags.saw_del_node = true;
                tree.deleteNode("/a");
                node_live[0] = false;
                prop_live[0] = .{ false, false };
            } else {
                ziguard.assert(
                    !tree.deleteProperty("/a", "x"),
                    "INV-DTR-002: deleteProperty on absent node returns false",
                );
            }
        },
    }
    if (node_live[0] and node_live[1]) flags.saw_both_nodes = true;
    const exp_nc: usize = @as(usize, @intFromBool(node_live[0])) +
        @as(usize, @intFromBool(node_live[1]));
    ziguard.assert(
        tree.node_count == exp_nc,
        "INV-DTR-002: node_count matches shadow model at every step",
    );
    if (tree.node_count == 2) {
        ziguard.assert(
            dt.DeviceTree.comparePaths(
                tree.nodes[0].path,
                tree.nodes[1].path,
            ) == .lt,
            "INV-DTR-002: nodes array maintains strict sorted order",
        );
    }
}

fn runTwoStepSeq(comptime op0: StepOp, comptime op1: StepOp) SeqFlags {
    var pa = SeqAlloc{};
    defer pa.assertNoLeaks();
    const alloc = pa.allocator();

    const nodes_mem = alloc.alloc(dt.DeviceTreeNode, 2) catch unreachable;
    var tree = dt.DeviceTree{
        .nodes = nodes_mem,
        .node_count = 0,
        .node_capacity = 2,
        .boot_cpu_id = 0,
        .reserved_memory = &.{},
        .reserved_count = 0,
        .reserved_capacity = 0,
        .allocator = alloc,
    };

    const v0 = ziguard.any(u32);
    const p0 = dt.DeviceTreeProperty.fromU32(alloc, v0) catch unreachable;
    tree.editProperty("/b", "x", p0) catch unreachable;

    var node_live: [2]bool = .{ false, true };
    var prop_live: [2][2]bool = .{ .{ false, false }, .{ true, false } };
    var prop_val: [2][2]u32 = .{ .{ 0, 0 }, .{ v0, 0 } };
    var flags: SeqFlags = .{};

    const seq = [2]StepOp{ op0, op1 };
    inline for (seq) |op| {
        applySeqOp(op, &tree, alloc, &node_live, &prop_live, &prop_val, &flags);
    }

    inline for (0..2) |i| {
        ziguard.assert(
            tree.nodeExists(nodePath(@intCast(i))) == node_live[i],
            "INV-DTR-002: nodeExists matches shadow model",
        );
        inline for (0..2) |j| {
            const got = tree.getProperty(
                nodePath(@intCast(i)),
                propName(@intCast(j)),
            );
            if (prop_live[i][j]) {
                const gp = got catch unreachable;
                const gv = gp.asU32() catch unreachable;
                ziguard.assert(
                    gv == prop_val[i][j],
                    "INV-DTR-002: live property returns exact value",
                );
            } else {
                const is_err = if (got) |_| false else |_| true;
                ziguard.assert(
                    is_err,
                    "INV-DTR-002: absent property returns NotFound",
                );
            }
        }
    }

    tree.deleteNode("/a");
    tree.deleteNode("/b");
    alloc.free(tree.nodes[0..tree.node_capacity]);
    return flags;
}

pub export fn proof_dt_tree_ops_seq() void {
    const sel = ziguard.any(u3);
    const flags = switch (sel) {
        0 => runTwoStepSeq(.edit_b_x, .edit_b_x),
        1 => runTwoStepSeq(.edit_b_x, .edit_b_y),
        2 => runTwoStepSeq(.edit_b_x, .edit_a_x),
        3 => runTwoStepSeq(.edit_b_x, .del_op),
        4 => runTwoStepSeq(.edit_b_y, .edit_b_x),
        5 => runTwoStepSeq(.edit_b_y, .edit_b_y),
        6 => runTwoStepSeq(.edit_b_y, .edit_a_x),
        7 => runTwoStepSeq(.edit_b_y, .del_op),
    };

    ziguard.cover(flags.saw_append and flags.saw_shift);
    ziguard.cover(flags.saw_overwrite);
    ziguard.cover(flags.saw_both_nodes);
}

pub export fn proof_dt_tree_ops_node_seq() void {
    const sel = ziguard.any(u3);
    const flags = switch (sel) {
        0 => runTwoStepSeq(.edit_a_x, .edit_b_x),
        1 => runTwoStepSeq(.edit_a_x, .edit_b_y),
        2 => runTwoStepSeq(.edit_a_x, .edit_a_x),
        3 => runTwoStepSeq(.edit_a_x, .del_op),
        4 => runTwoStepSeq(.del_op, .edit_b_x),
        5 => runTwoStepSeq(.del_op, .edit_b_y),
        6 => runTwoStepSeq(.del_op, .edit_a_x),
        7 => runTwoStepSeq(.del_op, .del_op),
    };

    ziguard.cover(flags.saw_both_nodes and flags.saw_del_node);
    ziguard.cover(flags.saw_append);
    ziguard.cover(!flags.saw_both_nodes and !flags.saw_del_node);
}
