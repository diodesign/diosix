// Formal verification proofs for DeviceTree path ordering, getParent,
// untrusted FDT cell/address decoding, CPU counting, and iterators
// (`hypervisor/core/dt.zig`, INV-DTR-001, INV-DTR-003).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const dt = hv.dt;
const dt_prop = hv.dt_prop;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

var parent_buf: [16]u8 align(16) = undefined;

const SingleSlotAlloc = struct {
    live: bool = false,
    len: usize = 0,

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = allocFn,
        .resize = resizeFn,
        .remap = remapFn,
        .free = freeFn,
    };

    fn allocator(self: *SingleSlotAlloc) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn allocFn(
        ctx: *anyopaque,
        len: usize,
        _: std.mem.Alignment,
        _: usize,
    ) ?[*]u8 {
        const self: *SingleSlotAlloc = @ptrCast(@alignCast(ctx));
        if (self.live or len > parent_buf.len) return null;
        self.live = true;
        self.len = len;
        return &parent_buf;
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
        _: std.mem.Alignment,
        _: usize,
    ) void {
        if (memory.len == 0) return;
        const self: *SingleSlotAlloc = @ptrCast(@alignCast(ctx));
        ziguard.assert(
            self.live and self.len == memory.len and
                memory.ptr == @as([*]u8, &parent_buf),
            "INV-DTR-001: getParent buffer freed once with exact length",
        );
        self.live = false;
    }
};

pub export fn proof_dt_path_order_and_parent() void {
    // 1. Strict total order + DSX-114 component-contiguity for comparePaths.
    var a_buf: [4]u8 = undefined;
    var b_buf: [4]u8 = undefined;
    var c_buf: [4]u8 = undefined;
    for (0..4) |i| {
        a_buf[i] = ziguard.any(u8);
        b_buf[i] = ziguard.any(u8);
        c_buf[i] = ziguard.any(u8);
    }
    const alen = ziguard.anyRange(usize, 0, 4);
    const blen = ziguard.anyRange(usize, 0, 4);
    const clen = ziguard.anyRange(usize, 0, 4);
    const a = a_buf[0..alen];
    const b = b_buf[0..blen];
    const c = c_buf[0..clen];

    const ab = dt.DeviceTree.comparePaths(a, b);
    const ba = dt.DeviceTree.comparePaths(b, a);
    const aa = dt.DeviceTree.comparePaths(a, a);
    const bc = dt.DeviceTree.comparePaths(b, c);
    const ac = dt.DeviceTree.comparePaths(a, c);

    ziguard.assert(
        aa == .eq and ab == ba.invert(),
        "INV-DTR-001: comparePaths is reflexive and antisymmetric",
    );
    if (ab != .gt and bc != .gt) {
        ziguard.assert(
            ac != .gt,
            "INV-DTR-001: comparePaths is transitive",
        );
        if (ab == .lt or bc == .lt) {
            ziguard.assert(
                ac == .lt,
                "INV-DTR-001: comparePaths is strictly transitive",
            );
        }
    }

    // DSX-114: '/a/x' must sort strictly before '/a-x' for any suffix byte x.
    const ch = ziguard.any(u8);
    const child_p = [4]u8{ '/', 'a', '/', ch };
    const sib_p = [4]u8{ '/', 'a', '-', ch };
    ziguard.assert(
        dt.DeviceTree.comparePaths("/a", &child_p) == .lt and
            dt.DeviceTree.comparePaths(&child_p, &sib_p) == .lt,
        "INV-DTR-001: DSX-114 keeps /a and /a/* contiguous before /a-*",
    );

    // 2. getParent exact specification and zero-leak check on symbolic paths.
    var sa = SingleSlotAlloc{};
    const alloc = sa.allocator();

    const p = dt.getParent(alloc, a) catch unreachable;
    var last_slash: ?usize = null;
    for (0..alen) |i| {
        if (a[i] == '/') last_slash = i;
    }
    if (last_slash) |idx| {
        if (idx == 0) {
            ziguard.assert(
                std.mem.eql(u8, p, "/"),
                "INV-DTR-001: root-child parent is \"/\"",
            );
        } else {
            ziguard.assert(
                std.mem.eql(u8, p, a[0..idx]),
                "INV-DTR-001: nested path parent equals prefix before last '/'",
            );
        }
    } else {
        ziguard.assert(
            std.mem.eql(u8, p, "/"),
            "INV-DTR-001: slashless or empty path parent defaults to \"/\"",
        );
    }
    alloc.free(p);
    ziguard.assert(!sa.live, "INV-DTR-001: getParent allocation freed cleanly");

    ziguard.cover(ab == .lt);
    ziguard.cover(ab == .eq);
    ziguard.cover(ab == .gt);
    ziguard.cover(last_slash != null and last_slash.? > 0);
    ziguard.cover(last_slash == null);
}

pub export fn proof_dt_cells_and_read_addr() void {
    var sa = SingleSlotAlloc{};
    const alloc = sa.allocator();

    // 1. Symbolic #address-cells (including 0, 1, 2, maxInt(u32) overflow test)
    //    and #size-cells on /cpus.
    const has_cells = ziguard.any(bool);
    const ac_sel = ziguard.any(u2);
    const ac_val: u32 = switch (ac_sel) {
        0 => 1,
        1 => 2,
        2 => 0,
        3 => std.math.maxInt(u32),
    };
    const sc_val = ziguard.any(u32);
    var ac_bytes: [4]u8 = undefined;
    var sc_bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &ac_bytes, ac_val, .big);
    std.mem.writeInt(u32, &sc_bytes, sc_val, .big);

    var cpus_props = [_]dt.PropertyEntry{
        .{
            .name = @constCast("#address-cells"),
            .value = .{ .data = &ac_bytes },
        },
        .{
            .name = @constCast("#size-cells"),
            .value = .{ .data = &sc_bytes },
        },
    };

    var reg_bytes: [8]u8 = undefined;
    for (0..8) |i| reg_bytes[i] = ziguard.any(u8);
    const reg_len_sel = ziguard.any(u2);
    const reg_len: usize = switch (reg_len_sel) {
        0 => 0,
        1 => 4,
        2 => 7,
        3 => 8,
    };

    var cpu0_props = [_]dt.PropertyEntry{
        .{
            .name = @constCast("reg"),
            .value = if (reg_len == 0)
                dt.DeviceTreeProperty.empty
            else
                .{ .data = reg_bytes[0..reg_len] },
        },
    };

    var nodes = [_]dt.DeviceTreeNode{
        .{
            .path = @constCast("/cpus"),
            .props = &cpus_props,
            .prop_count = if (has_cells) 2 else 0,
        },
        .{
            .path = @constCast("/cpus/c0"),
            .props = &cpu0_props,
            .prop_count = 1,
        },
    };
    const tree = dt.DeviceTree{
        .nodes = &nodes,
        .node_count = 2,
        .node_capacity = 2,
        .boot_cpu_id = 0,
        .reserved_memory = &.{},
        .reserved_count = 0,
        .reserved_capacity = 0,
        .allocator = alloc,
    };

    const cells = tree.getAddressSizeCells("/cpus");
    const exp_ac: usize = if (has_cells) ac_val else dt.DefaultAddressCells;
    const exp_sc: usize = if (has_cells) sc_val else dt.DefaultSizeCells;
    ziguard.assert(
        cells.address == exp_ac and cells.size == exp_sc,
        "INV-DTR-003: getAddressSizeCells returns configured or default cells",
    );

    const addr_opt = tree.readAddress("/cpus/c0") catch unreachable;
    ziguard.assert(
        !sa.live,
        "INV-DTR-003: readAddress frees temporary parent path cleanly",
    );
    if (exp_ac == 1 and reg_len >= 4) {
        const exp_a = dt_prop.readBeU32(reg_bytes[0..4]);
        ziguard.assert(
            addr_opt != null and addr_opt.? == exp_a,
            "INV-DTR-003: readAddress decodes 1-cell big-endian u32",
        );
    } else if (exp_ac == 2 and reg_len >= 8) {
        const exp_a: usize = @intCast(dt_prop.readBeU64(&reg_bytes));
        ziguard.assert(
            addr_opt != null and addr_opt.? == exp_a,
            "INV-DTR-003: readAddress decodes 2-cell big-endian u64",
        );
    } else {
        ziguard.assert(
            addr_opt == null,
            "INV-DTR-003: unsupported cell width or short reg returns null",
        );
    }

    var nit = tree.iter("/cpus", 2);
    var n_seen: usize = 0;
    while (nit.next()) |_| n_seen += 1;
    ziguard.assert(
        n_seen == 2,
        "INV-DTR-003: NodeIterator visits both /cpus* nodes at depth <= 2",
    );
    var pit = tree.propertyIter("/cpus/c0").?;
    var p_seen: usize = 0;
    while (pit.next()) |_| p_seen += 1;
    ziguard.assert(
        p_seen == 1 and tree.propertyIter("/missing") == null,
        "INV-DTR-003: PropertyIterator visits exact prop count, null missing",
    );

    ziguard.cover(has_cells and ac_val == 1 and addr_opt != null);
    ziguard.cover(has_cells and ac_val == 2 and addr_opt != null);
    ziguard.cover(has_cells and ac_val == std.math.maxInt(u32) and
        addr_opt == null);
    ziguard.cover(!has_cells);
}

pub export fn proof_dt_count_cpus() void {
    const c0_status = ziguard.any(u2);
    const c0_monitor = ziguard.any(bool);
    const c1_enabled = ziguard.any(bool);

    const st_slice: []u8 = switch (c0_status) {
        1 => @constCast("no\x00"),
        2 => @constCast("ok\x00"),
        else => @constCast("okay\x00"),
    };
    const mmu_slice: []u8 = if (c0_monitor)
        @constCast("riscv,none\x00")
    else
        @constCast("sv39\x00");

    var cpu0_props = [_]dt.PropertyEntry{
        .{
            .name = @constCast("device_type"),
            .value = .{ .data = @constCast("cpu\x00") },
        },
        .{ .name = @constCast("status"), .value = .{ .data = st_slice } },
        .{ .name = @constCast("mmu-type"), .value = .{ .data = mmu_slice } },
    };
    var cpu1_props = [_]dt.PropertyEntry{
        .{
            .name = @constCast("device_type"),
            .value = .{
                .data = if (c1_enabled)
                    @constCast("cpu\x00")
                else
                    @constCast("no\x00"),
            },
        },
    };
    var nodes = [_]dt.DeviceTreeNode{
        .{
            .path = @constCast("/cpus/c0"),
            .props = &cpu0_props,
            .prop_count = 3,
        },
        .{
            .path = @constCast("/cpus/c1"),
            .props = &cpu1_props,
            .prop_count = 1,
        },
    };
    const tree = dt.DeviceTree{
        .nodes = &nodes,
        .node_count = 2,
        .node_capacity = 2,
        .boot_cpu_id = 0,
        .reserved_memory = &.{},
        .reserved_count = 0,
        .reserved_capacity = 0,
        .allocator = undefined,
    };

    const c0_counts = (c0_status != 1) and !c0_monitor;
    const raw_cnt: usize = @as(usize, @intFromBool(c0_counts)) +
        @as(usize, @intFromBool(c1_enabled));
    const expected_cpus: usize = if (raw_cnt > 0) raw_cnt else 1;
    const got_cpus = tree.countCpus();
    ziguard.assert(
        got_cpus == expected_cpus,
        "INV-DTR-003: countCpus excludes disabled/monitor harts, floors at 1",
    );

    ziguard.cover(raw_cnt == 0 and got_cpus == 1);
    ziguard.cover(raw_cnt == 1 and got_cpus == 1);
    ziguard.cover(got_cpus == 2);
}
