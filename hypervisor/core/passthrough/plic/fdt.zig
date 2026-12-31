// FDT `interrupts-extended` parsing for asymmetric RISC-V PLIC context layouts.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const dt = @import("../../dt.zig");

pub const MAX_PLIC_HARTS: usize = 64;
pub const MAX_PLIC_S_CTXS: usize = 128;

const IRQ_S_EXT: u32 = 9;
const IRQ_M_EXT: u32 = 11;
pub const NO_PLIC_CTX: u32 = std.math.maxInt(u32);

pub const PlicContextMap = struct {
    has_fdt_map: bool = false,
    m_ctx_by_hart: [MAX_PLIC_HARTS]u32 = @splat(NO_PLIC_CTX),
    s_contexts: [MAX_PLIC_S_CTXS]u32 = @splat(0),
    s_ctx_count: usize = 0,

    pub fn resolveMContext(self: *const PlicContextMap, hart_id: usize) ?u32 {
        if (self.has_fdt_map) {
            if (hart_id >= MAX_PLIC_HARTS) return null;
            const ctx = self.m_ctx_by_hart[hart_id];
            return if (ctx == NO_PLIC_CTX) null else ctx;
        }
        return std.math.cast(u32, hart_id *| 2);
    }

    pub fn sContexts(self: *const PlicContextMap) []const u32 {
        return self.s_contexts[0..self.s_ctx_count];
    }
};

pub const PhandleHart = struct {
    phandle: u32,
    hart_id: usize,
};

/// Parses raw big-endian `(phandle, irq)` pairs from a PLIC
/// `interrupts-extended` property using a pre-extracted phandle-to-hart table.
pub fn parseInterruptsExtendedBytes(
    data: []const u8,
    ph_map: []const PhandleHart,
) ?PlicContextMap {
    if (data.len < 8) return null;
    var parsed = PlicContextMap{};
    var ctx_idx: u32 = 0;
    var off: usize = 0;
    while (off + 8 <= data.len) : ({
        off += 8;
        ctx_idx +|= 1;
    }) {
        if (ctx_idx == NO_PLIC_CTX) break;
        const ph = std.mem.readInt(u32, data[off..][0..4], .big);
        const irq_num = std.mem.readInt(u32, data[off + 4 ..][0..4], .big);
        if (ph == 0 or irq_num == std.math.maxInt(u32)) continue;

        var resolved_hart: ?usize = null;
        for (ph_map) |entry| {
            if (entry.phandle == ph) {
                resolved_hart = entry.hart_id;
                break;
            }
        }
        const hart_id = resolved_hart orelse continue;
        if (irq_num == IRQ_M_EXT) {
            if (hart_id < MAX_PLIC_HARTS) {
                parsed.m_ctx_by_hart[hart_id] = ctx_idx;
                parsed.has_fdt_map = true;
            }
        } else if (irq_num == IRQ_S_EXT) {
            if (parsed.s_ctx_count < MAX_PLIC_S_CTXS) {
                parsed.s_contexts[parsed.s_ctx_count] = ctx_idx;
                parsed.s_ctx_count += 1;
                parsed.has_fdt_map = true;
            }
        }
    }

    return if (parsed.has_fdt_map) parsed else null;
}

/// Parses PLIC `interrupts-extended` from host FDT so asymmetric RISC-V SoCs
/// (such as FU740 / JH7110 where hart 0 has only an M-mode context) map each
/// `hardware_hart_id` to its exact M-mode and S-mode PLIC context indices.
pub fn parseFromDeviceTree(
    device_tree: *const dt.DeviceTree,
    plic_path: []const u8,
) ?PlicContextMap {
    const ext_prop = device_tree.getProperty(
        plic_path,
        "interrupts-extended",
    ) catch return null;
    const data = ext_prop.data orelse return null;
    if (data.len < 8) return null;

    var ph_map: [MAX_PLIC_HARTS]PhandleHart = undefined;
    var ph_cnt: usize = 0;

    var cpu_it = device_tree.iter("/cpus/cpu@", 2);
    while (cpu_it.next()) |cpu_path| {
        if (ph_cnt >= MAX_PLIC_HARTS) break;
        const reg_p = device_tree.getProperty(cpu_path, "reg") catch continue;
        const reg_data = reg_p.data orelse continue;
        const hart_id: usize = if (reg_data.len >= 8)
            @intCast(std.mem.readInt(u64, reg_data[0..8], .big))
        else if (reg_data.len >= 4)
            std.mem.readInt(u32, reg_data[0..4], .big)
        else
            continue;

        var ic_buf: [128]u8 = undefined;
        const suffix = "/interrupt-controller";
        if (cpu_path.len > ic_buf.len - suffix.len) continue;
        std.mem.copyForwards(u8, ic_buf[0..cpu_path.len], cpu_path);
        std.mem.copyForwards(
            u8,
            ic_buf[cpu_path.len .. cpu_path.len + suffix.len],
            suffix,
        );
        const ic_path = ic_buf[0 .. cpu_path.len + suffix.len];
        const ph_prop = device_tree.getProperty(ic_path, "phandle") catch
            (device_tree.getProperty(ic_path, "linux,phandle") catch continue);
        const ph = ph_prop.asU32() catch continue;
        if (ph == 0) continue;
        ph_map[ph_cnt] = .{ .phandle = ph, .hart_id = hart_id };
        ph_cnt += 1;
    }

    return parseInterruptsExtendedBytes(data, ph_map[0..ph_cnt]);
}

test "DSX-005: asymmetric FU740 PLIC interrupts-extended context map" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const tree = try dt.DeviceTree.init(alloc);
    defer tree.deinit();
    const P = dt.DeviceTreeProperty;

    // Hart 0 (monitor, M-only, phandle 10), Hart 1 (U74, M+S, phandle 11),
    // Hart 2 (U74, M+S, phandle 12).
    try tree.editProperty("/cpus/cpu@0", "reg", try P.fromU32(alloc, 0));
    try tree.editProperty(
        "/cpus/cpu@0/interrupt-controller",
        "phandle",
        try P.fromU32(alloc, 10),
    );
    try tree.editProperty("/cpus/cpu@1", "reg", try P.fromU32(alloc, 1));
    try tree.editProperty(
        "/cpus/cpu@1/interrupt-controller",
        "phandle",
        try P.fromU32(alloc, 11),
    );
    try tree.editProperty("/cpus/cpu@2", "reg", try P.fromU32(alloc, 2));
    try tree.editProperty(
        "/cpus/cpu@2/interrupt-controller",
        "phandle",
        try P.fromU32(alloc, 12),
    );
    // ctx 0 = hart 0 M(11); ctx 1 = hart 1 M(11); ctx 2 = hart 1 S(9);
    // ctx 3 = hart 2 M(11); ctx 4 = hart 2 S(9).
    try tree.editProperty(
        "/soc/plic@c000000",
        "interrupts-extended",
        try P.fromMultiU32(alloc, &.{ 10, 11, 11, 11, 11, 9, 12, 11, 12, 9 }),
    );

    const parsed = parseFromDeviceTree(tree, "/soc/plic@c000000").?;
    try t.expectEqual(@as(?u32, 0), parsed.resolveMContext(0));
    try t.expectEqual(@as(?u32, 1), parsed.resolveMContext(1));
    try t.expectEqual(@as(?u32, 3), parsed.resolveMContext(2));
    try t.expectEqual(@as(?u32, null), parsed.resolveMContext(3));
    const s_ctxs = parsed.sContexts();
    try t.expectEqual(@as(usize, 2), s_ctxs.len);
    try t.expectEqual(@as(u32, 2), s_ctxs[0]);
    try t.expectEqual(@as(u32, 4), s_ctxs[1]);
}
