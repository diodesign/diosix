// Freestanding Zero-Allocation Flattened DeviceTree (FDT/DTB) Parser.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
pub const node_mod = @import("fdt/node.zig");

pub const FDT_MAGIC: u32 = 0xd00dfeed;
pub const FDT_HEADER_SIZE: u32 = 40;
pub const MAX_FDT_SIZE: u32 = 16 * 1024 * 1024;
pub const MAX_FDT_DEPTH: usize = 16;

pub const FDT_BEGIN_NODE: u32 = 1;
pub const FDT_END_NODE: u32 = 2;
pub const FDT_PROP: u32 = 3;
pub const FDT_NOP: u32 = 4;
pub const FDT_END: u32 = 9;

pub const DEFAULT_RAM_BASE: u64 = 0x80000000;
pub const DEFAULT_RAM_SIZE: u64 = 512 * 1024 * 1024;
pub const DEFAULT_UART_BASE: usize = 0x10000000;
pub const DEFAULT_UART_SIZE: usize = 0x1000;
pub const DEFAULT_CLINT_BASE: usize = 0x02000000;
pub const DEFAULT_CLINT_SIZE: usize = 0x1_0000;
pub const DEFAULT_PLIC_BASE: usize = 0x0c000000;
pub const DEFAULT_PLIC_SIZE: usize = 0x0400_0000;
pub const DEFAULT_TEST_BASE: usize = 0x0010_0000;
pub const DEFAULT_TEST_SIZE: usize = 0x1000;
pub const DEFAULT_IOMMU_SIZE: usize = 0x1000;
pub const MAX_MMIO_REGIONS: usize = 64;
pub const MAX_PLIC_CONTEXTS: usize = 256;
pub const PLIC_CTX_BITMAP_WORDS: usize = MAX_PLIC_CONTEXTS / 64;

pub const MmioRegion = struct { base: usize, size: usize };

pub const FdtHeader = struct {
    magic: u32,
    totalsize: u32,
    off_dt_struct: u32,
    off_dt_strings: u32,
    off_mem_rsvmap: u32,
    version: u32,
    last_comp_version: u32,
    boot_cpuid_phys: u32,
    size_dt_strings: u32,
    size_dt_struct: u32,
};

pub const FdtError = error{ BadMagic, TruncatedHeader, CorruptStructure };

pub const SystemHardwareInfo = struct {
    ram_base: u64 = DEFAULT_RAM_BASE,
    ram_size: u64 = DEFAULT_RAM_SIZE,
    uart_base: ?usize = null,
    uart_size: usize = DEFAULT_UART_SIZE,
    uart_reg_shift: u3 = 0,
    uart_reg_io_width: u8 = 1,
    uart_is_sifive: bool = false,
    clint_base: ?usize = null,
    clint_size: usize = DEFAULT_CLINT_SIZE,
    plic_base: ?usize = null,
    plic_size: usize = DEFAULT_PLIC_SIZE,
    plic_s_ctx_bitmap: [PLIC_CTX_BITMAP_WORDS]u64 = @splat(0),
    plic_ctx_map_valid: bool = false,
    test_device_base: ?usize = null,
    test_device_size: usize = DEFAULT_TEST_SIZE,
    iommu_base: ?usize = null,
    iommu_size: usize = DEFAULT_IOMMU_SIZE,
    mmio_allowlist: [MAX_MMIO_REGIONS]MmioRegion =
        @splat(node_mod.EMPTY_REGION),
    mmio_allowlist_count: usize = 0,
    mmio_denylist: [MAX_MMIO_REGIONS]MmioRegion =
        @splat(node_mod.EMPTY_REGION),
    mmio_denylist_count: usize = 0,
};

/// Parse FDT header from raw memory pointer with comprehensive bounds checking.
pub fn parseHeader(dtb_ptr: [*]const u8) FdtError!FdtHeader {
    const hdr = FdtHeader{
        .magic = node_mod.readU32Be(dtb_ptr + 0),
        .totalsize = node_mod.readU32Be(dtb_ptr + 4),
        .off_dt_struct = node_mod.readU32Be(dtb_ptr + 8),
        .off_dt_strings = node_mod.readU32Be(dtb_ptr + 12),
        .off_mem_rsvmap = node_mod.readU32Be(dtb_ptr + 16),
        .version = node_mod.readU32Be(dtb_ptr + 20),
        .last_comp_version = node_mod.readU32Be(dtb_ptr + 24),
        .boot_cpuid_phys = node_mod.readU32Be(dtb_ptr + 28),
        .size_dt_strings = node_mod.readU32Be(dtb_ptr + 32),
        .size_dt_struct = node_mod.readU32Be(dtb_ptr + 36),
    };
    if (hdr.magic != FDT_MAGIC) return FdtError.BadMagic;
    if (hdr.totalsize < FDT_HEADER_SIZE or hdr.totalsize > MAX_FDT_SIZE) {
        return FdtError.TruncatedHeader;
    }
    const end_s = std.math.add(u32, hdr.off_dt_struct, hdr.size_dt_struct) catch
        return FdtError.CorruptStructure;
    const end_str = std.math.add(
        u32,
        hdr.off_dt_strings,
        hdr.size_dt_strings,
    ) catch return FdtError.CorruptStructure;
    if (end_s > hdr.totalsize or end_str > hdr.totalsize or
        hdr.off_mem_rsvmap > hdr.totalsize)
    {
        return FdtError.CorruptStructure;
    }
    return hdr;
}

fn findNull(s: []const u8) ?usize {
    for (s, 0..) |b, i| {
        if (b == 0) return i;
    }
    return null;
}

/// Zero-allocation FDT scan extracting RAM, critical device bases (UART,
/// CLINT, PLIC, test finisher, IOMMU), PLIC S-mode context map, and
/// passthrough MMIO allowlist/denylist regions.
pub fn parseHardwareInfo(dtb_ptr: [*]const u8) FdtError!SystemHardwareInfo {
    const hdr = try parseHeader(dtb_ptr);
    var info = SystemHardwareInfo{};
    const s_ptr = dtb_ptr + hdr.off_dt_struct;
    const str_ptr = dtb_ptr + hdr.off_dt_strings;
    var off: usize = 0;
    var node = node_mod.PendingNode{};
    var skip_depth: ?usize = null;
    var ac_stk: [MAX_FDT_DEPTH]usize = @splat(2);
    var sc_stk: [MAX_FDT_DEPTH]usize = @splat(2);
    var depth: usize = 0;

    while (off + 4 <= hdr.size_dt_struct) {
        const token = node_mod.readU32Be(s_ptr + off);
        off += 4;
        switch (token) {
            FDT_BEGIN_NODE => {
                node_mod.finalizeNode(&info, &node);
                if (depth >= MAX_FDT_DEPTH) return FdtError.CorruptStructure;
                ac_stk[depth] = if (depth == 0) 2 else ac_stk[depth - 1];
                sc_stk[depth] = if (depth == 0) 2 else sc_stk[depth - 1];
                depth += 1;

                const n_ptr = s_ptr + off;
                const rem = n_ptr[0 .. hdr.size_dt_struct - off];
                const len = findNull(rem) orelse
                    return FdtError.CorruptStructure;
                const name = n_ptr[0..len];
                if (skip_depth == null and
                    (std.mem.eql(u8, name, "reserved-memory") or
                        std.mem.eql(u8, name, "cpus")))
                {
                    skip_depth = depth;
                }
                node = node_mod.PendingNode.begin(name, skip_depth != null);
                const aligned = std.mem.alignForward(usize, len + 1, 4);
                off = std.math.add(usize, off, aligned) catch
                    return FdtError.CorruptStructure;
            },
            FDT_END_NODE => {
                if (depth == 0) return FdtError.CorruptStructure;
                node_mod.finalizeNode(&info, &node);
                if (skip_depth) |sd| if (depth == sd) {
                    skip_depth = null;
                };
                depth -= 1;
            },
            FDT_PROP => {
                if (depth == 0 or off + 8 > hdr.size_dt_struct) {
                    return FdtError.CorruptStructure;
                }
                const prop_len = node_mod.readU32Be(s_ptr + off);
                const name_off = node_mod.readU32Be(s_ptr + off + 4);
                off += 8;
                if (prop_len > hdr.size_dt_struct - off or
                    name_off >= hdr.size_dt_strings)
                {
                    return FdtError.CorruptStructure;
                }
                const p_ptr = str_ptr + name_off;
                const plen =
                    findNull(p_ptr[0 .. hdr.size_dt_strings - name_off]) orelse
                    return FdtError.CorruptStructure;
                const ci = depth - 1;
                const pi = if (depth >= 2) depth - 2 else 0;
                const val = (s_ptr + off)[0..prop_len];
                if (std.meta.stringToEnum(
                    node_mod.PropName,
                    p_ptr[0..plen],
                )) |p| {
                    node_mod.applyProp(&node, p, val, &ac_stk, &sc_stk, ci, pi);
                }
                const ap = std.mem.alignForward(usize, prop_len, 4);
                off = std.math.add(usize, off, ap) catch
                    return FdtError.CorruptStructure;
            },
            FDT_NOP => {},
            FDT_END => {
                node_mod.finalizeNode(&info, &node);
                break;
            },
            else => return FdtError.CorruptStructure,
        }
    }
    return info;
}

test {
    std.testing.refAllDecls(@This());
    _ = node_mod;
    _ = @import("fdt/tests.zig");
}
