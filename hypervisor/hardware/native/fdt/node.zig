// FDT node classification, property parsing, and region-list coalescing.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const fdt = @import("../fdt.zig");

const MmioRegion = fdt.MmioRegion;
const SystemHardwareInfo = fdt.SystemHardwareInfo;

const MAX_NODE_REGS: usize = 8;
const PAGE_SIZE: usize = 0x1000;
const IRQ_S_EXT: u32 = 9;
const IRQ_M_EXT: u32 = 11;

pub const EMPTY_REGION = MmioRegion{ .base = 0, .size = 0 };

pub const PropName = enum {
    @"#address-cells",
    @"#size-cells",
    reg,
    ranges,
    compatible,
    device_type,
    status,
    @"reg-shift",
    @"reg-io-width",
    @"interrupts-extended",
};

pub const NodeKind = enum {
    other,
    memory,
    reserved,
    cpu,
    uart,
    clint,
    plic,
    test_finisher,
    iommu,
    aia,
    excluded,
};

const Rule = struct { needle: []const u8, kind: NodeKind };

fn hasStr(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;
    const limit = haystack.len - needle.len + 1;
    for (0..limit) |off| {
        var matched = true;
        for (0..needle.len) |j| {
            if (haystack[off + j] != needle[j]) {
                matched = false;
                break;
            }
        }
        if (matched) return true;
    }
    return false;
}

fn matchRule(s: []const u8, rules: []const Rule) ?NodeKind {
    for (rules) |r| if (hasStr(s, r.needle)) return r.kind;
    return null;
}

const EXCLUDED_NEEDLES = [_][]const u8{
    "syscon",
    "reboot",
    "poweroff",
    "watchdog",
    "wdt",
    "tpm",
    "iopmp",
};

fn isExcluded(s: []const u8) bool {
    for (EXCLUDED_NEEDLES) |needle| {
        if (hasStr(s, needle)) return true;
    }
    return false;
}

const NAME_RULES = [_]Rule{
    .{ .needle = "uart", .kind = .uart },
    .{ .needle = "serial", .kind = .uart },
    .{ .needle = "clint", .kind = .clint },
    .{ .needle = "plic", .kind = .plic },
    .{ .needle = "iommu", .kind = .iommu },
    .{ .needle = "aplic", .kind = .aia },
    .{ .needle = "imsic", .kind = .aia },
};

const COMPAT_RULES = [_]Rule{
    .{ .needle = "ns16550", .kind = .uart },
    .{ .needle = "pxa-uart", .kind = .uart },
    .{ .needle = "pl011", .kind = .uart },
    .{ .needle = "clint0", .kind = .clint },
    .{ .needle = "aclint", .kind = .clint },
    .{ .needle = "sifive,test", .kind = .test_finisher },
    .{ .needle = "riscv,iommu", .kind = .iommu },
    .{ .needle = "plic", .kind = .plic },
    .{ .needle = "aplic", .kind = .aia },
    .{ .needle = "imsic", .kind = .aia },
};

fn defaultBaseForKind(kind: NodeKind) ?usize {
    return switch (kind) {
        .uart => fdt.DEFAULT_UART_BASE,
        .clint => fdt.DEFAULT_CLINT_BASE,
        .plic => fdt.DEFAULT_PLIC_BASE,
        .test_finisher => fdt.DEFAULT_TEST_BASE,
        else => null,
    };
}

pub inline fn readU32Be(ptr: [*]const u8) u32 {
    return (@as(u32, ptr[0]) << 24) | (@as(u32, ptr[1]) << 16) |
        (@as(u32, ptr[2]) << 8) | @as(u32, ptr[3]);
}

inline fn readCells(ptr: [*]const u8, cells: usize) u64 {
    if (cells == 2) {
        return (@as(u64, readU32Be(ptr)) << 32) | @as(u64, readU32Be(ptr + 4));
    }
    return if (cells == 1) readU32Be(ptr) else 0;
}

pub const PendingNode = struct {
    active: bool = false,
    kind: NodeKind = .other,
    disabled: bool = false,
    is_pci: bool = false,
    uart_is_sifive: bool = false,
    uart_reg_shift: u3 = 0,
    uart_reg_io_width: u8 = 1,
    compat_default_base: ?usize = null,
    regs: [MAX_NODE_REGS]MmioRegion = @splat(EMPTY_REGION),
    reg_count: usize = 0,
    ranges: [MAX_NODE_REGS]MmioRegion = @splat(EMPTY_REGION),
    range_count: usize = 0,
    plic_s_ctx_bitmap: [fdt.PLIC_CTX_BITMAP_WORDS]u64 = @splat(0),
    plic_ctx_map_valid: bool = false,

    pub fn begin(name: []const u8, skipped: bool) PendingNode {
        var n = PendingNode{ .active = true };
        if (skipped) {
            n.kind = .reserved;
        } else if (name.len == 0) {
            return n;
        } else if (std.mem.startsWith(u8, name, "memory")) {
            n.kind = .memory;
        } else if (std.mem.eql(u8, name, "reserved-memory")) {
            n.kind = .reserved;
        } else if (std.mem.eql(u8, name, "cpus") or
            std.mem.startsWith(u8, name, "cpu@"))
        {
            n.kind = .cpu;
        } else if (std.mem.eql(u8, name, "test") or
            std.mem.startsWith(u8, name, "test@"))
        {
            n.kind = .test_finisher;
        } else if (std.mem.startsWith(u8, name, "pci")) {
            n.is_pci = true;
        } else if (matchRule(name, &NAME_RULES)) |k| {
            n.kind = k;
        } else if (isExcluded(name)) {
            n.kind = .excluded;
        }
        return n;
    }

    pub fn applyCompat(self: *PendingNode, v: []const u8) void {
        if (hasStr(v, "sifive,uart0")) {
            self.kind = .uart;
            self.uart_is_sifive = true;
            self.compat_default_base = fdt.DEFAULT_UART_BASE;
        } else if (hasStr(v, "snps,dw-apb-uart")) {
            self.kind = .uart;
            if (self.uart_reg_shift == 0) self.uart_reg_shift = 2;
            if (self.uart_reg_io_width == 1) self.uart_reg_io_width = 4;
            self.compat_default_base = fdt.DEFAULT_UART_BASE;
        } else if (hasStr(v, "pci-host-ecam") or hasStr(v, "pci-host-cam")) {
            self.is_pci = true;
        } else if (matchRule(v, &COMPAT_RULES)) |k| {
            self.kind = k;
            self.compat_default_base = defaultBaseForKind(k);
        } else if (isExcluded(v)) {
            self.kind = .excluded;
        }
    }

    pub fn parseTuples(
        self: *PendingNode,
        val: []const u8,
        is_ranges: bool,
        ac: usize,
        sc: usize,
    ) void {
        const out = if (is_ranges) &self.ranges else &self.regs;
        const cnt = if (is_ranges) &self.range_count else &self.reg_count;
        const pfx: usize = if (is_ranges) 3 else 0;
        parseRegionTuples(out, cnt, val, pfx, ac, sc, is_ranges);
    }

    pub fn parsePlicInterruptsExtended(
        self: *PendingNode,
        val: []const u8,
    ) void {
        var ctx_idx: usize = 0;
        var off: usize = 0;
        while (off + 8 <= val.len) : ({
            off += 8;
            ctx_idx += 1;
        }) {
            const ph = readU32Be(val.ptr + off);
            const irq = readU32Be(val.ptr + off + 4);
            if (ph == 0 or irq == std.math.maxInt(u32)) continue;
            if (irq == IRQ_S_EXT) {
                if (ctx_idx < fdt.MAX_PLIC_CONTEXTS) {
                    self.plic_s_ctx_bitmap[ctx_idx >> 6] |=
                        (@as(u64, 1) << @intCast(ctx_idx & 63));
                }
                self.plic_ctx_map_valid = true;
            } else if (irq == IRQ_M_EXT) {
                self.plic_ctx_map_valid = true;
            }
        }
    }
};

fn parseRegionTuples(
    out: *[MAX_NODE_REGS]MmioRegion,
    count: *usize,
    val: []const u8,
    prefix: usize,
    ac: usize,
    sc: usize,
    need_sz: bool,
) void {
    if (ac == 0 or ac > 2 or sc > 2 or (need_sz and sc == 0)) return;
    const stride = (prefix + ac + sc) * 4;
    var pos: usize = 0;
    while (pos + stride <= val.len and count.* < MAX_NODE_REGS) : ({
        pos += stride;
    }) {
        const a_off = pos + prefix * 4;
        const b = std.math.cast(usize, readCells(val.ptr + a_off, ac)) orelse
            continue;
        const s: usize = if (sc > 0) (std.math.cast(
            usize,
            readCells(val.ptr + a_off + ac * 4, sc),
        ) orelse continue) else 0;
        if (need_sz and s == 0) continue;
        out[count.*] = .{ .base = b, .size = s };
        count.* += 1;
    }
}

fn assignDev(b: *?usize, s: *usize, first: ?MmioRegion, fb: ?usize) void {
    if (first) |r| {
        if (r.base != 0) {
            b.* = r.base;
            if (r.size > 0) s.* = r.size;
        }
    } else if (fb) |def| {
        if (b.* == null) b.* = def;
    }
}

pub fn addRegion(
    list: *[fdt.MAX_MMIO_REGIONS]MmioRegion,
    count: *usize,
    base: usize,
    size: usize,
) void {
    if (base == 0 or size == 0) return;
    const ab = std.mem.alignBackward(usize, base, PAGE_SIZE);
    const raw_end = std.math.add(usize, base, size) catch return;
    if (raw_end > std.math.maxInt(usize) - (PAGE_SIZE - 1)) return;
    const ae = std.mem.alignForward(usize, raw_end, PAGE_SIZE);
    if (ae <= ab) return;
    for (0..count.*) |i| {
        const cur = list[i];
        const ce = cur.base +| cur.size;
        if (ab <= ce and ae >= cur.base) {
            const nb: usize = @min(cur.base, ab);
            const ne: usize = @max(ce, ae);
            list[i] = .{ .base = nb, .size = ne - nb };
            return;
        }
    }
    if (count.* >= fdt.MAX_MMIO_REGIONS) return;
    list[count.*] = .{ .base = ab, .size = ae - ab };
    count.* += 1;
}

fn addRegions(
    list: *[fdt.MAX_MMIO_REGIONS]MmioRegion,
    count: *usize,
    regs: []const MmioRegion,
) void {
    for (regs) |r| addRegion(list, count, r.base, r.size);
}

pub fn finalizeNode(info: *SystemHardwareInfo, node: *PendingNode) void {
    if (!node.active) return;
    defer node.active = false;
    if (node.disabled) return;
    const first = if (node.reg_count > 0) node.regs[0] else null;
    const fb = node.compat_default_base;
    switch (node.kind) {
        .memory => if (first) |r| if (r.size > 0) {
            info.ram_base = r.base;
            info.ram_size = r.size;
        },
        .reserved, .cpu, .aia => {},
        .excluded => addRegions(
            &info.mmio_denylist,
            &info.mmio_denylist_count,
            node.regs[0..node.reg_count],
        ),
        .uart => {
            if (node.uart_is_sifive) info.uart_is_sifive = true;
            if (node.uart_reg_shift != 0)
                info.uart_reg_shift = node.uart_reg_shift;
            if (node.uart_reg_io_width != 1)
                info.uart_reg_io_width = node.uart_reg_io_width;
            assignDev(&info.uart_base, &info.uart_size, first, fb);
        },
        .clint => assignDev(&info.clint_base, &info.clint_size, first, fb),
        .test_finisher => assignDev(
            &info.test_device_base,
            &info.test_device_size,
            first,
            fb,
        ),
        .iommu => assignDev(&info.iommu_base, &info.iommu_size, first, null),
        .plic => {
            assignDev(&info.plic_base, &info.plic_size, first, fb);
            if (node.plic_ctx_map_valid) {
                info.plic_s_ctx_bitmap = node.plic_s_ctx_bitmap;
                info.plic_ctx_map_valid = true;
            }
            addRegions(
                &info.mmio_allowlist,
                &info.mmio_allowlist_count,
                node.regs[0..node.reg_count],
            );
        },
        .other => {
            addRegions(
                &info.mmio_allowlist,
                &info.mmio_allowlist_count,
                node.regs[0..node.reg_count],
            );
            if (node.is_pci) {
                addRegions(
                    &info.mmio_allowlist,
                    &info.mmio_allowlist_count,
                    node.ranges[0..node.range_count],
                );
            }
        },
    }
}

pub fn applyProp(
    node: *PendingNode,
    prop: PropName,
    val: []const u8,
    ac_stk: *[fdt.MAX_FDT_DEPTH]usize,
    sc_stk: *[fdt.MAX_FDT_DEPTH]usize,
    ci: usize,
    pi: usize,
) void {
    switch (prop) {
        .@"#address-cells" => if (val.len >= 4) {
            const c = readU32Be(val.ptr);
            if (c <= 3) ac_stk[ci] = c;
        },
        .@"#size-cells" => if (val.len >= 4) {
            const c = readU32Be(val.ptr);
            if (c <= 2) sc_stk[ci] = c;
        },
        .reg => node.parseTuples(val, false, ac_stk[pi], sc_stk[pi]),
        .ranges => if (ac_stk[ci] == 3)
            node.parseTuples(val, true, ac_stk[pi], sc_stk[ci]),
        .compatible => node.applyCompat(val),
        .device_type => {
            const t = std.mem.trim(u8, val, " \t\r\n\x00");
            if (std.mem.eql(u8, t, "memory")) node.kind = .memory;
            if (std.mem.eql(u8, t, "cpu")) node.kind = .cpu;
            if (std.mem.eql(u8, t, "pci")) node.is_pci = true;
        },
        .status => {
            const t = std.mem.trim(u8, val, " \t\r\n\x00");
            if (t.len > 0 and !std.mem.eql(u8, t, "okay") and
                !std.mem.eql(u8, t, "ok")) node.disabled = true;
        },
        .@"reg-shift" => if (val.len >= 4) {
            const sh = readU32Be(val.ptr);
            if (sh <= 4) node.uart_reg_shift = @intCast(sh);
        },
        .@"reg-io-width" => if (val.len >= 4) {
            const w = readU32Be(val.ptr);
            if (w == 1 or w == 4) node.uart_reg_io_width = @intCast(w);
        },
        .@"interrupts-extended" => node.parsePlicInterruptsExtended(val),
    }
}

test {
    std.testing.refAllDecls(@This());
}
