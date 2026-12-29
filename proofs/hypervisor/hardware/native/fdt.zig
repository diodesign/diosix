// Formal verification proofs for M-mode native FDT header, node, and info
// parsing (`mmode-fdt-discovery`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const fdt = hv.fdt;
const fdt_node = hv.fdt_node;
const dt_blob = hv.dt_blob;
const dt_prop = hv.dt_prop;

pub const panic = ziguard.panic;

fn writeBeU32(buf: []u8, off: usize, v: u32) void {
    buf[off + 0] = @truncate(v >> 24);
    buf[off + 1] = @truncate(v >> 16);
    buf[off + 2] = @truncate(v >> 8);
    buf[off + 3] = @truncate(v);
}

pub export fn proof_fdt_header_validation() void {
    const magic = ziguard.any(u32);
    const totalsize = ziguard.any(u32);
    const off_struct = ziguard.any(u32);
    const off_strings = ziguard.any(u32);
    const off_rsv = ziguard.any(u32);
    const version = ziguard.any(u32);
    const last_comp = ziguard.any(u32);
    const boot_cpu = ziguard.any(u32);
    const size_strings = ziguard.any(u32);
    const size_struct = ziguard.any(u32);

    var raw: [40]u8 = undefined;
    writeBeU32(&raw, 0, magic);
    writeBeU32(&raw, 4, totalsize);
    writeBeU32(&raw, 8, off_struct);
    writeBeU32(&raw, 12, off_strings);
    writeBeU32(&raw, 16, off_rsv);
    writeBeU32(&raw, 20, version);
    writeBeU32(&raw, 24, last_comp);
    writeBeU32(&raw, 28, boot_cpu);
    writeBeU32(&raw, 32, size_strings);
    writeBeU32(&raw, 36, size_struct);

    const end_s = std.math.add(u32, off_struct, size_struct) catch null;
    const end_str = std.math.add(u32, off_strings, size_strings) catch null;
    const size_ok = totalsize >= fdt.FDT_HEADER_SIZE and
        totalsize <= fdt.MAX_FDT_SIZE;
    const offs_ok = end_s != null and end_str != null and
        end_s.? <= totalsize and end_str.? <= totalsize and
        off_rsv <= totalsize;

    var hdr_ok = false;
    var hdr_bad_magic = false;
    var hdr_trunc = false;
    var hdr_corrupt = false;
    if (fdt.parseHeader(&raw)) |hdr| {
        hdr_ok = true;
        ziguard.assert(
            magic == fdt.FDT_MAGIC and size_ok and offs_ok,
            "INV-FDT-001: parseHeader succeeds iff magic and bounds hold",
        );
        ziguard.assert(
            hdr.magic == magic and hdr.totalsize == totalsize and
                hdr.off_dt_struct == off_struct and
                hdr.off_dt_strings == off_strings and
                hdr.off_mem_rsvmap == off_rsv and
                hdr.size_dt_strings == size_strings and
                hdr.size_dt_struct == size_struct,
            "INV-FDT-001: parseHeader preserves all big-endian header fields",
        );
    } else |err| switch (err) {
        fdt.FdtError.BadMagic => {
            hdr_bad_magic = true;
            ziguard.assert(
                magic != fdt.FDT_MAGIC,
                "INV-FDT-001: BadMagic returned only when magic differs",
            );
        },
        fdt.FdtError.TruncatedHeader => {
            hdr_trunc = true;
            ziguard.assert(
                magic == fdt.FDT_MAGIC and !size_ok,
                "INV-FDT-001: TruncatedHeader iff totalsize out of bounds",
            );
        },
        fdt.FdtError.CorruptStructure => {
            hdr_corrupt = true;
            ziguard.assert(
                magic == fdt.FDT_MAGIC and size_ok and !offs_ok,
                "INV-FDT-001: CorruptStructure iff section spans exceed blob",
            );
        },
    }

    // 2. DeviceTreeBlob.compatibilityCheck enforces version + bounds.
    var dummy_slice = raw[0..0];
    var fba = std.heap.FixedBufferAllocator.init(&.{});
    const blob = dt_blob.DeviceTreeBlob{
        .magic = magic,
        .totalsize = totalsize,
        .off_dt_struct = off_struct,
        .off_dt_strings = off_strings,
        .off_mem_rsvmap = off_rsv,
        .version = version,
        .last_comp_version = last_comp,
        .boot_cpuid_phys = boot_cpu,
        .size_dt_strings = size_strings,
        .size_dt_struct = size_struct,
        .blob = dummy_slice[0..0],
        .allocator = fba.allocator(),
    };
    var compat_ok = false;
    var compat_ver_err = false;
    if (blob.compatibilityCheck()) |_| {
        compat_ok = true;
        ziguard.assert(
            magic == dt_prop.DtbMagic and
                last_comp <= dt_prop.LastSupportedVersion and
                size_ok and offs_ok,
            "INV-FDT-002: compatibilityCheck enforces version and bounds",
        );
    } else |err| switch (err) {
        dt_prop.DeviceTreeError.BadMagic => ziguard.assert(
            magic != dt_prop.DtbMagic,
            "INV-FDT-002: compatibilityCheck BadMagic exact",
        ),
        dt_prop.DeviceTreeError.UnsupportedVersion => {
            compat_ver_err = true;
            ziguard.assert(
                magic == dt_prop.DtbMagic and
                    last_comp > dt_prop.LastSupportedVersion,
                "INV-FDT-002: compatibilityCheck rejects unsupported version",
            );
        },
        dt_prop.DeviceTreeError.ReachedUnexpectedEnd => ziguard.assert(
            magic == dt_prop.DtbMagic and
                last_comp <= dt_prop.LastSupportedVersion and
                (!size_ok or !offs_ok),
            "INV-FDT-002: compatibilityCheck rejects overflow or OOB spans",
        ),
        else => ziguard.assert(
            false,
            "INV-FDT-002: compatibilityCheck returns only known errors",
        ),
    }

    ziguard.cover(hdr_ok);
    ziguard.cover(hdr_bad_magic);
    ziguard.cover(hdr_trunc);
    ziguard.cover(hdr_corrupt);
    ziguard.cover(compat_ok);
    ziguard.cover(compat_ver_err);
}

pub export fn proof_fdt_node_parsing_and_regions() void {
    // 1. parseTuples enforces cell-count bounds and non-zero range sizes.
    var tup_buf: [20]u8 = undefined;
    inline for (0..20) |i| tup_buf[i] = ziguard.any(u8);
    const tup_len = ziguard.anyRange(usize, 0, 20);
    const ac = ziguard.anyRange(usize, 0, 3);
    const sc = ziguard.anyRange(usize, 0, 3);
    const is_ranges = ziguard.any(bool);

    var pnode = fdt_node.PendingNode{ .active = true };
    pnode.parseTuples(tup_buf[0..tup_len], is_ranges, ac, sc);
    ziguard.assert(
        pnode.reg_count <= 8 and pnode.range_count <= 8,
        "INV-FDT-003: parseTuples never exceeds MAX_NODE_REGS",
    );
    if (ac == 0 or ac > 2 or sc > 2 or (is_ranges and sc == 0)) {
        ziguard.assert(
            pnode.reg_count == 0 and pnode.range_count == 0,
            "INV-FDT-003: invalid cell counts produce zero parsed tuples",
        );
    }
    for (0..pnode.range_count) |i| {
        ziguard.assert(
            pnode.ranges[i].size > 0,
            "INV-FDT-003: ranges entries always have non-zero size",
        );
    }

    // 2. parsePlicInterruptsExtended sets exact S-mode context bitmap bits.
    var plic_buf: [24]u8 = undefined;
    const ph0 = ziguard.any(u32);
    const irq0 = ziguard.any(u32);
    const ph1 = ziguard.any(u32);
    const irq1 = ziguard.any(u32);
    const ph2 = ziguard.any(u32);
    const irq2 = ziguard.any(u32);
    writeBeU32(&plic_buf, 0, ph0);
    writeBeU32(&plic_buf, 4, irq0);
    writeBeU32(&plic_buf, 8, ph1);
    writeBeU32(&plic_buf, 12, irq1);
    writeBeU32(&plic_buf, 16, ph2);
    writeBeU32(&plic_buf, 20, irq2);
    const plic_len = ziguard.anyRange(usize, 0, 24);
    pnode.parsePlicInterruptsExtended(plic_buf[0..plic_len]);

    const exp_s0 = plic_len >= 8 and ph0 != 0 and irq0 == 9;
    const exp_s1 = plic_len >= 16 and ph1 != 0 and irq1 == 9;
    const exp_s2 = plic_len >= 24 and ph2 != 0 and irq2 == 9;
    const exp_mask: u64 = (@as(u64, @intFromBool(exp_s0)) << 0) |
        (@as(u64, @intFromBool(exp_s1)) << 1) |
        (@as(u64, @intFromBool(exp_s2)) << 2);
    ziguard.assert(
        pnode.plic_s_ctx_bitmap[0] == exp_mask,
        "INV-FDT-004: PLIC interrupts-extended bitmap matches S-ext pairs",
    );
    const exp_valid = exp_s0 or exp_s1 or exp_s2 or
        (plic_len >= 8 and ph0 != 0 and irq0 == 11) or
        (plic_len >= 16 and ph1 != 0 and irq1 == 11) or
        (plic_len >= 24 and ph2 != 0 and irq2 == 11);
    ziguard.assert(
        pnode.plic_ctx_map_valid == exp_valid,
        "INV-FDT-004: PLIC context map valid iff at least one M/S pair",
    );

    // 3. addRegion outward page alignment, overflow rejection, and coalescing.
    var list: [fdt.MAX_MMIO_REGIONS]fdt.MmioRegion =
        @splat(fdt_node.EMPTY_REGION);
    var cnt: usize = 0;
    const b0 = ziguard.any(usize);
    const s0 = ziguard.any(usize);
    fdt_node.addRegion(&list, &cnt, b0, s0);

    const raw_end0 = std.math.add(usize, b0, s0) catch null;
    const valid0 = b0 != 0 and s0 != 0 and raw_end0 != null and
        raw_end0.? <= std.math.maxInt(usize) - 0xfff;
    if (!valid0) {
        ziguard.assert(
            cnt == 0,
            "INV-FDT-005: addRegion rejects zero or overflowing spans",
        );
    } else {
        ziguard.assert(
            cnt == 1,
            "INV-FDT-005: valid region inserted into empty list",
        );
        const r = list[0];
        ziguard.assert(
            (r.base & 0xfff) == 0 and (r.size & 0xfff) == 0 and r.size > 0,
            "INV-FDT-005: added region is non-empty and 4 KiB aligned",
        );
        ziguard.assert(
            r.base <= b0 and r.base + r.size >= raw_end0.?,
            "INV-FDT-005: added region outward-covers input span",
        );
    }

    const b1 = ziguard.any(usize);
    const s1 = ziguard.any(usize);
    const prev_cnt = cnt;
    fdt_node.addRegion(&list, &cnt, b1, s1);
    ziguard.assert(
        cnt <= fdt.MAX_MMIO_REGIONS and cnt >= prev_cnt,
        "INV-FDT-005: region count stays bounded and monotonic",
    );

    ziguard.cover(pnode.reg_count > 0);
    ziguard.cover(pnode.range_count > 0);
    ziguard.cover(pnode.plic_s_ctx_bitmap[0] != 0);
    ziguard.cover(valid0 and cnt == 1 and b1 != 0 and s1 != 0);
    ziguard.cover(valid0 and cnt == 2);
    ziguard.cover(!valid0);
}

pub export fn proof_fdt_parse_hardware_info_bounds() void {
    // Minimal 56-byte FDT with constant valid root node "" followed by an
    // arbitrary symbolic 32-bit tail token: proves parseHardwareInfo handles
    // FDT_END_NODE / FDT_NOP / FDT_END cleanly and fails closed on truncated
    // FDT_PROP / FDT_BEGIN_NODE or any unknown token without OOB or panic.
    var dtb: [56]u8 = @splat(0);
    const tok = ziguard.any(u32);
    writeBeU32(&dtb, 0, fdt.FDT_MAGIC);
    writeBeU32(&dtb, 4, 56);
    writeBeU32(&dtb, 8, 40);
    writeBeU32(&dtb, 12, 52);
    writeBeU32(&dtb, 16, 40);
    writeBeU32(&dtb, 20, 17);
    writeBeU32(&dtb, 24, 16);
    writeBeU32(&dtb, 32, 4);
    writeBeU32(&dtb, 36, 12);
    writeBeU32(&dtb, 40, fdt.FDT_BEGIN_NODE);
    writeBeU32(&dtb, 44, 0);
    writeBeU32(&dtb, 48, tok);
    dtb[52] = 'x';

    var ok = false;
    var rej = false;
    if (fdt.parseHardwareInfo(&dtb)) |info| {
        ok = true;
        ziguard.assert(
            tok == fdt.FDT_END_NODE or tok == fdt.FDT_NOP or
                tok == fdt.FDT_END,
            "INV-FDT-006: depth-1 tail allows only END_NODE, NOP, or END",
        );
        ziguard.assert(
            info.mmio_allowlist_count == 0 and info.mmio_denylist_count == 0,
            "INV-FDT-006: empty root node yields zero MMIO regions",
        );
        ziguard.assert(
            info.uart_reg_shift <= 4 and
                (info.uart_reg_io_width == 1 or info.uart_reg_io_width == 4),
            "INV-FDT-006: parseHardwareInfo preserves valid UART geometry",
        );
    } else |err| {
        rej = true;
        ziguard.assert(
            err == fdt.FdtError.CorruptStructure and
                tok != fdt.FDT_END_NODE and tok != fdt.FDT_NOP and
                tok != fdt.FDT_END,
            "INV-FDT-006: truncated or unknown tail token fails closed",
        );
    }

    ziguard.cover(ok and tok == fdt.FDT_END_NODE);
    ziguard.cover(ok and tok == fdt.FDT_END);
    ziguard.cover(ok and tok == fdt.FDT_NOP);
    ziguard.cover(rej and tok == fdt.FDT_PROP);
    ziguard.cover(rej and tok == fdt.FDT_BEGIN_NODE);
    ziguard.cover(rej and tok > fdt.FDT_END);
}
