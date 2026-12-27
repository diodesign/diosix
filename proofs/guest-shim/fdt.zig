// Formal verification proofs for guest-shim FDT header and span bounds.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const fdt = @import("shim").fdt;

pub const panic = ziguard.panic;

pub export fn proof_read_valid_total_size() void {
    const hdr = ziguard.any([fdt.FDT_HEADER_SIZE]u8);
    const res = fdt.readValidTotalSize(&hdr);

    const magic = std.mem.readInt(u32, hdr[0..4], .big);
    const total: usize = std.mem.readInt(u32, hdr[4..8], .big);

    if (res) |sz| {
        ziguard.assert(
            magic == fdt.FDT_MAGIC,
            "INV-SHIM-002: accepted FDT header has valid magic",
        );
        ziguard.assert(
            sz == total,
            "INV-SHIM-002: returned total matches header field",
        );
        ziguard.assert(
            sz >= fdt.FDT_HEADER_SIZE and sz <= fdt.MAX_DTB_PATCH_BYTES,
            "INV-SHIM-002: total size within [FDT_HEADER_SIZE, MAX_DTB_PATCH]",
        );
    } else {
        ziguard.assert(
            magic != fdt.FDT_MAGIC or
                total < fdt.FDT_HEADER_SIZE or
                total > fdt.MAX_DTB_PATCH_BYTES,
            "INV-SHIM-002: rejected header has bad magic or out-of-range size",
        );
    }

    ziguard.cover(res != null);
    ziguard.cover(res == null and magic == fdt.FDT_MAGIC);
    ziguard.cover(res == null and magic != fdt.FDT_MAGIC);
}

pub export fn proof_compute_bounded_dtb_span() void {
    const dtb_addr = ziguard.any(usize);
    const hdr_total = ziguard.any(usize);
    const slack = ziguard.any(usize);
    const mem = fdt.MemoryRange{
        .base = ziguard.any(u64),
        .size = ziguard.any(u64),
    };

    const res = fdt.computeBoundedDtbSpan(dtb_addr, hdr_total, slack, mem);
    if (res) |span| {
        const wide_span: u128 = @as(u128, hdr_total) + @as(u128, slack);
        const wide_dtb_end: u128 = @as(u128, dtb_addr) + @as(u128, span);
        const wide_ram_end: u128 = @as(u128, mem.base) + @as(u128, mem.size);

        ziguard.assert(
            hdr_total >= fdt.FDT_HEADER_SIZE,
            "INV-SHIM-002: accepted hdr_total covers FDT header",
        );
        ziguard.assert(
            @as(u128, span) == wide_span,
            "INV-SHIM-002: span equals hdr_total + slack without overflow",
        );
        ziguard.assert(
            span >= fdt.FDT_HEADER_SIZE and span <= fdt.MAX_DTB_PATCH_BYTES,
            "INV-SHIM-002: span within MAX_DTB_PATCH_BYTES",
        );
        ziguard.assert(
            wide_dtb_end <= std.math.maxInt(usize),
            "INV-SHIM-002: dtb_addr + span does not overflow usize",
        );
        ziguard.assert(
            wide_ram_end <= std.math.maxInt(u64),
            "INV-SHIM-002: guest RAM end does not overflow u64",
        );
        ziguard.assert(
            @as(u128, dtb_addr) >= @as(u128, mem.base) and
                wide_dtb_end <= wide_ram_end,
            "INV-SHIM-002: DTB span lies strictly within guest RAM",
        );
    }

    ziguard.cover(res != null);
    ziguard.cover(res == null and hdr_total > fdt.MAX_DTB_PATCH_BYTES);
    ziguard.cover(res == null and @as(u64, dtb_addr) < mem.base);
}
