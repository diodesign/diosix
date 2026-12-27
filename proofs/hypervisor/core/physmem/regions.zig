// Formal verification proofs for physical memory Region geometry (INV-MEM-001).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const regions = @import("hv").regions;

pub const panic = ziguard.panic;

pub export fn proof_region_end_saturates() void {
    const base = ziguard.any(usize);
    const size = ziguard.any(usize);
    const r = regions.Region{ .base = base, .size = size };

    const end = r.end();
    const wide: u128 = @as(u128, base) + @as(u128, size);
    const max_u: u128 = std.math.maxInt(usize);
    const expected: usize = if (wide > max_u)
        std.math.maxInt(usize)
    else
        @intCast(wide);

    ziguard.assert(
        end == expected,
        "INV-MEM-001: Region.end saturates without wrap",
    );
    ziguard.assert(end >= base, "INV-MEM-001: Region.end is at least base");

    ziguard.cover(wide > max_u);
    ziguard.cover(wide <= max_u and size > 0);
    ziguard.cover(size == 0);
}

pub export fn proof_region_overlaps_spec() void {
    const a = regions.Region{
        .base = ziguard.any(usize),
        .size = ziguard.any(usize),
    };
    const b = regions.Region{
        .base = ziguard.any(usize),
        .size = ziguard.any(usize),
    };

    const ab = a.overlaps(b);
    const ba = b.overlaps(a);
    ziguard.assert(ab == ba, "INV-MEM-001: Region.overlaps is symmetric");

    if (a.size == 0 or b.size == 0) {
        ziguard.assert(
            !ab,
            "INV-MEM-001: zero-size regions never overlap",
        );
    }

    const a_base: u128 = a.base;
    const b_base: u128 = b.base;
    const a_end: u128 = a_base + @as(u128, a.size);
    const b_end: u128 = b_base + @as(u128, b.size);
    const expected = a.size > 0 and b.size > 0 and
        a_base < b_end and b_base < a_end;
    ziguard.assert(
        ab == expected,
        "INV-MEM-001: overlaps matches exact u128 interval intersection",
    );
    if (a.size > 0) {
        ziguard.assert(
            a.overlaps(a),
            "INV-MEM-001: non-empty region overlaps itself",
        );
    }

    const top_end: u128 = @as(u128, std.math.maxInt(usize)) + 1;
    ziguard.cover(ab);
    ziguard.cover(!ab and a.size > 0 and b.size > 0);
    ziguard.cover(a.size == 0 or b.size == 0);
    ziguard.cover(a_end == top_end and ab);
}
