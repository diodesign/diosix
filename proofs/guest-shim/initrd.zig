// Formal verification proofs for guest-shim initrd staging and alignment.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const initrd = @import("shim").initrd;

pub const panic = ziguard.panic;

pub export fn proof_compute_stage_offset_bounds() void {
    const kernel_end_off = ziguard.any(usize);
    const res = initrd.computeStageOffset(kernel_end_off);

    const pmd_pad: u128 = @as(u128, initrd.PMD_SIZE) +
        @as(u128, initrd.PMD_ALIGN_MASK);
    const wide_sum: u128 = @as(u128, kernel_end_off) + pmd_pad;

    if (res) |off| {
        ziguard.assert(
            wide_sum <= std.math.maxInt(usize),
            "INV-SHIM-005: accepted stage offset does not overflow usize",
        );
        ziguard.assert(
            (off & initrd.PMD_ALIGN_MASK) == 0,
            "INV-SHIM-005: stage offset is 2 MiB PMD-aligned",
        );
        ziguard.assert(
            off >= kernel_end_off + initrd.PMD_SIZE,
            "INV-SHIM-005: stage offset preserves full 2 MiB PMD gap",
        );
    } else {
        ziguard.assert(
            wide_sum > std.math.maxInt(usize),
            "INV-SHIM-005: null returned iff PMD padding overflows usize",
        );
    }

    ziguard.cover(res != null and kernel_end_off == 0);
    ziguard.cover(
        res != null and (kernel_end_off & initrd.PMD_ALIGN_MASK) != 0,
    );
    ziguard.cover(res == null);
}

pub export fn proof_plan_initrd_stage_bounds() void {
    const src_gpa = ziguard.any(u64);
    const dst_base_gpa = ziguard.any(u64);
    const kernel_end_off = ziguard.any(usize);
    const initrd_len = ziguard.any(usize);
    const dest_len = ziguard.any(usize);

    const res = initrd.planInitrdStage(
        src_gpa,
        dst_base_gpa,
        kernel_end_off,
        initrd_len,
        dest_len,
    );

    if (res) |plan| {
        const wide_end: u128 = @as(u128, plan.start_gpa) +
            @as(u128, initrd_len);
        ziguard.assert(
            wide_end <= std.math.maxInt(u64),
            "INV-SHIM-005: planned initrd GPA range never overflows u64",
        );
        ziguard.assert(
            plan.end_gpa >= plan.start_gpa and
                plan.end_gpa - plan.start_gpa == initrd_len,
            "INV-SHIM-005: planned GPA end equals start + initrd_len",
        );
        if (plan.copy_off) |off| {
            ziguard.assert(
                (off & initrd.PMD_ALIGN_MASK) == 0,
                "INV-SHIM-005: staged copy offset is 2 MiB PMD-aligned",
            );
            ziguard.assert(
                off <= dest_len and initrd_len <= dest_len - off,
                "INV-SHIM-005: staged copy fits strictly inside dest_slice",
            );
            ziguard.assert(
                @as(u128, dst_base_gpa) + @as(u128, off) ==
                    @as(u128, plan.start_gpa),
                "INV-SHIM-005: staged start_gpa matches dst_base + copy_off",
            );
        } else {
            ziguard.assert(
                plan.start_gpa == src_gpa,
                "INV-SHIM-005: in-place fallback preserves src_gpa",
            );
        }
    }

    ziguard.cover(res != null and res.?.copy_off != null and initrd_len > 0);
    ziguard.cover(res != null and res.?.copy_off == null and initrd_len > 0);
    ziguard.cover(res == null);
}
