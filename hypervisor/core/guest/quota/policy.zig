// Pure quota validation, logical GPA ceiling, and depth/descendant rules
// (`hypervisor/core/guest/quota.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const resources_mod = @import("resources.zig");
const sbi = @import("interface").sbi;

pub fn logicalGpaCap(base_hpa: usize) usize {
    const sbi_core = @import("../../sbi.zig");
    const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
    return if (base_hpa == 0)
        @min(sbi_core.DIOSIX_CHILD_MEM_BASE, sv39x4.MAX_GPA)
    else
        sv39x4.MAX_GPA;
}

/// Validates logical RAM page count against overflow and the foreign-aperture
/// / Sv39x4 GPA ceiling (DSX-072).
pub fn checkedLogicalRangeBytesFor(
    base_gpa: usize,
    base_hpa: usize,
    pages_u64: u64,
) error{InvalidParam}!usize {
    const bytes_u64 = resources_mod.ramPagesToBytes(pages_u64) orelse
        return error.InvalidParam;
    const bytes = std.math.cast(usize, bytes_u64) orelse
        return error.InvalidParam;
    const end_gpa = std.math.add(usize, base_gpa, bytes) catch
        return error.InvalidParam;
    if (end_gpa > logicalGpaCap(base_hpa)) return error.InvalidParam;
    return bytes;
}

pub fn clampedRamRangeBytesFor(
    base_gpa: usize,
    base_hpa: usize,
    pages: usize,
) usize {
    const max_span = logicalGpaCap(base_hpa) -| base_gpa;
    const raw_u64 = resources_mod.ramPagesToBytes(pages) orelse max_span;
    const raw = std.math.cast(usize, raw_u64) orelse max_span;
    return @min(raw, max_span);
}

pub fn validateApplyQuotaGate(
    is_self: bool,
    ceil_reparenting: bool,
    target_reparenting: bool,
    target_valid: bool,
    target_parent_is_ceil: bool,
) error{InvalidParam}!void {
    if (ceil_reparenting or target_reparenting or
        (!is_self and (!target_valid or !target_parent_is_ceil)))
    {
        return error.InvalidParam;
    }
}

pub fn validateChildRamPolicy(
    is_dma_trusted: bool,
    started: bool,
    is_pmp_fallback: bool,
    req_ram_u64: u64,
    tgt_com: usize,
    req_logical_u64: u64,
    cur_range_size: usize,
    cur_max_ram: usize,
    avail: usize,
) error{AccessDenied}!void {
    if (req_ram_u64 > 0) {
        const req_ram = std.math.cast(usize, req_ram_u64) orelse
            return error.AccessDenied;
        if (is_dma_trusted and started and req_ram != tgt_com) {
            return error.AccessDenied;
        }
    }
    if (is_dma_trusted and !started and req_logical_u64 > 0 and
        req_ram_u64 > 0 and req_logical_u64 > req_ram_u64)
    {
        return error.AccessDenied;
    }
    if (is_pmp_fallback and !started) {
        const log_p: usize = if (req_logical_u64 > 0)
            std.math.cast(usize, req_logical_u64) orelse
                return error.AccessDenied
        else if (req_ram_u64 > 0)
            std.math.cast(usize, req_ram_u64) orelse
                return error.AccessDenied
        else
            @intCast(resources_mod.ramBytesToPages(cur_range_size));
        const q_p: usize = if (req_ram_u64 > 0)
            std.math.cast(usize, req_ram_u64) orelse return error.AccessDenied
        else
            cur_max_ram;
        if (log_p > q_p or log_p > avail) return error.AccessDenied;
    }
}

pub fn computeEffectiveSelfOwnRam(
    own_used: usize,
    total_used: usize,
    del_ram: usize,
) usize {
    return @max(own_used, total_used -| del_ram);
}

pub fn needsContiguousRam(
    started: bool,
    is_dma_trusted: bool,
    is_pmp_fallback: bool,
) bool {
    return !started and (is_pmp_fallback or is_dma_trusted);
}

pub fn computeNextChildDepth(
    is_self: bool,
    req_depth_u64: u64,
    tgt_cur_depth: usize,
    ceil_max_depth: usize,
    tgt_max_depth: usize,
) usize {
    const raw_d: usize = if (req_depth_u64 == sbi.QUOTA_ZERO_SENTINEL)
        tgt_cur_depth
    else
        std.math.cast(usize, req_depth_u64) orelse std.math.maxInt(usize);
    const max_d: usize = @min(ceil_max_depth, raw_d);
    return if (is_self) @min(tgt_max_depth, max_d) else max_d;
}

pub fn computeNextMaxDescendants(
    is_self: bool,
    req_desc_u64: u64,
    ceil_max_desc: usize,
    tgt_used_desc: usize,
    tgt_max_desc: usize,
) error{AccessDenied}!usize {
    const raw_desc: usize = if (req_desc_u64 == sbi.QUOTA_ZERO_SENTINEL)
        0
    else
        std.math.cast(usize, req_desc_u64) orelse std.math.maxInt(usize);
    const max_desc: usize = @min(ceil_max_desc, raw_desc);
    const new_desc: usize = if (is_self)
        @min(tgt_max_desc, max_desc)
    else
        max_desc;
    if (is_self and new_desc < tgt_used_desc) return error.AccessDenied;
    return new_desc;
}

test "quota/policy declarations" {
    std.testing.refAllDecls(@This());
}
