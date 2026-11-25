// Diosix SBI inter-guest foreign RAM mapping & unmapping handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
const vcore = @import("../../vcore.zig");
const guest = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const sbi_core = @import("../../sbi.zig");
const ipc = @import("../ipc.zig");
const interface = @import("interface").sbi;

inline fn reply(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    err: isize,
    val: usize,
) void {
    sbi_core.setResult(vc, ctx, err, val);
}

pub fn overlapsOwnRam(
    g: *const guest.Guest,
    gpa_start: usize,
    gpa_end: usize,
) bool {
    if (g.space.range_size == 0) return false;
    const own_start = g.space.base_gpa;
    const raw_end = own_start +| g.space.range_size;
    const own_end: usize = if (g.space.base_hpa != 0)
        raw_end
    else
        @min(raw_end, sbi_core.DIOSIX_CHILD_MEM_BASE);
    return gpa_start < own_end and gpa_end > own_start;
}

pub fn handleMapChildMem(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    a0: usize,
) void {
    if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }
    const margs = g.space.readGuestStruct(
        interface.MapChildMemArgs,
        a0,
    ) catch {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const child = g.getGuestByCid(@intCast(margs.child_id)) orelse {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    if (margs.child_id < guest.CID_FIRST_CHILD or
        child.parent != g or
        ipc.isChildConfidentialLocked(child))
    {
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }
    const sz: usize = @intCast(margs.size);
    const c_gpa: usize = @intCast(margs.child_gpa);
    const p_gpa: usize = @intCast(margs.parent_gpa);
    if (sz == 0 or sz > sbi_core.MAX_FOREIGN_MAP_SIZE_BYTES or
        (sz % physmem.PageSize) != 0 or
        (c_gpa % physmem.PageSize) != 0 or
        (p_gpa % physmem.PageSize) != 0)
    {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const c_end = std.math.add(usize, c_gpa, sz) catch {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const p_end = std.math.add(usize, p_gpa, sz) catch {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const child_ram_end = std.math.add(
        usize,
        child.space.base_gpa,
        child.space.range_size,
    ) catch child.space.base_gpa;
    if (c_end > sv39x4.MAX_GPA or p_end > sv39x4.MAX_GPA or
        c_gpa < child.space.base_gpa or c_end > child_ram_end or
        overlapsOwnRam(g, p_gpa, p_end))
    {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const ap_end = sbi_core.DIOSIX_CHILD_MEM_BASE +
        sbi_core.DIOSIX_CHILD_MEM_MAX_SIZE;
    if (p_gpa < sbi_core.DIOSIX_CHILD_MEM_BASE or p_end > ap_end) {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }

    const parent_rwx = sv39x4.PTEFlags.leaf_rw_user;
    const child_rwx = sv39x4.PTEFlags.leaf_rwx_user;

    const num_pages = sz / physmem.PageSize;
    const bitmap_words = (num_pages + 63) / 64;
    const alloc_bits = g.allocator.alloc(u64, bitmap_words) catch {
        return reply(vc, context, sbi_core.SBI_ERR_FAILED, 0);
    };
    defer g.allocator.free(alloc_bits);
    @memset(alloc_bits, 0);

    var offset: usize = 0;
    var page_idx: usize = 0;
    while (offset < sz) : ({
        offset += physmem.PageSize;
        page_idx += 1;
    }) {
        const cur_c = c_gpa + offset;
        const cur_p = p_gpa + offset;
        const child_hpa = child.space.translateGPAWritable(cur_c) catch |err|
            blk: {
                if (err == error.AccessDenied) {
                    rollbackChildMap(
                        g,
                        child,
                        p_gpa,
                        offset,
                        c_gpa,
                        page_idx,
                        alloc_bits,
                    );
                    sbi_core.setResult(vc, context, sbi_core.SBI_ERR_DENIED, 0);
                    return;
                }
                if (!child.checkRamQuota(1)) {
                    rollbackChildMap(
                        g,
                        child,
                        p_gpa,
                        offset,
                        c_gpa,
                        page_idx,
                        alloc_bits,
                    );
                    sbi_core.setResult(vc, context, sbi_core.SBI_ERR_FAILED, 0);
                    return;
                }
                const new_page = physmem.allocPage() catch {
                    rollbackChildMap(
                        g,
                        child,
                        p_gpa,
                        offset,
                        c_gpa,
                        page_idx,
                        alloc_bits,
                    );
                    sbi_core.setResult(vc, context, sbi_core.SBI_ERR_FAILED, 0);
                    return;
                };
                const pg_ptr: [*]u8 = @ptrFromInt(new_page);
                @memset(pg_ptr[0..physmem.PageSize], 0);
                child.space.map(
                    cur_c,
                    new_page,
                    physmem.PageSize,
                    child_rwx,
                ) catch {
                    physmem.freePage(new_page);
                    rollbackChildMap(
                        g,
                        child,
                        p_gpa,
                        offset,
                        c_gpa,
                        page_idx,
                        alloc_bits,
                    );
                    sbi_core.setResult(vc, context, sbi_core.SBI_ERR_FAILED, 0);
                    return;
                };
                child.consumeQuota(1, 0);
                physmem.decrementPageRef(new_page);
                alloc_bits[page_idx >> 6] |= (@as(u64, 1) << @intCast(
                    page_idx & 63,
                ));
                break :blk new_page;
            };
        if (physmem.isHypervisorMemory(child_hpa, physmem.PageSize)) {
            rollbackChildMap(
                g,
                child,
                p_gpa,
                offset,
                c_gpa,
                page_idx + 1,
                alloc_bits,
            );
            sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
            return;
        }
        g.space.map(cur_p, child_hpa, physmem.PageSize, parent_rwx) catch {
            rollbackChildMap(
                g,
                child,
                p_gpa,
                offset,
                c_gpa,
                page_idx + 1,
                alloc_bits,
            );
            sbi_core.setResult(vc, context, sbi_core.SBI_ERR_FAILED, 0);
            return;
        };
    }
    if (riscv.hasHExtension()) riscv.hfenceGvma() else riscv.sfenceVma();
    sbi_core.setResult(vc, context, sbi_core.SBI_SUCCESS, sz);
}

fn rollbackChildMap(
    parent: *guest.Guest,
    child: *guest.Guest,
    p_gpa: usize,
    parent_mapped_bytes: usize,
    c_gpa: usize,
    child_limit_pages: usize,
    alloc_bits: []const u64,
) void {
    if (parent_mapped_bytes > 0) {
        parent.space.unmap(p_gpa, parent_mapped_bytes);
    }
    var reclaim_pages: usize = 0;
    for (0..child_limit_pages) |i| {
        const bit = (@as(u64, 1) << @intCast(i & 63));
        if ((alloc_bits[i >> 6] & bit) != 0) {
            child.space.unmap(
                c_gpa + (i * physmem.PageSize),
                physmem.PageSize,
            );
            reclaim_pages += 1;
        }
    }
    if (reclaim_pages > 0) child.releaseQuota(reclaim_pages, 0);
    if (riscv.hasHExtension()) riscv.hfenceGvma() else riscv.sfenceVma();
    @import("../../pcore.zig").broadcastIpi();
}

pub fn handleUnmapChildMem(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    a0: usize,
) void {
    const uargs = g.space.readGuestStruct(
        interface.UnmapChildMemArgs,
        a0,
    ) catch {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const sz: usize = @intCast(uargs.size);
    const p_gpa: usize = @intCast(uargs.parent_gpa);
    if (sz == 0 or sz > sbi_core.MAX_FOREIGN_MAP_SIZE_BYTES or
        (sz % physmem.PageSize) != 0 or
        (p_gpa % physmem.PageSize) != 0)
    {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    const p_end = std.math.add(usize, p_gpa, sz) catch {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    };
    const ap_end = sbi_core.DIOSIX_CHILD_MEM_BASE +
        sbi_core.DIOSIX_CHILD_MEM_MAX_SIZE;
    if (p_end > sv39x4.MAX_GPA or overlapsOwnRam(g, p_gpa, p_end) or
        p_gpa < sbi_core.DIOSIX_CHILD_MEM_BASE or p_end > ap_end)
    {
        sbi_core.setResult(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    g.space.unmap(p_gpa, sz);
    riscv.hfenceGvma();
    sbi_core.setResult(vc, context, sbi_core.SBI_SUCCESS, 0);
}
