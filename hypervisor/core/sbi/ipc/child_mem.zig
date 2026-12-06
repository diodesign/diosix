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
const pcore = @import("../../pcore.zig");
const mapping = @import("../../vm/mapping.zig");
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

fn isValidParentAperture(
    g: *const guest.Guest,
    p_gpa: usize,
    sz: usize,
) bool {
    if (sz == 0 or sz > sbi_core.MAX_FOREIGN_MAP_SIZE_BYTES or
        (sz % physmem.PageSize) != 0 or (p_gpa % physmem.PageSize) != 0)
    {
        return false;
    }
    const p_end = std.math.add(usize, p_gpa, sz) catch return false;
    const ap_end = sbi_core.DIOSIX_CHILD_MEM_BASE +
        sbi_core.DIOSIX_CHILD_MEM_MAX_SIZE;
    return p_end <= sv39x4.MAX_GPA and
        p_gpa >= sbi_core.DIOSIX_CHILD_MEM_BASE and
        p_end <= ap_end and
        !overlapsOwnRam(g, p_gpa, p_end);
}

pub fn handleMapChildMem(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    a0: usize,
) void {
    if (guest.containment_mod.effectiveContainmentMode(g) == .jail) {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.MAP_CHILD_MEM,
            0,
        );
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }
    const margs = g.space.readGuestStruct(
        interface.MapChildMemArgs,
        a0,
    ) catch return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    const cid = std.math.cast(usize, margs.child_id) orelse
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const child = g.acquireGuestByCid(cid) orelse
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    defer child.releaseRef();

    if (cid < guest.CID_FIRST_CHILD or
        child.loadParent() != g or
        ipc.isChildConfidentialLocked(child))
    {
        guest.tripwire_mod.recordUntrustedSbiViolation(
            g,
            interface.DIOSIX.MAP_CHILD_MEM,
            cid,
        );
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }
    const sz: usize = @intCast(margs.size);
    const c_gpa: usize = @intCast(margs.child_gpa);
    const p_gpa: usize = @intCast(margs.parent_gpa);
    if (!isValidParentAperture(g, p_gpa, sz) or
        (c_gpa % physmem.PageSize) != 0)
    {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    const c_end = std.math.add(usize, c_gpa, sz) catch {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const child_ram_end = std.math.add(
        usize,
        child.space.base_gpa,
        child.space.range_size,
    ) catch child.space.base_gpa;
    if (c_end > sv39x4.MAX_GPA or
        c_gpa < child.space.base_gpa or c_end > child_ram_end)
    {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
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
    while (offset < sz) {
        const cur_c = c_gpa + offset;
        const cur_p = p_gpa + offset;
        const rem = sz - offset;

        if (g.space.mode == .h_paging and child.space.mode == .h_paging) {
            if ((cur_c % sv39x4.MEGAPAGE_SIZE) == 0 and
                (cur_p % sv39x4.MEGAPAGE_SIZE) == 0 and
                rem >= sv39x4.MEGAPAGE_SIZE and
                tryMapMegapageChunk(
                    g,
                    child,
                    cur_p,
                    cur_c,
                    parent_rwx,
                    child_rwx,
                    page_idx,
                    alloc_bits,
                ))
            {
                offset += sv39x4.MEGAPAGE_SIZE;
                page_idx += sv39x4.MEGAPAGE_PAGES;
                continue;
            }

            const batch = mapBatch4kSlice(
                g,
                child,
                cur_p,
                cur_c,
                rem / physmem.PageSize,
                parent_rwx,
                child_rwx,
                page_idx,
                alloc_bits,
            ) catch |err| {
                rollbackChildMap(
                    g,
                    child,
                    p_gpa,
                    offset,
                    c_gpa,
                    page_idx,
                    alloc_bits,
                );
                const code = switch (err) {
                    error.AccessDenied => sbi_core.SBI_ERR_DENIED,
                    error.InvalidParam => sbi_core.SBI_ERR_INVALID_PARAM,
                    else => sbi_core.SBI_ERR_FAILED,
                };
                sbi_core.setResult(vc, context, code, 0);
                return;
            };
            offset += batch * physmem.PageSize;
            page_idx += batch;
            continue;
        }

        if (mapFallbackSinglePage(
            g,
            child,
            cur_p,
            cur_c,
            parent_rwx,
            child_rwx,
            page_idx,
            alloc_bits,
        )) |err_code| {
            rollbackChildMap(
                g,
                child,
                p_gpa,
                offset,
                c_gpa,
                page_idx + 1,
                alloc_bits,
            );
            sbi_core.setResult(vc, context, err_code, 0);
            return;
        }
        offset += physmem.PageSize;
        page_idx += 1;
    }
    flushMappedVmids(g, child);
    sbi_core.setResult(vc, context, sbi_core.SBI_SUCCESS, sz);
}

fn setAllocBitsRange(
    alloc_bits: []u64,
    start_idx: usize,
    count: usize,
) void {
    for (0..count) |i| {
        const bit_idx = start_idx + i;
        alloc_bits[bit_idx >> 6] |= (@as(u64, 1) << @intCast(bit_idx & 63));
    }
}

fn tryMapMegapageChunk(
    g: *guest.Guest,
    child: *guest.Guest,
    cur_p: usize,
    cur_c: usize,
    parent_rwx: u64,
    child_rwx: u64,
    page_idx: usize,
    alloc_bits: []u64,
) bool {
    const mp_pages = sv39x4.MEGAPAGE_PAGES;
    const mp_size = sv39x4.MEGAPAGE_SIZE;

    if (!mapping.areMirrorMegapageSlotsEmpty(
        &g.space,
        &child.space,
        cur_p,
        cur_c,
    ) or !child.checkRamQuota(mp_pages)) return false;

    const block_hpa = physmem.allocContiguousPages(mp_pages) catch
        return false;
    defer mapping.releaseBlockPages(block_hpa, mp_pages);

    if ((block_hpa % mp_size) != 0 or
        physmem.isHypervisorMemory(block_hpa, mp_size) or
        physmem.isHostUart(block_hpa, mp_size) or
        (!g.space.is_trusted and physmem.isMmio(block_hpa, mp_size)))
    {
        return false;
    }

    {
        const p_s = g.space.lock.lock();
        defer g.space.lock.unlock(p_s);
        const c_s = child.space.lock.lock();
        defer child.space.lock.unlock(c_s);
        if (!child.checkRamQuota(mp_pages) or
            !mapping.installMirrorMegapageLocked(
                &g.space,
                &child.space,
                cur_p,
                cur_c,
                block_hpa,
                parent_rwx,
                child_rwx,
            ))
        {
            return false;
        }
        child.consumeQuota(mp_pages, 0);
    }

    setAllocBitsRange(alloc_bits, page_idx, mp_pages);
    return true;
}

fn mapBatch4kSlice(
    g: *guest.Guest,
    child: *guest.Guest,
    cur_p: usize,
    cur_c: usize,
    rem_pages: usize,
    parent_rwx: u64,
    child_rwx: u64,
    page_idx: usize,
    alloc_bits: []u64,
) !usize {
    const c_vpn0 = (cur_c >> sv39x4.VPN0_SHIFT) & sv39x4.VPN_MASK;
    const p_vpn0 = (cur_p >> sv39x4.VPN0_SHIFT) & sv39x4.VPN_MASK;
    const batch = @min(
        rem_pages,
        @min(sv39x4.LEVEL_ENTRIES - c_vpn0, sv39x4.LEVEL_ENTRIES - p_vpn0),
    );

    const p_s = g.space.lock.lock();
    defer g.space.lock.unlock(p_s);
    const c_s = child.space.lock.lock();
    defer child.space.lock.unlock(c_s);

    const p_pt = &(g.space.paging orelse return error.Failed);
    const c_pt = &(child.space.paging orelse return error.Failed);
    const parent_l0 = try p_pt.ensureLevel0Table(cur_p);
    const child_l0 = try c_pt.ensureLevel0Table(cur_c);

    var done: usize = 0;
    errdefer {
        const rel = mapping.rollbackMirrorSliceLocked(
            p_pt,
            c_pt,
            parent_l0,
            child_l0,
            p_vpn0,
            c_vpn0,
            page_idx,
            done,
            alloc_bits,
        );
        if (rel > 0) child.releaseQuota(rel, 0);
    }

    const need_rw = sv39x4.PTEFlags.valid | sv39x4.PTEFlags.read;
    const c_attr = mapping.leafPteAttr(child_rwx);
    const p_attr = mapping.leafPteAttr(parent_rwx);

    while (done < batch) : (done += 1) {
        const c_idx = c_vpn0 + done;
        const p_idx = p_vpn0 + done;
        const c_pte = child_l0[c_idx];
        const c_valid = (c_pte & sv39x4.PTEFlags.valid) != 0;

        const child_hpa: usize = if (c_valid) blk: {
            if ((c_pte & need_rw) != need_rw) return error.Failed;
            if ((c_pte & sv39x4.PTEFlags.write) == 0 or
                (c_pte & sv39x4.PTEFlags.cow) != 0)
            {
                return error.AccessDenied;
            }
            const hpa = sv39x4.pteToHpa(c_pte);
            if (hpa == 0) return error.Failed;
            break :blk hpa;
        } else blk: {
            if (!child.checkRamQuota(1)) return error.Failed;
            const new_page = try physmem.allocPage();
            const is_ram = mapping.isManagedRamPage(new_page);
            if (physmem.isHypervisorMemory(new_page, physmem.PageSize) or
                physmem.isHostUart(new_page, physmem.PageSize) or
                (!child.space.is_trusted and !is_ram))
            {
                physmem.freePage(new_page);
                return error.AccessDenied;
            }
            child_l0[c_idx] = sv39x4.hpaToPte(new_page) | c_attr;
            if (c_pt.isStaticRootHpa(new_page) or !is_ram) {
                physmem.decrementPageRef(new_page);
            }
            child.consumeQuota(1, 0);
            setAllocBitsRange(alloc_bits, page_idx + done, 1);
            break :blk new_page;
        };

        if (physmem.isHypervisorMemory(child_hpa, physmem.PageSize) or
            physmem.isHostUart(child_hpa, physmem.PageSize) or
            (!g.space.is_trusted and
                (child_hpa < physmem.getRamBase() or
                    physmem.isMmio(child_hpa, physmem.PageSize))))
        {
            return error.InvalidParam;
        }

        const p_pte = parent_l0[p_idx];
        if ((p_pte & sv39x4.PTEFlags.valid) != 0) {
            if (sv39x4.pteToHpa(p_pte) != child_hpa) return error.Failed;
            continue;
        }
        parent_l0[p_idx] = sv39x4.hpaToPte(child_hpa) | p_attr;
        if (!p_pt.isStaticRootHpa(child_hpa) and
            mapping.isManagedRamPage(child_hpa))
        {
            physmem.incrementPageRef(child_hpa);
        }
    }
    return batch;
}

fn mapFallbackSinglePage(
    g: *guest.Guest,
    child: *guest.Guest,
    cur_p: usize,
    cur_c: usize,
    parent_rwx: u64,
    child_rwx: u64,
    page_idx: usize,
    alloc_bits: []u64,
) ?isize {
    const child_hpa = child.space.translateGPAWritable(cur_c) catch |err|
        blk: {
            if (err == error.AccessDenied) return sbi_core.SBI_ERR_DENIED;
            if (!child.checkRamQuota(1)) return sbi_core.SBI_ERR_FAILED;
            const new_page = physmem.allocPage() catch
                return sbi_core.SBI_ERR_FAILED;
            child.space.map(
                cur_c,
                new_page,
                physmem.PageSize,
                child_rwx,
            ) catch {
                physmem.freePage(new_page);
                return sbi_core.SBI_ERR_FAILED;
            };
            child.consumeQuota(1, 0);
            physmem.decrementPageRef(new_page);
            setAllocBitsRange(alloc_bits, page_idx, 1);
            break :blk new_page;
        };
    if (physmem.isHypervisorMemory(child_hpa, physmem.PageSize)) {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }
    g.space.map(cur_p, child_hpa, physmem.PageSize, parent_rwx) catch
        return sbi_core.SBI_ERR_FAILED;
    return null;
}

fn flushMappedVmids(g: *guest.Guest, child: *guest.Guest) void {
    if (!riscv.hasHExtension()) {
        riscv.sfenceVma();
        return;
    }
    if (g.vmid != 0 and child.vmid != 0 and riscv.csr.hgatp_vmid_max > 0) {
        riscv.hfenceGvmaVmid(child.vmid);
        riscv.hfenceGvmaVmid(g.vmid);
    } else {
        riscv.hfenceGvma();
    }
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
    pcore.invalidateRemoteStage2Tlbs();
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
        reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
        return;
    };
    const sz: usize = @intCast(uargs.size);
    const p_gpa: usize = @intCast(uargs.parent_gpa);
    if (!isValidParentAperture(g, p_gpa, sz)) {
        reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
        return;
    }
    g.space.unmapForGuest(p_gpa, sz, g.vmid, g.vcores.count() > 1);
    reply(vc, context, sbi_core.SBI_SUCCESS, 0);
}
