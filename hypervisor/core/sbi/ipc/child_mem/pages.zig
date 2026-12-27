// Stage-2 page & megapage mirroring helpers for `MAP_CHILD_MEM`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const hal = @import("../../../hal.zig");
const riscv = @import("../../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../../hardware/native/cpu/riscv64/sv39x4.zig");
const guest = @import("../../../guest.zig");
const physmem = @import("../../../physmem.zig");
const pcore = @import("../../../pcore.zig");
const mapping = @import("../../../vm/mapping.zig");
const sbi_core = @import("../../../sbi.zig");

pub fn setAllocBitsRange(
    alloc_bits: []u64,
    start_idx: usize,
    count: usize,
) void {
    for (0..count) |i| {
        const bit_idx = start_idx + i;
        alloc_bits[bit_idx >> 6] |= (@as(u64, 1) << @intCast(bit_idx & 63));
    }
}

pub fn clearAllocBit(alloc_bits: []u64, bit_idx: usize) void {
    alloc_bits[bit_idx >> 6] &= ~(@as(u64, 1) << @intCast(bit_idx & 63));
}

pub fn tryMapMegapageChunk(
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
    ) or !child.tryReserveRamQuota(mp_pages)) return false;
    var reserved_quota = true;
    defer if (reserved_quota) child.releaseQuota(mp_pages, 0);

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
        if (!mapping.installMirrorMegapageLocked(
            &g.space,
            &child.space,
            cur_p,
            cur_c,
            block_hpa,
            parent_rwx,
            child_rwx,
        )) return false;
        reserved_quota = false;
    }

    setAllocBitsRange(alloc_bits, page_idx, mp_pages);
    return true;
}

fn rollbackCurrentChildPage(
    c_pt: *const sv39x4.PageTable,
    child: *guest.Guest,
    child_l0: [*]sv39x4.PTE,
    c_idx: usize,
    bit_idx: usize,
    alloc_bits: []u64,
) void {
    clearAllocBit(alloc_bits, bit_idx);
    const c_pte = child_l0[c_idx];
    if ((c_pte & sv39x4.PTEFlags.valid) != 0) {
        const chpa = sv39x4.pteToHpa(c_pte);
        child_l0[c_idx] = 0;
        if (!c_pt.isStaticRootHpa(chpa) and mapping.isManagedRamPage(chpa)) {
            physmem.decrementPageRef(chpa);
        }
    }
    child.releaseQuota(1, 0);
}

pub fn mapBatch4kSlice(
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
        var allocated_cur = false;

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
            if (!child.tryReserveRamQuota(1)) return error.Failed;
            const new_page = physmem.allocPage() catch |err| {
                child.releaseQuota(1, 0);
                return err;
            };
            const is_ram = mapping.isManagedRamPage(new_page);
            if (physmem.isHypervisorMemory(new_page, physmem.PageSize) or
                physmem.isHostUart(new_page, physmem.PageSize) or
                (!child.space.is_trusted and !is_ram))
            {
                physmem.freePage(new_page);
                child.releaseQuota(1, 0);
                return error.AccessDenied;
            }
            child_l0[c_idx] = sv39x4.hpaToPte(new_page) | c_attr;
            if (c_pt.isStaticRootHpa(new_page) or !is_ram) {
                physmem.decrementPageRef(new_page);
            }
            setAllocBitsRange(alloc_bits, page_idx + done, 1);
            allocated_cur = true;
            break :blk new_page;
        };

        if (physmem.isHypervisorMemory(child_hpa, physmem.PageSize) or
            physmem.isHostUart(child_hpa, physmem.PageSize) or
            (!g.space.is_trusted and
                (child_hpa < physmem.getRamBase() or
                    physmem.isMmio(child_hpa, physmem.PageSize))))
        {
            if (allocated_cur) rollbackCurrentChildPage(
                c_pt,
                child,
                child_l0,
                c_idx,
                page_idx + done,
                alloc_bits,
            );
            return error.InvalidParam;
        }

        const p_pte = parent_l0[p_idx];
        if ((p_pte & sv39x4.PTEFlags.valid) != 0) {
            if (sv39x4.pteToHpa(p_pte) != child_hpa) {
                if (allocated_cur) rollbackCurrentChildPage(
                    c_pt,
                    child,
                    child_l0,
                    c_idx,
                    page_idx + done,
                    alloc_bits,
                );
                return error.Failed;
            }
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

fn rollbackParentSliceLocked(
    p_pt: *const sv39x4.PageTable,
    parent_l0: [*]sv39x4.PTE,
    p_vpn0: usize,
    done: usize,
) void {
    for (0..done) |k| {
        const p_pte = parent_l0[p_vpn0 + k];
        if ((p_pte & sv39x4.PTEFlags.valid) != 0) {
            const phpa = sv39x4.pteToHpa(p_pte);
            parent_l0[p_vpn0 + k] = 0;
            if (!p_pt.isStaticRootHpa(phpa) and
                mapping.isManagedRamPage(phpa))
            {
                physmem.decrementPageRef(phpa);
            }
        }
    }
}

pub fn mapBatch4kReadOnlyNoAlloc(
    g: *guest.Guest,
    child: *guest.Guest,
    cur_p: usize,
    cur_c: usize,
    rem_pages: usize,
    parent_rwx: u64,
    zero_hpa: usize,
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
    var done: usize = 0;
    errdefer rollbackParentSliceLocked(p_pt, parent_l0, p_vpn0, done);

    var l1_leaf: sv39x4.PTE = 0;
    var child_l0: ?[*]const sv39x4.PTE = null;
    if (c_pt.root_phys != 0) {
        const root = @as([*]const sv39x4.PTE, @ptrFromInt(c_pt.root_phys));
        const idx2 = (cur_c >> sv39x4.VPN2_SHIFT) & sv39x4.ROOT_VPN_MASK;
        const r_pte = root[idx2];
        if ((r_pte & sv39x4.PTEFlags.valid) != 0 and
            (r_pte & sv39x4.PTEFlags.rwx) == 0)
        {
            const l1 = @as(
                [*]const sv39x4.PTE,
                @ptrFromInt(sv39x4.pteToHpa(r_pte)),
            );
            const idx1 = (cur_c >> sv39x4.VPN1_SHIFT) & sv39x4.VPN_MASK;
            const l1_pte = l1[idx1];
            if ((l1_pte & sv39x4.PTEFlags.valid) != 0) {
                if ((l1_pte & sv39x4.PTEFlags.rwx) != 0) {
                    l1_leaf = l1_pte;
                } else {
                    child_l0 = @ptrFromInt(sv39x4.pteToHpa(l1_pte));
                }
            }
        }
    }

    const need_r = sv39x4.PTEFlags.valid | sv39x4.PTEFlags.read;
    const p_attr = mapping.leafPteAttr(parent_rwx);
    while (done < batch) : (done += 1) {
        const c_gpa = cur_c + (done * physmem.PageSize);
        const p_idx = p_vpn0 + done;
        const target_hpa: usize = if (l1_leaf != 0) blk: {
            if ((l1_leaf & need_r) != need_r) return error.Failed;
            const base = sv39x4.pteToHpa(l1_leaf);
            break :blk base + (c_gpa & sv39x4.MEGAPAGE_OFFSET_MASK);
        } else if (child_l0) |l0| blk: {
            const c_pte = l0[c_vpn0 + done];
            if ((c_pte & sv39x4.PTEFlags.valid) == 0) break :blk zero_hpa;
            if ((c_pte & need_r) != need_r) return error.Failed;
            const hpa = sv39x4.pteToHpa(c_pte);
            if (hpa == 0) return error.Failed;
            break :blk hpa;
        } else zero_hpa;

        if (physmem.isHypervisorMemory(target_hpa, physmem.PageSize) or
            physmem.isHostUart(target_hpa, physmem.PageSize) or
            (!g.space.is_trusted and
                (target_hpa < physmem.getRamBase() or
                    physmem.isMmio(target_hpa, physmem.PageSize))))
        {
            return error.InvalidParam;
        }
        const p_pte = parent_l0[p_idx];
        if ((p_pte & sv39x4.PTEFlags.valid) != 0) {
            if (sv39x4.pteToHpa(p_pte) != target_hpa or
                (p_pte & sv39x4.PTEFlags.write) != 0) return error.Failed;
            continue;
        }
        parent_l0[p_idx] = sv39x4.hpaToPte(target_hpa) | p_attr;
        if (!p_pt.isStaticRootHpa(target_hpa) and
            mapping.isManagedRamPage(target_hpa))
        {
            physmem.incrementPageRef(target_hpa);
        }
    }
    return batch;
}

pub fn mapFallbackSinglePage(
    g: *guest.Guest,
    child: *guest.Guest,
    cur_p: usize,
    cur_c: usize,
    parent_rwx: u64,
    child_rwx: u64,
    ro_no_alloc: bool,
    zero_hpa: usize,
    page_idx: usize,
    alloc_bits: []u64,
) ?isize {
    const child_hpa = if (ro_no_alloc)
        child.space.translateGPA(cur_c) catch |err|
            if (err == error.TranslationFailed)
                zero_hpa
            else
                return sbi_core.SBI_ERR_DENIED
    else
        child.space.translateGPAWritable(cur_c) catch |err| blk: {
            if (err == error.AccessDenied) return sbi_core.SBI_ERR_DENIED;
            if (!child.tryReserveRamQuota(1)) return sbi_core.SBI_ERR_FAILED;
            const new_page = physmem.allocPage() catch {
                child.releaseQuota(1, 0);
                return sbi_core.SBI_ERR_FAILED;
            };
            child.space.map(
                cur_c,
                new_page,
                physmem.PageSize,
                child_rwx,
            ) catch {
                physmem.freePage(new_page);
                child.releaseQuota(1, 0);
                return sbi_core.SBI_ERR_FAILED;
            };
            physmem.decrementPageRef(new_page);
            setAllocBitsRange(alloc_bits, page_idx, 1);
            break :blk new_page;
        };
    if (physmem.isHypervisorMemory(child_hpa, physmem.PageSize) or
        physmem.isHostUart(child_hpa, physmem.PageSize) or
        (!g.space.is_trusted and
            (child_hpa < physmem.getRamBase() or
                physmem.isMmio(child_hpa, physmem.PageSize))))
    {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }
    g.space.map(cur_p, child_hpa, physmem.PageSize, parent_rwx) catch
        return sbi_core.SBI_ERR_FAILED;
    return null;
}

pub fn flushMappedVmids(g: *guest.Guest, child: *guest.Guest) void {
    if (!riscv.hasHExtension()) {
        riscv.sfenceVma();
        return;
    }
    if (g.vmid != 0 and child.vmid != 0 and hal.getHgatpVmidMax() > 0) {
        riscv.hfenceGvmaVmid(child.vmid);
        riscv.hfenceGvmaVmid(g.vmid);
    } else riscv.hfenceGvma();
}

pub fn rollbackChildMap(
    parent: *guest.Guest,
    child: *guest.Guest,
    p_gpa: usize,
    parent_mapped_bytes: usize,
    c_gpa: usize,
    child_limit_pages: usize,
    alloc_bits: []const u64,
) void {
    if (parent_mapped_bytes > 0) parent.space.unmap(p_gpa, parent_mapped_bytes);
    var reclaim_pages: usize = 0;
    for (0..child_limit_pages) |i| {
        const bit = (@as(u64, 1) << @intCast(i & 63));
        if ((alloc_bits[i >> 6] & bit) != 0) {
            child.space.unmap(c_gpa + (i * physmem.PageSize), physmem.PageSize);
            reclaim_pages += 1;
        }
    }
    if (reclaim_pages > 0) child.releaseQuota(reclaim_pages, 0);
    pcore.invalidateRemoteStage2Tlbs();
}

test "sbi/ipc/child_mem/pages module declarations" {
    @import("std").testing.refAllDecls(@This());
}
