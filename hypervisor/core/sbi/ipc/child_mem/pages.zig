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
pub const batch = @import("pages/batch.zig");

pub const setAllocBitsRange = batch.setAllocBitsRange;
pub const clearAllocBit = batch.clearAllocBit;
pub const isBitSet = batch.isBitSet;
pub const isSafeForeignHpa = batch.isSafeForeignHpa;
pub const computeL0BatchCount = batch.computeL0BatchCount;
pub const mapBatch4kSliceWith = batch.mapBatch4kSliceWith;
pub const mapBatch4kReadOnlyNoAllocWith = batch.mapBatch4kReadOnlyNoAllocWith;

/// Allocates and mirrors a single aligned 2 MiB megapage into both `child`
/// and `g`, releasing quota and pages on every failure path.
pub fn tryMapMegapageChunkWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    child: Ops.GuestPtr,
    cur_p: usize,
    cur_c: usize,
    parent_rwx: u64,
    child_rwx: u64,
    page_idx: usize,
    alloc_bits: []u64,
) bool {
    const mp_pages = sv39x4.MEGAPAGE_PAGES;
    const mp_size = sv39x4.MEGAPAGE_SIZE;

    if (!Ops.areMirrorMegapageSlotsEmpty(g, child, cur_p, cur_c) or
        !Ops.tryReserveRamQuota(child, mp_pages))
    {
        return false;
    }
    var reserved_quota = true;
    defer if (reserved_quota) Ops.releaseQuota(child, mp_pages);

    const block_hpa = Ops.allocContiguousPages(mp_pages) catch return false;
    defer Ops.releaseBlockPages(block_hpa, mp_pages);

    const both_trusted = Ops.isTrusted(g) and Ops.isTrusted(child);
    if ((block_hpa % mp_size) != 0 or
        !isSafeForeignHpa(
            block_hpa,
            both_trusted,
            Ops.getRamBase(),
            Ops.isHypervisorMemory(block_hpa, mp_size),
            Ops.isHostUart(block_hpa, mp_size),
            Ops.isMmio(block_hpa, mp_size),
        ))
    {
        return false;
    }

    {
        const p_s = Ops.lockSpace(g);
        defer Ops.unlockSpace(g, p_s);
        const c_s = Ops.lockSpace(child);
        defer Ops.unlockSpace(child, c_s);
        if (!Ops.installMirrorMegapageLocked(
            g,
            child,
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

/// Fallback single-page mapping helper for non-H-paging or mixed-mode guests.
pub fn mapFallbackSinglePageWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    child: Ops.GuestPtr,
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
        Ops.translateGPA(child, cur_c) catch |err|
            if (err == error.TranslationFailed)
                zero_hpa
            else
                return sbi_core.SBI_ERR_DENIED
    else
        Ops.translateGPAWritable(child, cur_c) catch |err| blk: {
            if (err == error.AccessDenied) return sbi_core.SBI_ERR_DENIED;
            if (!Ops.tryReserveRamQuota(child, 1)) {
                return sbi_core.SBI_ERR_FAILED;
            }
            const new_page = Ops.allocPage() catch {
                Ops.releaseQuota(child, 1);
                return sbi_core.SBI_ERR_FAILED;
            };
            const is_ram = Ops.isManagedRamPage(new_page);
            if (new_page == 0 or
                Ops.isHypervisorMemory(new_page, physmem.PageSize) or
                Ops.isHostUart(new_page, physmem.PageSize) or
                (!Ops.isTrusted(child) and !is_ram))
            {
                Ops.freePage(new_page);
                Ops.releaseQuota(child, 1);
                return sbi_core.SBI_ERR_DENIED;
            }
            Ops.mapGuestPage(child, cur_c, new_page, child_rwx) catch {
                Ops.freePage(new_page);
                Ops.releaseQuota(child, 1);
                return sbi_core.SBI_ERR_FAILED;
            };
            Ops.decrementPageRef(new_page);
            setAllocBitsRange(alloc_bits, page_idx, 1);
            break :blk new_page;
        };

    if (!isSafeForeignHpa(
        child_hpa,
        Ops.isTrusted(g),
        Ops.getRamBase(),
        Ops.isHypervisorMemory(child_hpa, physmem.PageSize),
        Ops.isHostUart(child_hpa, physmem.PageSize),
        Ops.isMmio(child_hpa, physmem.PageSize),
    )) {
        return sbi_core.SBI_ERR_INVALID_PARAM;
    }
    Ops.mapGuestPage(g, cur_p, child_hpa, parent_rwx) catch
        return sbi_core.SBI_ERR_FAILED;
    return null;
}

/// Flushes local Stage-2 / S-mode TLBs for both parent and child VMIDs.
pub fn flushMappedVmidsWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    child: Ops.GuestPtr,
) void {
    if (!Ops.hasHExtension()) {
        Ops.sfenceVma();
        return;
    }
    const g_vmid = Ops.vmid(g);
    const c_vmid = Ops.vmid(child);
    if (g_vmid != 0 and c_vmid != 0 and Ops.getHgatpVmidMax() > 0) {
        Ops.hfenceGvmaVmid(c_vmid);
        Ops.hfenceGvmaVmid(g_vmid);
    } else {
        Ops.hfenceGvma();
    }
}

/// Rolls back mapped parent bytes and coalesced contiguous child allocations
/// tracked in `alloc_bits`, releasing exact quota and shooting remote TLBs.
pub fn rollbackChildMapWith(
    comptime Ops: type,
    parent: Ops.GuestPtr,
    child: Ops.GuestPtr,
    p_gpa: usize,
    parent_mapped_bytes: usize,
    c_gpa: usize,
    child_limit_pages: usize,
    alloc_bits: []const u64,
) void {
    if (parent_mapped_bytes > 0) {
        Ops.unmapGuest(parent, p_gpa, parent_mapped_bytes);
    }
    var reclaim_pages: usize = 0;
    var i: usize = 0;
    while (i < child_limit_pages) {
        if (!isBitSet(alloc_bits, i)) {
            i += 1;
            continue;
        }
        const run_start = i;
        while (i < child_limit_pages and isBitSet(alloc_bits, i)) : (i += 1) {}
        const run_pages = i - run_start;
        Ops.unmapGuest(
            child,
            c_gpa + (run_start * physmem.PageSize),
            run_pages * physmem.PageSize,
        );
        reclaim_pages += run_pages;
    }
    if (reclaim_pages > 0) Ops.releaseQuota(child, reclaim_pages);
    Ops.invalidateRemoteStage2Tlbs();
}

const NativePagesOps = struct {
    pub const GuestPtr = *guest.Guest;
    pub const PtPtr = *sv39x4.PageTable;
    pub const PtConstPtr = *const sv39x4.PageTable;
    pub const LockState = usize;

    pub const allocPage = physmem.allocPage;
    pub const freePage = physmem.freePage;
    pub const allocContiguousPages = physmem.allocContiguousPages;
    pub const releaseBlockPages = mapping.releaseBlockPages;
    pub const incrementPageRef = physmem.incrementPageRef;
    pub const decrementPageRef = physmem.decrementPageRef;
    pub const isManagedRamPage = mapping.isManagedRamPage;
    pub const isHypervisorMemory = physmem.isHypervisorMemory;
    pub const isHostUart = physmem.isHostUart;
    pub const isMmio = physmem.isMmio;
    pub const getRamBase = physmem.getRamBase;
    pub const hasHExtension = riscv.hasHExtension;
    pub const sfenceVma = riscv.sfenceVma;
    pub const hfenceGvma = riscv.hfenceGvma;
    pub const hfenceGvmaVmid = riscv.hfenceGvmaVmid;
    pub const getHgatpVmidMax = hal.getHgatpVmidMax;
    pub const invalidateRemoteStage2Tlbs = pcore.invalidateRemoteStage2Tlbs;

    pub fn lockSpace(g: GuestPtr) usize {
        return g.space.lock.lock();
    }
    pub fn unlockSpace(g: GuestPtr, s: usize) void {
        g.space.lock.unlock(s);
    }
    pub fn paging(g: GuestPtr) ?PtPtr {
        return if (g.space.paging != null) &g.space.paging.? else null;
    }
    pub fn ensureLevel0Table(pt: PtPtr, gpa: usize) ![*]sv39x4.PTE {
        return try pt.ensureLevel0Table(gpa);
    }
    pub fn isStaticRootHpa(pt: PtConstPtr, hpa: usize) bool {
        return pt.isStaticRootHpa(hpa);
    }
    pub fn lookupChildL1(c_pt: PtConstPtr, cur_c: usize) batch.ChildL1Walk {
        var res: batch.ChildL1Walk = .{};
        if (c_pt.root_phys == 0) return res;
        const root = @as([*]const sv39x4.PTE, @ptrFromInt(c_pt.root_phys));
        const idx2 = (cur_c >> sv39x4.VPN2_SHIFT) & sv39x4.ROOT_VPN_MASK;
        const r_pte = root[idx2];
        if ((r_pte & sv39x4.PTEFlags.valid) == 0 or
            (r_pte & sv39x4.PTEFlags.rwx) != 0) return res;
        const l1: [*]const sv39x4.PTE = @ptrFromInt(sv39x4.pteToHpa(r_pte));
        const idx1 = (cur_c >> sv39x4.VPN1_SHIFT) & sv39x4.VPN_MASK;
        const l1_pte = l1[idx1];
        if ((l1_pte & sv39x4.PTEFlags.valid) == 0) return res;
        if ((l1_pte & sv39x4.PTEFlags.rwx) != 0) {
            res.l1_leaf = l1_pte;
        } else {
            res.child_l0 = @ptrFromInt(sv39x4.pteToHpa(l1_pte));
        }
        return res;
    }
    pub fn isTrusted(g: GuestPtr) bool {
        return g.space.is_trusted;
    }
    pub fn vmid(g: GuestPtr) u16 {
        return g.vmid;
    }
    pub fn tryReserveRamQuota(child: GuestPtr, n: usize) bool {
        return child.tryReserveRamQuota(n);
    }
    pub fn releaseQuota(child: GuestPtr, n: usize) void {
        child.releaseQuota(n, 0);
    }
    pub fn areMirrorMegapageSlotsEmpty(
        g: GuestPtr,
        child: GuestPtr,
        cur_p: usize,
        cur_c: usize,
    ) bool {
        return mapping.areMirrorMegapageSlotsEmpty(
            &g.space,
            &child.space,
            cur_p,
            cur_c,
        );
    }
    pub fn installMirrorMegapageLocked(
        g: GuestPtr,
        child: GuestPtr,
        cur_p: usize,
        cur_c: usize,
        block_hpa: usize,
        parent_rwx: u64,
        child_rwx: u64,
    ) bool {
        return mapping.installMirrorMegapageLocked(
            &g.space,
            &child.space,
            cur_p,
            cur_c,
            block_hpa,
            parent_rwx,
            child_rwx,
        );
    }
    pub fn translateGPA(g: GuestPtr, gpa: usize) !usize {
        return g.space.translateGPA(gpa);
    }
    pub fn translateGPAWritable(g: GuestPtr, gpa: usize) !usize {
        return g.space.translateGPAWritable(gpa);
    }
    pub fn mapGuestPage(
        g: GuestPtr,
        gpa: usize,
        hpa: usize,
        rwx: u64,
    ) !void {
        return g.space.map(gpa, hpa, physmem.PageSize, rwx);
    }
    pub fn unmapGuest(g: GuestPtr, gpa: usize, size: usize) void {
        g.space.unmap(gpa, size);
    }
};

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
    return tryMapMegapageChunkWith(
        NativePagesOps,
        g,
        child,
        cur_p,
        cur_c,
        parent_rwx,
        child_rwx,
        page_idx,
        alloc_bits,
    );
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
    return mapBatch4kSliceWith(
        NativePagesOps,
        g,
        child,
        cur_p,
        cur_c,
        rem_pages,
        parent_rwx,
        child_rwx,
        page_idx,
        alloc_bits,
    );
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
    return mapBatch4kReadOnlyNoAllocWith(
        NativePagesOps,
        g,
        child,
        cur_p,
        cur_c,
        rem_pages,
        parent_rwx,
        zero_hpa,
    );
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
    return mapFallbackSinglePageWith(
        NativePagesOps,
        g,
        child,
        cur_p,
        cur_c,
        parent_rwx,
        child_rwx,
        ro_no_alloc,
        zero_hpa,
        page_idx,
        alloc_bits,
    );
}

pub fn flushMappedVmids(g: *guest.Guest, child: *guest.Guest) void {
    flushMappedVmidsWith(NativePagesOps, g, child);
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
    rollbackChildMapWith(
        NativePagesOps,
        parent,
        child,
        p_gpa,
        parent_mapped_bytes,
        c_gpa,
        child_limit_pages,
        alloc_bits,
    );
}

test "sbi/ipc/child_mem/pages module declarations" {
    _ = batch;
    @import("std").testing.refAllDecls(@This());
}
