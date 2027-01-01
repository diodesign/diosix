// Stage-2 4 KiB RW and RO-no-alloc batch mirroring helpers for `MAP_CHILD_MEM`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sv39x4 = @import("../../../../../hardware/native/cpu/riscv64/sv39x4.zig");
const physmem = @import("../../../../physmem.zig");
const mapping = @import("../../../../vm/mapping.zig");

pub fn setAllocBitsRange(
    alloc_bits: []u64,
    start_idx: usize,
    count: usize,
) void {
    var idx = start_idx;
    var rem = count;
    while (rem > 0) {
        const bit_off: u6 = @intCast(idx & 63);
        const avail: usize = 64 - @as(usize, bit_off);
        const take: usize = @min(rem, avail);
        const mask: u64 = if (take == 64)
            std.math.maxInt(u64)
        else
            ((@as(u64, 1) << @intCast(take)) - 1) << bit_off;
        alloc_bits[idx >> 6] |= mask;
        idx += take;
        rem -= take;
    }
}

pub fn clearAllocBit(alloc_bits: []u64, bit_idx: usize) void {
    alloc_bits[bit_idx >> 6] &= ~(@as(u64, 1) << @intCast(bit_idx & 63));
}

pub fn isBitSet(bits: []const u64, bit_idx: usize) bool {
    return (bits[bit_idx >> 6] & (@as(u64, 1) << @intCast(bit_idx & 63))) != 0;
}

/// Pure foreign-mapping HPA safety predicate shared across megapage, 4 KiB RW,
/// 4 KiB RO-no-alloc, and fallback mapping paths. Rejects null HPA, hypervisor
/// memory, host UART, and (for untrusted guests) below-RAM or MMIO addresses.
pub fn isSafeForeignHpa(
    hpa: usize,
    is_trusted: bool,
    ram_base: usize,
    is_hv_mem: bool,
    is_uart: bool,
    is_mmio: bool,
) bool {
    if (hpa == 0 or is_hv_mem or is_uart) return false;
    if (!is_trusted and (hpa < ram_base or is_mmio)) return false;
    return true;
}

/// Computes the largest 4 KiB page batch starting at `(cur_p, cur_c)` that
/// does not exceed `rem_pages` or cross either guest's L0 page-table boundary.
pub fn computeL0BatchCount(
    cur_p: usize,
    cur_c: usize,
    rem_pages: usize,
) usize {
    const c_vpn0 = (cur_c >> sv39x4.VPN0_SHIFT) & sv39x4.VPN_MASK;
    const p_vpn0 = (cur_p >> sv39x4.VPN0_SHIFT) & sv39x4.VPN_MASK;
    return @min(
        rem_pages,
        @min(sv39x4.LEVEL_ENTRIES - c_vpn0, sv39x4.LEVEL_ENTRIES - p_vpn0),
    );
}

fn rollbackCurrentChildPageWith(
    comptime Ops: type,
    c_pt: Ops.PtConstPtr,
    child: Ops.GuestPtr,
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
        if (!Ops.isStaticRootHpa(c_pt, chpa) and Ops.isManagedRamPage(chpa)) {
            Ops.decrementPageRef(chpa);
        }
    }
    Ops.releaseQuota(child, 1);
}

/// Rolls back only parent PTEs newly installed in `parent_written` and only
/// child PTEs newly allocated in `alloc_bits` across `0..done`, preserving any
/// pre-existing parent or child mappings intact.
pub fn rollbackMirrorSliceLockedWith(
    comptime Ops: type,
    p_pt: Ops.PtConstPtr,
    c_pt: Ops.PtConstPtr,
    parent_l0: [*]sv39x4.PTE,
    child_l0: [*]sv39x4.PTE,
    p_vpn0: usize,
    c_vpn0: usize,
    page_idx: usize,
    done: usize,
    alloc_bits: []u64,
    parent_written: []const u64,
) usize {
    var released: usize = 0;
    for (0..done) |k| {
        if (isBitSet(parent_written, k)) {
            const p_pte = parent_l0[p_vpn0 + k];
            if ((p_pte & sv39x4.PTEFlags.valid) != 0) {
                const phpa = sv39x4.pteToHpa(p_pte);
                parent_l0[p_vpn0 + k] = 0;
                if (!Ops.isStaticRootHpa(p_pt, phpa) and
                    Ops.isManagedRamPage(phpa))
                {
                    Ops.decrementPageRef(phpa);
                }
            }
        }
        const bit_i = page_idx + k;
        if (isBitSet(alloc_bits, bit_i)) {
            clearAllocBit(alloc_bits, bit_i);
            const c_pte = child_l0[c_vpn0 + k];
            if ((c_pte & sv39x4.PTEFlags.valid) != 0) {
                const chpa = sv39x4.pteToHpa(c_pte);
                child_l0[c_vpn0 + k] = 0;
                if (!Ops.isStaticRootHpa(c_pt, chpa) and
                    Ops.isManagedRamPage(chpa))
                {
                    Ops.decrementPageRef(chpa);
                }
                released += 1;
            }
        }
    }
    return released;
}

/// Rolls back only parent PTEs newly installed in `parent_written` across
/// `0..done`, preserving pre-existing parent mappings intact.
pub fn rollbackParentSliceLockedWith(
    comptime Ops: type,
    p_pt: Ops.PtConstPtr,
    parent_l0: [*]sv39x4.PTE,
    p_vpn0: usize,
    done: usize,
    parent_written: []const u64,
) void {
    for (0..done) |k| {
        if (!isBitSet(parent_written, k)) continue;
        const p_pte = parent_l0[p_vpn0 + k];
        if ((p_pte & sv39x4.PTEFlags.valid) != 0) {
            const phpa = sv39x4.pteToHpa(p_pte);
            parent_l0[p_vpn0 + k] = 0;
            if (!Ops.isStaticRootHpa(p_pt, phpa) and
                Ops.isManagedRamPage(phpa))
            {
                Ops.decrementPageRef(phpa);
            }
        }
    }
}

/// Mirrors a 4 KiB L0 slice from `child` into `g` (allocating child RAM pages
/// on demand under quota) with full non-clobbering rollback on any error.
pub fn mapBatch4kSliceWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    child: Ops.GuestPtr,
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
    const batch = computeL0BatchCount(cur_p, cur_c, rem_pages);
    if (batch == 0) return 0;

    const p_s = Ops.lockSpace(g);
    defer Ops.unlockSpace(g, p_s);
    const c_s = Ops.lockSpace(child);
    defer Ops.unlockSpace(child, c_s);

    const p_pt = Ops.paging(g) orelse return error.Failed;
    const c_pt = Ops.paging(child) orelse return error.Failed;
    const parent_l0 = try Ops.ensureLevel0Table(p_pt, cur_p);
    const child_l0 = try Ops.ensureLevel0Table(c_pt, cur_c);

    var parent_written: [8]u64 = @splat(0);
    var done: usize = 0;
    errdefer {
        const rel = rollbackMirrorSliceLockedWith(
            Ops,
            p_pt,
            c_pt,
            parent_l0,
            child_l0,
            p_vpn0,
            c_vpn0,
            page_idx,
            done,
            alloc_bits,
            &parent_written,
        );
        if (rel > 0) Ops.releaseQuota(child, rel);
    }

    const need_rw = sv39x4.PTEFlags.valid | sv39x4.PTEFlags.read;
    const c_attr = mapping.leafPteAttr(child_rwx);
    const p_attr = mapping.leafPteAttr(parent_rwx);
    const want_w = (parent_rwx & sv39x4.PTEFlags.write) != 0;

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
            if (!Ops.tryReserveRamQuota(child, 1)) return error.Failed;
            const new_page = Ops.allocPage() catch |err| {
                Ops.releaseQuota(child, 1);
                return err;
            };
            const is_ram = Ops.isManagedRamPage(new_page);
            if (new_page == 0 or
                Ops.isHypervisorMemory(new_page, physmem.PageSize) or
                Ops.isHostUart(new_page, physmem.PageSize) or
                (!Ops.isTrusted(child) and !is_ram))
            {
                Ops.freePage(new_page);
                Ops.releaseQuota(child, 1);
                return error.AccessDenied;
            }
            child_l0[c_idx] = sv39x4.hpaToPte(new_page) | c_attr;
            if (Ops.isStaticRootHpa(c_pt, new_page) or !is_ram) {
                Ops.decrementPageRef(new_page);
            }
            setAllocBitsRange(alloc_bits, page_idx + done, 1);
            allocated_cur = true;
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
            if (allocated_cur) rollbackCurrentChildPageWith(
                Ops,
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
            const have_w = (p_pte & sv39x4.PTEFlags.write) != 0;
            if (allocated_cur or sv39x4.pteToHpa(p_pte) != child_hpa or
                (want_w and !have_w))
            {
                if (allocated_cur) rollbackCurrentChildPageWith(
                    Ops,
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
        setAllocBitsRange(&parent_written, done, 1);
        if (!Ops.isStaticRootHpa(p_pt, child_hpa) and
            Ops.isManagedRamPage(child_hpa))
        {
            Ops.incrementPageRef(child_hpa);
        }
    }
    return batch;
}

pub const ChildL1Walk = struct {
    l1_leaf: sv39x4.PTE = 0,
    child_l0: ?[*]const sv39x4.PTE = null,
};

/// Mirrors a 4 KiB L0 slice read-only without allocating child RAM pages or
/// consuming child quota; unmapped child holes map to `zero_hpa`.
pub fn mapBatch4kReadOnlyNoAllocWith(
    comptime Ops: type,
    g: Ops.GuestPtr,
    child: Ops.GuestPtr,
    cur_p: usize,
    cur_c: usize,
    rem_pages: usize,
    parent_rwx: u64,
    zero_hpa: usize,
) !usize {
    const c_vpn0 = (cur_c >> sv39x4.VPN0_SHIFT) & sv39x4.VPN_MASK;
    const p_vpn0 = (cur_p >> sv39x4.VPN0_SHIFT) & sv39x4.VPN_MASK;
    const batch = computeL0BatchCount(cur_p, cur_c, rem_pages);
    if (batch == 0) return 0;

    const p_s = Ops.lockSpace(g);
    defer Ops.unlockSpace(g, p_s);
    const c_s = Ops.lockSpace(child);
    defer Ops.unlockSpace(child, c_s);

    const p_pt = Ops.paging(g) orelse return error.Failed;
    const c_pt = Ops.paging(child) orelse return error.Failed;
    const parent_l0 = try Ops.ensureLevel0Table(p_pt, cur_p);

    var parent_written: [8]u64 = @splat(0);
    var done: usize = 0;
    errdefer rollbackParentSliceLockedWith(
        Ops,
        p_pt,
        parent_l0,
        p_vpn0,
        done,
        &parent_written,
    );

    const walk = Ops.lookupChildL1(c_pt, cur_c);
    const need_r = sv39x4.PTEFlags.valid | sv39x4.PTEFlags.read;
    const p_attr = mapping.leafPteAttr(parent_rwx);

    while (done < batch) : (done += 1) {
        const c_gpa = cur_c + (done * physmem.PageSize);
        const p_idx = p_vpn0 + done;
        const target_hpa: usize = if (walk.l1_leaf != 0) blk: {
            if ((walk.l1_leaf & need_r) != need_r) return error.Failed;
            const base = sv39x4.pteToHpa(walk.l1_leaf);
            if (base == 0) return error.Failed;
            break :blk base + (c_gpa & sv39x4.MEGAPAGE_OFFSET_MASK);
        } else if (walk.child_l0) |l0| blk: {
            const c_pte = l0[c_vpn0 + done];
            if ((c_pte & sv39x4.PTEFlags.valid) == 0) break :blk zero_hpa;
            if ((c_pte & need_r) != need_r) return error.Failed;
            const hpa = sv39x4.pteToHpa(c_pte);
            if (hpa == 0) return error.Failed;
            break :blk hpa;
        } else zero_hpa;

        if (!isSafeForeignHpa(
            target_hpa,
            Ops.isTrusted(g),
            Ops.getRamBase(),
            Ops.isHypervisorMemory(target_hpa, physmem.PageSize),
            Ops.isHostUart(target_hpa, physmem.PageSize),
            Ops.isMmio(target_hpa, physmem.PageSize),
        )) {
            return error.InvalidParam;
        }
        const p_pte = parent_l0[p_idx];
        if ((p_pte & sv39x4.PTEFlags.valid) != 0) {
            if (sv39x4.pteToHpa(p_pte) != target_hpa or
                (p_pte & sv39x4.PTEFlags.write) != 0) return error.Failed;
            continue;
        }
        parent_l0[p_idx] = sv39x4.hpaToPte(target_hpa) | p_attr;
        setAllocBitsRange(&parent_written, done, 1);
        if (!Ops.isStaticRootHpa(p_pt, target_hpa) and
            Ops.isManagedRamPage(target_hpa))
        {
            Ops.incrementPageRef(target_hpa);
        }
    }
    return batch;
}

test "sbi/ipc/child_mem/pages/batch module declarations" {
    @import("std").testing.refAllDecls(@This());
}
