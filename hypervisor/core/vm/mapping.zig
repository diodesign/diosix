// Stage-2 Identity DMA RAM and Passthrough MMIO Mapping Helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const physmem = @import("../physmem.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vm = @import("../vm.zig");

const GuestSpace = vm.GuestSpace;

/// Maps `[gpa, gpa + size)` to `[hpa, hpa + size)` using 2 MiB Stage-2
/// megapages wherever both GPA and HPA align cleanly, falling back to 4 KiB
/// pages at unaligned edges or partial shield/overlap boundaries.
pub fn mapRangeLocked(
    pt: *sv39x4.PageTable,
    gpa: usize,
    hpa: usize,
    size: usize,
    flags: u64,
    is_trusted: bool,
) !void {
    var offset: usize = 0;
    errdefer unmapRangeLocked(pt, gpa, offset);
    while (offset < size) {
        const rem = size - offset;
        const cur_g = gpa + offset;
        const cur_h = hpa + offset;
        if ((cur_g % sv39x4.MEGAPAGE_SIZE) == 0 and
            (cur_h % sv39x4.MEGAPAGE_SIZE) == 0 and
            rem >= sv39x4.MEGAPAGE_SIZE)
        {
            var fallback = false;
            pt.mapMegapage(cur_g, cur_h, flags, is_trusted) catch |err| {
                if (err == error.AccessDenied or
                    err == sv39x4.SV39x4Error.MappingOverlap)
                {
                    fallback = true;
                } else {
                    return err;
                }
            };
            if (!fallback) {
                offset += sv39x4.MEGAPAGE_SIZE;
                continue;
            }
        }
        try pt.mapPage(cur_g, cur_h, flags, is_trusted);
        offset += physmem.PageSize;
    }
}

/// Unmaps `[gpa, gpa + size)` using whole 2 MiB megapage clears when aligned.
pub fn unmapRangeLocked(pt: *sv39x4.PageTable, gpa: usize, size: usize) void {
    var offset: usize = 0;
    while (offset < size) {
        const rem = size - offset;
        const cur_g = gpa + offset;
        if ((cur_g % sv39x4.MEGAPAGE_SIZE) == 0 and
            rem >= sv39x4.MEGAPAGE_SIZE and
            pt.tryUnmapMegapage(cur_g))
        {
            offset += sv39x4.MEGAPAGE_SIZE;
        } else {
            pt.unmapPage(cur_g);
            offset += physmem.PageSize;
        }
    }
}

pub fn configureIdentityRam(
    self: *GuestSpace,
    base_hpa: usize,
    num_pages: usize,
) !void {
    if (num_pages == 0 or (base_hpa & (physmem.PageSize - 1)) != 0) {
        return error.InvalidAddress;
    }
    const size = std.math.mul(usize, num_pages, physmem.PageSize) catch
        return error.InvalidAddress;
    const end = std.math.add(usize, base_hpa, size) catch
        return error.InvalidAddress;
    if (!builtin.is_test and end > sv39x4.MAX_GPA) {
        return error.InvalidAddress;
    }
    const gpa_base: usize = if (builtin.is_test and end > sv39x4.MAX_GPA)
        0x8000_0000
    else
        base_hpa;

    const s = self.lock.lock();
    defer self.lock.unlock(s);
    if (self.mode != .h_paging or self.paging == null) {
        return error.UnsupportedMode;
    }

    const p = &self.paging.?;
    self.base_gpa = gpa_base;
    self.base_hpa = base_hpa;
    self.range_size = size;
    self.allocated_pages = num_pages;
    self.is_ram_allocated = true;
    p.root_base_gpa = gpa_base;
    p.root_base_hpa = base_hpa;
    p.root_range_size = size;

    errdefer {
        p.root_base_gpa = 0;
        p.root_base_hpa = 0;
        p.root_range_size = 0;
        self.allocated_pages = 0;
        self.is_ram_allocated = false;
        self.range_size = 0;
        self.base_hpa = 0;
    }

    const rwx = sv39x4.PTEFlags.leaf_rwx_user;
    try mapRangeLocked(p, gpa_base, base_hpa, size, rwx, false);
    if (riscv.hasHExtension()) riscv.hfenceGvma();
}

pub fn releaseIdentityRam(self: *GuestSpace) void {
    const s = self.lock.lock();
    defer self.lock.unlock(s);
    if (self.mode != .h_paging or !self.is_ram_allocated) return;
    if (self.paging) |*p| {
        const size = self.allocated_pages * physmem.PageSize;
        unmapRangeLocked(p, self.base_gpa, size);
        p.root_base_gpa = 0;
        p.root_base_hpa = 0;
        p.root_range_size = 0;
    }
    for (0..self.allocated_pages) |i| {
        physmem.decrementPageRef(self.base_hpa + (i * physmem.PageSize));
    }
    self.allocated_pages = 0;
    self.is_ram_allocated = false;
    self.range_size = 0;
    self.base_hpa = 0;
    if (riscv.hasHExtension()) riscv.hfenceGvma();
}

pub fn mapPassthroughMmio(
    self: *GuestSpace,
    child_gpa: usize,
    host_pa: usize,
    size: usize,
    read_only: bool,
) !void {
    if (size == 0 or (child_gpa & (physmem.PageSize - 1)) != 0 or
        (host_pa & (physmem.PageSize - 1)) != 0 or
        (size & (physmem.PageSize - 1)) != 0)
    {
        return error.InvalidAddress;
    }
    const gpa_end = std.math.add(usize, child_gpa, size) catch
        return error.InvalidAddress;
    _ = std.math.add(usize, host_pa, size) catch
        return error.InvalidAddress;
    if (gpa_end > sv39x4.MAX_GPA) return error.InvalidAddress;

    const s = self.lock.lock();
    defer self.lock.unlock(s);
    if (self.mode != .h_paging or self.paging == null) {
        return error.UnsupportedMode;
    }

    const flags = if (read_only)
        sv39x4.PTEFlags.leaf_ro_user
    else
        sv39x4.PTEFlags.leaf_rw_user;
    const p = &self.paging.?;

    var mapped: usize = 0;
    errdefer {
        var r: usize = 0;
        while (r < mapped) : (r += physmem.PageSize) {
            p.unmapPage(child_gpa + r);
        }
    }
    while (mapped < size) : (mapped += physmem.PageSize) {
        try p.mapPage(child_gpa + mapped, host_pa + mapped, flags, true);
    }
    if (riscv.hasHExtension()) riscv.hfenceGvma();
}

pub fn leafPteAttr(rwx: u64) u64 {
    const dirty = if ((rwx & sv39x4.PTEFlags.write) != 0)
        sv39x4.PTEFlags.dirty
    else
        0;
    return rwx | sv39x4.PTEFlags.valid | sv39x4.PTEFlags.accessed | dirty;
}

pub fn areMirrorMegapageSlotsEmpty(
    p_space: *GuestSpace,
    c_space: *GuestSpace,
    cur_p: usize,
    cur_c: usize,
) bool {
    const p_s = p_space.lock.lock();
    defer p_space.lock.unlock(p_s);
    const c_s = c_space.lock.lock();
    defer c_space.lock.unlock(c_s);
    const p_pt = &(p_space.paging orelse return false);
    const c_pt = &(c_space.paging orelse return false);
    return c_pt.isMegapageSlotEmpty(cur_c) and p_pt.isMegapageSlotEmpty(cur_p);
}

pub fn isManagedRamPage(hpa: usize) bool {
    return physmem.isRam(hpa, physmem.PageSize) and physmem.isManaged(hpa);
}

pub fn releaseBlockPages(block_hpa: usize, count: usize) void {
    for (0..count) |k| {
        physmem.decrementPageRef(block_hpa + (k * physmem.PageSize));
    }
}

pub fn rollbackMirrorSliceLocked(
    p_pt: *const sv39x4.PageTable,
    c_pt: *const sv39x4.PageTable,
    parent_l0: [*]sv39x4.PTE,
    child_l0: [*]sv39x4.PTE,
    p_vpn0: usize,
    c_vpn0: usize,
    page_idx: usize,
    done: usize,
    alloc_bits: []u64,
) usize {
    var released: usize = 0;
    for (0..done) |k| {
        const p_pte = parent_l0[p_vpn0 + k];
        if ((p_pte & sv39x4.PTEFlags.valid) != 0) {
            const phpa = sv39x4.pteToHpa(p_pte);
            parent_l0[p_vpn0 + k] = 0;
            if (!p_pt.isStaticRootHpa(phpa) and isManagedRamPage(phpa)) {
                physmem.decrementPageRef(phpa);
            }
        }
        const bit_i = page_idx + k;
        const mask = @as(u64, 1) << @intCast(bit_i & 63);
        if ((alloc_bits[bit_i >> 6] & mask) != 0) {
            alloc_bits[bit_i >> 6] &= ~mask;
            const c_pte = child_l0[c_vpn0 + k];
            if ((c_pte & sv39x4.PTEFlags.valid) != 0) {
                const chpa = sv39x4.pteToHpa(c_pte);
                child_l0[c_vpn0 + k] = 0;
                if (!c_pt.isStaticRootHpa(chpa) and isManagedRamPage(chpa)) {
                    physmem.decrementPageRef(chpa);
                }
                released += 1;
            }
        }
    }
    return released;
}

pub fn installMirrorMegapageLocked(
    p_space: *GuestSpace,
    c_space: *GuestSpace,
    cur_p: usize,
    cur_c: usize,
    block_hpa: usize,
    parent_rwx: u64,
    child_rwx: u64,
) bool {
    const p_pt = &(p_space.paging orelse return false);
    const c_pt = &(c_space.paging orelse return false);
    if (!c_pt.isMegapageSlotEmpty(cur_c) or !p_pt.isMegapageSlotEmpty(cur_p)) {
        return false;
    }
    c_pt.mapMegapage(cur_c, block_hpa, child_rwx, c_space.is_trusted) catch
        return false;
    p_pt.mapMegapage(cur_p, block_hpa, parent_rwx, p_space.is_trusted) catch {
        _ = c_pt.tryUnmapMegapage(cur_c);
        return false;
    };
    return true;
}
