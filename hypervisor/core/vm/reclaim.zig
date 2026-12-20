// Deferred Stage-2 page reclamation with synchronous TLB shootdown.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../physmem.zig");
const pcore = @import("../pcore.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vm = @import("../vm.zig");
const mapping = @import("mapping.zig");

const GuestSpace = vm.GuestSpace;
const PTE = sv39x4.PTE;
const PTEFlags = sv39x4.PTEFlags;

pub const RECLAIM_BATCH_CAP: usize = 128;

pub const ReclaimEntry = struct { hpa: usize, pages: usize };

pub const ReclaimBatch = struct {
    items: [RECLAIM_BATCH_CAP]ReclaimEntry = undefined,
    len: usize = 0,

    pub fn push(self: *ReclaimBatch, hpa: usize, pages: usize) bool {
        if (self.len >= RECLAIM_BATCH_CAP) return false;
        self.items[self.len] = .{ .hpa = hpa, .pages = pages };
        self.len += 1;
        return true;
    }

    pub fn releaseAll(self: *ReclaimBatch) void {
        for (self.items[0..self.len]) |entry| {
            mapping.releaseBlockPages(entry.hpa, entry.pages);
        }
        self.len = 0;
    }
};

fn ptIdx(gpa: usize, level: u8) usize {
    return switch (level) {
        2 => (gpa >> sv39x4.VPN2_SHIFT) & sv39x4.ROOT_VPN_MASK,
        1 => (gpa >> sv39x4.VPN1_SHIFT) & sv39x4.VPN_MASK,
        0 => (gpa >> sv39x4.VPN0_SHIFT) & sv39x4.VPN_MASK,
        else => unreachable,
    };
}

fn deferReclaimLeaf(
    pt: *const sv39x4.PageTable,
    hpa: usize,
    pages: usize,
    batch: *ReclaimBatch,
) bool {
    if (pt.isStaticRootHpa(hpa) or !mapping.isManagedRamPage(hpa)) return true;
    return batch.push(hpa, pages);
}

fn unmapRangeDeferredLocked(
    pt: *sv39x4.PageTable,
    gpa: usize,
    size: usize,
    batch: *ReclaimBatch,
    cleared_any: *bool,
) usize {
    if (pt.root_phys == 0 or gpa >= sv39x4.MAX_GPA) return size;
    const root = @as([*]PTE, @ptrFromInt(pt.root_phys));
    var offset: usize = 0;

    while (offset < size) {
        const cur_g = gpa + offset;
        if (cur_g >= sv39x4.MAX_GPA) break;
        const rem = size - offset;
        const r_pte = root[ptIdx(cur_g, 2)];
        if ((r_pte & PTEFlags.valid) == 0 or (r_pte & PTEFlags.rwx) != 0) {
            const g_sz = @as(usize, 1) << sv39x4.VPN2_SHIFT;
            offset += @min(rem, g_sz - (cur_g & (g_sz - 1)));
            continue;
        }
        const l1 = @as([*]PTE, @ptrFromInt(sv39x4.pteToHpa(r_pte)));
        const idx1 = ptIdx(cur_g, 1);
        const l1_pte = l1[idx1];
        if ((l1_pte & PTEFlags.valid) == 0) {
            const m_off = cur_g & sv39x4.MEGAPAGE_OFFSET_MASK;
            offset += @min(rem, sv39x4.MEGAPAGE_SIZE - m_off);
            continue;
        }
        if ((l1_pte & PTEFlags.rwx) != 0) {
            if ((cur_g % sv39x4.MEGAPAGE_SIZE) == 0 and
                rem >= sv39x4.MEGAPAGE_SIZE)
            {
                const hpa = sv39x4.pteToHpa(l1_pte);
                if (!deferReclaimLeaf(
                    pt,
                    hpa,
                    sv39x4.MEGAPAGE_PAGES,
                    batch,
                )) break;
                l1[idx1] = 0;
                cleared_any.* = true;
                offset += sv39x4.MEGAPAGE_SIZE;
                continue;
            }
            _ = sv39x4.megapage.splitMegapageAtLevel1(&l1[idx1]) catch {
                offset += physmem.PageSize;
                continue;
            };
        }
        const l0 = @as([*]PTE, @ptrFromInt(sv39x4.pteToHpa(l1[idx1])));
        const idx0 = ptIdx(cur_g, 0);
        const pte = l0[idx0];
        if ((pte & PTEFlags.valid) != 0) {
            const hpa = sv39x4.pteToHpa(pte);
            if (!deferReclaimLeaf(pt, hpa, 1, batch)) break;
            l0[idx0] = 0;
            cleared_any.* = true;
        }
        offset += physmem.PageSize;
    }
    return offset;
}

/// Unmaps `[gpa, gpa + size)` with lock-free synchronous Stage-2 TLB shootdown
/// executed strictly AFTER PTE clears and BEFORE returning pages to `physmem`.
pub fn unmapRangeSafe(
    self: *GuestSpace,
    gpa: usize,
    size: usize,
    vmid_opt: ?u16,
    shootdown_remote: bool,
) void {
    if (size == 0) return;
    const gpa_end = std.math.add(usize, gpa, size) catch return;
    if (self.mode == .h_paging and gpa_end > sv39x4.MAX_GPA) return;

    var off: usize = 0;
    while (off < size) {
        var batch = ReclaimBatch{};
        var cleared_any = false;
        {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            if (self.mode != .h_paging) return;
            const pt = &(self.paging orelse return);
            const step = unmapRangeDeferredLocked(
                pt,
                gpa + off,
                size - off,
                &batch,
                &cleared_any,
            );
            if (step == 0) break;
            off += step;
        }
        if (cleared_any) {
            if (shootdown_remote or pcore.countOnline() > 1) {
                pcore.invalidateRemoteStage2Tlbs();
            } else if (riscv.hasHExtension()) {
                if (vmid_opt) |v|
                    riscv.hfenceGvmaVmid(v)
                else
                    riscv.hfenceGvma();
            } else riscv.sfenceVma();
        }
        batch.releaseAll();
    }
}

fn unmapNonRamTreeLocked(
    pt: *sv39x4.PageTable,
    addr: usize,
    level: u8,
    batch: *ReclaimBatch,
    cleared_any: *bool,
    incomplete: *bool,
) void {
    if (addr == 0) return;
    const ptes = @as([*]PTE, @ptrFromInt(addr));
    const n = if (level == 2) sv39x4.ROOT_ENTRIES else sv39x4.LEVEL_ENTRIES;
    for (0..n) |i| {
        const pte = ptes[i];
        if ((pte & PTEFlags.valid) == 0) continue;
        if ((pte & PTEFlags.rwx) == 0) {
            unmapNonRamTreeLocked(
                pt,
                sv39x4.pteToHpa(pte),
                level - 1,
                batch,
                cleared_any,
                incomplete,
            );
            continue;
        }
        const hpa = sv39x4.pteToHpa(pte);
        const span = if (level == 1) sv39x4.MEGAPAGE_SIZE else physmem.PageSize;
        if (hpa < physmem.getRamBase() or physmem.isMmio(hpa, span)) {
            const pages: usize = if (level == 1) sv39x4.MEGAPAGE_PAGES else 1;
            if (!deferReclaimLeaf(pt, hpa, pages, batch)) {
                incomplete.* = true;
                return;
            }
            ptes[i] = 0;
            cleared_any.* = true;
        }
    }
}

pub fn unmapNonRamSafe(self: *GuestSpace) void {
    while (true) {
        var batch = ReclaimBatch{};
        var cleared_any = false;
        var incomplete = false;
        {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            if (self.mode != .h_paging) return;
            const pt = &(self.paging orelse return);
            unmapNonRamTreeLocked(
                pt,
                pt.root_phys,
                2,
                &batch,
                &cleared_any,
                &incomplete,
            );
        }
        if (cleared_any) pcore.invalidateRemoteStage2Tlbs();
        batch.releaseAll();
        if (!incomplete) break;
    }
}

test "reclaim module declarations" {
    std.testing.refAllDecls(@This());
}
