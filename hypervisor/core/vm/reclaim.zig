// Deferred Stage-2 page reclamation with synchronous TLB shootdown.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../hal.zig");
const physmem = @import("../physmem.zig");
const window = @import("../physmem/window.zig");
const pcore = @import("../pcore.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const vm = @import("../vm.zig");
const mapping = @import("mapping.zig");

const GuestSpace = vm.GuestSpace;
const PhysMem = window.PhysMem;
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
    fail_on_split_oom: bool,
    split_oom: *bool,
) usize {
    if (pt.root_phys == 0 or gpa >= sv39x4.MAX_GPA) return size;
    const mem = PhysMem.default;
    var offset: usize = 0;

    while (offset < size) {
        const cur_g = gpa + offset;
        if (cur_g >= sv39x4.MAX_GPA) break;
        const rem = size - offset;
        const r_pte = mem.readRootPte(pt.root_phys, ptIdx(cur_g, 2));
        if ((r_pte & PTEFlags.valid) == 0 or (r_pte & PTEFlags.rwx) != 0) {
            const g_sz = @as(usize, 1) << sv39x4.VPN2_SHIFT;
            offset += @min(rem, g_sz - (cur_g & (g_sz - 1)));
            continue;
        }
        const l1_hpa = sv39x4.pteToHpa(r_pte);
        const idx1 = ptIdx(cur_g, 1);
        var l1_pte = mem.readTablePte(l1_hpa, idx1);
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
                mem.writeTablePte(l1_hpa, idx1, 0);
                cleared_any.* = true;
                offset += sv39x4.MEGAPAGE_SIZE;
                continue;
            }
            const l1_ptr = mem.tablePtePtrMut(l1_hpa, idx1);
            _ = sv39x4.megapage.splitMegapageAtLevel1(l1_ptr) catch {
                if (fail_on_split_oom) {
                    split_oom.* = true;
                    break;
                }
                // Teardown/revocation fail-closed path: unmap the entire
                // enclosing 2 MiB L1 PTE so no stale alias can survive OOM.
                const hpa = sv39x4.pteToHpa(l1_pte);
                if (!deferReclaimLeaf(
                    pt,
                    hpa,
                    sv39x4.MEGAPAGE_PAGES,
                    batch,
                )) break;
                mem.writeTablePte(l1_hpa, idx1, 0);
                cleared_any.* = true;
                const m_off = cur_g & sv39x4.MEGAPAGE_OFFSET_MASK;
                offset += @min(rem, sv39x4.MEGAPAGE_SIZE - m_off);
                continue;
            };
            l1_pte = mem.readTablePte(l1_hpa, idx1);
        }
        const l0_hpa = sv39x4.pteToHpa(l1_pte);
        const idx0 = ptIdx(cur_g, 0);
        const pte = mem.readTablePte(l0_hpa, idx0);
        if ((pte & PTEFlags.valid) != 0) {
            const hpa = sv39x4.pteToHpa(pte);
            if (!deferReclaimLeaf(pt, hpa, 1, batch)) break;
            mem.writeTablePte(l0_hpa, idx0, 0);
            cleared_any.* = true;
        }
        offset += physmem.PageSize;
    }
    return offset;
}

fn unmapRangeSafeImpl(
    self: *GuestSpace,
    gpa: usize,
    size: usize,
    vmid_opt: ?u16,
    shootdown_remote: bool,
    fail_on_split_oom: bool,
) !void {
    if (size == 0) return;
    const gpa_end = std.math.add(usize, gpa, size) catch return;
    if (self.mode == .h_paging and gpa_end > sv39x4.MAX_GPA) return;

    var off: usize = 0;
    while (off < size) {
        var batch = ReclaimBatch{};
        var cleared_any = false;
        var split_oom = false;
        var step: usize = 0;
        {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            if (self.mode != .h_paging) return;
            const pt = &(self.paging orelse return);
            step = unmapRangeDeferredLocked(
                pt,
                gpa + off,
                size - off,
                &batch,
                &cleared_any,
                fail_on_split_oom,
                &split_oom,
            );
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
        if (split_oom) return error.OutOfMemory;
        if (step == 0) break;
        off += step;
    }
}

/// Unmaps `[gpa, gpa + size)` with lock-free synchronous Stage-2 TLB shootdown
/// executed strictly AFTER PTE clears and BEFORE returning pages to `physmem`.
/// On teardown/revocation paths, megapage split OOM unmaps the enclosing 2 MiB
/// PTE so no stale Stage-2 alias can survive.
pub fn unmapRangeSafe(
    self: *GuestSpace,
    gpa: usize,
    size: usize,
    vmid_opt: ?u16,
    shootdown_remote: bool,
) void {
    unmapRangeSafeImpl(self, gpa, size, vmid_opt, shootdown_remote, false) catch
        {};
}

/// Checked variant for explicit guest unmap requests: returns
/// `error.OutOfMemory` if splitting a 2 MiB megapage fails so callers fail
/// closed instead of decrementing foreign-map counters with a live alias.
pub fn unmapRangeSafeChecked(
    self: *GuestSpace,
    gpa: usize,
    size: usize,
    vmid_opt: ?u16,
    shootdown_remote: bool,
) !void {
    try unmapRangeSafeImpl(self, gpa, size, vmid_opt, shootdown_remote, true);
}

fn unmapNonRamTreeProof(
    pt: *sv39x4.PageTable,
    addr: usize,
    comptime level: u8,
    batch: *ReclaimBatch,
    cleared_any: *bool,
    incomplete: *bool,
) void {
    if (addr == 0) return;
    const mem = PhysMem.default;
    const r = level == 2;
    _ = if (r) mem.readRootPte(addr, 0) else mem.readTablePte(addr, 0);
    const wp = window.proof;
    const base = if (r) wp.PROOF_ROOT_BASE else wp.PROOF_PAGE_BASE;
    const step = if (r) window.ROOT_TABLE_SIZE else window.PAGE_SIZE;
    const frms = if (r) &wp.arena.roots else &wp.arena.pages;
    const f_idx = (addr - base) / step;
    var slots: [wp.SLOTS_PER_FRAME]wp.SparseSlot = @splat(.{});
    inline for (0..frms.len) |f| {
        if (f_idx == f) slots = frms[f].slots;
    }
    for (slots) |sl| {
        if (!sl.used) continue;
        const pte = sl.val;
        if ((pte & PTEFlags.valid) == 0) continue;
        if (level > 0 and (pte & PTEFlags.rwx) == 0) {
            unmapNonRamTreeProof(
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
        if (physmem.isMmio(hpa, span) or !physmem.isRam(hpa, span)) {
            const pages: usize = if (level == 1) sv39x4.MEGAPAGE_PAGES else 1;
            if (!deferReclaimLeaf(pt, hpa, pages, batch)) {
                incomplete.* = true;
                return;
            }
            if (r) {
                mem.writeRootPte(addr, sl.idx, 0);
            } else {
                mem.writeTablePte(addr, sl.idx, 0);
            }
            cleared_any.* = true;
        }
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
    const mem = PhysMem.default;
    const n = if (level == 2) sv39x4.ROOT_ENTRIES else sv39x4.LEVEL_ENTRIES;
    for (0..n) |i| {
        const pte = if (level == 2)
            mem.readRootPte(addr, i)
        else
            mem.readTablePte(addr, i);
        if ((pte & PTEFlags.valid) == 0) continue;
        if (level > 0 and (pte & PTEFlags.rwx) == 0) {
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
        if (physmem.isMmio(hpa, span) or !physmem.isRam(hpa, span)) {
            const pages: usize = if (level == 1) sv39x4.MEGAPAGE_PAGES else 1;
            if (!deferReclaimLeaf(pt, hpa, pages, batch)) {
                incomplete.* = true;
                return;
            }
            if (level == 2) {
                mem.writeRootPte(addr, i, 0);
            } else {
                mem.writeTablePte(addr, i, 0);
            }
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
            if (comptime hal.backend == .proof) {
                unmapNonRamTreeProof(
                    pt,
                    pt.root_phys,
                    2,
                    &batch,
                    &cleared_any,
                    &incomplete,
                );
            } else {
                unmapNonRamTreeLocked(
                    pt,
                    pt.root_phys,
                    2,
                    &batch,
                    &cleared_any,
                    &incomplete,
                );
            }
        }
        if (cleared_any) pcore.invalidateRemoteStage2Tlbs();
        batch.releaseAll();
        if (!incomplete) break;
    }
}

test "GAP-006: megapage split OOM fails closed on checked and force unmap" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    riscv.initMockHardware();
    var phys = try physmem.initForTest(t.allocator, 1024);
    defer phys.deinit();

    var space = try GuestSpace.initPaging(
        t.allocator,
        true,
        0x2_0000_0000,
        0,
        sv39x4.MEGAPAGE_SIZE,
    );
    defer space.deinit();

    const block = try physmem.allocContiguousPages(sv39x4.MEGAPAGE_PAGES);
    defer mapping.releaseBlockPages(block, sv39x4.MEGAPAGE_PAGES);
    const aligned_hpa = std.mem.alignForward(
        usize,
        physmem.getRamBase(),
        sv39x4.MEGAPAGE_SIZE,
    );
    const use_hpa = if ((block % sv39x4.MEGAPAGE_SIZE) == 0)
        block
    else
        aligned_hpa;
    try space.paging.?.mapMegapage(
        0x2_0000_0000,
        use_hpa,
        PTEFlags.leaf_rw_user,
        true,
    );

    // Drain every remaining free page so splitMegapageAtLevel1 hits OOM.
    var drained = std.ArrayList(usize).empty;
    defer {
        for (drained.items) |pg| physmem.decrementPageRef(pg);
        drained.deinit(t.allocator);
    }
    while (physmem.allocPage()) |pg| {
        try drained.append(t.allocator, pg);
    } else |_| {}

    // Checked unmap fails closed with OutOfMemory, keeping mapping intact.
    try t.expectError(
        error.OutOfMemory,
        unmapRangeSafeChecked(
            &space,
            0x2_0000_1000,
            physmem.PageSize,
            0,
            false,
        ),
    );
    _ = try space.translateGPA(0x2_0000_1000);

    // Teardown/revocation unmap clears the enclosing 2 MiB L1 PTE on split OOM.
    unmapRangeSafe(&space, 0x2_0000_1000, physmem.PageSize, 0, false);
    try t.expectError(
        error.TranslationFailed,
        space.translateGPA(0x2_0000_1000),
    );
}
