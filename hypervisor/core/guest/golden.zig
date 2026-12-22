// Immutable SHA-384-verified golden Steward image capture and reload.
//
// Prevents persistent Steward takeover across quorum-ratified `RESET_STEWARD`
// (DSX-024) by storing buddy-backed immutable copies of a Steward's pristine
// pre-boot / seal-time RAM pages and cleanly wiping, TLB-shooting down, and
// reloading verified RAM on every reset.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../physmem.zig");
const pcore = @import("../pcore.zig");
const guest_mod = @import("../guest.zig");
const reclaim = @import("../vm/reclaim.zig");
const mapping = @import("../vm/mapping.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const charter = @import("../sbi/charter.zig");

const Guest = guest_mod.Guest;
const Sha384 = std.crypto.hash.sha2.Sha384;
const PTE = sv39x4.PTE;
const PTEFlags = sv39x4.PTEFlags;

pub const SHA384_LEN: usize = Sha384.digest_length;

const GoldenEntry = struct {
    gpa: usize,
    hpa: usize,
    flags: u64,
};

const ENTRIES_PER_BLOCK: usize =
    (physmem.PageSize - @sizeOf(?*GoldenBlock) - @sizeOf(usize)) /
    @sizeOf(GoldenEntry);

const GoldenBlock = struct {
    next: ?*GoldenBlock = null,
    count: usize = 0,
    entries: [ENTRIES_PER_BLOCK]GoldenEntry = undefined,
};

pub const RestoredBootState = struct {
    entry: usize,
    dtb: usize,
};

pub const GoldenError = error{
    GuestDying,
    MissingGoldenImage,
    GoldenIntegrityFailed,
    OutOfMemory,
    InvalidAddress,
    AccessDenied,
    NotSupported,
    MappingOverlap,
};

pub const GoldenImage = struct {
    head: ?*GoldenBlock = null,
    tail: ?*GoldenBlock = null,
    page_count: usize = 0,
    entry_point: usize = 0,
    dtb_ptr: usize = 0,
    sha384: [SHA384_LEN]u8 = @splat(0),
    valid: bool = false,
    sealed: bool = false,

    pub fn deinit(self: *GoldenImage) void {
        var cur = self.head;
        while (cur) |blk| {
            const next = blk.next;
            for (blk.entries[0..blk.count]) |e| {
                physmem.decrementPageRef(e.hpa);
            }
            physmem.decrementPageRef(@intFromPtr(blk));
            cur = next;
        }
        self.* = .{};
    }

    fn appendPage(
        self: *GoldenImage,
        gpa: usize,
        src_page: *const [physmem.PageSize]u8,
        flags: u64,
        hasher: *Sha384,
    ) !void {
        const dst_hpa = try physmem.allocPage();
        errdefer physmem.decrementPageRef(dst_hpa);
        const dst: *[physmem.PageSize]u8 = @ptrFromInt(dst_hpa);
        @memcpy(dst, src_page);

        if (self.tail == null or self.tail.?.count >= ENTRIES_PER_BLOCK) {
            const blk_hpa = try physmem.allocPage();
            const blk: *GoldenBlock = @ptrFromInt(blk_hpa);
            blk.* = .{};
            if (self.tail) |t| {
                t.next = blk;
            } else {
                self.head = blk;
            }
            self.tail = blk;
        }
        const tail = self.tail.?;
        tail.entries[tail.count] = .{
            .gpa = gpa,
            .hpa = dst_hpa,
            .flags = flags & ~PTEFlags.cow,
        };
        tail.count += 1;
        self.page_count += 1;

        var gpa_le: [8]u8 = undefined;
        std.mem.writeInt(u64, &gpa_le, @intCast(gpa), .little);
        hasher.update(&gpa_le);
        hasher.update(src_page);
    }
};

fn hashU64Le(hasher: *Sha384, v: usize) void {
    var buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &buf, @intCast(v), .little);
    hasher.update(&buf);
}

fn isManagedGuestRam(hpa: usize) bool {
    return physmem.isRam(hpa, physmem.PageSize) and
        !physmem.isHypervisorMemory(hpa, physmem.PageSize);
}

fn isForeignMapGpa(gpa: usize) bool {
    const sbi_core = @import("../sbi.zig");
    return gpa >= sbi_core.DIOSIX_CHILD_MEM_BASE and
        gpa < sbi_core.DIOSIX_CHILD_MEM_BASE +
            sbi_core.DIOSIX_CHILD_MEM_MAX_SIZE;
}

/// Acquires the per-guest atomic golden-image / reset serialization guard
/// without disabling interrupts, servicing Stage-2 shootdowns while waiting.
pub fn acquireGoldenOp(g: *Guest) void {
    while (g.golden_busy.cmpxchgWeak(false, true, .acq_rel, .acquire) != null) {
        pcore.serviceLocalStage2Shootdown();
        std.atomic.spinLoopHint();
    }
}

pub fn releaseGoldenOp(g: *Guest) void {
    g.golden_busy.store(false, .release);
}

fn captureTableLocked(
    pt: *const sv39x4.PageTable,
    img: *GoldenImage,
    hasher: *Sha384,
) !void {
    if (pt.root_phys == 0) return;
    const root = @as([*]const PTE, @ptrFromInt(pt.root_phys));
    for (0..sv39x4.ROOT_ENTRIES) |idx2| {
        const r_pte = root[idx2];
        if ((r_pte & PTEFlags.valid) == 0 or (r_pte & PTEFlags.rwx) != 0) {
            continue;
        }
        const l1 = @as([*]const PTE, @ptrFromInt(sv39x4.pteToHpa(r_pte)));
        for (0..sv39x4.LEVEL_ENTRIES) |idx1| {
            const l1_pte = l1[idx1];
            if ((l1_pte & PTEFlags.valid) == 0) continue;
            const g_base = (idx2 << sv39x4.VPN2_SHIFT) |
                (idx1 << sv39x4.VPN1_SHIFT);
            if ((l1_pte & PTEFlags.rwx) != 0) {
                const h_base = sv39x4.pteToHpa(l1_pte);
                const lf = l1_pte & sv39x4.PTE_FLAGS_MASK;
                for (0..sv39x4.MEGAPAGE_PAGES) |sp| {
                    const sgpa = g_base + sp * physmem.PageSize;
                    if (isForeignMapGpa(sgpa)) continue;
                    const sh = h_base + sp * physmem.PageSize;
                    if (!isManagedGuestRam(sh)) continue;
                    const ptr: *const [physmem.PageSize]u8 = @ptrFromInt(sh);
                    if (std.mem.allEqual(u8, ptr, 0)) continue;
                    try img.appendPage(sgpa, ptr, lf, hasher);
                }
                continue;
            }
            const l0 = @as([*]const PTE, @ptrFromInt(sv39x4.pteToHpa(l1_pte)));
            for (0..sv39x4.LEVEL_ENTRIES) |idx0| {
                const pte = l0[idx0];
                if ((pte & PTEFlags.valid) == 0 or (pte & PTEFlags.rwx) == 0) {
                    continue;
                }
                const hpa = sv39x4.pteToHpa(pte);
                if (!isManagedGuestRam(hpa)) continue;
                const gpa = g_base | (idx0 << sv39x4.VPN0_SHIFT);
                if (isForeignMapGpa(gpa)) continue;
                const ptr: *const [physmem.PageSize]u8 = @ptrFromInt(hpa);
                try img.appendPage(
                    gpa,
                    ptr,
                    pte & sv39x4.PTE_FLAGS_MASK,
                    hasher,
                );
            }
        }
    }
}

/// Captures a SHA-384-verified immutable buddy-page snapshot of a Steward's
/// RAM and boot entry/DTB state. Once `sealed` is set, the snapshot becomes
/// permanently immutable for the lifetime of the Steward.
pub fn captureStewardGolden(
    g: *Guest,
    entry: usize,
    dtb: usize,
    lock_sealed: bool,
) !void {
    acquireGoldenOp(g);
    defer releaseGoldenOp(g);

    const ls = g.lifecycle_lock.lock();
    defer g.lifecycle_lock.unlock(ls);
    if (g.loadState() == .dying) return error.GuestDying;
    if (g.golden_image.sealed) return;
    if (g.golden_image.valid and lock_sealed) {
        g.golden_image.sealed = true;
        return;
    }

    var next_img: GoldenImage = .{};
    errdefer next_img.deinit();
    var hasher = Sha384.init(.{});
    hashU64Le(&hasher, entry);
    hashU64Le(&hasher, dtb);

    {
        const s = g.space.lock.lock();
        defer g.space.lock.unlock(s);
        if (g.space.mode == .h_paging) {
            if (g.space.paging) |*pt| {
                try captureTableLocked(pt, &next_img, &hasher);
            }
        } else if (g.space.base_hpa != 0 and g.space.range_size > 0) {
            var off: usize = 0;
            while (off + physmem.PageSize <= g.space.range_size) : (off +=
                physmem.PageSize)
            {
                const hpa = g.space.base_hpa + off;
                if (!isManagedGuestRam(hpa)) continue;
                const ptr: *const [physmem.PageSize]u8 = @ptrFromInt(hpa);
                if (std.mem.allEqual(u8, ptr, 0)) continue;
                try next_img.appendPage(
                    g.space.base_gpa + off,
                    ptr,
                    PTEFlags.leaf_rwx_user,
                    &hasher,
                );
            }
        }
    }

    hasher.final(&next_img.sha384);
    next_img.entry_point = entry;
    next_img.dtb_ptr = dtb;
    next_img.valid = true;
    next_img.sealed = lock_sealed;

    var old = g.golden_image;
    g.golden_image = next_img;
    old.deinit();
}

/// Captures and seals golden snapshots for every direct Steward of `root`.
pub fn captureAllStewardsForRoot(root: *Guest) !void {
    var stewards: [charter.MAX_STEWARD_QUORUM_TOTAL]*Guest = undefined;
    var count: usize = 0;
    {
        const s = root.tree_lock.lock();
        defer root.tree_lock.unlock(s);
        var it = root.children.start;
        while (it) |node| : (it = node.next) {
            const ch = node.contents;
            if (!ch.loadSteward() or ch.loadState() != .valid) continue;
            if (count < stewards.len and ch.tryAcquireRef()) {
                stewards[count] = ch;
                count += 1;
            }
        }
    }
    defer for (stewards[0..count]) |stw| stw.releaseRef();
    for (stewards[0..count]) |stw| {
        const entry = @atomicLoad(usize, &stw.initial_entry_point, .acquire);
        const dtb = @atomicLoad(usize, &stw.initial_dtb_ptr, .acquire);
        try captureStewardGolden(stw, entry, dtb, true);
    }
}

pub fn verifyGoldenDigest(img: *const GoldenImage) bool {
    if (!img.valid) return false;
    var hasher = Sha384.init(.{});
    hashU64Le(&hasher, img.entry_point);
    hashU64Le(&hasher, img.dtb_ptr);
    var cur = img.head;
    while (cur) |blk| : (cur = blk.next) {
        for (blk.entries[0..blk.count]) |e| {
            hashU64Le(&hasher, e.gpa);
            const ptr: *const [physmem.PageSize]u8 = @ptrFromInt(e.hpa);
            hasher.update(ptr);
        }
    }
    var digest: [SHA384_LEN]u8 = undefined;
    hasher.final(&digest);
    return std.crypto.timing_safe.eql([SHA384_LEN]u8, digest, img.sha384);
}

fn unmapRamTreeLocked(
    pt: *sv39x4.PageTable,
    addr: usize,
    level: u8,
    batch: *reclaim.ReclaimBatch,
    cleared_any: *bool,
    reclaimed_pages: *usize,
    incomplete: *bool,
) void {
    if (addr == 0) return;
    const ptes = @as([*]PTE, @ptrFromInt(addr));
    const n = if (level == 2) sv39x4.ROOT_ENTRIES else sv39x4.LEVEL_ENTRIES;
    for (0..n) |i| {
        const pte = ptes[i];
        if ((pte & PTEFlags.valid) == 0) continue;
        if ((pte & PTEFlags.rwx) == 0) {
            unmapRamTreeLocked(
                pt,
                sv39x4.pteToHpa(pte),
                level - 1,
                batch,
                cleared_any,
                reclaimed_pages,
                incomplete,
            );
            if (incomplete.*) return;
            continue;
        }
        const hpa = sv39x4.pteToHpa(pte);
        const pages: usize = if (level == 1) sv39x4.MEGAPAGE_PAGES else 1;
        const span = pages * physmem.PageSize;
        if (!physmem.isRam(hpa, span) or
            physmem.isHypervisorMemory(hpa, span))
        {
            continue;
        }
        if (!pt.isStaticRootHpa(hpa) and mapping.isManagedRamPage(hpa)) {
            if (!batch.push(hpa, pages)) {
                incomplete.* = true;
                return;
            }
            reclaimed_pages.* += pages;
        }
        ptes[i] = 0;
        cleared_any.* = true;
    }
}

/// Unmaps and securely zeroes all dirty RAM pages belonging to `g`, revoking
/// any active foreign child mappings first so child pages are never swept
/// against `g`'s quota, and executing a synchronous remote Stage-2 shootdown.
pub fn wipeGuestRam(g: *Guest) void {
    @import("../sbi/ipc.zig").revokeParentForeignMaps(g, null);

    if (g.space.mode == .pmp_fallback or
        (g.space.is_ram_allocated and g.space.allocated_pages > 0))
    {
        const bytes = if (g.space.is_ram_allocated)
            g.space.allocated_pages * physmem.PageSize
        else
            g.space.range_size;
        if (g.space.base_hpa != 0 and bytes > 0 and
            physmem.isRam(g.space.base_hpa, bytes) and
            !physmem.isHypervisorMemory(g.space.base_hpa, bytes))
        {
            const slice = @as([*]u8, @ptrFromInt(g.space.base_hpa))[0..bytes];
            std.crypto.secureZero(u8, slice);
        }
        pcore.invalidateRemoteStage2Tlbs();
        return;
    }

    while (true) {
        var batch = reclaim.ReclaimBatch{};
        var cleared_any = false;
        var reclaimed_pages: usize = 0;
        var incomplete = false;
        {
            const s = g.space.lock.lock();
            defer g.space.lock.unlock(s);
            if (g.space.mode != .h_paging) return;
            const pt = &(g.space.paging orelse return);
            unmapRamTreeLocked(
                pt,
                pt.root_phys,
                2,
                &batch,
                &cleared_any,
                &reclaimed_pages,
                &incomplete,
            );
        }
        if (cleared_any) pcore.invalidateRemoteStage2Tlbs();
        batch.releaseAll();
        if (reclaimed_pages > 0) g.releaseQuota(reclaimed_pages, 0);
        if (!incomplete) break;
    }
}

/// Wipes all dirty Steward RAM, verifies the SHA-384 golden digest, and
/// reloads the immutable golden image into fresh zeroed physical pages.
/// Caller MUST hold `acquireGoldenOp(g)`.
pub fn wipeAndReloadStewardLocked(g: *Guest) GoldenError!RestoredBootState {
    if (g.loadState() == .dying) return error.GuestDying;

    const has_golden = g.golden_image.valid;
    if (has_golden and !verifyGoldenDigest(&g.golden_image)) {
        wipeGuestRam(g);
        return error.GoldenIntegrityFailed;
    }
    if (!has_golden and charter.isCharterSealed()) {
        wipeGuestRam(g);
        return error.MissingGoldenImage;
    }

    wipeGuestRam(g);

    if (!has_golden) {
        return .{
            .entry = @atomicLoad(usize, &g.initial_entry_point, .acquire),
            .dtb = @atomicLoad(usize, &g.initial_dtb_ptr, .acquire),
        };
    }

    var cur = g.golden_image.head;
    while (cur) |blk| : (cur = blk.next) {
        for (blk.entries[0..blk.count]) |e| {
            const src: *const [physmem.PageSize]u8 = @ptrFromInt(e.hpa);
            if (g.space.mode == .h_paging and !g.space.is_ram_allocated) {
                const new_hpa = physmem.allocPage() catch
                    return error.OutOfMemory;
                errdefer physmem.decrementPageRef(new_hpa);
                const dst: *[physmem.PageSize]u8 = @ptrFromInt(new_hpa);
                @memcpy(dst, src);
                g.space.map(
                    e.gpa,
                    new_hpa,
                    physmem.PageSize,
                    e.flags,
                ) catch |err| return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    error.InvalidAddress => error.InvalidAddress,
                    error.AccessDenied => error.AccessDenied,
                    error.MappingOverlap => error.MappingOverlap,
                    else => error.NotSupported,
                };
                physmem.decrementPageRef(new_hpa);
                g.consumeQuota(1, 0);
            } else if (g.space.base_hpa != 0 and e.gpa >= g.space.base_gpa) {
                const off = e.gpa - g.space.base_gpa;
                if (off + physmem.PageSize <= g.space.range_size) {
                    const dst: *[physmem.PageSize]u8 =
                        @ptrFromInt(g.space.base_hpa + off);
                    @memcpy(dst, src);
                }
            }
        }
    }
    pcore.invalidateRemoteStage2Tlbs();

    return .{
        .entry = g.golden_image.entry_point,
        .dtb = g.golden_image.dtb_ptr,
    };
}

test "golden module declarations" {
    std.testing.refAllDecls(@This());
}
