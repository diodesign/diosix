// Immutable SHA-384-verified golden Steward image capture and reload.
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
pub const policy = @import("golden/policy.zig");

const Guest = guest_mod.Guest;
const Sha384 = std.crypto.hash.sha2.Sha384;
const PTE = sv39x4.PTE;
const PTEFlags = sv39x4.PTEFlags;

pub const SHA384_LEN: usize = policy.SHA384_LEN;
const GoldenEntry = policy.GoldenEntry;
const ENTRIES_PER_BLOCK: usize = policy.ENTRIES_PER_BLOCK;
pub const RestoredBootState = policy.RestoredBootState;
pub const GoldenError = policy.GoldenError;

const GoldenBlock = struct {
    next: ?*GoldenBlock = null,
    count: usize = 0,
    entries: [ENTRIES_PER_BLOCK]GoldenEntry = undefined,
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
            const n = @min(blk.count, ENTRIES_PER_BLOCK);
            for (blk.entries[0..n]) |e| physmem.decrementPageRef(e.hpa);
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
        @memcpy(@as(*[physmem.PageSize]u8, @ptrFromInt(dst_hpa)), src_page);

        if (self.tail == null or self.tail.?.count >= ENTRIES_PER_BLOCK) {
            const blk: *GoldenBlock = @ptrFromInt(try physmem.allocPage());
            blk.* = .{};
            if (self.tail) |t| t.next = blk else self.head = blk;
            self.tail = blk;
        }
        const tail = self.tail.?;
        tail.entries[tail.count] = .{
            .gpa = gpa,
            .hpa = dst_hpa,
            .flags = policy.sanitizeGoldenPteFlags(flags),
        };
        tail.count += 1;
        self.page_count += 1;

        hashU64Le(hasher, gpa);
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

/// Returns true iff `(gpa, hpa)` is eligible for golden snapshot capture
/// (outside foreign child-memory aperture and within managed guest RAM).
pub fn shouldCapturePage(gpa: usize, hpa: usize) bool {
    return !policy.isForeignMapGpa(gpa) and isManagedGuestRam(hpa);
}

pub fn tryAcquireGoldenBusyFlag(busy: *std.atomic.Value(bool)) bool {
    return busy.cmpxchgWeak(false, true, .acq_rel, .acquire) == null;
}

pub fn releaseGoldenBusyFlag(busy: *std.atomic.Value(bool)) void {
    busy.store(false, .release);
}

/// Acquires the per-guest atomic golden-image / reset serialization guard
/// without disabling interrupts, servicing Stage-2 shootdowns while waiting.
pub fn acquireGoldenOp(g: *Guest) void {
    while (!tryAcquireGoldenBusyFlag(&g.golden_busy)) {
        pcore.serviceLocalStage2Shootdown();
        std.atomic.spinLoopHint();
    }
}

pub fn releaseGoldenOp(g: *Guest) void {
    releaseGoldenBusyFlag(&g.golden_busy);
}

/// Transactional golden capture state-machine kernel (DSX-024).
pub fn captureStewardWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    entry: usize,
    dtb: usize,
    lock_sealed: bool,
) Ops.Err!void {
    Ops.acquireBusy(ctx);
    defer Ops.releaseBusy(ctx);
    const ls = Ops.lockLifecycle(ctx);
    defer Ops.unlockLifecycle(ctx, ls);
    switch (try policy.planCaptureAction(
        Ops.loadState(ctx),
        Ops.isGoldenValid(ctx),
        Ops.isGoldenSealed(ctx),
        lock_sealed,
    )) {
        .already_sealed_noop => return,
        .seal_existing_only => Ops.markSealed(ctx),
        .capture_fresh => try Ops.captureAndInstall(
            ctx,
            entry,
            dtb,
            lock_sealed,
        ),
    }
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
                    const sh = h_base + sp * physmem.PageSize;
                    if (!shouldCapturePage(sgpa, sh)) continue;
                    const ptr: *const [physmem.PageSize]u8 = @ptrFromInt(sh);
                    if (std.mem.allEqual(u8, ptr, 0)) continue;
                    try img.appendPage(sgpa, ptr, lf, hasher);
                }
                continue;
            }
            const l0 = @as([*]const PTE, @ptrFromInt(sv39x4.pteToHpa(l1_pte)));
            for (0..sv39x4.LEVEL_ENTRIES) |idx0| {
                const pte = l0[idx0];
                if ((pte & PTEFlags.valid) == 0 or (pte & PTEFlags.rwx) == 0)
                    continue;
                const hpa = sv39x4.pteToHpa(pte);
                const gpa = g_base | (idx0 << sv39x4.VPN0_SHIFT);
                if (!shouldCapturePage(gpa, hpa)) continue;
                try img.appendPage(
                    gpa,
                    @ptrFromInt(hpa),
                    pte & sv39x4.PTE_FLAGS_MASK,
                    hasher,
                );
            }
        }
    }
}

fn captureAndInstallGuest(
    g: *Guest,
    entry: usize,
    dtb: usize,
    lock_sealed: bool,
) !void {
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
            const rsz = g.space.range_size;
            while (policy.hasFlatCapturePageAt(off, rsz)) : (off +=
                physmem.PageSize)
            {
                const hpa = std.math.add(usize, g.space.base_hpa, off) catch
                    break;
                const gpa = std.math.add(usize, g.space.base_gpa, off) catch
                    break;
                if (!shouldCapturePage(gpa, hpa)) continue;
                const ptr: *const [physmem.PageSize]u8 = @ptrFromInt(hpa);
                if (std.mem.allEqual(u8, ptr, 0)) continue;
                try next_img.appendPage(
                    gpa,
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

const GuestCaptureOps = struct {
    pub const Ctx = *Guest;
    pub const Err = anyerror;
    pub const acquireBusy = acquireGoldenOp;
    pub const releaseBusy = releaseGoldenOp;
    pub const captureAndInstall = captureAndInstallGuest;
    pub const loadState = Guest.loadState;
    pub fn lockLifecycle(g: Ctx) usize {
        return g.lifecycle_lock.lock();
    }
    pub fn unlockLifecycle(g: Ctx, s: usize) void {
        g.lifecycle_lock.unlock(s);
    }
    pub fn isGoldenValid(g: Ctx) bool {
        return g.golden_image.valid;
    }
    pub fn isGoldenSealed(g: Ctx) bool {
        return g.golden_image.sealed;
    }
    pub fn markSealed(g: Ctx) void {
        g.golden_image.sealed = true;
    }
};

/// Captures a SHA-384-verified immutable buddy-page snapshot of a Steward's
/// RAM and boot entry/DTB state.
pub fn captureStewardGolden(
    g: *Guest,
    entry: usize,
    dtb: usize,
    lock_sealed: bool,
) !void {
    return captureStewardWith(GuestCaptureOps, g, entry, dtb, lock_sealed);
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
        if (!policy.isValidBlockCount(blk.count)) return false;
        for (blk.entries[0..blk.count]) |e| {
            hashU64Le(&hasher, e.gpa);
            hasher.update(@as(*const [physmem.PageSize]u8, @ptrFromInt(e.hpa)));
        }
    }
    var digest: [SHA384_LEN]u8 = undefined;
    hasher.final(&digest);
    return policy.digestMatches(digest, img.sha384);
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
        if (!physmem.isRam(hpa, span) or physmem.isHypervisorMemory(hpa, span))
            continue;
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
/// any active foreign child mappings first and shooting down remote TLBs.
pub fn wipeGuestRam(g: *Guest) void {
    @import("../sbi/ipc.zig").revokeParentForeignMaps(g, null);

    if (g.space.mode == .pmp_fallback or
        (g.space.is_ram_allocated and g.space.allocated_pages > 0))
    {
        const sp = &g.space;
        const bytes = policy.computeFlatWipeBytes(
            sp.is_ram_allocated,
            sp.allocated_pages,
            sp.range_size,
        );
        const hpa = sp.base_hpa;
        if (hpa != 0 and bytes > 0 and physmem.isRam(hpa, bytes) and
            !physmem.isHypervisorMemory(hpa, bytes))
        {
            std.crypto.secureZero(u8, @as([*]u8, @ptrFromInt(hpa))[0..bytes]);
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

fn reloadGoldenPagesGuest(g: *Guest) GoldenError!void {
    var cur = g.golden_image.head;
    while (cur) |blk| : (cur = blk.next) {
        if (!policy.isValidBlockCount(blk.count)) {
            return error.GoldenIntegrityFailed;
        }
        for (blk.entries[0..blk.count]) |e| {
            const src: *const [physmem.PageSize]u8 = @ptrFromInt(e.hpa);
            if (g.space.mode == .h_paging and !g.space.is_ram_allocated) {
                const new_hpa = physmem.allocPage() catch
                    return error.OutOfMemory;
                errdefer physmem.decrementPageRef(new_hpa);
                @memcpy(@as(*[physmem.PageSize]u8, @ptrFromInt(new_hpa)), src);
                const ps = physmem.PageSize;
                g.space.map(e.gpa, new_hpa, ps, e.flags) catch |err|
                    return policy.mapReloadMapError(err);
                physmem.decrementPageRef(new_hpa);
                g.consumeQuota(1, 0);
            } else if (policy.validateFlatReloadTarget(
                e.gpa,
                g.space.base_gpa,
                g.space.range_size,
                g.space.base_hpa,
            )) |dst_hpa| {
                @memcpy(@as(*[physmem.PageSize]u8, @ptrFromInt(dst_hpa)), src);
            }
        }
    }
}

const GuestReloadOps = struct {
    pub const Ctx = *Guest;
    pub const wipeRam = wipeGuestRam;
    pub const reloadGoldenPages = reloadGoldenPagesGuest;
    pub const loadState = Guest.loadState;
    pub fn isGoldenValid(g: Ctx) bool {
        return g.golden_image.valid;
    }
    pub fn verifyDigest(g: Ctx) bool {
        return verifyGoldenDigest(&g.golden_image);
    }
    pub fn isCharterSealed(_: Ctx) bool {
        return charter.isCharterSealed();
    }
    pub fn loadInitialBootState(g: Ctx) RestoredBootState {
        return .{
            .entry = @atomicLoad(usize, &g.initial_entry_point, .acquire),
            .dtb = @atomicLoad(usize, &g.initial_dtb_ptr, .acquire),
        };
    }
    pub fn loadGoldenBootState(g: Ctx) RestoredBootState {
        const gi = &g.golden_image;
        return .{ .entry = gi.entry_point, .dtb = gi.dtb_ptr };
    }
    pub fn invalidateTlbs(_: Ctx) void {
        pcore.invalidateRemoteStage2Tlbs();
    }
};

/// Wipes all dirty Steward RAM, verifies the SHA-384 golden digest, and
/// reloads the immutable golden image into fresh zeroed physical pages.
/// Caller MUST hold `acquireGoldenOp(g)`.
pub fn wipeAndReloadStewardLocked(g: *Guest) GoldenError!RestoredBootState {
    return policy.wipeAndReloadWith(GuestReloadOps, g);
}

test "golden module declarations" {
    _ = policy;
    std.testing.refAllDecls(@This());
}
