// Diosix SBI inter-guest foreign RAM mapping & unmapping handlers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");
const pcore = @import("../../pcore.zig");
const vcore = @import("../../vcore.zig");
const guest = @import("../../guest.zig");
const physmem = @import("../../physmem.zig");
const sbi_core = @import("../../sbi.zig");
const charter = @import("../charter.zig");
const ipc = @import("../ipc.zig");
const pages = @import("child_mem/pages.zig");
pub const aperture = @import("child_mem/aperture.zig");
pub const gate = @import("child_mem/gate.zig");
const interface = @import("interface").sbi;

const VCore = vcore.VirtualCore;
const Ctx = riscv.ThreadContext;
const Guest = guest.Guest;

comptime {
    const a = aperture;
    const s = sbi_core;
    std.debug.assert(a.PAGE_SIZE == physmem.PageSize);
    std.debug.assert(a.MAX_GPA == sv39x4.MAX_GPA);
    std.debug.assert(a.DIOSIX_CHILD_MEM_BASE == s.DIOSIX_CHILD_MEM_BASE);
    std.debug.assert(
        a.DIOSIX_CHILD_MEM_MAX_SIZE == s.DIOSIX_CHILD_MEM_MAX_SIZE,
    );
    std.debug.assert(
        a.MAX_FOREIGN_MAP_SIZE_BYTES == s.MAX_FOREIGN_MAP_SIZE_BYTES,
    );
}

inline fn ramWindow(g: *const Guest) aperture.RamWindow {
    return .{
        .base_gpa = g.space.base_gpa,
        .range_size = g.space.range_size,
        .base_hpa = g.space.base_hpa,
    };
}

inline fn guestGate(g: *Guest) gate.GateRef {
    return .{
        .revoke_in_progress = &g.foreign_revoke_in_progress,
        .in_flight = &g.in_flight_foreign_maps,
    };
}

inline fn reply(vc: *VCore, ctx: *Ctx, err: isize, val: usize) void {
    sbi_core.setResult(vc, ctx, err, val);
}

pub fn overlapsOwnRam(g: *const Guest, start: usize, end: usize) bool {
    return aperture.overlapsOwnRam(ramWindow(g), start, end);
}

/// Evaluates GAP-001 foreign-map blocking in strict RVWMO reverse-barrier
/// order: transient barriers (`sealing`, `confidential_locking`) are loaded
/// before permanent lock/seal flags.
pub fn isChildForeignMapBlockedWith(
    comptime Ops: type,
    child: Ops.GuestPtr,
) bool {
    const sealing = Ops.isSealingInProgress();
    const conf_locking = Ops.loadConfidentialLocking(child);
    const conf_locked = Ops.isChildConfidentialLocked(child);
    const protected_role = Ops.isProtectedRole(child);
    return gate.isBlocked(
        conf_locked,
        conf_locking,
        protected_role,
        sealing,
    );
}

fn enterForeignMapOpWith(comptime Ops: type, g: Ops.GuestPtr) void {
    const gr = Ops.gateRef(g);
    while (true) {
        while (gr.revokePending()) {
            Ops.serviceLocalStage2Shootdown();
            std.atomic.spinLoopHint();
        }
        gr.announce();
        if (gr.confirmNoRevoke()) return;
        gr.retract();
    }
}

fn leaveForeignMapOpWith(comptime Ops: type, g: Ops.GuestPtr) void {
    Ops.gateRef(g).retract();
}

/// Synchronously unmaps the parent's `DIOSIX_CHILD_MEM_BASE` Stage-2 aperture
/// (with remote Stage-2 TLB shootdown) so no parent can retain live RW aliases
/// into Confidential VMs, Sealed Stewards, or Standby Root VMs.
pub fn revokeParentForeignMapsWith(
    comptime Ops: type,
    parent: Ops.GuestPtr,
    target_child: ?Ops.GuestPtr,
) void {
    const gr = Ops.gateRef(parent);
    while (!gr.tryClaimRevoke()) {
        Ops.serviceLocalStage2Shootdown();
        std.atomic.spinLoopHint();
    }
    defer gr.releaseRevoke();

    while (!gr.isDrained()) {
        Ops.serviceLocalStage2Shootdown();
        std.atomic.spinLoopHint();
    }
    const need_sweep = Ops.loadActiveForeignMaps(parent) > 0 or
        (if (target_child) |c|
            Ops.loadChildForeignMappedPages(c) > 0
        else
            true);
    if (!need_sweep) return;

    Ops.unmapParentAperture(
        parent,
        sbi_core.DIOSIX_CHILD_MEM_BASE,
        sbi_core.DIOSIX_CHILD_MEM_MAX_SIZE,
    );
    Ops.storeActiveForeignMaps(parent, 0);
    if (target_child) |c| Ops.storeChildForeignMappedPages(c, 0);
    Ops.zeroAllChildrenForeignMappedPages(parent);
}

/// `DIOSIX.MAP_CHILD_MEM` handler parameterized over runtime operations.
pub fn handleMapChildMemWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
) void {
    if (!Ops.enforceMapContainment(g)) {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const margs = Ops.readMapArgs(g, a0) catch {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    };
    const cid = std.math.cast(usize, margs.child_id) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const child = Ops.acquireGuestByCid(g, cid) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    defer Ops.releaseRef(child);

    enterForeignMapOpWith(Ops, g);
    defer leaveForeignMapOpWith(Ops, g);

    if (cid < guest.CID_FIRST_CHILD or
        !Ops.isDirectChild(g, child) or
        isChildForeignMapBlockedWith(Ops, child))
    {
        Ops.recordViolation(g, interface.DIOSIX.MAP_CHILD_MEM, cid);
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const sz = std.math.cast(usize, margs.size) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const c_gpa = std.math.cast(usize, margs.child_gpa) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    const p_gpa = std.math.cast(usize, margs.parent_gpa) orelse {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    };
    if (!aperture.satisfiesApertureInvariant(
        Ops.ramWindow(g),
        Ops.ramWindow(child),
        p_gpa,
        c_gpa,
        sz,
        margs.flags,
    )) return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);

    const ro_no_alloc =
        (margs.flags & interface.MapChildMemFlags.READ_ONLY_NO_ALLOC) != 0;
    const zero_hpa: usize = if (ro_no_alloc)
        Ops.getSharedZeroPage() catch
            return Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0)
    else
        0;
    const parent_rwx = if (ro_no_alloc)
        sv39x4.PTEFlags.leaf_ro_user
    else
        sv39x4.PTEFlags.leaf_rw_user;
    const child_rwx = sv39x4.PTEFlags.leaf_rwx_user;
    const num_pages = sz / physmem.PageSize;
    const bitmap_words = (num_pages + 63) / 64;
    const alloc_bits = Ops.allocBits(g, bitmap_words) catch
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
    defer Ops.freeBits(g, alloc_bits);
    @memset(alloc_bits, 0);

    var offset: usize = 0;
    var page_idx: usize = 0;
    while (offset < sz) {
        const cur_c = c_gpa + offset;
        const cur_p = p_gpa + offset;
        const rem = sz - offset;

        if (Ops.bothHPaging(g, child)) {
            if (ro_no_alloc) {
                const batch_n = Ops.mapBatch4kReadOnlyNoAlloc(
                    g,
                    child,
                    cur_p,
                    cur_c,
                    rem / physmem.PageSize,
                    parent_rwx,
                    zero_hpa,
                ) catch |err| {
                    Ops.rollbackChildMap(
                        g,
                        child,
                        p_gpa,
                        offset,
                        c_gpa,
                        page_idx,
                        alloc_bits,
                    );
                    const code = switch (err) {
                        error.InvalidParam => sbi_core.SBI_ERR_INVALID_PARAM,
                        else => sbi_core.SBI_ERR_FAILED,
                    };
                    return Ops.reply(vc, ctx, code, 0);
                };
                offset += batch_n * physmem.PageSize;
                page_idx += batch_n;
                continue;
            }
            if ((cur_c % sv39x4.MEGAPAGE_SIZE) == 0 and
                (cur_p % sv39x4.MEGAPAGE_SIZE) == 0 and
                rem >= sv39x4.MEGAPAGE_SIZE and
                Ops.tryMapMegapageChunk(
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
            const batch_n = Ops.mapBatch4kSlice(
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
                Ops.rollbackChildMap(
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
                return Ops.reply(vc, ctx, code, 0);
            };
            offset += batch_n * physmem.PageSize;
            page_idx += batch_n;
            continue;
        }
        if (Ops.mapFallbackSinglePage(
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
        )) |err_code| {
            Ops.rollbackChildMap(
                g,
                child,
                p_gpa,
                offset,
                c_gpa,
                page_idx + 1,
                alloc_bits,
            );
            return Ops.reply(vc, ctx, err_code, 0);
        }
        offset += physmem.PageSize;
        page_idx += 1;
    }

    if (isChildForeignMapBlockedWith(Ops, child)) {
        Ops.rollbackChildMap(g, child, p_gpa, sz, c_gpa, page_idx, alloc_bits);
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    Ops.addChildForeignMappedPages(child, num_pages);
    Ops.addActiveForeignMaps(g, num_pages);
    Ops.flushMappedVmids(g, child);
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, sz);
}

/// `DIOSIX.UNMAP_CHILD_MEM` handler parameterized over runtime operations.
pub fn handleUnmapChildMemWith(
    comptime Ops: type,
    vc: Ops.VCorePtr,
    ctx: Ops.CtxPtr,
    g: Ops.GuestPtr,
    a0: usize,
) void {
    const uargs = Ops.readUnmapArgs(g, a0) catch
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    const sz = std.math.cast(usize, uargs.size) orelse
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const p_gpa = std.math.cast(usize, uargs.parent_gpa) orelse
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    if (!aperture.isValidParentAperture(Ops.ramWindow(g), p_gpa, sz)) {
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    enterForeignMapOpWith(Ops, g);
    defer leaveForeignMapOpWith(Ops, g);
    Ops.unmapForGuestChecked(g, p_gpa, sz) catch
        return Ops.reply(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);
    Ops.subActiveForeignMapsSaturating(g, sz / physmem.PageSize);
    Ops.reply(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

const NativeChildMemOps = struct {
    pub const VCorePtr = *vcore.VirtualCore;
    pub const CtxPtr = *riscv.ThreadContext;
    pub const GuestPtr = *guest.Guest;

    pub const reply = @import("child_mem.zig").reply;
    pub const ramWindow = @import("child_mem.zig").ramWindow;
    pub const gateRef = @import("child_mem.zig").guestGate;
    pub const isSealingInProgress = charter.isSealingInProgress;
    pub const isChildConfidentialLocked = ipc.isChildConfidentialLocked;
    pub const serviceLocalStage2Shootdown = pcore.serviceLocalStage2Shootdown;
    pub const recordViolation = guest.tripwire_mod.recordUntrustedSbiViolation;
    pub const getSharedZeroPage = physmem.getSharedZeroPage;
    pub const tryMapMegapageChunk = pages.tryMapMegapageChunk;
    pub const mapBatch4kSlice = pages.mapBatch4kSlice;
    pub const mapBatch4kReadOnlyNoAlloc = pages.mapBatch4kReadOnlyNoAlloc;
    pub const mapFallbackSinglePage = pages.mapFallbackSinglePage;
    pub const rollbackChildMap = pages.rollbackChildMap;
    pub const flushMappedVmids = pages.flushMappedVmids;

    pub fn enforceMapContainment(g: GuestPtr) bool {
        return guest.containment_mod.enforceDiosixCall(
            g,
            interface.DIOSIX.MAP_CHILD_MEM,
            0,
            0,
        );
    }
    pub fn readMapArgs(g: GuestPtr, a0: usize) !interface.MapChildMemArgs {
        return g.space.readGuestStruct(interface.MapChildMemArgs, a0);
    }
    pub fn readUnmapArgs(g: GuestPtr, a0: usize) !interface.UnmapChildMemArgs {
        return g.space.readGuestStruct(interface.UnmapChildMemArgs, a0);
    }
    pub fn acquireGuestByCid(g: GuestPtr, cid: usize) ?GuestPtr {
        return g.acquireGuestByCid(cid);
    }
    pub fn releaseRef(g: GuestPtr) void {
        g.releaseRef();
    }
    pub fn isDirectChild(p: GuestPtr, c: GuestPtr) bool {
        return c.loadParent() == p;
    }
    pub fn loadConfidentialLocking(c: GuestPtr) bool {
        return c.confidential_locking.load(.acquire);
    }
    pub fn isProtectedRole(c: GuestPtr) bool {
        return c.loadSteward() or c.loadStandbyRoot();
    }
    pub fn bothHPaging(g: GuestPtr, c: GuestPtr) bool {
        return g.space.mode == .h_paging and c.space.mode == .h_paging;
    }
    pub fn allocBits(g: GuestPtr, n: usize) ![]u64 {
        return g.allocator.alloc(u64, n);
    }
    pub fn freeBits(g: GuestPtr, b: []u64) void {
        g.allocator.free(b);
    }
    pub fn loadActiveForeignMaps(g: GuestPtr) usize {
        return g.active_foreign_maps.load(.acquire);
    }
    pub fn storeActiveForeignMaps(g: GuestPtr, v: usize) void {
        g.active_foreign_maps.store(v, .release);
    }
    pub fn addActiveForeignMaps(g: GuestPtr, n: usize) void {
        _ = g.active_foreign_maps.fetchAdd(n, .acq_rel);
    }
    pub fn subActiveForeignMapsSaturating(g: GuestPtr, n: usize) void {
        var cur = g.active_foreign_maps.load(.acquire);
        while (cur > 0) {
            if (g.active_foreign_maps.cmpxchgWeak(
                cur,
                cur -| n,
                .acq_rel,
                .acquire,
            )) |obs| {
                cur = obs;
                continue;
            }
            break;
        }
    }
    pub fn loadChildForeignMappedPages(c: GuestPtr) usize {
        return c.foreign_mapped_pages.load(.acquire);
    }
    pub fn storeChildForeignMappedPages(c: GuestPtr, v: usize) void {
        c.foreign_mapped_pages.store(v, .release);
    }
    pub fn addChildForeignMappedPages(c: GuestPtr, n: usize) void {
        _ = c.foreign_mapped_pages.fetchAdd(n, .acq_rel);
    }
    pub fn unmapParentAperture(g: GuestPtr, base: usize, sz: usize) void {
        g.space.unmap(base, sz);
    }
    pub fn zeroAllChildrenForeignMappedPages(p: GuestPtr) void {
        const s = p.tree_lock.lock();
        defer p.tree_lock.unlock(s);
        var it = p.children.start;
        while (it) |node| : (it = node.next) {
            node.contents.foreign_mapped_pages.store(0, .release);
        }
    }
    pub fn unmapForGuestChecked(g: GuestPtr, p_gpa: usize, sz: usize) !void {
        return g.space.unmapForGuestChecked(
            p_gpa,
            sz,
            g.vmid,
            g.getVcoreCount() > 1,
        );
    }
};

pub fn revokeParentForeignMaps(parent: *Guest, target_child: ?*Guest) void {
    revokeParentForeignMapsWith(NativeChildMemOps, parent, target_child);
}

pub fn handleMapChildMem(vc: *VCore, ctx: *Ctx, g: *Guest, a0: usize) void {
    handleMapChildMemWith(NativeChildMemOps, vc, ctx, g, a0);
}

pub fn handleUnmapChildMem(vc: *VCore, ctx: *Ctx, g: *Guest, a0: usize) void {
    handleUnmapChildMemWith(NativeChildMemOps, vc, ctx, g, a0);
}

test "sbi/ipc/child_mem module declarations" {
    _ = pages;
    _ = aperture;
    _ = gate;
    _ = @import("child_mem/tests.zig");
    std.testing.refAllDecls(@This());
}
