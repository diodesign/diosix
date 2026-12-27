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

comptime {
    std.debug.assert(aperture.PAGE_SIZE == physmem.PageSize);
    std.debug.assert(aperture.MAX_GPA == sv39x4.MAX_GPA);
    std.debug.assert(
        aperture.DIOSIX_CHILD_MEM_BASE == sbi_core.DIOSIX_CHILD_MEM_BASE,
    );
    std.debug.assert(
        aperture.DIOSIX_CHILD_MEM_MAX_SIZE ==
            sbi_core.DIOSIX_CHILD_MEM_MAX_SIZE,
    );
    std.debug.assert(
        aperture.MAX_FOREIGN_MAP_SIZE_BYTES ==
            sbi_core.MAX_FOREIGN_MAP_SIZE_BYTES,
    );
}

inline fn ramWindow(g: *const guest.Guest) aperture.RamWindow {
    return .{
        .base_gpa = g.space.base_gpa,
        .range_size = g.space.range_size,
        .base_hpa = g.space.base_hpa,
    };
}

inline fn guestGate(g: *guest.Guest) gate.GateRef {
    return .{
        .revoke_in_progress = &g.foreign_revoke_in_progress,
        .in_flight = &g.in_flight_foreign_maps,
    };
}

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
    return aperture.overlapsOwnRam(ramWindow(g), gpa_start, gpa_end);
}

fn isValidParentAperture(
    g: *const guest.Guest,
    p_gpa: usize,
    sz: usize,
) bool {
    return aperture.isValidParentAperture(ramWindow(g), p_gpa, sz);
}

fn isChildForeignMapBlocked(child: *const guest.Guest) bool {
    // Load transient barriers before permanent lock/seal flags (reverse of
    // writer order) so observing barrier == false guarantees the subsequent
    // lock/seal load sees the published locked state under RVWMO.
    const sealing = charter.isSealingInProgress();
    const conf_locking = child.confidential_locking.load(.acquire);
    const conf_locked = ipc.isChildConfidentialLocked(child);
    const protected_role = child.loadSteward() or child.loadStandbyRoot();
    return gate.isBlocked(
        conf_locked,
        conf_locking,
        protected_role,
        sealing,
    );
}

fn enterForeignMapOp(g: *guest.Guest) void {
    const gr = guestGate(g);
    while (true) {
        while (gr.revokePending()) {
            pcore.serviceLocalStage2Shootdown();
            std.atomic.spinLoopHint();
        }
        gr.announce();
        if (gr.confirmNoRevoke()) return;
        gr.retract();
    }
}

fn leaveForeignMapOp(g: *guest.Guest) void {
    guestGate(g).retract();
}

/// Synchronously unmaps the parent's `DIOSIX_CHILD_MEM_BASE` Stage-2 aperture
/// (with remote Stage-2 TLB shootdown) so no parent can retain live RW aliases
/// into Confidential VMs, Sealed Stewards, or Standby Root VMs.
pub fn revokeParentForeignMaps(
    parent: *guest.Guest,
    target_child: ?*guest.Guest,
) void {
    const gr = guestGate(parent);
    while (!gr.tryClaimRevoke()) {
        pcore.serviceLocalStage2Shootdown();
        std.atomic.spinLoopHint();
    }
    defer gr.releaseRevoke();

    while (!gr.isDrained()) {
        pcore.serviceLocalStage2Shootdown();
        std.atomic.spinLoopHint();
    }
    const need_sweep = parent.active_foreign_maps.load(.acquire) > 0 or
        (if (target_child) |c|
            c.foreign_mapped_pages.load(.acquire) > 0
        else
            true);
    if (!need_sweep) return;

    parent.space.unmap(
        sbi_core.DIOSIX_CHILD_MEM_BASE,
        sbi_core.DIOSIX_CHILD_MEM_MAX_SIZE,
    );
    parent.active_foreign_maps.store(0, .release);
    if (target_child) |c| c.foreign_mapped_pages.store(0, .release);

    const s = parent.tree_lock.lock();
    defer parent.tree_lock.unlock(s);
    var it = parent.children.start;
    while (it) |node| : (it = node.next) {
        node.contents.foreign_mapped_pages.store(0, .release);
    }
}

pub fn handleMapChildMem(
    vc: *vcore.VirtualCore,
    context: *riscv.ThreadContext,
    g: *guest.Guest,
    a0: usize,
) void {
    if (!guest.containment_mod.enforceDiosixCall(
        g,
        interface.DIOSIX.MAP_CHILD_MEM,
        0,
        0,
    )) {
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

    enterForeignMapOp(g);
    defer leaveForeignMapOp(g);

    if (cid < guest.CID_FIRST_CHILD or
        child.loadParent() != g or
        isChildForeignMapBlocked(child))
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
    if (!aperture.satisfiesApertureInvariant(
        ramWindow(g),
        ramWindow(child),
        p_gpa,
        c_gpa,
        sz,
        margs.flags,
    )) {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }

    const ro_no_alloc =
        (margs.flags & interface.MapChildMemFlags.READ_ONLY_NO_ALLOC) != 0;
    const zero_hpa: usize = if (ro_no_alloc)
        physmem.getSharedZeroPage() catch
            return reply(vc, context, sbi_core.SBI_ERR_FAILED, 0)
    else
        0;
    const parent_rwx = if (ro_no_alloc)
        sv39x4.PTEFlags.leaf_ro_user
    else
        sv39x4.PTEFlags.leaf_rw_user;
    const child_rwx = sv39x4.PTEFlags.leaf_rwx_user;
    const num_pages = sz / physmem.PageSize;
    const bitmap_words = (num_pages + 63) / 64;
    const alloc_bits = g.allocator.alloc(u64, bitmap_words) catch
        return reply(vc, context, sbi_core.SBI_ERR_FAILED, 0);
    defer g.allocator.free(alloc_bits);
    @memset(alloc_bits, 0);

    var offset: usize = 0;
    var page_idx: usize = 0;
    while (offset < sz) {
        const cur_c = c_gpa + offset;
        const cur_p = p_gpa + offset;
        const rem = sz - offset;

        if (g.space.mode == .h_paging and child.space.mode == .h_paging) {
            if (ro_no_alloc) {
                const batch = pages.mapBatch4kReadOnlyNoAlloc(
                    g,
                    child,
                    cur_p,
                    cur_c,
                    rem / physmem.PageSize,
                    parent_rwx,
                    zero_hpa,
                ) catch |err| {
                    pages.rollbackChildMap(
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
                    return reply(vc, context, code, 0);
                };
                offset += batch * physmem.PageSize;
                page_idx += batch;
                continue;
            }
            if ((cur_c % sv39x4.MEGAPAGE_SIZE) == 0 and
                (cur_p % sv39x4.MEGAPAGE_SIZE) == 0 and
                rem >= sv39x4.MEGAPAGE_SIZE and
                pages.tryMapMegapageChunk(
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

            const batch = pages.mapBatch4kSlice(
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
                pages.rollbackChildMap(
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
                return reply(vc, context, code, 0);
            };
            offset += batch * physmem.PageSize;
            page_idx += batch;
            continue;
        }

        if (pages.mapFallbackSinglePage(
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
            pages.rollbackChildMap(
                g,
                child,
                p_gpa,
                offset,
                c_gpa,
                page_idx + 1,
                alloc_bits,
            );
            return reply(vc, context, err_code, 0);
        }
        offset += physmem.PageSize;
        page_idx += 1;
    }

    if (isChildForeignMapBlocked(child)) {
        pages.rollbackChildMap(
            g,
            child,
            p_gpa,
            sz,
            c_gpa,
            page_idx,
            alloc_bits,
        );
        return reply(vc, context, sbi_core.SBI_ERR_DENIED, 0);
    }

    _ = child.foreign_mapped_pages.fetchAdd(num_pages, .acq_rel);
    _ = g.active_foreign_maps.fetchAdd(num_pages, .acq_rel);
    pages.flushMappedVmids(g, child);
    reply(vc, context, sbi_core.SBI_SUCCESS, sz);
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
    ) catch return reply(vc, context, sbi_core.SBI_ERR_INVALID_ADDRESS, 0);
    const sz: usize = @intCast(uargs.size);
    const p_gpa: usize = @intCast(uargs.parent_gpa);
    if (!isValidParentAperture(g, p_gpa, sz)) {
        return reply(vc, context, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    enterForeignMapOp(g);
    defer leaveForeignMapOp(g);

    g.space.unmapForGuestChecked(p_gpa, sz, g.vmid, g.getVcoreCount() > 1) catch
        return reply(vc, context, sbi_core.SBI_ERR_FAILED, 0);
    const num_pages = sz / physmem.PageSize;
    var cur = g.active_foreign_maps.load(.acquire);
    while (cur > 0) {
        const next = cur -| num_pages;
        if (g.active_foreign_maps.cmpxchgWeak(
            cur,
            next,
            .acq_rel,
            .acquire,
        )) |obs| {
            cur = obs;
            continue;
        }
        break;
    }
    reply(vc, context, sbi_core.SBI_SUCCESS, 0);
}

test "sbi/ipc/child_mem module declarations" {
    _ = pages;
    _ = aperture;
    _ = gate;
    _ = @import("child_mem/tests.zig");
    std.testing.refAllDecls(@This());
}
