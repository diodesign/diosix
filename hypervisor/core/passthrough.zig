// Scoped Host MMIO Passthrough, DMA-Trust Gate, & Teardown Coordination.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const atomic = @import("atomic.zig");
const physmem = @import("physmem.zig");
const guest_mod = @import("guest.zig");
const vcore = @import("vcore.zig");
const sv39x4 = @import("../hardware/native/cpu/riscv64/sv39x4.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
const interface = @import("interface").sbi;
const sbi_core = @import("sbi.zig");
const charter = @import("sbi/charter.zig");
const ipc = @import("sbi/ipc.zig");

pub const iommu = @import("passthrough/iommu.zig");
pub const plic = @import("passthrough/plic.zig");
pub const handleDelegateChildIrq = plic.handleDelegateChildIrq;
pub const handleMachineExternalIrq = plic.handleMachineExternalIrq;
pub const maybeNotifyGuestPlicWrite = plic.maybeNotifyGuestPlicWrite;
pub const hasActiveDelegatedIrqs = plic.hasActiveDelegatedIrqs;
pub const hostHasHardwareIommu = iommu.hostHasHardwareIommu;
pub const isDmaPassthroughPermitted = iommu.isDmaPassthroughPermitted;
pub const hasUnisolatedDmaGuest = iommu.hasUnisolatedDmaGuest;
pub const registerHostForbiddenMmio = iommu.registerHostForbiddenMmio;
pub const registerAssignableMmio = iommu.registerAssignableMmio;
pub const activateFdtAllowlist = iommu.activateFdtAllowlist;
pub const registerHardwareIommu = iommu.registerHardwareIommu;
pub const initHardwareIommu = iommu.initHardwareIommu;

pub const MAX_MAPPED_MMIO_REGIONS: usize = 64;
const HOST_PLIC_PROTECT_BYTES: usize = VIRT_PLIC_SIZE;
const HOST_CLINT_PROTECT_BYTES: usize = 0x1_0000;

const VIRT_CLINT_BASE: u64 = 0x0200_0000;
const VIRT_CLINT_SIZE: u64 = 0x1_0000;
const VIRT_PLIC_BASE: u64 = 0x0c00_0000;
const VIRT_PLIC_SIZE: u64 = 0x0400_0000;
const VIRT_MMIO_BASE: u64 = 0x1000_0000;
const VIRT_MMIO_SIZE: u64 = 0x1_0000;

var mmio_lock = atomic.SpinLock.init();

const MappedMmioRegion = struct {
    active: bool = false,
    releasing: bool = false,
    guest_id: usize = 0,
    host_pa: u64 = 0,
    child_gpa: u64 = 0,
    size: u64 = 0,
    read_only: bool = false,
};

var mmio_regions: [MAX_MAPPED_MMIO_REGIONS]MappedMmioRegion = @splat(.{});

pub fn resetForTest() void {
    iommu.resetForTest();
    plic.resetForTest();
    const s = mmio_lock.lock();
    defer mmio_lock.unlock(s);
    mmio_regions = @splat(.{});
}

fn rangesOverlap(a_start: u64, a_size: u64, b_start: u64, b_size: u64) bool {
    if (a_size == 0 or b_size == 0) return false;
    const a_end = std.math.add(u64, a_start, a_size) catch
        std.math.maxInt(u64);
    const b_end = std.math.add(u64, b_start, b_size) catch
        std.math.maxInt(u64);
    return a_start < b_end and b_start < a_end;
}

fn overlapsHostForbidden(
    parent: *guest_mod.Guest,
    host_pa: u64,
    size: u64,
) bool {
    const h_usize = std.math.cast(usize, host_pa) orelse return true;
    const s_usize = std.math.cast(usize, size) orelse return true;
    if (physmem.isHypervisorMemory(h_usize, s_usize)) return true;
    if (physmem.overlapsRam(h_usize, s_usize)) return true;
    if (parent.space.base_hpa != 0 and parent.space.range_size > 0 and
        rangesOverlap(
            host_pa,
            size,
            parent.space.base_hpa,
            parent.space.range_size,
        )) return true;
    if (guest_mod.loadGlobalRootVm()) |root| {
        if (root != parent and root.space.base_hpa != 0 and
            root.space.range_size > 0 and rangesOverlap(
            host_pa,
            size,
            root.space.base_hpa,
            root.space.range_size,
        )) return true;
    }
    if (riscv.clint_base) |b| {
        const clint_sz = if (riscv.clint_size > 0)
            riscv.clint_size
        else
            HOST_CLINT_PROTECT_BYTES;
        if (rangesOverlap(host_pa, size, b, clint_sz)) return true;
    }
    if (riscv.plic_base) |b| {
        const plic_sz = if (riscv.plic_size > 0)
            riscv.plic_size
        else
            HOST_PLIC_PROTECT_BYTES;
        if (rangesOverlap(host_pa, size, b, plic_sz)) return true;
    }
    if (plic.getTestPlicBase()) |b| {
        if (rangesOverlap(host_pa, size, b, HOST_PLIC_PROTECT_BYTES)) {
            return true;
        }
    }
    if (physmem.hostUartRegion()) |u_reg| {
        if (rangesOverlap(host_pa, size, u_reg.base, u_reg.size)) return true;
    }
    if (riscv.test_device_base) |b| {
        const tp = std.mem.alignBackward(usize, b, physmem.PageSize);
        if (rangesOverlap(host_pa, size, tp, physmem.PageSize)) return true;
    }
    if (iommu.overlapsRegisteredForbidden(host_pa, size)) return true;
    if (!iommu.isAllowedByFdtAllowlist(host_pa, size)) return true;
    return false;
}

fn overlapsChildForbidden(
    child: *guest_mod.Guest,
    child_gpa: u64,
    size: u64,
) bool {
    if (child.space.range_size > 0 and rangesOverlap(
        child_gpa,
        size,
        child.space.base_gpa,
        child.space.range_size,
    )) return true;
    if (rangesOverlap(child_gpa, size, VIRT_CLINT_BASE, VIRT_CLINT_SIZE)) {
        return true;
    }
    if (rangesOverlap(child_gpa, size, VIRT_PLIC_BASE, VIRT_PLIC_SIZE)) {
        return true;
    }
    if (rangesOverlap(child_gpa, size, VIRT_MMIO_BASE, VIRT_MMIO_SIZE)) {
        return true;
    }
    return false;
}

fn canParentDelegate(parent: *const guest_mod.Guest) bool {
    return parent.loadTrusted() and parent.loadCanDelegatePassthrough();
}

pub fn handleMapChildMmio(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    args_gpa: usize,
) void {
    const parent = vc.getGuest();
    const F = interface.MmioPassFlags;
    if (guest_mod.containment_mod.effectiveContainmentMode(parent) != .normal) {
        guest_mod.tripwire_mod.recordUntrustedSbiViolation(
            parent,
            interface.DIOSIX.MAP_CHILD_MMIO,
            0,
        );
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    var args = parent.space.readGuestStruct(
        interface.MapChildMmioArgs,
        args_gpa,
    ) catch return sbi_core.setResult(
        vc,
        ctx,
        sbi_core.SBI_ERR_INVALID_ADDRESS,
        0,
    );

    if ((args.flags & ~F.VALID_MASK) != 0) {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    const can_delegate = canParentDelegate(parent);
    if (!can_delegate) {
        guest_mod.tripwire_mod.recordUntrustedSbiViolation(
            parent,
            interface.DIOSIX.MAP_CHILD_MMIO,
            args.host_pa,
        );
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    if (args.child_id < guest_mod.CID_FIRST_CHILD) {
        guest_mod.tripwire_mod.recordUntrustedSbiViolation(
            parent,
            interface.DIOSIX.MAP_CHILD_MMIO,
            args.child_id,
        );
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    const cid = std.math.cast(usize, args.child_id) orelse
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const child = parent.acquireGuestByCid(cid) orelse
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    defer child.releaseRef();

    if (child.loadParent() != parent or ipc.isChildConfidentialLocked(child) or
        guest_mod.containment_mod.effectiveContainmentMode(child) == .jail)
    {
        guest_mod.tripwire_mod.recordUntrustedSbiViolation(
            parent,
            interface.DIOSIX.MAP_CHILD_MMIO,
            cid,
        );
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }

    if ((args.flags & F.QUERY_RAM) != 0) {
        if (args.flags != F.QUERY_RAM) {
            return sbi_core.setResult(
                vc,
                ctx,
                sbi_core.SBI_ERR_INVALID_PARAM,
                0,
            );
        }
        const can_hpa = can_delegate and
            child.loadDmaTrusted() and child.space.is_ram_allocated;
        args.child_gpa = child.space.base_gpa;
        args.size = child.space.range_size;
        args.host_pa = if (can_hpa) child.space.base_hpa else 0;
        parent.space.writeGuestStruct(
            interface.MapChildMmioArgs,
            args_gpa,
            args,
        ) catch return sbi_core.setResult(
            vc,
            ctx,
            sbi_core.SBI_ERR_INVALID_ADDRESS,
            0,
        );
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_SUCCESS, 0);
    }

    if (child.target_arch != .riscv64 or child.space.mode != .h_paging) {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_NOT_SUPPORTED, 0);
    }
    if (args.size == 0 or args.size > interface.MAX_CHILD_MMIO_SIZE_BYTES) {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    const pg_mask: u64 = physmem.PageSize - 1;
    if ((args.host_pa & pg_mask) != 0 or (args.child_gpa & pg_mask) != 0 or
        (args.size & pg_mask) != 0)
    {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }
    _ = std.math.add(u64, args.host_pa, args.size) catch
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    const gpa_end = std.math.add(u64, args.child_gpa, args.size) catch
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    if (gpa_end > sv39x4.MAX_GPA) {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM, 0);
    }

    const is_ro = (args.flags & F.READ_ONLY) != 0;
    const flag_dma = (args.flags & F.DMA_TRUSTED) != 0;
    if (!hostHasHardwareIommu()) {
        if (!isDmaPassthroughPermitted(parent)) {
            return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        }
        // DSX-005: Require `child.loadDmaTrusted()` on BOTH writable and
        // READ_ONLY host MMIO to prevent clear-on-read register side effects.
        if (!child.loadDmaTrusted() or (!is_ro and !flag_dma)) {
            return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
        }
    }
    if (overlapsHostForbidden(parent, args.host_pa, args.size) or
        overlapsChildForbidden(child, args.child_gpa, args.size))
    {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }

    const s = mmio_lock.lock();
    defer mmio_lock.unlock(s);
    if (child.loadState() != .valid) {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }
    // DSX-005 / GAP-012: Re-verify DMA_TRUSTED and seal state under mmio_lock
    // without walking the guest tree or dropping Guest refs under mmio_lock
    // (tryCommitGuestRoles blocks protected VMs whenever DMA_TRUSTED or
    // hasAnyMappedMmioRegions() is true).
    if (!hostHasHardwareIommu() and
        (!child.loadDmaTrusted() or
            charter.isCharterSealed() or
            charter.isSealingInProgress()))
    {
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_DENIED, 0);
    }

    var free_slot: ?*MappedMmioRegion = null;
    for (&mmio_regions) |*r| {
        if (!r.active and !r.releasing) {
            if (free_slot == null) free_slot = r;
            continue;
        }
        if (r.guest_id == child.id) {
            if (rangesOverlap(args.child_gpa, args.size, r.child_gpa, r.size)) {
                return sbi_core.setResult(
                    vc,
                    ctx,
                    sbi_core.SBI_ERR_ALREADY_AVAILABLE,
                    0,
                );
            }
        } else if ((!is_ro or !r.read_only) and
            rangesOverlap(args.host_pa, args.size, r.host_pa, r.size))
        {
            return sbi_core.setResult(
                vc,
                ctx,
                sbi_core.SBI_ERR_ALREADY_AVAILABLE,
                0,
            );
        }
    }
    const slot = free_slot orelse
        return sbi_core.setResult(vc, ctx, sbi_core.SBI_ERR_FAILED, 0);

    child.space.mapPassthroughMmio(
        @intCast(args.child_gpa),
        @intCast(args.host_pa),
        @intCast(args.size),
        is_ro,
    ) catch |err| {
        const sbi_err = if (err == error.MappingOverlap)
            sbi_core.SBI_ERR_ALREADY_AVAILABLE
        else
            sbi_core.SBI_ERR_FAILED;
        return sbi_core.setResult(vc, ctx, sbi_err, 0);
    };

    slot.* = .{
        .active = true,
        .releasing = false,
        .guest_id = child.id,
        .host_pa = args.host_pa,
        .child_gpa = args.child_gpa,
        .size = args.size,
        .read_only = is_ro,
    };
    sbi_core.setResult(vc, ctx, sbi_core.SBI_SUCCESS, 0);
}

pub fn hasAnyMappedMmioRegions() bool {
    const s = mmio_lock.lock();
    defer mmio_lock.unlock(s);
    for (&mmio_regions) |*r| {
        if (r.active or r.releasing) return true;
    }
    return false;
}

pub fn releaseAllForGuest(g: *guest_mod.Guest) void {
    plic.releaseGuestIrqs(g.id);

    var unmap_list: [MAX_MAPPED_MMIO_REGIONS]MappedMmioRegion = @splat(.{});
    var unmap_count: usize = 0;
    {
        const s = mmio_lock.lock();
        defer mmio_lock.unlock(s);
        for (&mmio_regions) |*r| {
            if (r.active and r.guest_id == g.id) {
                unmap_list[unmap_count] = r.*;
                unmap_count += 1;
                r.active = false;
                r.releasing = true;
            }
        }
    }

    for (unmap_list[0..unmap_count]) |r| {
        g.space.unmap(@intCast(r.child_gpa), @intCast(r.size));
    }
    if (unmap_count > 0) {
        if (riscv.hasHExtension()) riscv.hfenceGvma() else riscv.sfenceVma();
        @import("pcore.zig").invalidateRemoteStage2Tlbs();

        const s = mmio_lock.lock();
        defer mmio_lock.unlock(s);
        for (&mmio_regions) |*r| {
            if (r.releasing and r.guest_id == g.id) r.* = .{};
        }
    }
}

test "passthrough module declarations" {
    _ = iommu;
    _ = plic;
    _ = @import("passthrough/tests.zig");
    std.testing.refAllDecls(@This());
}
