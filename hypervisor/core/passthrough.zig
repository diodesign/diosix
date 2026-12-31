// Scoped Host MMIO Passthrough, DMA-Trust Gate, & Teardown Coordination.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const atomic = @import("atomic.zig");
const hal = @import("hal.zig");
const physmem = @import("physmem.zig");
const vm_space = @import("vm.zig");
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
const MMIO_REGION_CAP: usize =
    if (hal.backend == .proof) 2 else MAX_MAPPED_MMIO_REGIONS;
const HOST_PLIC_PROTECT_BYTES: usize = VIRT_PLIC_SIZE;
const HOST_CLINT_PROTECT_BYTES: usize = 0x1_0000;

pub const VIRT_CLINT_BASE: u64 = 0x0200_0000;
pub const VIRT_CLINT_SIZE: u64 = 0x1_0000;
pub const VIRT_PLIC_BASE: u64 = 0x0c00_0000;
pub const VIRT_PLIC_SIZE: u64 = 0x0400_0000;
pub const VIRT_MMIO_BASE: u64 = 0x1000_0000;
pub const VIRT_MMIO_SIZE: u64 = 0x1_0000;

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

var mmio_regions: [MMIO_REGION_CAP]MappedMmioRegion = @splat(.{});

pub const MapChildMmioCtx = struct {
    parent_trusted: bool = false,
    parent_can_delegate: bool = false,
    parent_base_hpa: usize = 0,
    parent_range_size: usize = 0,
    root_base_hpa: usize = 0,
    root_range_size: usize = 0,
    child_found: bool = false,
    child_is_direct: bool = false,
    child_id: usize = 0,
    child_state_valid: bool = false,
    child_confidential_locked: bool = false,
    child_jailed: bool = false,
    child_dma_trusted: bool = false,
    child_arch: interface.TargetArch = .riscv64,
    dma_permitted: bool = false,
    charter_sealed_or_sealing: bool = false,
};

pub const MapMmioOutcome = struct {
    err: isize,
    record_violation: bool = false,
    violation_detail: u64 = 0,
    writeback_args: bool = false,
};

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

pub fn overlapsHostForbiddenSpan(
    parent_base_hpa: usize,
    parent_range_size: usize,
    root_base_hpa: usize,
    root_range_size: usize,
    host_pa: u64,
    size: u64,
) bool {
    const h_usize = std.math.cast(usize, host_pa) orelse return true;
    const s_usize = std.math.cast(usize, size) orelse return true;
    if (physmem.isHypervisorMemory(h_usize, s_usize)) return true;
    if (physmem.overlapsRam(h_usize, s_usize)) return true;
    if (parent_base_hpa != 0 and parent_range_size > 0 and
        rangesOverlap(host_pa, size, parent_base_hpa, parent_range_size))
    {
        return true;
    }
    if (root_base_hpa != 0 and root_range_size > 0 and
        rangesOverlap(host_pa, size, root_base_hpa, root_range_size))
    {
        return true;
    }
    if (riscv.clint_base) |b| {
        const sz = if (riscv.clint_size > 0)
            riscv.clint_size
        else
            HOST_CLINT_PROTECT_BYTES;
        if (rangesOverlap(host_pa, size, b, sz)) return true;
    }
    if (riscv.plic_base) |b| {
        const sz = if (riscv.plic_size > 0)
            riscv.plic_size
        else
            HOST_PLIC_PROTECT_BYTES;
        if (rangesOverlap(host_pa, size, b, sz)) return true;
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
    return iommu.overlapsRegisteredForbidden(host_pa, size) or
        !iommu.isAllowedByFdtAllowlist(host_pa, size);
}

pub fn overlapsChildForbiddenSpan(
    child_base_gpa: usize,
    child_range_size: usize,
    child_gpa: u64,
    size: u64,
) bool {
    if (child_range_size > 0 and
        rangesOverlap(child_gpa, size, child_base_gpa, child_range_size))
        return true;
    return rangesOverlap(child_gpa, size, VIRT_CLINT_BASE, VIRT_CLINT_SIZE) or
        rangesOverlap(child_gpa, size, VIRT_PLIC_BASE, VIRT_PLIC_SIZE) or
        rangesOverlap(child_gpa, size, VIRT_MMIO_BASE, VIRT_MMIO_SIZE);
}

fn validMmioRange(args: interface.MapChildMmioArgs) bool {
    if (args.size == 0 or args.size > interface.MAX_CHILD_MMIO_SIZE_BYTES)
        return false;
    const pg_mask: u64 = physmem.PageSize - 1;
    if ((args.host_pa & pg_mask) != 0 or (args.child_gpa & pg_mask) != 0 or
        (args.size & pg_mask) != 0)
    {
        return false;
    }
    _ = std.math.add(u64, args.host_pa, args.size) catch return false;
    const gpa_end =
        std.math.add(u64, args.child_gpa, args.size) catch return false;
    return gpa_end <= sv39x4.MAX_GPA;
}

/// Core live-wired MMIO passthrough gate, `QUERY_RAM` HPA disclosure policy,
/// host/child forbidden denylist enforcement, cross-guest exclusivity, and
/// Stage-2 mapping logic.
pub fn executeMapChildMmio(
    req: MapChildMmioCtx,
    args: *interface.MapChildMmioArgs,
    child_space_opt: ?*vm_space.GuestSpace,
    recheck_guest: ?*const guest_mod.Guest,
) MapMmioOutcome {
    const F = interface.MmioPassFlags;
    if ((args.flags & ~F.VALID_MASK) != 0)
        return .{ .err = sbi_core.SBI_ERR_INVALID_PARAM };
    const can_delegate = req.parent_trusted and req.parent_can_delegate;
    if (!can_delegate) {
        return .{
            .err = sbi_core.SBI_ERR_DENIED,
            .record_violation = true,
            .violation_detail = args.host_pa,
        };
    }
    if (args.child_id < guest_mod.CID_FIRST_CHILD) {
        return .{
            .err = sbi_core.SBI_ERR_DENIED,
            .record_violation = true,
            .violation_detail = args.child_id,
        };
    }
    const cid = std.math.cast(usize, args.child_id) orelse
        return .{ .err = sbi_core.SBI_ERR_INVALID_PARAM };
    if (!req.child_found) return .{ .err = sbi_core.SBI_ERR_INVALID_PARAM };
    const child_space = child_space_opt orelse
        return .{ .err = sbi_core.SBI_ERR_INVALID_PARAM };

    if (!req.child_is_direct or req.child_confidential_locked or
        req.child_jailed)
    {
        return .{
            .err = sbi_core.SBI_ERR_DENIED,
            .record_violation = true,
            .violation_detail = cid,
        };
    }

    if ((args.flags & F.QUERY_RAM) != 0) {
        if (args.flags != F.QUERY_RAM)
            return .{ .err = sbi_core.SBI_ERR_INVALID_PARAM };
        const can_hpa = can_delegate and req.child_dma_trusted and
            child_space.is_ram_allocated;
        args.child_gpa = child_space.base_gpa;
        args.size = child_space.range_size;
        args.host_pa = if (can_hpa) child_space.base_hpa else 0;
        return .{ .err = sbi_core.SBI_SUCCESS, .writeback_args = true };
    }

    if (req.child_arch != .riscv64 or child_space.mode != .h_paging)
        return .{ .err = sbi_core.SBI_ERR_NOT_SUPPORTED };
    if (!validMmioRange(args.*))
        return .{ .err = sbi_core.SBI_ERR_INVALID_PARAM };

    const is_ro = (args.flags & F.READ_ONLY) != 0;
    const flag_dma = (args.flags & F.DMA_TRUSTED) != 0;
    if (!hostHasHardwareIommu()) {
        if (!req.dma_permitted) return .{ .err = sbi_core.SBI_ERR_DENIED };
        // DSX-005: Require `child_dma_trusted` on BOTH writable and READ_ONLY
        // host MMIO to prevent clear-on-read register side effects.
        if (!req.child_dma_trusted or (!is_ro and !flag_dma)) {
            return .{ .err = sbi_core.SBI_ERR_DENIED };
        }
    }
    if (overlapsHostForbiddenSpan(
        req.parent_base_hpa,
        req.parent_range_size,
        req.root_base_hpa,
        req.root_range_size,
        args.host_pa,
        args.size,
    ) or overlapsChildForbiddenSpan(
        child_space.base_gpa,
        child_space.range_size,
        args.child_gpa,
        args.size,
    )) {
        return .{ .err = sbi_core.SBI_ERR_DENIED };
    }

    const s = mmio_lock.lock();
    defer mmio_lock.unlock(s);
    if (recheck_guest) |child| {
        if (!recheckGuestUnderMmioLock(child)) {
            return .{ .err = sbi_core.SBI_ERR_DENIED };
        }
    } else if (!req.child_state_valid or
        (!hostHasHardwareIommu() and
            (!req.child_dma_trusted or req.charter_sealed_or_sealing)))
    {
        return .{ .err = sbi_core.SBI_ERR_DENIED };
    }

    var free_slot: ?*MappedMmioRegion = null;
    for (&mmio_regions) |*r| {
        if (!r.active and !r.releasing) {
            if (free_slot == null) free_slot = r;
            continue;
        }
        if (r.guest_id == req.child_id) {
            if (rangesOverlap(args.child_gpa, args.size, r.child_gpa, r.size)) {
                return .{ .err = sbi_core.SBI_ERR_ALREADY_AVAILABLE };
            }
        } else if ((!is_ro or !r.read_only) and
            rangesOverlap(args.host_pa, args.size, r.host_pa, r.size))
        {
            return .{ .err = sbi_core.SBI_ERR_ALREADY_AVAILABLE };
        }
    }
    const slot = free_slot orelse
        return .{ .err = sbi_core.SBI_ERR_FAILED };

    child_space.mapPassthroughMmio(
        @intCast(args.child_gpa),
        @intCast(args.host_pa),
        @intCast(args.size),
        is_ro,
    ) catch |err| {
        const sbi_err = if (err == error.MappingOverlap)
            sbi_core.SBI_ERR_ALREADY_AVAILABLE
        else
            sbi_core.SBI_ERR_FAILED;
        return .{ .err = sbi_err };
    };

    slot.* = .{
        .active = true,
        .releasing = false,
        .guest_id = req.child_id,
        .host_pa = args.host_pa,
        .child_gpa = args.child_gpa,
        .size = args.size,
        .read_only = is_ro,
    };
    return .{ .err = sbi_core.SBI_SUCCESS };
}

fn recheckGuestUnderMmioLock(child: *const guest_mod.Guest) bool {
    if (child.loadState() != .valid) return false;
    if (!hostHasHardwareIommu() and
        (!child.loadDmaTrusted() or
            charter.isCharterSealed() or
            charter.isSealingInProgress()))
    {
        return false;
    }
    return true;
}

inline fn reply(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    err: isize,
) void {
    sbi_core.setResult(vc, ctx, err, 0);
}

inline fn denyViolation(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    parent: *guest_mod.Guest,
    detail: u64,
) void {
    guest_mod.tripwire_mod.recordUntrustedSbiViolation(
        parent,
        interface.DIOSIX.MAP_CHILD_MMIO,
        detail,
    );
    reply(vc, ctx, sbi_core.SBI_ERR_DENIED);
}

pub fn handleMapChildMmio(
    vc: *vcore.VirtualCore,
    ctx: *riscv.ThreadContext,
    args_gpa: usize,
) void {
    const parent = vc.getGuest();
    const fid = interface.DIOSIX.MAP_CHILD_MMIO;
    if (!guest_mod.containment_mod.enforceDiosixCall(parent, fid, 0, 0)) {
        return reply(vc, ctx, sbi_core.SBI_ERR_DENIED);
    }
    var args = parent.space.readGuestStruct(
        interface.MapChildMmioArgs,
        args_gpa,
    ) catch return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS);

    const F = interface.MmioPassFlags;
    if ((args.flags & ~F.VALID_MASK) != 0)
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM);
    const p_trusted = parent.loadTrusted();
    const p_can_del = parent.loadCanDelegatePassthrough();
    if (!(p_trusted and p_can_del))
        return denyViolation(vc, ctx, parent, args.host_pa);
    if (args.child_id < guest_mod.CID_FIRST_CHILD)
        return denyViolation(vc, ctx, parent, args.child_id);
    const cid = std.math.cast(usize, args.child_id) orelse
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM);
    const child = parent.acquireGuestByCid(cid) orelse
        return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_PARAM);
    defer child.releaseRef();

    const is_direct = child.loadParent() == parent;
    const is_conf = ipc.isChildConfidentialLocked(child);
    const is_jailed =
        guest_mod.containment_mod.effectiveContainmentMode(child) == .jail;
    if (!is_direct or is_conf or is_jailed)
        return denyViolation(vc, ctx, parent, cid);

    const root_opt = guest_mod.loadGlobalRootVm();
    const other_root = if (root_opt) |r| if (r != parent) r else null else null;
    const check_dma = (args.flags & F.QUERY_RAM) == 0 and
        !hostHasHardwareIommu() and child.target_arch == .riscv64 and
        child.space.mode == .h_paging and validMmioRange(args);
    const req = MapChildMmioCtx{
        .parent_trusted = p_trusted,
        .parent_can_delegate = p_can_del,
        .parent_base_hpa = parent.space.base_hpa,
        .parent_range_size = parent.space.range_size,
        .root_base_hpa = if (other_root) |r| r.space.base_hpa else 0,
        .root_range_size = if (other_root) |r| r.space.range_size else 0,
        .child_found = true,
        .child_is_direct = is_direct,
        .child_id = child.id,
        .child_state_valid = child.loadState() == .valid,
        .child_confidential_locked = is_conf,
        .child_jailed = is_jailed,
        .child_dma_trusted = child.loadDmaTrusted(),
        .child_arch = child.target_arch,
        .dma_permitted = !check_dma or isDmaPassthroughPermitted(parent),
        .charter_sealed_or_sealing = charter.isCharterSealed() or
            charter.isSealingInProgress(),
    };
    const out = executeMapChildMmio(req, &args, &child.space, child);
    if (out.record_violation) {
        return denyViolation(vc, ctx, parent, out.violation_detail);
    }
    if (out.writeback_args) {
        parent.space.writeGuestStruct(
            interface.MapChildMmioArgs,
            args_gpa,
            args,
        ) catch return reply(vc, ctx, sbi_core.SBI_ERR_INVALID_ADDRESS);
    }
    reply(vc, ctx, out.err);
}

pub fn hasAnyMappedMmioRegions() bool {
    const s = mmio_lock.lock();
    defer mmio_lock.unlock(s);
    for (&mmio_regions) |*r| {
        if (r.active or r.releasing) return true;
    }
    return false;
}

pub fn releaseAllForGuestSpace(
    guest_id: usize,
    space: *vm_space.GuestSpace,
) void {
    plic.releaseGuestIrqs(guest_id);

    var unmap_list: [MMIO_REGION_CAP]MappedMmioRegion = @splat(.{});
    var unmap_count: usize = 0;
    {
        const s = mmio_lock.lock();
        defer mmio_lock.unlock(s);
        for (&mmio_regions) |*r| {
            if (r.active and r.guest_id == guest_id) {
                unmap_list[unmap_count] = r.*;
                unmap_count += 1;
                r.active = false;
                r.releasing = true;
            }
        }
    }

    for (unmap_list[0..unmap_count]) |r| {
        space.unmap(@intCast(r.child_gpa), @intCast(r.size));
    }
    if (unmap_count > 0) {
        if (riscv.hasHExtension()) riscv.hfenceGvma() else riscv.sfenceVma();
        @import("pcore.zig").invalidateRemoteStage2Tlbs();

        const s = mmio_lock.lock();
        defer mmio_lock.unlock(s);
        for (&mmio_regions) |*r| {
            if (r.releasing and r.guest_id == guest_id) r.* = .{};
        }
    }
}

pub fn releaseAllForGuest(g: *guest_mod.Guest) void {
    releaseAllForGuestSpace(g.id, &g.space);
}

test "passthrough module declarations" {
    _ = iommu;
    _ = plic;
    _ = @import("passthrough/tests.zig");
    std.testing.refAllDecls(@This());
}
