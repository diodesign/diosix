// RISC-V SV39x4 Stage-2 (G-stage) Fault Resolution and Host MMIO Policy.
//
// Enforces unconditional hardware shielding of hypervisor-owned critical MMIO
// (host UART, CLINT, reset/test finisher, IOMMU, PLIC M-mode contexts, and
// FDT-excluded platform control devices) regardless of guest trust level, and
// restricts passthrough Root VM demand MMIO identity mapping strictly to
// FDT-discovered non-critical peripherals.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const atomic = @import("../../../../../core/atomic.zig");
const physmem = @import("../../../../../core/physmem.zig");
const riscv = @import("../mod.zig");
const sv = @import("../sv39x4.zig");
const megapage = @import("megapage.zig");

const PageTable = sv.PageTable;
const PTEFlags = sv.PTEFlags;
const SV39x4Error = sv.SV39x4Error;

pub const MmioRegion = struct {
    base: usize,
    size: usize,
};

pub const MAX_HOST_MMIO_REGIONS: usize = 64;
pub const MAX_PLIC_CONTEXTS: usize = 256;
pub const PLIC_CTX_BITMAP_WORDS: usize = MAX_PLIC_CONTEXTS / 64;
pub const DEFAULT_CLINT_SIZE: usize = 0x1_0000;
pub const DEFAULT_TEST_FINISHER_SIZE: usize = 0x1000;
pub const DEFAULT_IOMMU_SIZE: usize = 0x1000;
pub const DEFAULT_PLIC_SIZE: usize = 0x0400_0000;
pub const PLIC_CONTEXT_BASE: usize = 0x20_0000;
pub const PLIC_CONTEXT_STRIDE: usize = 0x1000;
const PLIC_CONTEXT_SHIFT: u6 = 12;

comptime {
    std.debug.assert((@as(usize, 1) << PLIC_CONTEXT_SHIFT) ==
        PLIC_CONTEXT_STRIDE);
}

var policy_lock = atomic.SpinLock.init();
var allowlist: [MAX_HOST_MMIO_REGIONS]MmioRegion = @splat(.{
    .base = 0,
    .size = 0,
});
var allowlist_count: usize = 0;
var denylist: [MAX_HOST_MMIO_REGIONS]MmioRegion = @splat(.{
    .base = 0,
    .size = 0,
});
var denylist_count: usize = 0;
var plic_s_ctx_bitmap: [PLIC_CTX_BITMAP_WORDS]u64 = @splat(0);
var plic_ctx_map_valid: bool = false;

fn pageAlignedRangeOverlaps(
    base: usize,
    size: usize,
    dev_base: usize,
    dev_size: usize,
) bool {
    if (size == 0 or dev_size == 0) return false;
    const req_end = std.math.add(usize, base, size) catch
        std.math.maxInt(usize);
    const aligned_base = std.mem.alignBackward(
        usize,
        dev_base,
        physmem.PageSize,
    );
    const raw_end = std.math.add(usize, dev_base, dev_size) catch
        std.math.maxInt(usize);
    const aligned_end = if (raw_end > std.math.maxInt(usize) -
        (physmem.PageSize - 1))
        std.math.maxInt(usize)
    else
        std.mem.alignForward(usize, raw_end, physmem.PageSize);
    return base < aligned_end and req_end > aligned_base;
}

/// Returns true if `[base, base + size)` overlaps the host physical CLINT.
pub fn isHostClint(base: usize, size: usize) bool {
    const clint = riscv.clint_base orelse return false;
    const span = if (riscv.clint_size > 0)
        riscv.clint_size
    else
        DEFAULT_CLINT_SIZE;
    return pageAlignedRangeOverlaps(base, size, clint, span);
}

/// Returns true if `[base, base + size)` overlaps the host test/reset device.
pub fn isHostTestFinisher(base: usize, size: usize) bool {
    const dev = riscv.test_device_base orelse return false;
    const span = if (riscv.test_device_size > 0)
        riscv.test_device_size
    else
        DEFAULT_TEST_FINISHER_SIZE;
    return pageAlignedRangeOverlaps(base, size, dev, span);
}

/// Returns true if `[base, base + size)` overlaps the host physical IOMMU.
pub fn isHostIommu(base: usize, size: usize) bool {
    const iommu = riscv.iommu_base orelse return false;
    const span = if (riscv.iommu_size > 0)
        riscv.iommu_size
    else
        DEFAULT_IOMMU_SIZE;
    return pageAlignedRangeOverlaps(base, size, iommu, span);
}

/// Installs the FDT-derived PLIC S-mode context bitmap so asymmetric SoCs
/// (e.g. FU740/JH7110 where M-mode contexts are 0,1,3,5,7 and S-mode are
/// 2,4,6,8) shield every non-S-mode PLIC context page without parity guessing.
pub fn setHostPlicSContextBitmap(bitmap: [PLIC_CTX_BITMAP_WORDS]u64) void {
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    plic_s_ctx_bitmap = bitmap;
    plic_ctx_map_valid = true;
}

/// Installs FDT-derived PLIC S-mode context indices from interrupts-extended.
pub fn setHostPlicSContexts(s_contexts: []const u32) void {
    var bitmap: [PLIC_CTX_BITMAP_WORDS]u64 = @splat(0);
    for (s_contexts) |ctx| {
        if (ctx < MAX_PLIC_CONTEXTS) {
            bitmap[ctx >> 6] |= (@as(u64, 1) << @intCast(ctx & 63));
        }
    }
    setHostPlicSContextBitmap(bitmap);
}

/// Clears the FDT-derived PLIC context map, reverting to symmetric fallback.
pub fn resetHostPlicContextMap() void {
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    plic_s_ctx_bitmap = @splat(0);
    plic_ctx_map_valid = false;
}

/// Returns true if `[base, base + size)` overlaps any host PLIC M-mode (or
/// unconfigured non-S-mode) context page. Consults FDT `interrupts-extended`
/// context map when present, falling back to even-context parity otherwise.
pub fn isHostPlicMModeContext(base: usize, size: usize) bool {
    if (size == 0) return false;
    const plic = riscv.plic_base orelse return false;
    const plic_base = std.mem.alignBackward(usize, plic, physmem.PageSize);
    const raw_sz = if (riscv.plic_size > 0)
        riscv.plic_size
    else
        DEFAULT_PLIC_SIZE;
    const plic_sz = std.mem.alignForward(usize, raw_sz, physmem.PageSize);
    const ctx_start = std.math.add(usize, plic_base, PLIC_CONTEXT_BASE) catch
        return false;
    const plic_end = std.math.add(usize, plic_base, plic_sz) catch
        std.math.maxInt(usize);
    if (ctx_start >= plic_end) return false;

    const req_end = std.math.add(usize, base, size) catch
        std.math.maxInt(usize);
    const ov_start: usize = @max(base, ctx_start);
    const ov_end: usize = @min(req_end, plic_end);
    if (ov_start >= ov_end) return false;

    const first_ctx = (ov_start - ctx_start) >> PLIC_CONTEXT_SHIFT;
    const last_ctx = (ov_end - 1 - ctx_start) >> PLIC_CONTEXT_SHIFT;
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    if (!plic_ctx_map_valid) {
        if (last_ctx > first_ctx) return true;
        return (first_ctx & 1) == 0;
    }
    var ctx = first_ctx;
    while (ctx <= last_ctx) : (ctx += 1) {
        if (ctx >= MAX_PLIC_CONTEXTS) return true;
        const bit = @as(u64, 1) << @intCast(ctx & 63);
        if ((plic_s_ctx_bitmap[ctx >> 6] & bit) == 0) return true;
    }
    return false;
}

/// Returns true if `[base, base + size)` overlaps any FDT-excluded platform
/// control MMIO range (`syscon`, `reboot`, `poweroff`, `watchdog`, `tpm`,
/// `riscv,iopmp`).
pub fn isHostDeniedMmio(base: usize, size: usize) bool {
    if (size == 0) return false;
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    for (denylist[0..denylist_count]) |reg| {
        if (pageAlignedRangeOverlaps(base, size, reg.base, reg.size)) {
            return true;
        }
    }
    return false;
}

/// Unconditional denylist of host-critical MMIO peripherals blocked for all
/// Stage-2 mappings regardless of guest trust level.
pub fn isHostCriticalMmio(base: usize, size: usize) bool {
    return physmem.isHostUart(base, size) or
        isHostClint(base, size) or
        isHostTestFinisher(base, size) or
        isHostIommu(base, size) or
        isHostPlicMModeContext(base, size) or
        isHostDeniedMmio(base, size);
}

/// Clears the FDT-derived host passthrough MMIO allowlist.
pub fn resetHostMmioAllowlist() void {
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    allowlist_count = 0;
}

/// Replaces the host passthrough MMIO allowlist with FDT-discovered regions.
pub fn setHostMmioAllowlist(regions: []const MmioRegion) void {
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    allowlist_count = 0;
    for (regions) |reg| {
        _ = addRegionLocked(&allowlist, &allowlist_count, reg.base, reg.size);
    }
}

/// Clears the FDT-derived critical platform MMIO denylist.
pub fn resetHostMmioDenylist() void {
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    denylist_count = 0;
}

/// Replaces the critical platform MMIO denylist with FDT-excluded regions.
pub fn setHostMmioDenylist(regions: []const MmioRegion) void {
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    denylist_count = 0;
    for (regions) |reg| {
        _ = addRegionLocked(&denylist, &denylist_count, reg.base, reg.size);
    }
}

/// Appends a single platform-critical MMIO region to the Stage-2 denylist.
pub fn addHostDeniedMmio(base: usize, size: usize) void {
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    _ = addRegionLocked(&denylist, &denylist_count, base, size);
}

fn addRegionLocked(
    list: *[MAX_HOST_MMIO_REGIONS]MmioRegion,
    count: *usize,
    base: usize,
    size: usize,
) bool {
    if (size == 0) return false;
    const a_base = std.mem.alignBackward(usize, base, physmem.PageSize);
    const raw_end = std.math.add(usize, base, size) catch return false;
    if (raw_end > std.math.maxInt(usize) - (physmem.PageSize - 1)) {
        return false;
    }
    const a_end = std.mem.alignForward(usize, raw_end, physmem.PageSize);
    if (a_end <= a_base) return false;

    for (0..count.*) |i| {
        const cur = list[i];
        const cur_end = cur.base +| cur.size;
        if (a_base <= cur_end and a_end >= cur.base) {
            const nb: usize = @min(cur.base, a_base);
            const ne: usize = @max(cur_end, a_end);
            list[i] = .{ .base = nb, .size = ne - nb };
            return true;
        }
    }
    if (count.* >= MAX_HOST_MMIO_REGIONS) return false;
    list[count.*] = .{ .base = a_base, .size = a_end - a_base };
    count.* += 1;
    return true;
}

/// Returns true iff `[base, base + size)` is non-critical, outside hypervisor
/// and host RAM, and fully covered by an FDT-allowlisted peripheral region.
pub fn isAllowedHostPassthroughMmio(base: usize, size: usize) bool {
    if (size == 0) return false;
    const req_end = std.math.add(usize, base, size) catch return false;
    if (physmem.isHypervisorMemory(base, size) or
        physmem.overlapsRam(base, size) or
        isHostCriticalMmio(base, size))
    {
        return false;
    }
    const s = policy_lock.lock();
    defer policy_lock.unlock(s);
    for (allowlist[0..allowlist_count]) |reg| {
        if (base >= reg.base and req_end <= (reg.base +| reg.size)) return true;
    }
    return false;
}

/// Resolves a Stage-2 page fault, preferring a 2 MiB anonymous megapage when
/// `allow_megapage` is true, and verifies leaf permissions match `req_perm`.
/// Defaults `has_host_passthrough = false` (fail-closed: never auto-maps MMIO).
pub fn resolveFaultPages(
    self: *PageTable,
    gpa: usize,
    is_trusted: bool,
    req_perm: u64,
    allow_megapage: bool,
) !usize {
    return resolveFaultPagesWithPolicy(
        self,
        gpa,
        is_trusted,
        false,
        req_perm,
        allow_megapage,
    );
}

/// Resolves a Stage-2 page fault with explicit `has_host_passthrough` policy.
/// Auto-identity-maps physical MMIO ONLY for trusted passthrough guests AND
/// ONLY within FDT-allowlisted non-critical host peripheral regions.
pub fn resolveFaultPagesWithPolicy(
    self: *PageTable,
    gpa: usize,
    is_trusted: bool,
    has_host_passthrough: bool,
    req_perm: u64,
    allow_megapage: bool,
) !usize {
    const gpa_page = std.mem.alignBackward(usize, gpa, physmem.PageSize);

    if (self.walkLeaf(gpa)) |leaf| {
        if ((leaf.pte & PTEFlags.valid) != 0) {
            if (req_perm != 0 and (leaf.pte & req_perm) != req_perm) {
                return error.AccessDenied;
            }
            return 0;
        }
    } else |_| {}

    const dram_limit = if (self.root_range_size > 0)
        self.root_range_size
    else
        sv.DEFAULT_GUEST_DRAM_LIMIT;

    const in_guest_dram = (self.root_base_gpa > 0 and
        gpa >= self.root_base_gpa and
        (gpa - self.root_base_gpa) < dram_limit) or
        (self.root_base_gpa == 0 and
            physmem.isRam(gpa, physmem.PageSize) and
            gpa < dram_limit);

    // Strictly gate host MMIO identity mapping: never auto-map for non-
    // passthrough guests, never map critical host MMIO, and require FDT
    // allowlist membership for passthrough Root VM demand faults.
    if (!in_guest_dram and
        (gpa < physmem.getRamBase() or
            physmem.isMmio(gpa, physmem.PageSize)))
    {
        if (isHostCriticalMmio(gpa_page, physmem.PageSize)) {
            return error.AccessDenied;
        }
        if (!has_host_passthrough or !is_trusted) {
            return error.AccessDenied;
        }
        if (!isAllowedHostPassthroughMmio(gpa_page, physmem.PageSize)) {
            return error.AccessDenied;
        }
        try self.mapPage(gpa_page, gpa_page, PTEFlags.leaf_rw_user, true);
        return 1;
    }

    // Root VM pre-allocated DRAM mapping (prefer 2 MiB megapages).
    if (self.root_base_hpa > 0 and in_guest_dram) {
        const offset = gpa - self.root_base_gpa;
        const hpa = std.math.add(usize, self.root_base_hpa, offset) catch
            return error.UnhandledFault;
        const hpa_page = std.mem.alignBackward(usize, hpa, physmem.PageSize);
        const gpa_2m = std.mem.alignBackward(usize, gpa, sv.MEGAPAGE_SIZE);
        const hpa_2m = std.mem.alignBackward(usize, hpa, sv.MEGAPAGE_SIZE);
        if (gpa_2m >= self.root_base_gpa and
            (gpa_2m - self.root_base_gpa) + sv.MEGAPAGE_SIZE <= dram_limit and
            (self.root_base_hpa % sv.MEGAPAGE_SIZE) ==
                (self.root_base_gpa % sv.MEGAPAGE_SIZE) and
            self.isMegapageSlotEmpty(gpa_2m))
        {
            self.mapMegapage(
                gpa_2m,
                hpa_2m,
                PTEFlags.leaf_rwx_user,
                is_trusted,
            ) catch |err| {
                if (err != error.AccessDenied and
                    err != SV39x4Error.MappingOverlap)
                {
                    return err;
                }
            };
            if (self.walkLeaf(gpa)) |leaf| {
                if ((leaf.pte & PTEFlags.valid) != 0) return 1;
            } else |_| {}
        }
        if (physmem.isHypervisorMemory(hpa_page, physmem.PageSize)) {
            return error.AccessDenied;
        }
        try self.mapPage(
            gpa_page,
            hpa_page,
            PTEFlags.leaf_rwx_user,
            is_trusted,
        );
        return 1;
    }

    // On-demand anonymous page allocation for guest DRAM.
    if (in_guest_dram) {
        if (allow_megapage and try megapage.tryResolveAnonMegapage(
            self,
            gpa,
            dram_limit,
            is_trusted,
        )) {
            return sv.MEGAPAGE_PAGES;
        }
        const new_hpa = try physmem.allocPage();
        errdefer physmem.freePage(new_hpa);
        try self.mapPage(gpa_page, new_hpa, PTEFlags.leaf_rwx_user, is_trusted);
        physmem.decrementPageRef(new_hpa);
        return 1;
    }

    return error.UnhandledFault;
}

test {
    std.testing.refAllDecls(@This());
    _ = @import("tests.zig");
}
