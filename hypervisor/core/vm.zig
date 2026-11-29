// Unified guest memory space management (GuestSpace).
//
// Manages memory address translation (Stage-2 Sv39x4 hardware paging or
// physical memory protection PMP fallback). Overall VM lifecycle,
// quotas, and execution context are managed by Guest in core/guest.zig.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const atomic = @import("atomic.zig");
const pcore = @import("pcore.zig");
const physmem = @import("physmem.zig");
const sv39x4 = @import("../hardware/native/cpu/riscv64/sv39x4.zig");
const pmp = @import("../hardware/native/cpu/riscv64/pmp.zig");
const riscv = @import("../hardware/native/cpu/riscv64/mod.zig");
pub const mapping = @import("vm/mapping.zig");
pub const transfer = @import("vm/transfer.zig");

pub const ALL_PHYSICAL_MEMORY: usize = std.math.maxInt(usize);

pub const GuestSpace = struct {
    mode: enum { h_paging, pmp_fallback },
    paging: ?sv39x4.PageTable,
    pmp_config: ?pmp.PMPConfig,
    lock: atomic.SpinLock = atomic.SpinLock.init(),
    is_trusted: bool,
    base_gpa: usize,
    base_hpa: usize,
    range_size: usize,
    is_ram_allocated: bool,
    allocated_pages: usize = 0,
    allocator: std.mem.Allocator,

    pub fn init(
        allocator: std.mem.Allocator,
        is_trusted: bool,
        base_gpa: usize,
        base_hpa: usize,
        range_size: usize,
    ) !GuestSpace {
        if (riscv.hasHExtension()) {
            return initPaging(
                allocator,
                is_trusted,
                base_gpa,
                base_hpa,
                range_size,
            );
        }
        return initPmpFallback(
            allocator,
            is_trusted,
            base_gpa,
            base_hpa,
            range_size,
        );
    }

    pub fn initPaging(
        allocator: std.mem.Allocator,
        is_trusted: bool,
        base_gpa: usize,
        base_hpa: usize,
        range_size: usize,
    ) !GuestSpace {
        return GuestSpace{
            .mode = .h_paging,
            .paging = try sv39x4.PageTable.init(
                base_gpa,
                base_hpa,
                range_size,
            ),
            .pmp_config = null,
            .is_trusted = is_trusted,
            .base_gpa = base_gpa,
            .base_hpa = base_hpa,
            .range_size = range_size,
            .is_ram_allocated = false,
            .allocator = allocator,
        };
    }

    pub fn initPmpFallback(
        allocator: std.mem.Allocator,
        is_trusted: bool,
        base_gpa: usize,
        base_hpa: usize,
        range_size: usize,
    ) !GuestSpace {
        var pmp_config = try pmp.PMPConfig.init(allocator);
        errdefer pmp_config.deinit();

        // 1. Deny access to the hypervisor's private DRAM region.
        const hv = physmem.getHvRegion();
        if (hv.size > 0) {
            try pmp_config.addRegion(hv.base, hv.size, pmp.PMPAccess.none);
        }
        if (riscv.uart_base) |uart| {
            const uart_page = std.mem.alignBackward(
                usize,
                uart,
                physmem.PageSize,
            );
            try pmp_config.addRegion(
                uart_page,
                physmem.PageSize,
                pmp.PMPAccess.none,
            );
        }

        // 2. Allow access to the rest of the 64-bit physical address space.
        // Under PMP check ordering, the hypervisor range denial is matched
        // first, enabling guest S-mode/U-mode access to RAM and MMIO.
        try pmp_config.addRegion(0, ALL_PHYSICAL_MEMORY, pmp.PMPAccess.rwx);

        return GuestSpace{
            .mode = .pmp_fallback,
            .paging = null,
            .pmp_config = pmp_config,
            .is_trusted = is_trusted,
            .base_gpa = base_gpa,
            .base_hpa = base_hpa,
            .range_size = range_size,
            .is_ram_allocated = false,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *GuestSpace) void {
        if (self.mode == .h_paging) {
            if (self.paging) |*p| {
                p.deinit();
                self.paging = null;
            }
            if (self.is_ram_allocated and self.allocated_pages > 0) {
                for (0..self.allocated_pages) |i| {
                    physmem.decrementPageRef(
                        self.base_hpa + (i * physmem.PageSize),
                    );
                }
                self.allocated_pages = 0;
                self.is_ram_allocated = false;
            }
        } else {
            if (self.pmp_config) |*p| {
                p.deinit();
                self.pmp_config = null;
            }
            if (self.is_ram_allocated and self.range_size > 0) {
                physmem.freePage(self.base_hpa);
                self.is_ram_allocated = false;
            }
        }
    }

    /// Configures and eagerly identity-maps (`GPA == HPA`) contiguous child
    /// RAM pages previously allocated via `physmem.allocContiguousPages`.
    pub fn configureIdentityRam(
        self: *GuestSpace,
        base_hpa: usize,
        num_pages: usize,
    ) !void {
        return mapping.configureIdentityRam(self, base_hpa, num_pages);
    }

    /// Unmaps and releases a contiguous identity RAM allocation prior to boot.
    pub fn releaseIdentityRam(self: *GuestSpace) void {
        mapping.releaseIdentityRam(self);
    }

    /// Maps an explicit host physical MMIO window `[host_pa, host_pa + size)`
    /// into Stage-2 at `child_gpa` with execute disabled (`X=0`).
    pub fn mapPassthroughMmio(
        self: *GuestSpace,
        child_gpa: usize,
        host_pa: usize,
        size: usize,
        read_only: bool,
    ) !void {
        return mapping.mapPassthroughMmio(
            self,
            child_gpa,
            host_pa,
            size,
            read_only,
        );
    }

    /// Maps physical memory into the guest address space.
    pub fn map(
        self: *GuestSpace,
        gpa: usize,
        hpa: usize,
        size: usize,
        flags: u64,
    ) !void {
        if (size == 0) return;
        const gpa_end = std.math.add(usize, gpa, size) catch
            return error.InvalidAddress;
        _ = std.math.add(usize, hpa, size) catch return error.InvalidAddress;
        if (self.mode == .h_paging and gpa_end > sv39x4.MAX_GPA) {
            return error.InvalidAddress;
        }

        const s = self.lock.lock();
        defer self.lock.unlock(s);

        if (self.mode == .h_paging) {
            if (self.paging) |*pt| {
                try mapping.mapRangeLocked(
                    pt,
                    gpa,
                    hpa,
                    size,
                    flags,
                    self.is_trusted,
                );
            } else {
                return error.NotSupported;
            }
        } else {
            // If this region falls within our pre-allocated guest RAM region,
            // no additional PMP entry is needed.
            if (hpa >= self.base_hpa and
                (hpa - self.base_hpa) + size <= self.range_size)
            {
                return;
            }
        }
    }

    fn unmapLocked(
        self: *GuestSpace,
        gpa: usize,
        size: usize,
        mark_all_dirty: bool,
    ) void {
        if (size == 0) return;
        const gpa_end = std.math.add(usize, gpa, size) catch return;
        if (self.mode == .h_paging and gpa_end > sv39x4.MAX_GPA) return;

        if (self.mode == .h_paging) {
            if (self.paging) |*pt| {
                mapping.unmapRangeLocked(pt, gpa, size);
                if (mark_all_dirty) pcore.invalidateRemoteStage2Tlbs();
            }
        }
    }

    /// Unmaps physical memory from the guest address space.
    pub fn unmap(self: *GuestSpace, gpa: usize, size: usize) void {
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        self.unmapLocked(gpa, size, true);
    }

    /// Unmaps physical memory for a known `vmid`, scoping TLB invalidation.
    pub fn unmapForGuest(
        self: *GuestSpace,
        gpa: usize,
        size: usize,
        vmid: u16,
        multi_vcpu: bool,
    ) void {
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        self.unmapLocked(gpa, size, multi_vcpu);
        if (self.mode != .h_paging) return;
        if (riscv.hasHExtension()) {
            riscv.hfenceGvmaVmid(vmid);
        } else {
            riscv.sfenceVma();
        }
    }

    /// Revokes Stage-2 trust and unmaps any non-RAM or host MMIO leaf PTEs.
    pub fn dropTrustUnmapMmio(self: *GuestSpace) void {
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        self.is_trusted = false;
        if (self.mode != .h_paging) return;
        if (self.paging) |*pt| {
            pt.unmapNonRamPages(pt.root_phys, 2);
            if (riscv.hasHExtension())
                riscv.hfenceGvma()
            else
                riscv.sfenceVma();
            pcore.invalidateRemoteStage2Tlbs();
        }
    }

    /// Updates the guest range size and underlying page table limits.
    pub fn setRangeSize(self: *GuestSpace, new_size: usize) void {
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        self.range_size = new_size;
        if (self.paging) |*pt| {
            pt.root_range_size = new_size;
        }
    }

    /// Handles a guest physical page fault (dynamic paging, MMIO, or error).
    /// Returns true if a new Stage-2 mapping was installed, or false if
    /// another core already resolved the fault concurrently.
    pub fn handleFault(
        self: *GuestSpace,
        vc: *anyopaque,
        gpa: usize,
        cause: usize,
    ) !bool {
        _ = vc;
        _ = cause;
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        if (self.mode == .h_paging) {
            if (self.paging) |*pt| {
                const already_mapped = if (pt.walkLeaf(gpa)) |leaf|
                    (leaf.pte & sv39x4.PTEFlags.valid) != 0
                else |_|
                    false;
                if (already_mapped) return false;
                try pt.resolveFault(gpa, self.is_trusted);
                return true;
            } else {
                return error.NotSupported;
            }
        } else {
            return error.NotSupported;
        }
    }

    /// Loads `hgatp` for Stage-2 paging or applies PMP registers for fallback.
    pub fn apply(self: *GuestSpace, vmid: u16) void {
        if (self.mode == .h_paging) {
            const new_hgatp = if (self.paging) |*pt| pt.hgatp(vmid) else 0;
            if (riscv.readHgatp() != new_hgatp) {
                riscv.writeHgatp(new_hgatp);
                if (vmid == 0 or riscv.csr.hgatp_vmid_max == 0) {
                    riscv.hfenceGvma();
                }
            }
        } else {
            if (self.pmp_config) |*p| p.apply();
        }
    }

    /// Translates a GPA while the caller holds `self.lock`.
    pub fn translateGPAPermLocked(
        self: *const GuestSpace,
        gpa: usize,
        require_write: bool,
    ) !usize {
        if (self.mode == .h_paging) {
            const pt = self.paging orelse return error.TranslationFailed;
            if (pt.root_base_hpa > 0 and
                pt.root_range_size > 0 and
                gpa >= pt.root_base_gpa and
                (gpa - pt.root_base_gpa) < pt.root_range_size)
            {
                const off = gpa - pt.root_base_gpa;
                return std.math.add(usize, pt.root_base_hpa, off) catch
                    return error.TranslationFailed;
            }
            const leaf = pt.walkLeaf(gpa) catch
                return error.TranslationFailed;
            const pte = leaf.pte;
            const need_rw = sv39x4.PTEFlags.valid | sv39x4.PTEFlags.read;
            if ((pte & need_rw) != need_rw) return error.TranslationFailed;
            if (require_write) {
                if ((pte & sv39x4.PTEFlags.write) == 0 or
                    (pte & sv39x4.PTEFlags.cow) != 0)
                {
                    return error.AccessDenied;
                }
            }
            const hpa = sv39x4.pteToHpa(pte);
            if (hpa == 0) return error.TranslationFailed;
            return std.math.add(usize, hpa, gpa & leaf.page_mask) catch
                return error.TranslationFailed;
        } else {
            if (self.base_hpa > 0 and
                self.range_size > 0 and
                gpa >= self.base_gpa and
                (gpa - self.base_gpa) < self.range_size)
            {
                const off = gpa - self.base_gpa;
                return std.math.add(usize, self.base_hpa, off) catch
                    return error.TranslationFailed;
            }
            return error.TranslationFailed;
        }
    }

    /// Translates a readable Guest Physical Address (GPA) to an HPA.
    pub fn translateGPA(self: *const GuestSpace, gpa: usize) !usize {
        const s = @constCast(self).lock.lock();
        defer @constCast(self).lock.unlock(s);
        return self.translateGPAPermLocked(gpa, false);
    }

    /// Translates a writable, non-CoW Guest Physical Address (GPA) to an HPA.
    pub fn translateGPAWritable(self: *const GuestSpace, gpa: usize) !usize {
        const s = @constCast(self).lock.lock();
        defer @constCast(self).lock.unlock(s);
        return self.translateGPAPermLocked(gpa, true);
    }

    pub const copyToGuest = transfer.copyToGuest;
    pub const copyFromGuest = transfer.copyFromGuest;
    pub const readGuestStruct = transfer.readGuestStruct;
    pub const writeGuestStruct = transfer.writeGuestStruct;
};

test "GuestSpace GPA to HPA translation and PMP fallback shielding" {
    _ = mapping;
    _ = transfer;
    std.testing.refAllDecls(@This());
    const testing = std.testing;

    var phys_test = try physmem.initForTest(testing.allocator, 128);
    defer phys_test.deinit();

    const base_gpa: usize = 0x80000000;
    const base_hpa: usize = 0x80200000;
    const size: usize = 1024 * 1024;

    var space = try GuestSpace.init(
        testing.allocator,
        true,
        base_gpa,
        base_hpa,
        size,
    );
    defer space.deinit();

    const hpa = try space.translateGPA(0x80001000);
    try testing.expectEqual(@as(usize, 0x80201000), hpa);
    try testing.expectError(
        error.TranslationFailed,
        space.translateGPA(0x7fffffff),
    );
    try testing.expectError(
        error.TranslationFailed,
        space.translateGPA(base_gpa + size),
    );

    // Verify PMP fallback initialization does not underflow when base_hpa == 0.
    var pmp_space = try GuestSpace.initPmpFallback(
        testing.allocator,
        false,
        base_gpa,
        0,
        size,
    );
    defer pmp_space.deinit();
    try testing.expectEqual(.pmp_fallback, pmp_space.mode);
}
