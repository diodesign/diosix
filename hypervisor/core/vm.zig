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
pub const pmp_policy = @import("vm/pmp.zig");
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
    ram_reconfig_busy: std.atomic.Value(bool) =
        std.atomic.Value(bool).init(false),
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
        const pmp_config = try pmp_policy.buildPmpFallbackConfig(
            allocator,
            is_trusted,
            base_hpa,
            range_size,
        );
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
        var saved_paging: ?sv39x4.PageTable = null;
        var saved_pmp: ?pmp.PMPConfig = null;
        var saved_hpa: usize = 0;
        var saved_pages: usize = 0;
        const is_h = (self.mode == .h_paging);
        {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            if (is_h) {
                saved_paging = self.paging;
                self.paging = null;
            } else {
                saved_pmp = self.pmp_config;
                self.pmp_config = null;
            }
            if (self.is_ram_allocated and self.allocated_pages > 0) {
                saved_hpa = self.base_hpa;
                saved_pages = self.allocated_pages;
                self.allocated_pages = 0;
                self.is_ram_allocated = false;
            }
        }
        // Synchronously flush Stage-2 TLBs across all harts BEFORE returning
        // any page tables or backing guest RAM pages to `physmem`.
        if (saved_paging != null or saved_pages > 0) {
            pcore.invalidateRemoteStage2Tlbs();
        }
        if (saved_paging) |*p| p.deinit();
        if (saved_pmp) |*p| p.deinit();
        if (saved_pages > 0) {
            for (0..saved_pages) |i| {
                physmem.decrementPageRef(saved_hpa + (i * physmem.PageSize));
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

    /// Configures contiguous RAM and strict PMP allowlist in `.pmp_fallback`.
    pub fn configurePmpRam(
        self: *GuestSpace,
        base_hpa: usize,
        num_pages: usize,
    ) !void {
        return pmp_policy.configurePmpRam(self, base_hpa, num_pages);
    }

    /// Serializes contiguous RAM resize/release across concurrent SET_QUOTA
    /// callers without holding IRQ-disabling spinlocks across TLB shootdowns.
    pub fn acquireRamReconfig(self: *GuestSpace) void {
        while (self.ram_reconfig_busy.cmpxchgWeak(
            false,
            true,
            .acq_rel,
            .acquire,
        ) != null) {
            pcore.serviceLocalStage2Shootdown();
            std.atomic.spinLoopHint();
        }
    }

    pub fn releaseRamReconfig(self: *GuestSpace) void {
        self.ram_reconfig_busy.store(false, .release);
    }

    /// Unmaps and releases a contiguous identity RAM allocation prior to boot,
    /// returning the exact page count atomically claimed and freed.
    pub fn releaseIdentityRam(self: *GuestSpace) usize {
        return mapping.releaseIdentityRam(self);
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
            if (self.base_hpa != 0 and
                hpa >= self.base_hpa and
                (hpa - self.base_hpa) + size <= self.range_size)
            {
                return;
            }
            if (!self.is_trusted) return error.AccessDenied;
        }
    }

    /// Unmaps physical memory from the guest address space with synchronous
    /// remote Stage-2 TLB shootdown before page reclamation.
    pub fn unmap(self: *GuestSpace, gpa: usize, size: usize) void {
        mapping.unmapRangeSafe(self, gpa, size, null, true);
    }

    /// Unmaps physical memory for a known `vmid`, performing synchronous
    /// remote shootdown on SMP hosts prior to returning pages to `physmem`.
    pub fn unmapForGuest(
        self: *GuestSpace,
        gpa: usize,
        size: usize,
        vmid: u16,
        multi_vcpu: bool,
    ) void {
        mapping.unmapRangeSafe(self, gpa, size, vmid, multi_vcpu);
    }

    /// Revokes Stage-2/PMP trust and unmaps any non-RAM or host MMIO windows.
    pub fn dropTrustUnmapMmio(self: *GuestSpace) void {
        var need_pmp_shootdown = false;
        {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            self.is_trusted = false;
            if (self.mode == .pmp_fallback) {
                pmp_policy.rebuildUntrustedLocked(self);
                need_pmp_shootdown = true;
            }
        }
        if (need_pmp_shootdown) {
            pcore.invalidateRemoteStage2Tlbs();
            return;
        }
        mapping.unmapNonRamSafe(self);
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

    /// Returns true if the 2 MiB Stage-2 slot at `gpa` is completely empty.
    pub fn isMegapageSlotEmpty(self: *GuestSpace, gpa: usize) bool {
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        if (self.mode != .h_paging) return false;
        const pt = &(self.paging orelse return false);
        return pt.isMegapageSlotEmpty(gpa);
    }

    /// Resolves a Stage-2 fault, preferring a 2 MiB megapage if allowed,
    /// enforcing `has_host_passthrough` policy (DSX-010 cross-layer hook).
    pub fn handleFaultPages(
        self: *GuestSpace,
        gpa: usize,
        req_perm: u64,
        allow_megapage: bool,
        has_host_passthrough: bool,
    ) !usize {
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        if (self.mode != .h_paging) return error.NotSupported;
        const pt = &(self.paging orelse return error.NotSupported);
        if (pt.walkLeaf(gpa)) |leaf| {
            if ((leaf.pte & sv39x4.PTEFlags.valid) != 0) {
                if (req_perm != 0 and (leaf.pte & req_perm) != req_perm) {
                    return error.AccessDenied;
                }
                return 0;
            }
        } else |_| {}
        return pt.resolveFaultPagesWithPolicy(
            gpa,
            self.is_trusted,
            has_host_passthrough,
            req_perm,
            allow_megapage,
        );
    }

    /// Re-applies PMP registers under `self.lock` if this space uses
    /// `.pmp_fallback`, ensuring remote harts observe updated trust/RAM rules.
    pub fn applyPmpIfFallback(self: *GuestSpace) void {
        if (self.mode != .pmp_fallback) return;
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        if (self.pmp_config) |*p| p.apply();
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
            self.applyPmpIfFallback();
        }
    }

    /// Translates a GPA while the caller holds `self.lock`.
    pub fn translateGPAPermLocked(
        self: *const GuestSpace,
        gpa: usize,
        require_write: bool,
    ) !usize {
        return (try transfer.translateGpaSpanLocked(
            self,
            gpa,
            require_write,
        )).hpa;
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

    pub const GpaSpan = transfer.GpaSpan;
    pub const translateGpaSpan = transfer.translateGpaSpan;
    pub const copyToGuest = transfer.copyToGuest;
    pub const copyFromGuest = transfer.copyFromGuest;
    pub const readGuestStruct = transfer.readGuestStruct;
    pub const writeGuestStruct = transfer.writeGuestStruct;
};

test "GuestSpace translation, PMP fallback shielding, and deinit shootdown" {
    _ = mapping;
    _ = pmp_policy;
    _ = transfer;
    std.testing.refAllDecls(@This());
    const testing = std.testing;

    var phys_test = try physmem.initForTest(testing.allocator, 128);
    defer phys_test.deinit();

    const base_gpa: usize = 0x80000000;
    const base_hpa = physmem.getRamBase() + 8 * physmem.PageSize;
    const size: usize = 4 * physmem.PageSize;

    var space = try GuestSpace.init(
        testing.allocator,
        true,
        base_gpa,
        base_hpa,
        size,
    );
    try space.map(base_gpa, base_hpa, size, sv39x4.PTEFlags.leaf_rwx_user);

    const hpa = try space.translateGPA(base_gpa + physmem.PageSize);
    try testing.expectEqual(base_hpa + physmem.PageSize, hpa);
    try testing.expectError(
        error.TranslationFailed,
        space.translateGPA(0x7fffffff),
    );
    try testing.expectError(
        error.TranslationFailed,
        space.translateGPA(base_gpa + size),
    );

    // DSX-006: GuestSpace.deinit() must advance shootdown generation before
    // freeing page tables and pages.
    const gen_before = pcore.tlb_shootdown_gen.load(.acquire);
    space.deinit();
    try testing.expect(pcore.tlb_shootdown_gen.load(.acquire) > gen_before);

    // Verify PMP fallback initialization does not underflow when base_hpa == 0
    // and installs zero ALL_PHYSICAL_MEMORY allow entries for untrusted guests.
    var pmp_space = try GuestSpace.initPmpFallback(
        testing.allocator,
        false,
        base_gpa,
        0,
        size,
    );
    defer pmp_space.deinit();
    try testing.expectEqual(.pmp_fallback, pmp_space.mode);
    for (pmp_space.pmp_config.?.regions.items) |r| {
        try testing.expect(r.size != ALL_PHYSICAL_MEMORY);
    }
}
