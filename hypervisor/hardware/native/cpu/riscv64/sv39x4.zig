// RISC-V SV39x4 Stage-2 (G-stage) Page Table Management.
//
// SV39x4 provides a 41-bit Guest Physical Address (GPA) space by using
// a 16 KiB root-level page table (compared to 4 KiB for S-mode SV39).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../../../../core/physmem.zig");
const window = @import("../../../../core/physmem/window.zig");
pub const megapage = @import("sv39x4/megapage.zig");
pub const fault = @import("sv39x4/fault.zig");
pub const policy = fault;

const PhysMem = window.PhysMem;

pub const MmioRegion = fault.MmioRegion;
pub const isHostClint = fault.isHostClint;
pub const isHostTestFinisher = fault.isHostTestFinisher;
pub const isHostIommu = fault.isHostIommu;
pub const isHostPlicMModeContext = fault.isHostPlicMModeContext;
pub const isHostCriticalMmio = fault.isHostCriticalMmio;

pub const MEGAPAGE_ORDER = megapage.MEGAPAGE_ORDER;
pub const MEGAPAGE_PAGES = megapage.MEGAPAGE_PAGES;
pub const MEGAPAGE_SIZE = megapage.MEGAPAGE_SIZE;
pub const MEGAPAGE_OFFSET_MASK = megapage.MEGAPAGE_OFFSET_MASK;
pub const LeafWalk = megapage.LeafWalk;

pub const SV39x4Error = error{
    InvalidAlignment,
    InvalidFlags,
    MappingOverlap,
    WalkFailed,
    InvalidAddress,
};

pub const MAX_GPA: usize = 1 << 41; // 2 TiB SV39x4 Stage-2 GPA limit
pub const MAX_HPA: usize = 1 << 56; // 56-bit SV39x4 PA limit (44-bit PPN)

pub const PTEFlags = struct {
    pub const valid: u64 = 1 << 0;
    pub const read: u64 = 1 << 1;
    pub const write: u64 = 1 << 2;
    pub const execute: u64 = 1 << 3;
    pub const user: u64 = 1 << 4;
    pub const global: u64 = 1 << 5;
    pub const accessed: u64 = 1 << 6;
    pub const dirty: u64 = 1 << 7;

    // Software-defined flags (bits 9:8).
    pub const cow: u64 = 1 << 8;
    pub const demand: u64 = 1 << 9;

    pub const rwx: u64 = read | write | execute;
    pub const leaf_ro_user: u64 = read | valid | accessed | user;
    pub const leaf_rw_user: u64 =
        read | write | valid | accessed | dirty | user;
    pub const leaf_rwx_user: u64 =
        read | write | execute | valid | accessed | dirty | user;
};

pub const PTE = u64;

pub const PTE_PPN_SHIFT: u6 = 10;
pub const PTE_FLAGS_MASK: u64 = (1 << PTE_PPN_SHIFT) - 1;
pub const PTE_ALLOWED_LEAF_FLAGS: u64 = PTE_FLAGS_MASK; // bits 9:0
pub const PTE_PERM_COMPARE_MASK: u64 = PTEFlags.rwx | PTEFlags.user |
    PTEFlags.global | PTEFlags.cow | PTEFlags.demand;
pub const PAGE_SHIFT: u6 = 12;

pub const VPN0_SHIFT: u6 = 12;
pub const VPN1_SHIFT: u6 = 21;
pub const VPN2_SHIFT: u6 = 30;

pub const VPN_MASK: usize = 0x1ff;
pub const ROOT_VPN_MASK: usize = 0x7ff;

pub const HGATP_MODE_SV39X4: u64 = 8;
pub const HGATP_MODE_SHIFT: u6 = 60;
pub const HGATP_VMID_SHIFT: u6 = 44;

/// Pure executable leaf-flag validator shared by `mapPage`, `mapMegapage`,
/// unit tests, and CBMC proofs (`INV-MMU-002`).
pub fn isValidLeafFlags(flags: u64) bool {
    if ((flags & ~PTE_ALLOWED_LEAF_FLAGS) != 0) return false;
    if ((flags & PTEFlags.rwx) == 0) return false;
    if ((flags & PTEFlags.write) != 0 and (flags & PTEFlags.read) == 0) {
        return false; // RISC-V Sv39x4 reserved W=1, R=0 encoding.
    }
    return true;
}

pub inline fn pteToHpa(pte: PTE) usize {
    return (pte >> PTE_PPN_SHIFT) << PAGE_SHIFT;
}

pub inline fn hpaToPte(hpa: usize) PTE {
    return (hpa >> PAGE_SHIFT) << PTE_PPN_SHIFT;
}

pub const ROOT_PAGE_ORDER: u6 = 2; // 2^2 = 4 pages = 16 KiB
pub const ROOT_TABLE_SIZE: usize = physmem.PageSize << ROOT_PAGE_ORDER;
pub const ROOT_ENTRIES: usize = ROOT_TABLE_SIZE / @sizeOf(PTE); // 2048
pub const LEVEL_ENTRIES: usize = physmem.PageSize / @sizeOf(PTE); // 512
pub const DEFAULT_GUEST_DRAM_LIMIT: usize = 512 * 1024 * 1024; // 512 MiB

pub fn getIdx(gpa: usize, level: u8) usize {
    return switch (level) {
        2 => (gpa >> VPN2_SHIFT) & ROOT_VPN_MASK, // 11 bits for root
        1 => (gpa >> VPN1_SHIFT) & VPN_MASK, // 9 bits
        0 => (gpa >> VPN0_SHIFT) & VPN_MASK, // 9 bits
        else => unreachable,
    };
}

pub const PageTable = struct {
    root_phys: usize, // Root table (order-2 block = 16 KiB)

    // For Root VM identity/offset mapping: if range_size > 0, faults in this
    // GPA range are resolved via (gpa - base_gpa + base_hpa).
    root_base_gpa: usize = 0,
    root_base_hpa: usize = 0,
    root_range_size: usize = 0,

    pub fn init(
        base_gpa: usize,
        base_hpa: usize,
        range_size: usize,
    ) !PageTable {
        const addr = try PhysMem.default.allocRootTable();
        return PageTable{
            .root_phys = addr,
            .root_base_gpa = base_gpa,
            .root_base_hpa = base_hpa,
            .root_range_size = range_size,
        };
    }

    pub fn deinit(self: *PageTable) void {
        self.destroyTable(self.root_phys, 2);
    }

    pub fn isStaticRootHpa(self: *const PageTable, hpa: usize) bool {
        if (self.root_base_hpa == 0 or self.root_range_size == 0) return false;
        return hpa >= self.root_base_hpa and
            (hpa - self.root_base_hpa) < self.root_range_size;
    }

    pub const walkLeaf = megapage.walkLeaf;
    pub const isMegapageSlotEmpty = megapage.isMegapageSlotEmpty;
    pub const mapMegapage = megapage.mapMegapage;
    pub const tryUnmapMegapage = megapage.tryUnmapMegapage;
    pub const ensureLevel0Table = megapage.ensureLevel0Table;

    fn destroyTable(self: *PageTable, addr: usize, level: u8) void {
        if (addr == 0) return;
        const mem = PhysMem.default;
        const num_entries = if (level == 2) ROOT_ENTRIES else LEVEL_ENTRIES;

        for (0..num_entries) |i| {
            const pte = if (level == 2)
                mem.readRootPte(addr, i)
            else
                mem.readTablePte(addr, i);
            if ((pte & PTEFlags.valid) != 0) {
                if ((pte & PTEFlags.rwx) == 0) {
                    self.destroyTable(pteToHpa(pte), level - 1);
                } else {
                    megapage.releaseLeafRefs(self, pteToHpa(pte), level);
                }
            }
        }
        if (level == 2) {
            mem.freeRootTable(addr);
        } else {
            mem.freeTablePage(addr);
        }
    }

    /// Unmap Stage-2 leaf mappings outside host RAM or inside MMIO ranges.
    pub fn unmapNonRamPages(self: *PageTable, addr: usize, level: u8) void {
        if (addr == 0) return;
        const mem = PhysMem.default;
        const num_entries = if (level == 2) ROOT_ENTRIES else LEVEL_ENTRIES;

        for (0..num_entries) |i| {
            const pte = if (level == 2)
                mem.readRootPte(addr, i)
            else
                mem.readTablePte(addr, i);
            if ((pte & PTEFlags.valid) == 0) continue;
            if ((pte & PTEFlags.rwx) == 0) {
                self.unmapNonRamPages(pteToHpa(pte), level - 1);
                continue;
            }
            const hpa = pteToHpa(pte);
            const span: usize =
                if (level == 1) MEGAPAGE_SIZE else physmem.PageSize;
            if (hpa < physmem.getRamBase() or physmem.isMmio(hpa, span)) {
                if (level == 2) {
                    mem.writeRootPte(addr, i, 0);
                } else {
                    mem.writeTablePte(addr, i, 0);
                }
                megapage.releaseLeafRefs(self, hpa, level);
            }
        }
    }

    /// Map a single 4 KiB page.
    pub fn mapPage(
        self: *PageTable,
        gpa: usize,
        hpa: usize,
        flags: u64,
        is_trusted: bool,
    ) !void {
        if (gpa >= MAX_GPA or hpa >= MAX_HPA) return SV39x4Error.InvalidAddress;
        const page_mask: usize = physmem.PageSize - 1;
        if ((gpa & page_mask) != 0 or (hpa & page_mask) != 0) {
            return SV39x4Error.InvalidAlignment;
        }
        if (!isValidLeafFlags(flags)) return SV39x4Error.InvalidFlags;

        // Unconditional security shields: prevent mapping hypervisor memory
        // or host-critical MMIO (UART, CLINT, test finisher, IOMMU, PLIC
        // M-mode contexts) regardless of `is_trusted`.
        if (physmem.isHypervisorMemory(hpa, physmem.PageSize) or
            policy.isHostCriticalMmio(hpa, physmem.PageSize))
        {
            return error.AccessDenied;
        }
        if (!is_trusted and
            (physmem.isMmio(hpa, physmem.PageSize) or
                !physmem.isRam(hpa, physmem.PageSize)))
        {
            return error.AccessDenied;
        }

        const dirty_flag: u64 =
            if ((flags & PTEFlags.write) != 0) PTEFlags.dirty else 0;
        const new_pte = hpaToPte(hpa) | flags |
            PTEFlags.valid | PTEFlags.accessed | dirty_flag;

        const mem = PhysMem.default;

        // Level 2 (root table).
        const idx2 = getIdx(gpa, 2);
        const l2_pte = mem.readRootPte(self.root_phys, idx2);
        const l1_hpa: usize = if ((l2_pte & PTEFlags.valid) == 0) blk: {
            const next = try mem.allocTablePage();
            mem.writeRootPte(
                self.root_phys,
                idx2,
                hpaToPte(next) | PTEFlags.valid,
            );
            break :blk next;
        } else if ((l2_pte & PTEFlags.rwx) != 0) {
            return SV39x4Error.MappingOverlap;
        } else pteToHpa(l2_pte);

        // Level 1 (2 MiB megapage or L0 pointer).
        const idx1 = getIdx(gpa, 1);
        const l1_pte = mem.readTablePte(l1_hpa, idx1);
        const l0_hpa: usize = if ((l1_pte & PTEFlags.valid) == 0) blk: {
            const next = try mem.allocTablePage();
            mem.writeTablePte(l1_hpa, idx1, hpaToPte(next) | PTEFlags.valid);
            break :blk next;
        } else if ((l1_pte & PTEFlags.rwx) != 0) {
            const cov_hpa = pteToHpa(l1_pte) + (gpa & MEGAPAGE_OFFSET_MASK);
            if (cov_hpa == hpa and
                (l1_pte & PTE_PERM_COMPARE_MASK) ==
                    (new_pte & PTE_PERM_COMPARE_MASK))
            {
                return;
            }
            return SV39x4Error.MappingOverlap;
        } else pteToHpa(l1_pte);

        // Level 0 (4 KiB leaf).
        const idx0 = getIdx(gpa, 0);
        const cur_pte = mem.readTablePte(l0_hpa, idx0);
        if ((cur_pte & PTEFlags.valid) != 0) {
            if (pteToHpa(cur_pte) == hpa and
                (cur_pte & PTE_PERM_COMPARE_MASK) ==
                    (new_pte & PTE_PERM_COMPARE_MASK))
            {
                return;
            }
            return SV39x4Error.MappingOverlap;
        }

        mem.writeTablePte(l0_hpa, idx0, new_pte);
        if (!self.isStaticRootHpa(hpa) and
            physmem.isRam(hpa, physmem.PageSize) and
            physmem.isManaged(hpa))
        {
            mem.incLeafRef(hpa);
        }
    }

    /// Unmap a single 4 KiB page and decrement its refcount.
    pub fn unmapPage(self: *PageTable, gpa: usize) void {
        if (self.root_phys == 0 or gpa >= MAX_GPA) return;
        const mem = PhysMem.default;
        const r_pte = mem.readRootPte(self.root_phys, getIdx(gpa, 2));
        if ((r_pte & PTEFlags.valid) == 0 or (r_pte & PTEFlags.rwx) != 0) {
            return;
        }

        const l1_hpa = pteToHpa(r_pte);
        const idx1 = getIdx(gpa, 1);
        var l1_pte = mem.readTablePte(l1_hpa, idx1);
        if ((l1_pte & PTEFlags.valid) == 0) return;
        if ((l1_pte & PTEFlags.rwx) != 0) {
            const l1_ptr = mem.tablePtePtrMut(l1_hpa, idx1);
            _ = megapage.splitMegapageAtLevel1(l1_ptr) catch return;
            l1_pte = mem.readTablePte(l1_hpa, idx1);
        }

        const l0_hpa = pteToHpa(l1_pte);
        const idx0 = getIdx(gpa, 0);
        const pte = mem.readTablePte(l0_hpa, idx0);
        if ((pte & PTEFlags.valid) != 0) {
            mem.writeTablePte(l0_hpa, idx0, 0);
            megapage.releaseLeafRefs(self, pteToHpa(pte), 0);
        }
    }

    /// Read-only Level-0 PTE lookup by value. Never allocates sparse slots.
    pub fn walkRead(self: *const PageTable, gpa: usize) !PTE {
        if (self.root_phys == 0 or gpa >= MAX_GPA) {
            return SV39x4Error.WalkFailed;
        }
        const mem = PhysMem.default;
        const l2_pte = mem.readRootPte(self.root_phys, getIdx(gpa, 2));
        if ((l2_pte & PTEFlags.valid) == 0 or (l2_pte & PTEFlags.rwx) != 0) {
            return SV39x4Error.WalkFailed;
        }
        const l1_pte = mem.readTablePte(pteToHpa(l2_pte), getIdx(gpa, 1));
        if ((l1_pte & PTEFlags.valid) == 0 or (l1_pte & PTEFlags.rwx) != 0) {
            return SV39x4Error.WalkFailed;
        }
        return mem.readTablePte(pteToHpa(l1_pte), getIdx(gpa, 0));
    }

    /// Walk the page table to find the leaf entry pointer for the given GPA.
    /// If `create` is true, intermediate tables are allocated as needed.
    pub fn walk(self: *const PageTable, gpa: usize, create: bool) !*PTE {
        if (self.root_phys == 0 or gpa >= MAX_GPA) {
            return SV39x4Error.WalkFailed;
        }
        const mem = PhysMem.default;

        const idx2 = getIdx(gpa, 2);
        const l2_pte = mem.readRootPte(self.root_phys, idx2);
        const l1_hpa: usize = if ((l2_pte & PTEFlags.valid) == 0) blk: {
            if (!create) return SV39x4Error.WalkFailed;
            const next = try mem.allocTablePage();
            mem.writeRootPte(
                self.root_phys,
                idx2,
                hpaToPte(next) | PTEFlags.valid,
            );
            break :blk next;
        } else if ((l2_pte & PTEFlags.rwx) != 0) {
            return SV39x4Error.WalkFailed;
        } else pteToHpa(l2_pte);

        const idx1 = getIdx(gpa, 1);
        const l1_pte = mem.readTablePte(l1_hpa, idx1);
        const l0_hpa: usize = if ((l1_pte & PTEFlags.valid) == 0) blk: {
            if (!create) return SV39x4Error.WalkFailed;
            const next = try mem.allocTablePage();
            mem.writeTablePte(l1_hpa, idx1, hpaToPte(next) | PTEFlags.valid);
            break :blk next;
        } else if ((l1_pte & PTEFlags.rwx) != 0) {
            return SV39x4Error.WalkFailed;
        } else pteToHpa(l1_pte);

        return mem.tablePtePtrMut(l0_hpa, getIdx(gpa, 0));
    }

    /// Resolves a Stage-2 page fault, preferring a 2 MiB anonymous megapage
    /// when `allow_megapage` is true; defaults `has_host_passthrough = false`.
    pub fn resolveFaultPages(
        self: *PageTable,
        gpa: usize,
        is_trusted: bool,
        req_perm: u64,
        allow_megapage: bool,
    ) !usize {
        return fault.resolveFaultPages(
            self,
            gpa,
            is_trusted,
            req_perm,
            allow_megapage,
        );
    }

    /// Resolves a Stage-2 page fault with explicit host passthrough policy.
    pub fn resolveFaultPagesWithPolicy(
        self: *PageTable,
        gpa: usize,
        is_trusted: bool,
        has_host_passthrough: bool,
        req_perm: u64,
        allow_megapage: bool,
    ) !usize {
        return fault.resolveFaultPagesWithPolicy(
            self,
            gpa,
            is_trusted,
            has_host_passthrough,
            req_perm,
            allow_megapage,
        );
    }

    pub fn hgatp(self: PageTable, vmid: u16) u64 {
        const vmid_u64: u64 = vmid;
        return (HGATP_MODE_SV39X4 << HGATP_MODE_SHIFT) |
            (vmid_u64 << HGATP_VMID_SHIFT) |
            (self.root_phys >> PAGE_SHIFT);
    }
};

test "stage-2 paging and shielding" {
    _ = megapage;
    _ = fault;
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const allocator = testing.allocator;

    var phys_test = try physmem.initForTest(allocator, 128);
    defer phys_test.deinit();

    var pt = try PageTable.init(0, 0, 0);
    defer pt.deinit();

    const hpa = try physmem.allocPage();
    const gpa = 0x1000;
    const rw_valid = PTEFlags.read | PTEFlags.write | PTEFlags.valid;

    // Success case: map RAM for non-trusted guest.
    try pt.mapPage(gpa, hpa, rw_valid, false);
    physmem.decrementPageRef(hpa);
    const pte = try pt.walkRead(gpa);
    try testing.expect((pte & PTEFlags.valid) != 0);
    try testing.expectEqual(pte, (try pt.walk(gpa, false)).*);

    // Shielding: prevent mapping hypervisor memory.
    const hv_hpa = physmem.getHvRegion().base;
    if (hv_hpa > 0) {
        const ro_flags = PTEFlags.read | PTEFlags.valid;
        try testing.expectError(
            error.AccessDenied,
            pt.mapPage(gpa + 0x1000, hv_hpa, ro_flags, false),
        );
    }

    // Shielding: prevent untrusted guest from mapping host MMIO / peripherals.
    const mmio_hpa: usize = 0x1000_0000;
    try testing.expectError(
        error.AccessDenied,
        pt.mapPage(mmio_hpa, mmio_hpa, PTEFlags.read | PTEFlags.valid, false),
    );
    try testing.expectError(
        error.AccessDenied,
        pt.resolveFaultPages(mmio_hpa, false, PTEFlags.read, false),
    );

    // Read-only Stage-2 user mapping sets R|V|A|U (W=X=D=0) with balanced refs.
    const ro_hpa = try physmem.allocPage();
    defer physmem.decrementPageRef(ro_hpa);
    const ro_gpa = gpa + 0x2000;
    try pt.mapPage(ro_gpa, ro_hpa, PTEFlags.leaf_ro_user, false);
    try testing.expectError(
        error.AccessDenied,
        pt.resolveFaultPages(ro_gpa, false, PTEFlags.write, false),
    );
    try testing.expectEqual(
        @as(usize, 0),
        try pt.resolveFaultPages(ro_gpa, false, PTEFlags.read, false),
    );
    try testing.expectEqual(@as(u32, 2), physmem.getPageRef(ro_hpa));
    const ro_pte = try pt.walkRead(ro_gpa);
    const want_perm = PTEFlags.read | PTEFlags.user;
    try testing.expectEqual(want_perm, ro_pte & PTE_PERM_COMPARE_MASK);
    try testing.expect((ro_pte & PTEFlags.valid) != 0);
    try testing.expect((ro_pte & PTEFlags.accessed) != 0);
    try testing.expectEqual(@as(u64, 0), ro_pte & PTEFlags.dirty);
    pt.unmapPage(ro_gpa);
    try testing.expectEqual(@as(u32, 1), physmem.getPageRef(ro_hpa));
    const gone = try pt.walkRead(ro_gpa);
    try testing.expectEqual(@as(u64, 0), gone & PTEFlags.valid);
}
