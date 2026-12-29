// Software MMU Sv32 Page-Table Walker & Direct-Mapping Helpers
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("interface").riscv;
const bus_mod = @import("../devices/bus.zig");
const softtlb_mod = @import("../softtlb.zig");

const SoftTlb = softtlb_mod.SoftTlb;
const DirectMappingRegion = SoftTlb.DirectMappingRegion;
const PTE = softtlb_mod.PTE;

const PAGE_SHIFT = softtlb_mod.PAGE_SHIFT;
const PAGE_SIZE = softtlb_mod.PAGE_SIZE;
const PAGE_OFFSET_MASK = softtlb_mod.PAGE_OFFSET_MASK;
const TLB_MASK = softtlb_mod.TLB_MASK;
const MAX_CONTIGUOUS_REGIONS = softtlb_mod.MAX_CONTIGUOUS_REGIONS;

const SV32_VPN1_SHIFT = softtlb_mod.SV32_VPN1_SHIFT;
const SV32_VPN_MASK = softtlb_mod.SV32_VPN_MASK;
const SV32_PPN_SHIFT = softtlb_mod.SV32_PPN_SHIFT;
const SV32_PPN1_PTE_SHIFT = softtlb_mod.SV32_PPN1_PTE_SHIFT;
const SV32_PPN1_MASK = softtlb_mod.SV32_PPN1_MASK;
const SV32_PTE_PPN_MASK = softtlb_mod.SV32_PTE_PPN_MASK;
const SV32_PTE_PPN0_MASK = softtlb_mod.SV32_PTE_PPN0_MASK;
const SV32_SUPERPAGE_SIZE = softtlb_mod.SV32_SUPERPAGE_SIZE;
const SV32_SUPERPAGE_MASK = softtlb_mod.SV32_SUPERPAGE_MASK;
const SV32_SATP_MODE_SHIFT = softtlb_mod.SV32_SATP_MODE_SHIFT;
const SV32_SATP_PPN_MASK = softtlb_mod.SV32_SATP_PPN_MASK;

/// Bare-mode physical address validation (`satp.MODE == 0` or M-mode).
/// Permits strictly guest RAM `[guest_gpa_base, guest_gpa_base + ram_size)`
/// and registered MMIO ranges; all other addresses return `null` so the
/// caller injects a RISC-V access fault.
pub fn fallbackIdentity(self: anytype, vaddr: u32) ?usize {
    const Tlb = @TypeOf(self.*);
    if (self.translateGpaToHpa(vaddr)) |hpa| {
        if (!self.isMprvActive()) {
            const page = vaddr >> PAGE_SHIFT;
            var raw_flags: u8 = PTE.VRWX;
            if (self.privilege_mode == riscv.PRIV_USER) raw_flags |= PTE.U;
            self.entries[page & Tlb.TLB_MASK_VAL] = .{
                .guest_vaddr_page = page,
                .host_paddr_page = hpa & ~@as(usize, PAGE_OFFSET_MASK),
                .flags = self.effectiveEntryFlags(raw_flags),
                .epoch = self.epoch,
            };
        }
        return hpa;
    }
    if (bus_mod.Bus.isMmioAddr(vaddr)) {
        return vaddr;
    }
    return null;
}

pub const ClampedRegionBounds = struct {
    vend: u32,
    hstart: usize,
};

pub const Sv32LeafResult = struct {
    gpa: u64,
    flags: u8,
    superpage_ppn1: ?u64,
};

/// Validate a non-leaf Sv32 level-1 PTE and return the level-0 PTE GPA.
/// Enforces Sv32 spec non-leaf reserved bit rules (U, A, D must be 0).
pub fn decodeSv32NextTableGpa(vaddr: u32, pte1: u32) ?u64 {
    if (!PTE.isValid(pte1) or !PTE.isPointer(pte1)) return null;
    if ((pte1 & PTE.NON_LEAF_RESERVED_MASK) != 0) return null;
    const pte0_ppn: u64 =
        (@as(u64, pte1) & SV32_PTE_PPN_MASK) >> SV32_PPN_SHIFT;
    const pte0_table_gpa: u64 = pte0_ppn << PAGE_SHIFT;
    const vpn0: u64 = (vaddr >> PAGE_SHIFT) & SV32_VPN_MASK;
    return pte0_table_gpa +% (vpn0 * @sizeOf(u32));
}

/// Validate and resolve a 2-level Sv32 leaf translation (4 MiB superpage from
/// `pte1`, or 4 KiB page from `pte0` when `pte1` is a valid non-leaf pointer).
pub fn resolveSv32Leaf(vaddr: u32, pte1: u32, pte0: u32) ?Sv32LeafResult {
    if (!PTE.isValid(pte1)) return null;
    if (PTE.isPointer(pte1)) {
        if ((pte1 & PTE.NON_LEAF_RESERVED_MASK) != 0) return null;
        if (!PTE.isValid(pte0) or PTE.isPointer(pte0)) return null;
        const page_ppn: u64 =
            (@as(u64, pte0) & SV32_PTE_PPN_MASK) >> SV32_PPN_SHIFT;
        return .{
            .gpa = (page_ppn << PAGE_SHIFT) |
                @as(u64, vaddr & PAGE_OFFSET_MASK),
            .flags = @truncate(pte0 & PTE.FLAGS_MASK),
            .superpage_ppn1 = null,
        };
    }
    // 4 MiB Superpage: PPN[0] (bits 19..10) must be 0 in Sv32.
    if ((pte1 & SV32_PTE_PPN0_MASK) != 0) return null;
    const ppn1_pa: u64 =
        (@as(u64, pte1 >> SV32_PPN1_PTE_SHIFT) & SV32_PPN1_MASK) <<
        SV32_VPN1_SHIFT;
    return .{
        .gpa = ppn1_pa | @as(u64, vaddr & SV32_SUPERPAGE_MASK),
        .flags = @truncate(pte1 & PTE.FLAGS_MASK),
        .superpage_ppn1 = ppn1_pa,
    };
}

/// Compute the strictly in-bounds clamped virtual end and host start for a
/// direct-mapped guest RAM span starting at `vstart` / `gpa_start`.
pub fn computeClampedRegionEnd(
    self: anytype,
    vstart: u32,
    gpa_start: usize,
    max_span: usize,
) ?ClampedRegionBounds {
    if (self.guest_hpa_base == 0 or gpa_start < self.guest_gpa_base) {
        return null;
    }
    const gpa_off = gpa_start - self.guest_gpa_base;
    if (gpa_off >= self.guest_ram_size) return null;
    const rem_ram = self.guest_ram_size - gpa_off;
    const hstart = std.math.add(usize, self.guest_hpa_base, gpa_off) catch
        return null;
    const ram_hpa_end = std.math.add(
        usize,
        self.guest_hpa_base,
        self.guest_ram_size,
    ) catch return null;
    // Prevent 32-bit wrap of `vend` (strictly enforce `vend > vstart`).
    const max_u32_span: usize =
        @as(usize, std.math.maxInt(u32)) - @as(usize, vstart);
    const clamped: usize = @min(@min(max_span, rem_ram), max_u32_span);
    if (clamped == 0) return null;
    const hpa_end = std.math.add(usize, hstart, clamped) catch return null;
    if (hpa_end > ram_hpa_end) return null;
    return .{
        .vend = vstart + @as(u32, @intCast(clamped)),
        .hstart = hstart,
    };
}

/// Query the dynamic direct-mapped host physical region for a virtual address.
pub fn getDirectMappingRegion(
    self: anytype,
    vaddr: u32,
) ?@TypeOf(self.*).DirectMappingRegion {
    const Tlb = @TypeOf(self.*);
    if (self.isMprvActive()) return null;
    const satp_mode = (self.satp >> SV32_SATP_MODE_SHIFT) & 1;
    if (satp_mode == 0 or self.privilege_mode == riscv.PRIV_MACHINE) {
        if (self.guest_gpa_base > std.math.maxInt(u32)) return null;
        const vstart: u32 = @intCast(self.guest_gpa_base);
        const bounds = computeClampedRegionEnd(
            self,
            vstart,
            self.guest_gpa_base,
            self.guest_ram_size,
        ) orelse return null;
        if (vaddr >= vstart and vaddr < bounds.vend) {
            const vstart_sext = @as(i64, @as(i32, @bitCast(vstart)));
            var flags: u8 = PTE.VRWX;
            if (self.privilege_mode == riscv.PRIV_USER) flags |= PTE.U;
            return .{
                .vaddr_start = vstart,
                .vaddr_end = bounds.vend,
                .hpa_start = bounds.hstart,
                .delta = @as(i64, @bitCast(@as(u64, bounds.hstart))) -%
                    vstart_sext,
                .flags = flags,
            };
        }
        return null;
    }

    const reg_slot = (vaddr >> SV32_VPN1_SHIFT) & (Tlb.MAX_REGIONS - 1);
    const region = &self.contiguous_regions[reg_slot];
    if (region.valid and vaddr >= region.vaddr_start and
        vaddr < region.vaddr_end and
        self.checkPrivilegeFlags(region.flags, false, false))
    {
        if (self.guest_hpa_base == 0 or
            region.hpa_start < self.guest_hpa_base)
        {
            return null;
        }
        const span: usize = region.vaddr_end - region.vaddr_start;
        const hpa_off = region.hpa_start - self.guest_hpa_base;
        const hpa_end_off = std.math.add(usize, hpa_off, span) catch
            return null;
        if (hpa_end_off > self.guest_ram_size) return null;

        const vstart_sext =
            @as(i64, @as(i32, @bitCast(region.vaddr_start)));
        return .{
            .vaddr_start = region.vaddr_start,
            .vaddr_end = region.vaddr_end,
            .hpa_start = region.hpa_start,
            .delta = @as(i64, @bitCast(@as(u64, region.hpa_start))) -%
                vstart_sext,
            .flags = self.effectiveEntryFlags(region.flags),
        };
    }
    return null;
}

/// Translate virtual address to host physical address via direct mapping
/// or Sv32 page table walk.
fn isMmioStatic(addr: usize) bool {
    const a32 = std.math.cast(u32, addr) orelse return false;
    return bus_mod.Bus.isMmioAddr(a32);
}

fn isMmioAddr64(addr: u64) bool {
    const a32 = std.math.cast(u32, addr) orelse return false;
    return bus_mod.Bus.isMmioAddr(a32);
}

fn translateGpa64ToHpa(self: *SoftTlb, gpa: u64) ?usize {
    const gpa_usize = std.math.cast(usize, gpa) orelse return null;
    return self.translateGpaToHpa(gpa_usize);
}

pub fn translateFull(
    self: *SoftTlb,
    vaddr: u32,
    is_write: bool,
    is_exec: bool,
    bus: *bus_mod.Bus,
) ?usize {
    _ = bus;
    if (self.translateFast(vaddr, is_write, is_exec)) |cached| {
        return cached;
    }

    const mprv_active = self.isMprvActive();
    const eff_priv = self.effectivePrivilege(is_exec);
    const satp_mode = (self.satp >> SV32_SATP_MODE_SHIFT) & 1;
    if (satp_mode == 0 or eff_priv == riscv.PRIV_MACHINE) {
        const hpa = self.translateGpaToHpa(vaddr) orelse
            (fallbackIdentity(self, vaddr) orelse return null);

        if (!mprv_active and !isMmioStatic(hpa)) {
            const page = vaddr >> PAGE_SHIFT;
            var flags: u8 = PTE.VRWX;
            if (eff_priv == riscv.PRIV_USER) flags |= PTE.U;

            self.entries[page & TLB_MASK] = .{
                .guest_vaddr_page = page,
                .host_paddr_page = hpa & ~@as(usize, PAGE_OFFSET_MASK),
                .flags = self.effectiveEntryFlags(flags),
                .epoch = self.epoch,
            };
        }
        return hpa;
    }

    // Sv32 Page Table Walk (preserving full 34-bit physical addresses).
    const root_ppn: u64 = @as(u64, self.satp) & SV32_SATP_PPN_MASK;
    const root_gpa: u64 = root_ppn << PAGE_SHIFT;
    const vpn1: u64 = (vaddr >> SV32_VPN1_SHIFT) & SV32_VPN_MASK;
    const pte1_gpa: u64 = root_gpa +% (vpn1 * @sizeOf(u32));
    const pte1_hpa = translateGpa64ToHpa(self, pte1_gpa) orelse return null;

    const pte1_ptr = @as(*align(4) u32, @ptrFromInt(pte1_hpa));
    const pte1 = @atomicLoad(u32, pte1_ptr, .acquire);

    if (!PTE.isValid(pte1)) {
        self.last_null_vaddr = vaddr;
        self.last_null_pte1 = pte1;
        return null;
    }

    var final_gpa: u64 = 0;
    var pte_flags: u8 = PTE.V;
    var leaf_pte_ptr: *align(4) u32 = pte1_ptr;
    var leaf_pte: u32 = pte1;
    var superpage_ppn1: ?u64 = null;

    if (PTE.isPointer(pte1)) {
        const pte0_gpa = decodeSv32NextTableGpa(vaddr, pte1) orelse {
            self.last_null_vaddr = vaddr;
            self.last_null_pte1 = pte1;
            return null;
        };
        const pte0_hpa = translateGpa64ToHpa(self, pte0_gpa) orelse return null;

        const pte0_ptr = @as(*align(4) u32, @ptrFromInt(pte0_hpa));
        const pte0 = @atomicLoad(u32, pte0_ptr, .acquire);
        const leaf = resolveSv32Leaf(vaddr, pte1, pte0) orelse {
            self.last_null_vaddr = vaddr;
            self.last_null_pte1 = pte1;
            self.last_null_pte0 = pte0;
            return null;
        };

        final_gpa = leaf.gpa;
        pte_flags = leaf.flags;
        leaf_pte_ptr = pte0_ptr;
        leaf_pte = pte0;
    } else {
        const leaf = resolveSv32Leaf(vaddr, pte1, 0) orelse {
            self.last_null_vaddr = vaddr;
            self.last_null_pte1 = pte1;
            return null;
        };
        final_gpa = leaf.gpa;
        pte_flags = leaf.flags;
        superpage_ppn1 = leaf.superpage_ppn1;
    }

    const req_flag: u8 =
        if (is_exec) PTE.X else if (is_write) PTE.W else PTE.R;
    if (!self.checkPrivilegeFlags(pte_flags, is_write, is_exec)) {
        self.last_null_vaddr = vaddr;
        self.last_null_pte_flags = pte_flags;
        self.last_null_req_flag = req_flag;
        return null;
    }

    const final_hpa = translateGpa64ToHpa(self, final_gpa) orelse
        (if (isMmioAddr64(final_gpa))
            @as(usize, @intCast(final_gpa))
        else
            return null);

    // Hardware-managed leaf A/D bit update (Sv32 spec §4.3.1 Step 7).
    const req_ad: u32 = @as(u32, PTE.A) |
        (if (is_write) @as(u32, PTE.D) else @as(u32, 0));
    if ((leaf_pte & req_ad) != req_ad) {
        if (@cmpxchgStrong(
            u32,
            leaf_pte_ptr,
            leaf_pte,
            leaf_pte | req_ad,
            .acq_rel,
            .acquire,
        ) != null) {
            return null;
        }
        leaf_pte |= req_ad;
    }

    // Mask W from cached flags when D==0 so a later write updates PTE.D.
    var cached_flags = pte_flags;
    if ((leaf_pte & PTE.D) == 0) {
        cached_flags &= ~@as(u8, PTE.W);
    }

    if (!mprv_active) {
        if (superpage_ppn1) |ppn1_u64| {
            if (std.math.cast(usize, ppn1_u64)) |ppn1_usize| {
                const vstart = vaddr & ~SV32_SUPERPAGE_MASK;
                if (computeClampedRegionEnd(
                    self,
                    vstart,
                    ppn1_usize,
                    SV32_SUPERPAGE_SIZE,
                )) |bounds| {
                    const reg_slot =
                        (vstart >> SV32_VPN1_SHIFT) &
                        (MAX_CONTIGUOUS_REGIONS - 1);
                    self.contiguous_regions[reg_slot] = .{
                        .vaddr_start = vstart,
                        .vaddr_end = bounds.vend,
                        .hpa_start = bounds.hstart,
                        .flags = cached_flags,
                        .valid = true,
                    };
                }
            }
        }

        if (!isMmioStatic(final_hpa)) {
            const page = vaddr >> PAGE_SHIFT;
            self.entries[page & TLB_MASK] = .{
                .guest_vaddr_page = page,
                .host_paddr_page = final_hpa & ~@as(usize, PAGE_OFFSET_MASK),
                .flags = self.effectiveEntryFlags(cached_flags),
                .epoch = self.epoch,
            };
        }
    }
    return final_hpa;
}

test "SoftTlb walk fallbackIdentity strict bare-mode RAM and MMIO bounds" {
    const testing = std.testing;
    testing.refAllDecls(@This());

    var tlb = SoftTlb.init(0x8000_0000, 0xe000_0000, 0x1000_0000);
    // Valid guest RAM and registered MMIO succeed.
    try testing.expectEqual(
        @as(?usize, 0xe000_1000),
        fallbackIdentity(&tlb, 0x8000_1000),
    );
    try testing.expectEqual(
        @as(?usize, 0x1000_0000),
        fallbackIdentity(&tlb, 0x1000_0000),
    );
    try testing.expectEqual(
        @as(?usize, 0x0c00_0000),
        fallbackIdentity(&tlb, 0x0c00_0000),
    );
    try testing.expectEqual(
        @as(?usize, 0x0200_0000),
        fallbackIdentity(&tlb, 0x0200_0000),
    );
    try testing.expectEqual(
        @as(?usize, 0x0010_1000),
        fallbackIdentity(&tlb, 0x0010_1000),
    );

    // Non-MMIO addresses < guest_gpa_base, >= ram_end, and >= 0xc000_0000
    // MUST return null (no legacy aliasing).
    const invalid_addrs = [_]u32{
        0x0000_0100,
        0x0000_1000,
        0x4000_1000,
        0x7fff_f000,
        0x9000_0000,
        0xc000_0000,
        0xc000_1000,
        0xffff_f000,
    };
    for (invalid_addrs) |addr| {
        try testing.expectEqual(
            @as(?usize, null),
            fallbackIdentity(&tlb, addr),
        );
    }
}

test "DSX-009: 4 MiB Sv32 superpage clamps ContiguousRegion to guest RAM" {
    const testing = std.testing;
    const mib: usize = 1024 * 1024;
    const pg_align = comptime std.mem.Alignment.fromByteUnits(4096);
    const ram_2m = try testing.allocator.alignedAlloc(u8, pg_align, 2 * mib);
    defer testing.allocator.free(ram_2m);
    @memset(ram_2m, 0);

    var uart = @import("../devices/vuart.zig").VirtualUart{};
    var timer = @import("../devices/vtimer.zig").VirtualTimer{};
    var pic = @import("../devices/vpic.zig").VirtualPlic{};
    var bus = bus_mod.Bus{ .uart = &uart, .timer = &timer, .pic = &pic };

    var tlb = SoftTlb.init(0x8000_0000, @intFromPtr(ram_2m.ptr), 2 * mib);
    tlb.satp = (1 << SV32_SATP_MODE_SHIFT) | 0x80000;
    tlb.privilege_mode = riscv.PRIV_SUPERVISOR;

    // Map 4 MiB superpage at vaddr 0xc000_0000 -> GPA 0x8000_0000 (2 MiB RAM).
    const root_pt: [*]u32 = @ptrCast(@alignCast(ram_2m.ptr));
    const vpn1: usize = 0xc000_0000 >> SV32_VPN1_SHIFT;
    root_pt[vpn1] = (0x80000 << SV32_PPN_SHIFT) | PTE.V | PTE.R | PTE.W | PTE.X;

    // In-bounds translation succeeds, clamping region end strictly to +2 MiB.
    try testing.expect(
        tlb.translateFull(0xc000_1000, true, false, &bus) != null,
    );
    const reg = tlb.getDirectMappingRegion(0xc000_1000).?;
    try testing.expectEqual(@as(u32, 0xc000_0000), reg.vaddr_start);
    try testing.expectEqual(@as(u32, 0xc020_0000), reg.vaddr_end);

    // Offset at or past 2 MiB MUST return null (fault, never OOB host RAM).
    try testing.expect(tlb.getDirectMappingRegion(0xc020_0000) == null);
    try testing.expect(tlb.translateFast(0xc020_0000, true, false) == null);
    try testing.expect(
        tlb.translateFull(0xc020_0000, true, false, &bus) == null,
    );

    // 6 MiB guest RAM with superpage at 0x8040_0000 (upper 2 MiB boundary).
    const ram_6m = try testing.allocator.alignedAlloc(u8, pg_align, 6 * mib);
    defer testing.allocator.free(ram_6m);
    @memset(ram_6m, 0);
    var tlb6 = SoftTlb.init(0x8000_0000, @intFromPtr(ram_6m.ptr), 6 * mib);
    tlb6.satp = (1 << SV32_SATP_MODE_SHIFT) | 0x80000;
    tlb6.privilege_mode = riscv.PRIV_SUPERVISOR;
    const root_pt6: [*]u32 = @ptrCast(@alignCast(ram_6m.ptr));
    const vpn1_hi: usize = 0xc040_0000 >> SV32_VPN1_SHIFT;
    root_pt6[vpn1_hi] =
        (0x80400 << SV32_PPN_SHIFT) | PTE.V | PTE.R | PTE.W | PTE.X;

    try testing.expect(
        tlb6.translateFull(0xc040_1000, true, false, &bus) != null,
    );
    const reg6 = tlb6.getDirectMappingRegion(0xc040_1000).?;
    try testing.expectEqual(@as(u32, 0xc040_0000), reg6.vaddr_start);
    try testing.expectEqual(@as(u32, 0xc060_0000), reg6.vaddr_end);
    try testing.expect(
        tlb6.translateFull(0xc060_0000, true, false, &bus) == null,
    );
}
