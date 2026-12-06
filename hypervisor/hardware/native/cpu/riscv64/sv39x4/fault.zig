// RISC-V SV39x4 Stage-2 (G-stage) Fault Resolution Helper.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../../../../../core/physmem.zig");
const sv = @import("../sv39x4.zig");
const megapage = @import("megapage.zig");

const PageTable = sv.PageTable;
const PTEFlags = sv.PTEFlags;
const SV39x4Error = sv.SV39x4Error;

/// Resolves a Stage-2 page fault, preferring a 2 MiB anonymous megapage when
/// `allow_megapage` is true, and verifies leaf permissions match `req_perm`.
pub fn resolveFaultPages(
    self: *PageTable,
    gpa: usize,
    is_trusted: bool,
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

    // Identity-map standard MMIO/peripheral regions (below RAM or PCIe).
    if (!in_guest_dram and
        (gpa < physmem.getRamBase() or
            physmem.isMmio(gpa, physmem.PageSize)))
    {
        if (physmem.isHostUart(gpa_page, physmem.PageSize)) {
            return error.AccessDenied;
        }
        if (!is_trusted) return error.AccessDenied;
        try self.mapPage(
            gpa_page,
            gpa_page,
            PTEFlags.leaf_rw_user,
            is_trusted,
        );
        return 1;
    }

    // Root VM pre-allocated DRAM mapping (prefer 2 MiB megapages).
    if (self.root_base_hpa > 0 and in_guest_dram) {
        const offset = gpa - self.root_base_gpa;
        const hpa = std.math.add(usize, self.root_base_hpa, offset) catch
            return error.UnhandledFault;
        const hpa_page = std.mem.alignBackward(
            usize,
            hpa,
            physmem.PageSize,
        );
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
                if (err == error.AccessDenied or
                    err == SV39x4Error.MappingOverlap)
                {} else {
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
        @memset(
            @as([*]u8, @ptrFromInt(new_hpa))[0..physmem.PageSize],
            0,
        );
        try self.mapPage(
            gpa_page,
            new_hpa,
            PTEFlags.leaf_rwx_user,
            is_trusted,
        );
        physmem.decrementPageRef(new_hpa);
        return 1;
    }

    return error.UnhandledFault;
}

test "sv39x4/fault: rejects missing permission on valid read-only leaf" {
    const testing = std.testing;
    var phys_test = try physmem.initForTest(testing.allocator, 128);
    defer phys_test.deinit();

    var pt = try PageTable.init(0, 0, 0);
    defer pt.deinit();

    const ro_hpa = try physmem.allocPage();
    defer physmem.decrementPageRef(ro_hpa);
    const ro_gpa: usize = 0x3000;
    try pt.mapPage(ro_gpa, ro_hpa, PTEFlags.leaf_ro_user, false);
    try testing.expectError(
        error.AccessDenied,
        pt.resolveFaultPages(ro_gpa, false, PTEFlags.write, false),
    );
    try testing.expectEqual(
        @as(usize, 0),
        try pt.resolveFaultPages(ro_gpa, false, PTEFlags.read, false),
    );
}
