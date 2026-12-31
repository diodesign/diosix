// Formal proofs for fail-closed PMP fallback policy (`core/vm/pmp.zig`).
//
// Proves `buildPmpFallbackConfig`, `configurePmpRam`, and
// `rebuildUntrustedLocked` (plus `PMPConfig.apply` and `PMPConfig.slice`):
// M-mode private regions, host UART, and CLINT are denied before any allow
// entry; untrusted guests NEVER receive `ALL_PHYSICAL_MEMORY` RWX and reject
// overlaps/overflows; trust drop strips full-memory access and fails closed.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const common = @import("models").sv39x4.Platform(hv);
const hal = hv.hal;
const physmem = hv.physmem;
const pmp = hv.pmp;
const encode = hv.pmp_encode;
const vm = hv.vm;
const vm_pmp = hv.vm_pmp;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE = physmem.PageSize;

var dummy_ctx: u8 = 0;
const dummy_vtable: std.mem.Allocator.VTable = .{
    .alloc = struct {
        fn f(_: *anyopaque, _: usize, _: std.mem.Alignment, _: usize) ?[*]u8 {
            return null;
        }
    }.f,
    .resize = struct {
        fn f(
            _: *anyopaque,
            _: []u8,
            _: std.mem.Alignment,
            _: usize,
            _: usize,
        ) bool {
            return false;
        }
    }.f,
    .remap = struct {
        fn f(
            _: *anyopaque,
            _: []u8,
            _: std.mem.Alignment,
            _: usize,
            _: usize,
        ) ?[*]u8 {
            return null;
        }
    }.f,
    .free = struct {
        fn f(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize) void {}
    }.f,
};

fn dummyAllocator() std.mem.Allocator {
    return .{ .ptr = &dummy_ctx, .vtable = &dummy_vtable };
}

fn setupPmpPlatform(with_reserved: bool) void {
    common.setupProofPlatform(null);
    if (with_reserved) {
        physmem.phys_mem_state.reserved_count = 1;
        physmem.phys_mem_state.reserved_regions[0] = .{
            .base = common.PROOF_RAM_BASE + 0x1_0000,
            .size = 0x2000,
        };
    } else {
        physmem.phys_mem_state.reserved_count = 0;
    }
}

pub export fn proof_pmp_fallback_build_policy() void {
    hal.proof.initHavoc();
    const with_rsv = ziguard.any(bool);
    setupPmpPlatform(with_rsv);

    const is_trusted = ziguard.any(bool);
    const kind = ziguard.anyRange(u8, 0, 5);
    // 0: valid RAM, 1: HV overlap, 2: UART overlap, 3: reserved overlap,
    // 4: misaligned, 5: empty (0, 0) or overflow.
    const empty_five = ziguard.any(bool);
    const base_hpa: usize = switch (kind) {
        0 => common.PROOF_RAM_BASE + 0x2000,
        1 => common.PROOF_HV_BASE,
        2 => common.PROOF_UART_BASE,
        3 => common.PROOF_RAM_BASE + 0x1_0000,
        4 => common.PROOF_RAM_BASE + 0x2001,
        else => if (empty_five) 0 else std.math.maxInt(usize) - 8,
    };
    const range_size: usize = if (kind == 5 and empty_five)
        0
    else if (kind == 5)
        16
    else
        0x2000;

    const res = vm_pmp.buildPmpFallbackConfig(
        dummyAllocator(),
        is_trusted,
        base_hpa,
        range_size,
    );

    if (res) |cfg_val| {
        var cfg = cfg_val;
        defer cfg.deinit();
        const items = cfg.slice();
        ziguard.assert(
            items.len >= 2 and
                items[0].base == common.PROOF_HV_BASE and
                items[0].size == common.PROOF_CARVEOUT_SIZE and
                items[0].flags == encode.PMPAccess.none and
                items[1].base == common.PROOF_UART_BASE and
                items[1].flags == encode.PMPAccess.none,
            "INV-PMP-002: fallback PMP denies HV carveout & UART first",
        );

        if (is_trusted) {
            ziguard.assert(
                items.len == 4 and
                    items[2].base == common.PROOF_CLINT_BASE and
                    items[2].flags == encode.PMPAccess.none and
                    items[3].base == 0 and
                    items[3].size == vm.ALL_PHYSICAL_MEMORY and
                    items[3].flags == encode.PMPAccess.rwx,
                "INV-PMP-002: trusted PMP denies CLINT before ALL_MEM RWX",
            );
        } else {
            for (items) |r| {
                ziguard.assert(
                    r.size != vm.ALL_PHYSICAL_MEMORY,
                    "INV-PMP-002: untrusted PMP forbids ALL_PHYSICAL_MEMORY",
                );
            }
            if (kind == 0 or (kind == 3 and !with_rsv)) {
                ziguard.assert(
                    items.len == 3 and
                        items[2].base == base_hpa and
                        items[2].size == range_size and
                        items[2].flags == encode.PMPAccess.rwx,
                    "INV-PMP-002: untrusted PMP allows strictly guest RAM",
                );
            } else {
                ziguard.assert(
                    kind == 5 and empty_five and items.len == 2,
                    "INV-PMP-002: empty untrusted PMP emits zero allow rules",
                );
            }
        }
    } else |err| {
        ziguard.assert(
            !is_trusted,
            "INV-PMP-002: trusted fallback build succeeds on valid platform",
        );
        if (kind == 1 or kind == 2 or (kind == 3 and with_rsv)) {
            ziguard.assert(
                err == error.AccessDenied,
                "INV-PMP-002: HV/UART/reserved overlap returns AccessDenied",
            );
        } else if (kind == 4) {
            ziguard.assert(
                err == error.InvalidAlignment,
                "INV-PMP-002: misaligned untrusted base returns InvalidAlign",
            );
        } else if (kind == 5) {
            ziguard.assert(
                err == error.InvalidAddress,
                "INV-PMP-002: overflowing untrusted span returns InvalidAddr",
            );
        }
    }

    hal.proof.assertQuiescent();

    const built_ok = if (res) |_| true else |_| false;
    ziguard.cover(built_ok and is_trusted);
    ziguard.cover(built_ok and !is_trusted and kind == 0);
    ziguard.cover(built_ok and !is_trusted and kind == 5 and empty_five);
    ziguard.cover(!built_ok and kind == 1);
    ziguard.cover(!built_ok and kind == 2);
    ziguard.cover(!built_ok and kind == 3 and with_rsv);
    ziguard.cover(!built_ok and kind == 4);
    ziguard.cover(!built_ok and kind == 5);
}

pub export fn proof_pmp_fallback_configure_and_drop_trust() void {
    hal.proof.initHavoc();
    setupPmpPlatform(false);

    const guest_hpa = common.PROOF_RAM_BASE + 0x4000;
    const wrong_mode = ziguard.any(bool);
    const bad_req = ziguard.anyRange(u8, 0, 3);
    // 0: valid 2 pages, 1: 0 pages, 2: misaligned, 3: HV overlap.
    const req_hpa: usize = switch (bad_req) {
        0 => guest_hpa,
        1 => guest_hpa,
        2 => guest_hpa + 0x100,
        else => common.PROOF_HV_BASE,
    };
    const req_pages: usize = if (bad_req == 1) 0 else 2;

    var space = vm.GuestSpace{
        .mode = if (wrong_mode) .h_paging else .pmp_fallback,
        .paging = null,
        .pmp_config = null,
        .is_trusted = false,
        .base_gpa = 0,
        .base_hpa = 0,
        .range_size = 0,
        .is_ram_allocated = false,
        .allocator = dummyAllocator(),
    };

    const cfg_res = vm_pmp.configurePmpRam(&space, req_hpa, req_pages);
    if (cfg_res) |_| {
        ziguard.assert(
            !wrong_mode and bad_req == 0,
            "INV-PMP-003: configurePmpRam succeeds iff fallback and valid RAM",
        );
        ziguard.assert(
            space.base_gpa == guest_hpa and
                space.base_hpa == guest_hpa and
                space.range_size == 2 * PAGE_SIZE and
                space.allocated_pages == 2 and
                space.is_ram_allocated,
            "INV-PMP-003: configurePmpRam binds exact GPA/HPA/size/pages",
        );
    } else |err| {
        ziguard.assert(
            !space.is_ram_allocated and space.allocated_pages == 0,
            "INV-PMP-003: failed configurePmpRam leaves space unmodified",
        );
        if (bad_req == 1 or bad_req == 2) {
            ziguard.assert(
                err == error.InvalidAddress,
                "INV-PMP-003: zero/misaligned configurePmpRam is InvalidAddr",
            );
        } else if (wrong_mode) {
            ziguard.assert(
                err == error.UnsupportedMode,
                "INV-PMP-003: non-fallback mode returns UnsupportedMode",
            );
        } else {
            ziguard.assert(
                err == error.AccessDenied,
                "INV-PMP-003: HV overlap in configurePmpRam is AccessDenied",
            );
        }
    }

    // Now test rebuildUntrustedLocked on a trusted fallback space, including
    // invalid/HV-overlap fail-closed path (empty config -> deny-all).
    const t_cfg = vm_pmp.buildPmpFallbackConfig(
        dummyAllocator(),
        true,
        guest_hpa,
        2 * PAGE_SIZE,
    ) catch unreachable;
    const bad_hpa_drop = ziguard.any(bool);
    var tspace = vm.GuestSpace{
        .mode = .pmp_fallback,
        .paging = null,
        .pmp_config = t_cfg,
        .is_trusted = false,
        .base_gpa = guest_hpa,
        .base_hpa = if (bad_hpa_drop) common.PROOF_HV_BASE else guest_hpa,
        .range_size = 2 * PAGE_SIZE,
        .is_ram_allocated = true,
        .allocator = dummyAllocator(),
    };
    vm_pmp.rebuildUntrustedLocked(&tspace);

    const new_regs = tspace.pmp_config.?.slice();
    for (new_regs) |r| {
        ziguard.assert(
            r.size != vm.ALL_PHYSICAL_MEMORY,
            "INV-PMP-003: rebuildUntrustedLocked removes ALL_PHYSICAL_MEMORY",
        );
    }
    if (bad_hpa_drop) {
        ziguard.assert(
            new_regs.len == 0,
            "INV-PMP-003: HV-overlap rebuild fails closed to deny-all",
        );
    } else {
        ziguard.assert(
            new_regs.len == 3 and
                new_regs[0].flags == encode.PMPAccess.none and
                new_regs[1].flags == encode.PMPAccess.none and
                new_regs[2].base == guest_hpa and
                new_regs[2].size == 2 * PAGE_SIZE and
                new_regs[2].flags == encode.PMPAccess.rwx,
            "INV-PMP-003: valid rebuild denies HV/UART & allows guest RAM",
        );
    }
    ziguard.assert(
        hal.proof.state.pmp_clear_count >= 1 and
            hal.proof.state.sfence_vma_count >= 1,
        "INV-PMP-003: rebuildUntrustedLocked applies PMP & flushes sfence.vma",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(!wrong_mode and bad_req == 0);
    ziguard.cover(wrong_mode and bad_req == 0);
    ziguard.cover(!wrong_mode and bad_req == 3);
    ziguard.cover(bad_hpa_drop);
    ziguard.cover(!bad_hpa_drop);
}
