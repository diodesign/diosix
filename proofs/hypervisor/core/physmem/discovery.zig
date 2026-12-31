// Formal verification proofs for physical memory FDT discovery and carveouts
// (`hypervisor/core/physmem/discovery.zig`, INV-MEM-010).
//
// Proves `readCells`, `clipExclusion`, `computeHvRegion`,
// `populateReservedRegionsLocked`, `populateRegionsLocked`,
// `discoverMemoryRegions`, `discoverRegions`, `getDiscoveredRamBytes`,
// `nextPastExclusionLocked`, `placeMmodeBlockLocked`, `addRamBlock`, and
// `findContiguousRegion`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const dt = hv.dt;
const pcore = hv.pcore;
const physmem = hv.physmem;
const discovery = hv.physmem_discovery;
const window = hv.physmem_window;
const riscv = hv.riscv;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE: usize = physmem.PageSize;
const Region = physmem.Region;

pub export fn proof_discovery_cells_and_clip_exclusion() void {
    // 1. readCells totality, endianness, and bounds checking.
    var raw: [8]u8 = undefined;
    inline for (0..8) |i| raw[i] = ziguard.any(u8);
    const len = ziguard.anyRange(usize, 0, 8);
    const count = ziguard.anyRange(usize, 0, 3);
    const res = discovery.readCells(raw[0..len], count);

    if (count == 1) {
        if (len < 4) {
            ziguard.assert(
                if (res) |_| false else |e| e == error.OutOfBounds,
                "INV-MEM-010: readCells(1) rejects slices shorter than 4B",
            );
        } else {
            const want: u64 = (@as(u64, raw[0]) << 24) |
                (@as(u64, raw[1]) << 16) |
                (@as(u64, raw[2]) << 8) | @as(u64, raw[3]);
            ziguard.assert(
                (res catch unreachable) == want,
                "INV-MEM-010: readCells(1) decodes exact big-endian u32",
            );
        }
    } else if (count == 2) {
        if (len < 8) {
            ziguard.assert(
                if (res) |_| false else |e| e == error.OutOfBounds,
                "INV-MEM-010: readCells(2) rejects slices shorter than 8B",
            );
        } else {
            const want: u64 = std.mem.readInt(u64, raw[0..8], .big);
            ziguard.assert(
                (res catch unreachable) == want,
                "INV-MEM-010: readCells(2) decodes exact big-endian u64",
            );
        }
    } else {
        ziguard.assert(
            if (res) |_| false else |e| e == error.WidthUnsupported,
            "INV-MEM-010: readCells rejects unsupported cell width",
        );
    }

    // 2. clipExclusion interval-splitting safety over full symbolic usize.
    const cur = ziguard.any(usize);
    const init_next = ziguard.any(usize);
    const excl_base = ziguard.any(usize);
    const excl_end = ziguard.any(usize);
    // ASSUME(precondition): Caller invariant `cur < next_step` from loop guard.
    ziguard.assume(cur < init_next);

    var next_step = init_next;
    var skip = false;
    discovery.clipExclusion(cur, excl_base, excl_end, &next_step, &skip);

    if (excl_base >= excl_end) {
        ziguard.assert(
            !skip and next_step == init_next,
            "INV-MEM-010: empty exclusion leaves step and skip unchanged",
        );
    } else if (cur >= excl_base and cur < excl_end) {
        ziguard.assert(
            skip and next_step == excl_end and next_step > cur,
            "INV-MEM-010: covering exclusion sets skip and advances past end",
        );
    } else {
        ziguard.assert(
            !skip and next_step <= init_next and next_step >= cur,
            "INV-MEM-010: non-covering exclusion keeps skip false",
        );
        if (excl_base >= cur and excl_base < init_next) {
            ziguard.assert(
                next_step == excl_base,
                "INV-MEM-010: upcoming exclusion clips next_step to excl_base",
            );
        }
        ziguard.assert(
            next_step <= excl_base or cur >= excl_end,
            "INV-MEM-010: unskipped span never overlaps exclusion",
        );
    }

    ziguard.cover(count == 1 and len >= 4);
    ziguard.cover(count == 2 and len >= 8);
    ziguard.cover(count == 0 or count == 3);
    ziguard.cover(skip);
    ziguard.cover(!skip and next_step < init_next);
}

fn writeBeU64AndU32(buf: *[12]u8, a: u64, b: u32) void {
    inline for (0..8) |i| {
        buf[i] = @truncate(a >> @intCast((7 - i) * 8));
    }
    buf[8] = @truncate(b >> 24);
    buf[9] = @truncate(b >> 16);
    buf[10] = @truncate(b >> 8);
    buf[11] = @truncate(b);
}

pub export fn proof_discovery_dt_regions_and_hv() void {
    hal.proof.initHavoc();
    window.proof.reset();
    physmem.phys_mem_state = .{};

    const online = ziguard.anyRange(usize, 1, 2);
    pcore.online_core_count.store(online, .release);
    physmem.test_hv_start = 0x8000_0000;
    physmem.test_hv_end = 0x8001_0000;

    const merge_overlap = ziguard.any(bool);

    // Uses FDT default #address-cells=2, #size-cells=1 (12-byte reg entry).
    var mem_reg_buf: [12]u8 = undefined;
    const ram_base: u64 = 0x8000_0000;
    const ram_sz: u32 = 0x0100_0000;
    writeBeU64AndU32(&mem_reg_buf, ram_base, ram_sz);
    var mem_props = [_]dt.PropertyEntry{
        .{ .name = @constCast("reg"), .value = .{ .data = &mem_reg_buf } },
    };

    var nodes = [_]dt.DeviceTreeNode{
        .{
            .path = @constCast("/memory"),
            .props = &mem_props,
            .prop_count = 1,
        },
    };
    const rsv2_base: u64 = if (merge_overlap) 0x8080_0800 else 0x8090_0100;
    var rsv_entries = [_]dt.ReservedMemoryEntry{
        .{ .address = 0x8080_0200, .size = 0x500 },
        .{ .address = rsv2_base, .size = 0x1000 },
    };

    var tree = dt.DeviceTree{
        .nodes = &nodes,
        .node_count = 1,
        .node_capacity = 1,
        .boot_cpu_id = 0,
        .reserved_memory = &rsv_entries,
        .reserved_count = 2,
        .reserved_capacity = 2,
        .allocator = undefined,
    };

    const hv_r = discovery.computeHvRegion(&tree);
    ziguard.assert(
        hv_r.base == 0x8000_0000 and (hv_r.size & (PAGE_SIZE - 1)) == 0 and
            hv_r.size >= 0x1_0000 + online * riscv.CPU_SLAB_SIZE,
        "INV-MEM-010: computeHvRegion covers static image and CPU slabs",
    );

    if (ziguard.any(bool)) {
        discovery.discoverRegions(&tree) catch unreachable;
    } else {
        discovery.discoverMemoryRegions(&tree) catch unreachable;
    }
    ziguard.assert(
        discovery.getDiscoveredRamBytes() == ram_sz and
            physmem.phys_mem_state.region_count == 1,
        "INV-MEM-010: discoverRegions records exact DT RAM byte total",
    );

    const rsv_list = physmem.getReservedRegions();
    if (merge_overlap) {
        ziguard.assert(
            rsv_list.len == 1 and rsv_list[0].base == 0x8080_0000 and
                rsv_list[0].size == 2 * PAGE_SIZE,
            "INV-MEM-010: overlapping reservations merge outward to pages",
        );
    } else {
        ziguard.assert(
            rsv_list.len == 2 and !rsv_list[0].overlaps(rsv_list[1]),
            "INV-MEM-010: disjoint reservations stay separate and non-overlap",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(merge_overlap and online == 1);
    ziguard.cover(!merge_overlap and online == 2);
}

pub export fn proof_discovery_place_and_find_contiguous() void {
    hal.proof.initHavoc();
    window.proof.reset();

    const base: usize = 0x8042_0000;
    const total_pages: usize = 4;
    const ram = Region{ .base = base, .size = total_pages * PAGE_SIZE };
    const hv_r = Region{ .base = base, .size = PAGE_SIZE };
    const rsv_page = ziguard.anyRange(usize, 1, 2);
    const rsv_r = Region{
        .base = base + rsv_page * PAGE_SIZE,
        .size = PAGE_SIZE,
    };

    physmem.phys_mem_state = .{
        .has_h_extension = true,
        .ram_base = base,
        .ram_size = ram.size,
        .total_pages = total_pages,
        .region_count = 1,
        .hv_region = hv_r,
        .mmode_carveout = hv_r,
        .reserved_count = 1,
    };
    physmem.phys_mem_state.regions[0] = ram;
    physmem.phys_mem_state.reserved_regions[0] = rsv_r;

    // 1. Zero-size requests fail closed in both placement and contiguous scan.
    const empty_reg = Region{ .base = 0, .size = 0 };
    const active = physmem.phys_mem_state.regions[0..1];
    const z_place = discovery.placeMmodeBlockLocked(
        active,
        base,
        0,
        hv_r,
        empty_reg,
        null,
    );
    ziguard.assert(
        z_place == 0,
        "INV-MEM-010: placeMmodeBlockLocked returns 0 for size == 0",
    );
    const zero_find = discovery.findContiguousRegion(0);
    ziguard.assert(
        if (zero_find) |_| false else |e| e == physmem.PhysMemError.OutOfMemory,
        "INV-MEM-010: findContiguousRegion fails closed for size == 0",
    );

    // 2. placeMmodeBlockLocked places 1-page metadata avoiding HV & reserved.
    const pref = if (ziguard.any(bool))
        hv_r.end()
    else
        std.math.maxInt(usize) - 0x10;
    const meta_base = discovery.placeMmodeBlockLocked(
        active,
        pref,
        PAGE_SIZE,
        hv_r,
        empty_reg,
        null,
    );
    ziguard.assert(
        meta_base != 0 and (meta_base & (PAGE_SIZE - 1)) == 0,
        "INV-MEM-010: placeMmodeBlockLocked finds page-aligned metadata slot",
    );
    const meta_r = Region{ .base = meta_base, .size = PAGE_SIZE };
    ziguard.assert(
        meta_r.base >= ram.base and meta_r.end() <= ram.end() and
            !meta_r.overlaps(hv_r) and !meta_r.overlaps(rsv_r) and
            discovery.nextPastExclusionLocked(meta_r, hv_r, empty_reg, null) ==
                null,
        "INV-MEM-010: placed M-mode block stays in RAM and avoids exclusions",
    );

    // 3. findContiguousRegion finds disjoint top/low region avoiding HV & rsv.
    const req_pages = ziguard.anyRange(usize, 1, 2);
    const req_sz = req_pages * PAGE_SIZE;
    const found_res = discovery.findContiguousRegion(req_sz);
    if (found_res) |f_reg| {
        ziguard.assert(
            f_reg.size == req_sz and (f_reg.base & (PAGE_SIZE - 1)) == 0 and
                f_reg.base >= ram.base and f_reg.end() <= ram.end() and
                !f_reg.overlaps(hv_r) and !f_reg.overlaps(rsv_r) and
                !physmem.isHypervisorMemory(f_reg.base, f_reg.size),
            "INV-MEM-010: findContiguousRegion avoids HV and reserved regions",
        );
    } else |err| {
        ziguard.assert(
            err == physmem.PhysMemError.OutOfMemory,
            "INV-MEM-010: findContiguousRegion returns OutOfMemory cleanly",
        );
    }

    // 4. Empty region_count fails with NoRAMFound.
    physmem.phys_mem_state.region_count = 0;
    const no_ram = discovery.findContiguousRegion(PAGE_SIZE);
    ziguard.assert(
        if (no_ram) |_| false else |e| e == physmem.PhysMemError.NoRAMFound,
        "INV-MEM-010: findContiguousRegion returns NoRAMFound when empty",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(rsv_page == 1 and req_pages == 2);
    ziguard.cover(rsv_page == 2 and req_pages == 1);
    ziguard.cover(pref > base + ram.size);
}

pub export fn proof_discovery_add_ram_block() void {
    hal.proof.initHavoc();
    window.proof.reset();

    const base: usize = 0x8042_0000;
    const total_pages: usize = 2;
    const ram = Region{ .base = base, .size = total_pages * PAGE_SIZE };
    const hv_r = Region{ .base = base, .size = PAGE_SIZE };
    const empty_reg = Region{ .base = 0, .size = 0 };
    const has_rsv = ziguard.any(bool);
    const rsv_r = Region{
        .base = base + PAGE_SIZE,
        .size = if (has_rsv) PAGE_SIZE else 0,
    };

    physmem.phys_mem_state = .{
        .has_h_extension = true,
        .ram_base = base,
        .ram_size = ram.size,
        .total_pages = total_pages,
        .region_count = 1,
        .hv_region = hv_r,
        .mmode_carveout = hv_r,
        .reserved_count = if (has_rsv) 1 else 0,
        .metadata = window.proof.buddyAllocMeta(total_pages),
    };
    physmem.phys_mem_state.regions[0] = ram;
    physmem.phys_mem_state.reserved_regions[0] = rsv_r;

    const rsv_cnt = physmem.phys_mem_state.reserved_count;
    const rsv_slice = physmem.phys_mem_state.reserved_regions[0..rsv_cnt];
    discovery.addRamBlock(
        ram,
        hv_r,
        empty_reg,
        empty_reg,
        null,
        rsv_slice,
    ) catch unreachable;

    const expected_free: usize = if (has_rsv) 0 else PAGE_SIZE;
    ziguard.assert(
        physmem.getFreeRamBytes() == expected_free,
        "INV-MEM-010: addRamBlock adds exact count of non-excluded pages",
    );
    if (!has_rsv) {
        const head = physmem.phys_mem_state.free_lists[0];
        ziguard.assert(
            head != null and head.? == base + PAGE_SIZE and
                !physmem.isHypervisorMemory(head.?, PAGE_SIZE),
            "INV-MEM-010: addRamBlock never exposes HV or reserved pages",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(has_rsv);
    ziguard.cover(!has_rsv);
}
