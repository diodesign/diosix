// Formal verification proofs for physical memory pool management
// (`hypervisor/core/physmem.zig`, INV-MEM-009).
//
// Proves `physmem.init`, `getMemAccounting`, `pushFreeBlock`,
// `allocPageSelection`, `allocPage`, `getSharedZeroPage`, `freePage`,
// `getPageRef`, `incrementPageRef`, `decrementPageRef`, and
// `allocContiguousPages`, plus `regions.zig` getters and
// `BuddyKernel.splitContiguousMetadataLocked`.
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
const regions = hv.regions;
const window = hv.physmem_window;
const riscv = hv.riscv;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE: usize = physmem.PageSize;
// 1-slab HV ends at 0x8001_0000 + 4 MiB = 0x8041_0000.
const HV_START: usize = 0x8000_0000;
const HV_STATIC_END: usize = 0x8001_0000;
const HV_END: usize = HV_STATIC_END + riscv.CPU_SLAB_SIZE;
// 2-page RAM window starting right at HV_END: [HV_END, HV_END + 2p).
// Page 0 becomes contiguous meta_region; page 1 is free or rootvm carveout.
const INIT_RAM_BASE: usize = HV_END;
const INIT_RAM_PAGES: usize = 2;
const INIT_RAM_SIZE: usize = INIT_RAM_PAGES * PAGE_SIZE;

// Clean aligned pool base for allocator/refcount/contiguous harnesses.
const POOL_BASE: usize = 0x8042_0000;

fn setupPool(comptime num_pages: usize, comptime init_order: u8) void {
    hal.proof.initHavoc();
    window.proof.reset();
    physmem.phys_mem_state = .{
        .has_h_extension = true,
        .ram_base = POOL_BASE,
        .ram_size = num_pages * PAGE_SIZE,
        .total_pages = num_pages,
        .initial_pool_pages = num_pages,
        .region_count = 1,
        .hv_region = .{ .base = HV_START, .size = HV_END - HV_START },
        .mmode_carveout = .{ .base = HV_START, .size = HV_END - HV_START },
        .metadata = window.proof.buddyAllocMeta(num_pages),
    };
    physmem.phys_mem_state.regions[0] = .{
        .base = POOL_BASE,
        .size = num_pages * PAGE_SIZE,
    };
    physmem.pushFreeBlock(POOL_BASE, init_order);
}

fn emptyTree() dt.DeviceTree {
    return .{
        .nodes = &.{},
        .node_count = 0,
        .node_capacity = 0,
        .boot_cpu_id = 0,
        .reserved_memory = &.{},
        .reserved_count = 0,
        .reserved_capacity = 0,
        .allocator = undefined,
    };
}

pub export fn proof_physmem_init_errors() void {
    hal.proof.initHavoc();
    window.proof.reset();
    physmem.phys_mem_state = .{};
    pcore.online_core_count.store(1, .release);
    physmem.test_hv_start = HV_START;
    physmem.test_hv_end = HV_STATIC_END;

    const empty_ram = ziguard.any(bool);
    var tree = emptyTree();

    if (empty_ram) {
        const res = physmem.init(&tree, null);
        ziguard.assert(
            if (res) |_| false else |e| e == physmem.PhysMemError.NoRAMFound,
            "INV-MEM-009: physmem.init rejects empty RAM discovery",
        );
    } else {
        physmem.phys_mem_state.region_count = 1;
        physmem.phys_mem_state.regions[0] = .{
            .base = HV_START,
            .size = 2 * PAGE_SIZE,
        };
        const res = physmem.init(&tree, null);
        ziguard.assert(
            if (res) |_| false else |e| e == physmem.PhysMemError.OutOfMemory,
            "INV-MEM-009: physmem.init fails closed when HV covers all RAM",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(empty_ram);
    ziguard.cover(!empty_ram);
}

pub export fn proof_physmem_init_and_carveout() void {
    hal.proof.initHavoc();
    window.proof.reset();
    physmem.phys_mem_state = .{};
    pcore.online_core_count.store(1, .release);
    physmem.test_hv_start = HV_START;
    physmem.test_hv_end = HV_STATIC_END;

    const has_rootvm = ziguard.any(bool);
    var tree = emptyTree();
    physmem.phys_mem_state.region_count = 1;
    physmem.phys_mem_state.regions[0] = .{
        .base = INIT_RAM_BASE,
        .size = INIT_RAM_SIZE,
    };
    if (has_rootvm) {
        physmem.init(
            &tree,
            .{ .base = HV_END + PAGE_SIZE, .size = PAGE_SIZE },
        ) catch unreachable;
    } else {
        physmem.init(&tree, null) catch unreachable;
    }

    const hv_r = regions.getHvRegion();
    const meta_r = regions.getMetaRegion();
    const dyn_r = regions.getDynSlabRegion();
    const carve_r = regions.getMmodeCarveout();
    const acct = physmem.getMemAccounting();

    ziguard.assert(
        hv_r.base == HV_START and hv_r.end() == HV_END,
        "INV-MEM-009: hv_region spans static image plus CPU slab",
    );
    ziguard.assert(
        meta_r.base == HV_END and meta_r.size == PAGE_SIZE and
            dyn_r.size == 0 and carve_r.base == HV_START and
            carve_r.end() == meta_r.end(),
        "INV-MEM-009: contiguous meta_region merges into mmode_carveout",
    );
    ziguard.assert(
        regions.getRamBase() == INIT_RAM_BASE and
            regions.getTotalRamBytes() == INIT_RAM_SIZE and
            acct.hv_region_bytes == hv_r.size and
            acct.meta_bytes == meta_r.size and
            acct.free_pool_bytes == acct.initial_pool_bytes and
            acct.free_pool_bytes == regions.getFreeRamBytes(),
        "INV-MEM-009: region getters and MemAccounting stay consistent",
    );
    const want_rootvm_bytes: usize = if (has_rootvm) PAGE_SIZE else 0;
    const expected_free: usize = if (has_rootvm) 0 else PAGE_SIZE;
    ziguard.assert(
        acct.rootvm_bytes == want_rootvm_bytes and
            acct.free_pool_bytes == expected_free,
        "INV-MEM-009: free pool excludes HV, meta, and rootvm carveout",
    );
    if (!has_rootvm) {
        const head = physmem.phys_mem_state.free_lists[0];
        ziguard.assert(
            head != null and head.? == HV_END + PAGE_SIZE and
                !physmem.isHypervisorMemory(head.?, PAGE_SIZE),
            "INV-MEM-009: sole free block avoids HV and metadata",
        );
    } else {
        ziguard.assert(
            physmem.phys_mem_state.free_lists[0] == null,
            "INV-MEM-009: rootvm carveout leaves zero exposed free blocks",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(has_rootvm);
    ziguard.cover(!has_rootvm);
}

pub export fn proof_physmem_alloc_and_zero_page() void {
    setupPool(2, 1);

    // 1. Out-of-range order fails closed without altering free count.
    const bad_ord = ziguard.anyRange(u8, physmem.max_order, 6);
    const bad_res = physmem.allocPageSelection(bad_ord);
    ziguard.assert(
        if (bad_res) |_| false else |e| e == physmem.PhysMemError.OutOfMemory,
        "INV-MEM-009: allocPageSelection rejects order >= max_order",
    );
    ziguard.assert(
        regions.getFreeRamBytes() == 2 * PAGE_SIZE,
        "INV-MEM-009: rejected allocation preserves free RAM bytes",
    );

    // 2. Shared zero page: cold-path allocates & zeroes; warm-path returns
    // cached HPA without consuming another page.
    const pre_cached = ziguard.any(bool);
    if (pre_cached) {
        physmem.phys_mem_state.shared_zero_page = POOL_BASE;
        const zp = physmem.getSharedZeroPage() catch unreachable;
        ziguard.assert(
            zp == POOL_BASE and regions.getFreeRamBytes() == 2 * PAGE_SIZE,
            "INV-MEM-009: cached getSharedZeroPage reuses existing HPA",
        );
    } else {
        const secret = ziguard.any(u8);
        // ASSUME(model): Non-zero sentinel byte in buddy proof model so
        // allocation zeroing is observable.
        ziguard.assume(secret != 0);
        window.proof.buddy_state.dirty[0] = secret;

        const zp = physmem.getSharedZeroPage() catch unreachable;
        const zp_idx = (zp - POOL_BASE) / PAGE_SIZE;
        ziguard.assert(
            zp >= POOL_BASE and zp + PAGE_SIZE <= POOL_BASE + 2 * PAGE_SIZE and
                physmem.getPageRef(zp) == 1 and
                window.proof.buddy_state.dirty[zp_idx] == 0 and
                physmem.phys_mem_state.shared_zero_page == zp and
                regions.getFreeRamBytes() == PAGE_SIZE,
            "INV-MEM-009: cold getSharedZeroPage allocates, zeroes & caches",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(pre_cached);
    ziguard.cover(!pre_cached);
}

pub export fn proof_physmem_refcount_and_free() void {
    setupPool(2, 1);

    // 1. Unmanaged HPA refcount calls fail closed as safe no-ops.
    ziguard.assert(
        physmem.getPageRef(0) == 0 and physmem.getPageRef(HV_START) == 0,
        "INV-MEM-009: unmanaged HPA reports refcount 0",
    );
    physmem.incrementPageRef(0);
    physmem.decrementPageRef(0);

    // 2. Allocate page, verify refcount, zeroing on free, & double-free guard.
    const p = physmem.allocPage() catch unreachable;
    const p_idx = (p - POOL_BASE) / PAGE_SIZE;
    ziguard.assert(
        p >= POOL_BASE and p + PAGE_SIZE <= POOL_BASE + 2 * PAGE_SIZE and
            physmem.getPageRef(p) == 1,
        "INV-MEM-009: allocPage returns in-bounds page with refcount 1",
    );

    const secret = ziguard.any(u8);
    // ASSUME(model): Non-zero sentinel byte in buddy proof model so zeroing on
    // final free is observable.
    ziguard.assume(secret != 0);
    window.proof.buddy_state.dirty[p_idx] = secret;

    const bump = ziguard.any(bool);
    if (bump) {
        physmem.incrementPageRef(p);
        ziguard.assert(
            physmem.getPageRef(p) == 2,
            "INV-MEM-009: incrementPageRef raises refcount to 2",
        );
        physmem.decrementPageRef(p);
        ziguard.assert(
            physmem.getPageRef(p) == 1 and
                window.proof.buddy_state.dirty[p_idx] == secret,
            "INV-MEM-009: non-final decrement retains page without freeing",
        );
    }

    physmem.freePage(p);
    ziguard.assert(
        physmem.getPageRef(p) == 0 and
            window.proof.buddy_state.dirty[p_idx] == 0 and
            regions.getFreeRamBytes() == 2 * PAGE_SIZE,
        "INV-MEM-009: final freePage zeroes page and restores free RAM",
    );

    // Double-free triggers underflow guard without corrupting free count.
    physmem.freePage(p);
    ziguard.assert(
        window.proof.buddy_state.underflows == 1 and
            regions.getFreeRamBytes() == 2 * PAGE_SIZE,
        "INV-MEM-009: double-free is blocked without corrupting pool",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(bump);
    ziguard.cover(!bump);
}

pub export fn proof_physmem_contiguous_alloc_and_split() void {
    setupPool(2, 1);

    const case_id = ziguard.anyRange(u8, 0, 3);
    if (case_id == 0) {
        const res = physmem.allocContiguousPages(0);
        ziguard.assert(
            if (res) |_| false else |e| e == physmem.PhysMemError.OutOfMemory,
            "INV-MEM-009: allocContiguousPages(0) fails closed",
        );
        ziguard.assert(
            regions.getFreeRamBytes() == 2 * PAGE_SIZE,
            "INV-MEM-009: failed 0-page alloc conserves pool",
        );
    } else if (case_id == 1) {
        const base = physmem.allocContiguousPages(1) catch unreachable;
        ziguard.assert(
            base == POOL_BASE and physmem.getPageRef(base) == 1 and
                regions.getFreeRamBytes() == PAGE_SIZE,
            "INV-MEM-009: allocContiguousPages(1) delegates cleanly to alloc",
        );
    } else if (case_id == 2) {
        // Exercises order-1 alloc + BuddyKernel.splitContiguousMetadataLocked.
        const base = physmem.allocContiguousPages(2) catch unreachable;
        ziguard.assert(
            base == POOL_BASE and regions.getFreeRamBytes() == 0 and
                physmem.getPageRef(base) == 1 and
                physmem.getPageRef(base + PAGE_SIZE) == 1,
            "INV-MEM-009: allocContiguousPages(2) splits order-1 metadata",
        );
    } else {
        const res = physmem.allocContiguousPages(3);
        ziguard.assert(
            if (res) |_| false else |e| e == physmem.PhysMemError.OutOfMemory,
            "INV-MEM-009: oversized contiguous request fails closed",
        );
        ziguard.assert(
            regions.getFreeRamBytes() == 2 * PAGE_SIZE,
            "INV-MEM-009: failed oversized alloc conserves pool",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(case_id == 0);
    ziguard.cover(case_id == 1);
    ziguard.cover(case_id == 2);
    ziguard.cover(case_id == 3);
}
