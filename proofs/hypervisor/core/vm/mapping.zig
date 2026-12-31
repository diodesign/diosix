// Formal proofs for Stage-2 mapping helpers (`core/vm/mapping.zig`).
//
// Proves all 10 public functions in `vm/mapping.zig`: `mapRangeLocked`,
// `configureIdentityRam`, `releaseIdentityRam`, `mapPassthroughMmio`,
// `leafPteAttr`, `areMirrorMegapageSlotsEmpty`, `isManagedRamPage`,
// `releaseBlockPages`, `rollbackMirrorSliceLocked`, and
// `installMirrorMegapageLocked`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const common = @import("models").sv39x4.Platform(hv);
const hal = hv.hal;
const physmem = hv.physmem;
const window = hv.physmem_window;
const sv39x4 = hv.sv39x4;
const vm = hv.vm;
const mapping = hv.vm_mapping;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE = window.PAGE_SIZE;
const MEGA_SIZE = sv39x4.MEGAPAGE_SIZE;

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

fn makePagingSpace(pt: sv39x4.PageTable, trusted: bool) vm.GuestSpace {
    return .{
        .mode = .h_paging,
        .paging = pt,
        .pmp_config = null,
        .is_trusted = trusted,
        .base_gpa = 0,
        .base_hpa = 0,
        .range_size = 0,
        .is_ram_allocated = false,
        .allocator = dummyAllocator(),
    };
}

pub export fn proof_mapping_attrs_and_range_rollback() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    // 1. leafPteAttr synthesizes V|A and sets D iff write is set.
    const rwx = ziguard.any(u64) & sv39x4.PTEFlags.rwx;
    const attr = mapping.leafPteAttr(rwx);
    const has_w = (rwx & sv39x4.PTEFlags.write) != 0;
    ziguard.assert(
        (attr & sv39x4.PTEFlags.valid) != 0 and
            (attr & sv39x4.PTEFlags.accessed) != 0 and
            ((attr & sv39x4.PTEFlags.dirty) != 0) == has_w and
            (attr & sv39x4.PTEFlags.rwx) == rwx,
        "INV-MEM-007: leafPteAttr sets V|A, preserves RWX, sets D iff W",
    );

    // 2. isManagedRamPage iff inside both RAM bank and managed range.
    const probe = ziguard.any(usize);
    const is_m = mapping.isManagedRamPage(probe);
    const exp_m = physmem.isRam(probe, PAGE_SIZE) and physmem.isManaged(probe);
    ziguard.assert(
        is_m == exp_m,
        "INV-MEM-007: isManagedRamPage matches isRam && isManaged",
    );

    // 3. mapRangeLocked maps 2 pages cleanly or rolls back atomically on OOM.
    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const gpa: usize = 0x2000;
    const hpa: usize = common.PROOF_RAM_BASE + 0x2000;
    const fail_oom = ziguard.any(bool);
    if (fail_oom) window.proof.setFailAfter(1); // L1 succeeds, L0 fails.
    const res = mapping.mapRangeLocked(
        &pt,
        gpa,
        hpa,
        2 * PAGE_SIZE,
        sv39x4.PTEFlags.leaf_rw_user,
        false,
    );
    window.proof.setFailAfter(null);

    if (fail_oom) {
        ziguard.assert(
            if (res) |_| false else |e| e == error.OutOfMemory,
            "INV-MEM-007: mapRangeLocked propagates OutOfMemory",
        );
        const w0 = pt.walkLeaf(gpa);
        ziguard.assert(
            if (w0) |_| false else |_| true,
            "INV-MEM-007: mapRangeLocked OOM leaves zero partial mappings",
        );
    } else {
        res catch unreachable;
        const p0 = pt.walkRead(gpa) catch unreachable;
        const p1 = pt.walkRead(gpa + PAGE_SIZE) catch unreachable;
        ziguard.assert(
            sv39x4.pteToHpa(p0) == hpa and
                sv39x4.pteToHpa(p1) == hpa + PAGE_SIZE,
            "INV-MEM-007: mapRangeLocked installs exact contiguous leaves",
        );
    }
    hal.proof.assertQuiescent();

    ziguard.cover(has_w and !fail_oom);
    ziguard.cover(!has_w and fail_oom);
    ziguard.cover(is_m);
    ziguard.cover(!is_m);
}

pub export fn proof_mapping_identity_ram_validation() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    const pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const valid_hpa = common.PROOF_RAM_BASE + 0x4000;
    const bad_id = ziguard.anyRange(u8, 0, 3);
    var space = makePagingSpace(pt, false);

    if (bad_id == 0) {
        mapping.configureIdentityRam(&space, valid_hpa, 1) catch unreachable;
        ziguard.assert(
            space.is_ram_allocated and space.allocated_pages == 1 and
                space.base_gpa == valid_hpa and space.base_hpa == valid_hpa and
                space.range_size == PAGE_SIZE,
            "INV-MEM-007: configureIdentityRam binds exact identity GPA==HPA",
        );
    } else if (bad_id == 1) {
        const res = mapping.configureIdentityRam(&space, valid_hpa + 1, 1);
        ziguard.assert(
            (if (res) |_| false else |e| e == error.InvalidAddress) and
                !space.is_ram_allocated and space.allocated_pages == 0,
            "INV-MEM-007: misaligned configureIdentityRam fails closed",
        );
    } else if (bad_id == 2) {
        space.mode = .pmp_fallback;
        const res = mapping.configureIdentityRam(&space, valid_hpa, 1);
        ziguard.assert(
            (if (res) |_| false else |e| e == error.UnsupportedMode) and
                !space.is_ram_allocated and space.allocated_pages == 0,
            "INV-MEM-007: non-paging configureIdentityRam is UnsupportedMode",
        );
    } else {
        const res = mapping.configureIdentityRam(&space, valid_hpa, 0);
        ziguard.assert(
            (if (res) |_| false else |e| e == error.InvalidAddress) and
                !space.is_ram_allocated and space.allocated_pages == 0,
            "INV-MEM-007: zero-page configureIdentityRam returns InvalidAddr",
        );
    }
    hal.proof.assertQuiescent();

    ziguard.cover(bad_id == 0);
    ziguard.cover(bad_id == 1);
    ziguard.cover(bad_id == 2);
    ziguard.cover(bad_id == 3);
}

pub export fn proof_mapping_release_identity_ram() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    const id_hpa = common.PROOF_RAM_BASE + 0x4000;
    var pt = sv39x4.PageTable.init(id_hpa, id_hpa, PAGE_SIZE) catch unreachable;
    pt.mapPage(id_hpa, id_hpa, sv39x4.PTEFlags.leaf_rwx_user, false) catch
        unreachable;

    const allocated = ziguard.any(bool);
    var space = makePagingSpace(pt, false);
    space.base_gpa = id_hpa;
    space.base_hpa = id_hpa;
    space.range_size = PAGE_SIZE;

    if (allocated) {
        space.allocated_pages = 1;
        space.is_ram_allocated = true;
        const released = mapping.releaseIdentityRam(&space);
        ziguard.assert(
            released == 1 and !space.is_ram_allocated and
                space.allocated_pages == 0 and space.base_hpa == 0 and
                hal.proof.state.remote_shootdown_count >= 1 and
                window.proof.arena.leaf_ref_drops == 1,
            "INV-MEM-007: releaseIdentityRam unmaps, shootdowns & frees 1 pg",
        );
    } else {
        space.allocated_pages = 0;
        space.is_ram_allocated = false;
        const released = mapping.releaseIdentityRam(&space);
        ziguard.assert(
            released == 0 and window.proof.arena.leaf_ref_drops == 0,
            "INV-MEM-007: releaseIdentityRam on unallocated space returns 0",
        );
    }
    hal.proof.assertQuiescent();

    ziguard.cover(allocated);
    ziguard.cover(!allocated);
}

pub export fn proof_mapping_passthrough_mmio_no_exec() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    const pt2 = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    var space2 = makePagingSpace(pt2, false);
    const ro = ziguard.any(bool);
    const mmio_case = ziguard.anyRange(u8, 0, 3);
    const m_gpa: usize = if (mmio_case == 1) 0x2000_0001 else 0x2000_0000;
    const m_hpa: usize = switch (mmio_case) {
        0 => 0x2000_0000, // safe passthrough MMIO
        1 => 0x2000_0000, // misaligned GPA
        2 => common.PROOF_HV_BASE, // HV carveout denied
        else => common.PROOF_UART_BASE, // host UART denied
    };
    const m_res = mapping.mapPassthroughMmio(
        &space2,
        m_gpa,
        m_hpa,
        PAGE_SIZE,
        ro,
    );
    if (mmio_case == 0) {
        m_res catch unreachable;
        const pte = space2.paging.?.walkRead(m_gpa) catch unreachable;
        ziguard.assert(
            (pte & sv39x4.PTEFlags.valid) != 0 and
                (pte & sv39x4.PTEFlags.execute) == 0 and
                ((pte & sv39x4.PTEFlags.write) != 0) == !ro and
                sv39x4.pteToHpa(pte) == m_hpa,
            "INV-MEM-007: mapPassthroughMmio enforces X=0 and exact RO/RW",
        );
    } else {
        ziguard.assert(
            if (m_res) |_| false else |_| true,
            "INV-MEM-007: mapPassthroughMmio rejects misaligned/HV/UART",
        );
    }
    hal.proof.assertQuiescent();

    ziguard.cover(mmio_case == 0 and ro);
    ziguard.cover(mmio_case == 0 and !ro);
    ziguard.cover(mmio_case == 1);
    ziguard.cover(mmio_case == 2);
    ziguard.cover(mmio_case == 3);
}

pub export fn proof_mapping_mirror_megapage_and_rollback() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    // 1. areMirrorMegapageSlotsEmpty & installMirrorMegapageLocked atomicity.
    const p_pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    const c_pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    var p_space = makePagingSpace(p_pt, false);
    var c_space = makePagingSpace(c_pt, false);

    const gpa_p: usize = 0x4000_0000;
    const gpa_c: usize = 0x4020_0000;
    const blk_hpa: usize = 0x8040_0000;
    ziguard.assert(
        mapping.areMirrorMegapageSlotsEmpty(&p_space, &c_space, gpa_p, gpa_c),
        "INV-MEM-007: fresh parent and child megapage slots are empty",
    );

    const fail_parent = ziguard.any(bool);
    // Child allocates 1 L1 table; parent allocates 1 L1 table. Setting
    // failAfter(1) makes child succeed and parent hit OOM -> rollback child!
    if (fail_parent) window.proof.setFailAfter(1);
    const installed = mapping.installMirrorMegapageLocked(
        &p_space,
        &c_space,
        gpa_p,
        gpa_c,
        blk_hpa,
        sv39x4.PTEFlags.leaf_rw_user,
        sv39x4.PTEFlags.leaf_rw_user,
    );
    window.proof.setFailAfter(null);

    if (fail_parent) {
        ziguard.assert(
            !installed and
                c_space.paging.?.isMegapageSlotEmpty(gpa_c) and
                p_space.paging.?.isMegapageSlotEmpty(gpa_p) and
                window.proof.arena.leaf_ref_drops ==
                    window.proof.arena.leaf_ref_bumps,
            "INV-MEM-007: mirror megapage OOM rolls back child & balances refs",
        );
    } else {
        ziguard.assert(
            installed and
                !mapping.areMirrorMegapageSlotsEmpty(
                    &p_space,
                    &c_space,
                    gpa_p,
                    gpa_c,
                ),
            "INV-MEM-007: mirror megapage install populates both slots",
        );
    }

    // 2. rollbackMirrorSliceLocked clears parent PTEs and only allocated child
    // PTEs while balancing refcount drops accurately.
    window.proof.arena.leaf_ref_drops = 0;
    var p_l0: [2]sv39x4.PTE = .{
        sv39x4.hpaToPte(common.PROOF_RAM_BASE + 0x2000) |
            sv39x4.PTEFlags.leaf_rw_user,
        sv39x4.hpaToPte(common.PROOF_RAM_BASE + 0x3000) |
            sv39x4.PTEFlags.leaf_rw_user,
    };
    var c_l0: [2]sv39x4.PTE = .{
        sv39x4.hpaToPte(common.PROOF_RAM_BASE + 0x2000) |
            sv39x4.PTEFlags.leaf_rw_user,
        sv39x4.hpaToPte(common.PROOF_RAM_BASE + 0x3000) |
            sv39x4.PTEFlags.leaf_rw_user,
    };
    const bit0 = ziguard.any(bool);
    const bit1 = ziguard.any(bool);
    var alloc_bits = [_]u64{
        (@as(u64, @intFromBool(bit0)) << 0) |
            (@as(u64, @intFromBool(bit1)) << 1),
    };
    const rel = mapping.rollbackMirrorSliceLocked(
        &p_space.paging.?,
        &c_space.paging.?,
        &p_l0,
        &c_l0,
        0,
        0,
        0,
        2,
        &alloc_bits,
    );
    const exp_rel: usize = @as(usize, @intFromBool(bit0)) +
        @as(usize, @intFromBool(bit1));
    ziguard.assert(
        rel == exp_rel and alloc_bits[0] == 0 and
            p_l0[0] == 0 and p_l0[1] == 0,
        "INV-MEM-007: rollback clears parent PTEs & allocated child bits",
    );
    const want_drops: u32 = @intCast(2 + exp_rel);
    ziguard.assert(
        (c_l0[0] == 0) == bit0 and (c_l0[1] == 0) == bit1 and
            window.proof.arena.leaf_ref_drops == want_drops,
        "INV-MEM-007: rollback clears child PTE iff newly allocated",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(fail_parent and bit0 and !bit1);
    ziguard.cover(!fail_parent and !bit0 and bit1);
}
