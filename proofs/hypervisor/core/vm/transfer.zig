// Formal proofs for GuestSpace physical memory transfer safety (INV-MEM-003).
//
// Verifies `translateGpaSpanLocked`, `copyToGuest`, and `copyFromGuest` via
// the `.proof` PhysMem byte-window arena: 2-pass atomicity (no partial write
// on error), hypervisor carveout and non-RAM isolation, integer overflow
// rejection, and exact cross-page round-trip fidelity.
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
const transfer = hv.vm_transfer;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE = window.PAGE_SIZE;
const GUEST_GPA_BASE: usize = 0x8000_0000;
const PAGE0_HPA: usize = common.PROOF_RAM_BASE + 0x2000;
const PAGE1_HPA: usize = common.PROOF_RAM_BASE + 0x6000;
const MEGA_GPA: usize = 0x4000_0000;
const MEGA_HPA: usize = 0x8040_0000;

var dummy_alloc_ctx: u8 = 0;

const dummy_alloc_vtable: std.mem.Allocator.VTable = .{
    .alloc = dummyAlloc,
    .resize = dummyResize,
    .remap = dummyRemap,
    .free = dummyFree,
};

fn dummyAlloc(_: *anyopaque, _: usize, _: std.mem.Alignment, _: usize) ?[*]u8 {
    return null;
}

fn dummyResize(
    _: *anyopaque,
    _: []u8,
    _: std.mem.Alignment,
    _: usize,
    _: usize,
) bool {
    return false;
}

fn dummyRemap(
    _: *anyopaque,
    _: []u8,
    _: std.mem.Alignment,
    _: usize,
    _: usize,
) ?[*]u8 {
    return null;
}

fn dummyFree(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize) void {}

fn dummyAllocator() std.mem.Allocator {
    return .{ .ptr = &dummy_alloc_ctx, .vtable = &dummy_alloc_vtable };
}

fn makePagingSpace(pt: sv39x4.PageTable) vm.GuestSpace {
    return .{
        .mode = .h_paging,
        .paging = pt,
        .pmp_config = null,
        .is_trusted = false,
        .base_gpa = GUEST_GPA_BASE,
        .base_hpa = 0,
        .range_size = 2 * PAGE_SIZE,
        .is_ram_allocated = false,
        .allocator = dummyAllocator(),
    };
}

fn makePmpSpace(
    base_gpa: usize,
    base_hpa: usize,
    range_size: usize,
) vm.GuestSpace {
    return .{
        .mode = .pmp_fallback,
        .paging = null,
        .pmp_config = null,
        .is_trusted = false,
        .base_gpa = base_gpa,
        .base_hpa = base_hpa,
        .range_size = range_size,
        .is_ram_allocated = false,
        .allocator = dummyAllocator(),
    };
}

fn seedDirectLeaf(pt: *const sv39x4.PageTable, gpa: usize, pte: u64) void {
    const l2_idx = sv39x4.getIdx(gpa, 2);
    const l1_idx = sv39x4.getIdx(gpa, 1);
    const l0_idx = sv39x4.getIdx(gpa, 0);
    const l1_hpa = sv39x4.pteToHpa(
        window.PhysMem.default.readRootPte(pt.root_phys, l2_idx),
    );
    const l0_hpa = sv39x4.pteToHpa(
        window.PhysMem.default.readTablePte(l1_hpa, l1_idx),
    );
    window.proof.seedTablePte(l0_hpa, l0_idx, pte);
}

pub export fn proof_translate_gpa_span_modes_and_perms() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    pt.mapPage(
        GUEST_GPA_BASE,
        PAGE0_HPA,
        sv39x4.PTEFlags.leaf_rw_user,
        false,
    ) catch unreachable;
    pt.mapPage(
        GUEST_GPA_BASE + PAGE_SIZE,
        PAGE1_HPA,
        sv39x4.PTEFlags.leaf_ro_user,
        false,
    ) catch unreachable;
    pt.mapMegapage(
        MEGA_GPA,
        MEGA_HPA,
        sv39x4.PTEFlags.leaf_rw_user | sv39x4.PTEFlags.cow,
        false,
    ) catch unreachable;

    const space = makePagingSpace(pt);
    const off = ziguard.anyRange(usize, 0, PAGE_SIZE - 1);
    const req_write = ziguard.any(bool);

    // 1. RW 4 KiB page allows both read and write with exact remaining span.
    const rw_span = transfer.translateGpaSpanLocked(
        &space,
        GUEST_GPA_BASE + off,
        req_write,
    ) catch unreachable;
    ziguard.assert(
        rw_span.hpa == PAGE0_HPA + off and rw_span.max_chunk == PAGE_SIZE - off,
        "INV-MEM-003: RW page span matches exact HPA and page remainder",
    );

    // 2. RO 4 KiB page rejects writes with AccessDenied and permits reads.
    const ro_res = transfer.translateGpaSpanLocked(
        &space,
        GUEST_GPA_BASE + PAGE_SIZE + off,
        req_write,
    );
    if (req_write) {
        const is_denied = if (ro_res) |_|
            false
        else |e|
            e == error.AccessDenied;
        ziguard.assert(
            is_denied,
            "INV-MEM-003: RO leaf denies writable translation",
        );
    } else {
        const ro_span = ro_res catch unreachable;
        ziguard.assert(
            ro_span.hpa == PAGE1_HPA + off and
                ro_span.max_chunk == PAGE_SIZE - off,
            "INV-MEM-003: RO leaf allows read translation with exact span",
        );
    }

    // 3. CoW 2 MiB megapage denies writes and allows reads across full 2 MiB.
    const mega_off = ziguard.anyRange(usize, 0, sv39x4.MEGAPAGE_SIZE - 1);
    const cow_res = transfer.translateGpaSpanLocked(
        &space,
        MEGA_GPA + mega_off,
        req_write,
    );
    if (req_write) {
        const is_denied = if (cow_res) |_|
            false
        else |e|
            e == error.AccessDenied;
        ziguard.assert(
            is_denied,
            "INV-MEM-003: CoW megapage denies writable translation",
        );
    } else {
        const m_span = cow_res catch unreachable;
        ziguard.assert(
            m_span.hpa == MEGA_HPA + mega_off and
                m_span.max_chunk == sv39x4.MEGAPAGE_SIZE - mega_off,
            "INV-MEM-003: CoW megapage read span covers exact 2 MiB remainder",
        );
    }

    // 4. PMP fallback static aperture translation and overflow rejection.
    const pmp_off = ziguard.anyRange(usize, 0, PAGE_SIZE - 1);
    const pmp_space = makePmpSpace(GUEST_GPA_BASE, PAGE0_HPA, PAGE_SIZE);
    const pmp_span = transfer.translateGpaSpanLocked(
        &pmp_space,
        GUEST_GPA_BASE + pmp_off,
        req_write,
    ) catch unreachable;
    ziguard.assert(
        pmp_span.hpa == PAGE0_HPA + pmp_off and
            pmp_span.max_chunk == PAGE_SIZE - pmp_off,
        "INV-MEM-003: PMP aperture translates GPA offset and remainder",
    );
    const pmp_oob = transfer.translateGpaSpanLocked(
        &pmp_space,
        GUEST_GPA_BASE + PAGE_SIZE,
        req_write,
    );
    ziguard.assert(
        if (pmp_oob) |_| false else |e| e == error.TranslationFailed,
        "INV-MEM-003: PMP aperture rejects out-of-bounds GPA",
    );

    const ovf_pmp = makePmpSpace(
        GUEST_GPA_BASE,
        std.math.maxInt(usize) - 4,
        PAGE_SIZE,
    );
    const ovf_res = transfer.translateGpaSpanLocked(
        &ovf_pmp,
        GUEST_GPA_BASE + 16,
        false,
    );
    ziguard.assert(
        if (ovf_res) |_| false else |e| e == error.TranslationFailed,
        "INV-MEM-003: PMP aperture rejects HPA addition overflow",
    );

    hal.proof.assertQuiescent();
    ziguard.cover(req_write and off > 0);
    ziguard.cover(!req_write and mega_off >= PAGE_SIZE);
}

pub export fn proof_copy_cross_page_roundtrip() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    pt.mapPage(
        GUEST_GPA_BASE,
        PAGE0_HPA,
        sv39x4.PTEFlags.leaf_rw_user,
        false,
    ) catch unreachable;
    pt.mapPage(
        GUEST_GPA_BASE + PAGE_SIZE,
        PAGE1_HPA,
        sv39x4.PTEFlags.leaf_rw_user,
        false,
    ) catch unreachable;
    var space = makePagingSpace(pt);

    const w0_base = PAGE0_HPA + PAGE_SIZE - 3;
    const w0 = window.proof.registerByteWindow(w0_base, 3);
    const w1 = window.proof.registerByteWindow(PAGE1_HPA, 3);
    const guard0 = ziguard.any(u8);
    const guard1 = ziguard.any(u8);
    w0[0] = guard0;
    w1[2] = guard1;

    var src: [2]u8 = undefined;
    inline for (0..2) |i| src[i] = ziguard.any(u8);
    const len = ziguard.anyRange(usize, 1, 2);
    const start_off = ziguard.anyRange(usize, 1, 3);
    // ASSUME(bound): Cap transfer inside the 4-byte cross-page window between
    // guard bytes for CBMC tractability; larger spans remain outside.
    ziguard.assume(start_off + len <= 5);

    const xfer_gpa = GUEST_GPA_BASE + PAGE_SIZE - 3 + start_off;
    transfer.copyToGuest(&space, xfer_gpa, src[0..len]) catch unreachable;

    var dst: [2]u8 = @splat(0);
    transfer.copyFromGuest(&space, dst[0..len], xfer_gpa) catch unreachable;

    inline for (0..2) |i| {
        if (i < len) {
            ziguard.assert(
                dst[i] == src[i],
                "INV-MEM-003: cross-page copyToGuest/copyFromGuest round-trips",
            );
        }
    }
    ziguard.assert(
        w0[0] == guard0 and w1[2] == guard1,
        "INV-MEM-003: transfer never clobbers adjacent guest bytes",
    );
    hal.proof.assertQuiescent();

    const crosses_boundary = start_off < 3 and (start_off + len) > 3;
    ziguard.cover(crosses_boundary);
    ziguard.cover(!crosses_boundary and start_off < 3);
    ziguard.cover(!crosses_boundary and start_off >= 3);
}

pub export fn proof_copy_to_guest_two_pass_atomicity() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    var pt = sv39x4.PageTable.init(0, 0, 0) catch unreachable;
    pt.mapPage(
        GUEST_GPA_BASE,
        PAGE0_HPA,
        sv39x4.PTEFlags.leaf_rw_user,
        false,
    ) catch unreachable;

    // Select one of 4 failure modes for page 1 while page 0 is valid RW RAM:
    // 0 = unmapped, 1 = read-only, 2 = CoW, 3 = poisoned HV carveout PTE.
    const mode = ziguard.anyRange(u8, 0, 3);
    const page1_gpa = GUEST_GPA_BASE + PAGE_SIZE;
    if (mode == 1) {
        pt.mapPage(
            page1_gpa,
            PAGE1_HPA,
            sv39x4.PTEFlags.leaf_ro_user,
            false,
        ) catch unreachable;
    } else if (mode == 2) {
        pt.mapPage(
            page1_gpa,
            PAGE1_HPA,
            sv39x4.PTEFlags.leaf_rw_user | sv39x4.PTEFlags.cow,
            false,
        ) catch unreachable;
    } else if (mode == 3) {
        // Seed page 1 directly in L0 pointing at the M-mode HV carveout.
        seedDirectLeaf(
            &pt,
            page1_gpa,
            sv39x4.hpaToPte(common.PROOF_HV_BASE) |
                sv39x4.PTEFlags.leaf_rw_user,
        );
    }

    var space = makePagingSpace(pt);
    const w0 = window.proof.registerByteWindow(PAGE0_HPA + PAGE_SIZE - 2, 2);
    var orig: [2]u8 = undefined;
    var payload: [4]u8 = undefined;
    inline for (0..2) |i| {
        orig[i] = ziguard.any(u8);
        w0[i] = orig[i];
    }
    inline for (0..4) |i| payload[i] = ziguard.any(u8);

    const res = transfer.copyToGuest(
        &space,
        GUEST_GPA_BASE + PAGE_SIZE - 2,
        &payload,
    );
    const failed = if (res) |_| false else |err| (if (mode == 0)
        err == error.TranslationFailed
    else
        err == error.AccessDenied);
    ziguard.assert(
        failed,
        "INV-MEM-003: copyToGuest rejects fault/RO/CoW/carveout on second page",
    );
    ziguard.assert(
        window.proof.bytes.byte_arena.write_slices == 0,
        "INV-MEM-003: 2-pass pre-validation performs zero writes on error",
    );
    inline for (0..2) |i| {
        ziguard.assert(
            w0[i] == orig[i],
            "INV-MEM-003: page 0 bytes stay unmodified when page 1 fails",
        );
    }
    hal.proof.assertQuiescent();

    ziguard.cover(mode == 0);
    ziguard.cover(mode == 1);
    ziguard.cover(mode == 2);
    ziguard.cover(mode == 3);
}

pub export fn proof_copy_carveout_and_overflow_rejection() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);

    const is_write = ziguard.any(bool);
    const target_kind = ziguard.anyRange(u8, 0, 2);
    // 0 = HV carveout, 1 = non-RAM hole, 2 = GPA + len u64 overflow.
    const bad_hpa: usize = if (target_kind == 0)
        common.PROOF_HV_BASE
    else
        common.PROOF_HOLE_BASE;
    var pmp_space = makePmpSpace(GUEST_GPA_BASE, bad_hpa, PAGE_SIZE);

    var buf: [2]u8 = @splat(0x5a);
    const gpa: usize = if (target_kind == 2)
        std.math.maxInt(usize)
    else
        GUEST_GPA_BASE;

    const res = if (is_write)
        transfer.copyToGuest(&pmp_space, gpa, &buf)
    else
        transfer.copyFromGuest(&pmp_space, &buf, gpa);

    const expected_err = if (target_kind == 2)
        (if (res) |_| false else |e| e == error.TranslationFailed)
    else
        (if (res) |_| false else |e| e == error.AccessDenied);

    ziguard.assert(
        expected_err,
        "INV-MEM-003: carveout, non-RAM hole, and GPA overflow are rejected",
    );
    ziguard.assert(
        window.proof.bytes.byte_arena.write_slices == 0 and
            window.proof.bytes.byte_arena.read_slices == 0,
        "INV-MEM-003: rejected transfers touch zero physical byte windows",
    );
    hal.proof.assertQuiescent();

    ziguard.cover(is_write and target_kind == 0);
    ziguard.cover(!is_write and target_kind == 0);
    ziguard.cover(is_write and target_kind == 1);
    ziguard.cover(!is_write and target_kind == 2);
}
