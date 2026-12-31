// Formal verification proofs for host MMIO passthrough, DMA-trust gate,
// exclusive cross-guest ownership, and teardown
// (`hypervisor/core/passthrough.zig`, INV-PAS-006..009).
//
// Proves `resetForTest`, `overlapsHostForbiddenSpan`,
// `overlapsChildForbiddenSpan`, `executeMapChildMmio`,
// `hasAnyMappedMmioRegions`, and `releaseAllForGuestSpace` directly on live
// `vm.GuestSpace` + `sv39x4` + `window.proof` + `hal.proof`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const sbi_iface = @import("interface").sbi;
const common = @import("models").sv39x4.Platform(hv);
const hal = hv.hal;
const vm = hv.vm;
const sbi_core = hv.sbi;
const sv39x4 = hv.sv39x4;
const passthrough = hv.passthrough;
const iommu = hv.passthrough_iommu;
const window = hv.physmem_window;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

const PAGE_SIZE: usize = window.PAGE_SIZE;
const MMIO_PA: u64 = 0x3000_0000;
const MMIO_GPA: u64 = 0x3000_0000;
const CID_CHILD1: u64 = 2;
const CID_CHILD2: u64 = 3;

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

fn baseReq(child_id: usize) passthrough.MapChildMmioCtx {
    return .{
        .parent_trusted = true,
        .parent_can_delegate = true,
        .child_found = true,
        .child_is_direct = true,
        .child_id = child_id,
        .child_state_valid = true,
        .child_dma_trusted = true,
        .child_arch = .riscv64,
        .dma_permitted = true,
        .charter_sealed_or_sealing = false,
    };
}

pub export fn proof_passthrough_auth_and_query_ram() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);
    passthrough.resetForTest();

    var child_sp = vm.GuestSpace.initPaging(
        dummyAllocator(),
        false,
        0x8030_0000,
        0x8030_0000,
        PAGE_SIZE,
    ) catch unreachable;

    const parent_trusted = ziguard.any(bool);
    const parent_can_del = ziguard.any(bool);
    const child_dma = ziguard.any(bool);
    const child_conf = ziguard.any(bool);
    const child_jailed = ziguard.any(bool);
    const child_ram_alloc = ziguard.any(bool);
    const bad_flags = ziguard.any(bool);

    child_sp.is_ram_allocated = child_ram_alloc;
    var req = baseReq(2);
    req.parent_trusted = parent_trusted;
    req.parent_can_delegate = parent_can_del;
    req.child_dma_trusted = child_dma;
    req.child_confidential_locked = child_conf;
    req.child_jailed = child_jailed;

    const F = sbi_iface.MmioPassFlags;
    var args = sbi_iface.MapChildMmioArgs{
        .child_id = CID_CHILD1,
        .flags = if (bad_flags) (F.QUERY_RAM | F.READ_ONLY) else F.QUERY_RAM,
    };

    const out = passthrough.executeMapChildMmio(req, &args, &child_sp, null);
    const can_del = parent_trusted and parent_can_del;
    if (!can_del or child_conf or child_jailed) {
        ziguard.assert(
            out.err == sbi_core.SBI_ERR_DENIED and out.record_violation and
                !out.writeback_args,
            "INV-PAS-006: untrusted/confidential/jailed QUERY_RAM is denied",
        );
    } else if (bad_flags) {
        ziguard.assert(
            out.err == sbi_core.SBI_ERR_INVALID_PARAM and !out.writeback_args,
            "INV-PAS-006: QUERY_RAM combined with other flags is rejected",
        );
    } else {
        const want_hpa: u64 = if (child_dma and child_ram_alloc)
            0x8030_0000
        else
            0;
        ziguard.assert(
            out.err == sbi_core.SBI_SUCCESS and out.writeback_args and
                args.host_pa == want_hpa and args.child_gpa == 0x8030_0000 and
                args.size == PAGE_SIZE,
            "INV-PAS-006: QUERY_RAM discloses HPA iff DMA_TRUSTED & RAM alloc",
        );
    }

    ziguard.assert(
        !iommu.hostHasHardwareIommu(),
        "INV-PAS-006: hostHasHardwareIommu fails closed by default",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(out.err == sbi_core.SBI_SUCCESS and child_dma and
        child_ram_alloc);
    ziguard.cover(out.err == sbi_core.SBI_SUCCESS and !child_dma);
    ziguard.cover(out.err == sbi_core.SBI_ERR_DENIED and child_conf);
    ziguard.cover(out.err == sbi_core.SBI_ERR_INVALID_PARAM);
}

fn runCase(
    req: passthrough.MapChildMmioCtx,
    host_pa: u64,
    child_gpa: u64,
    size: u64,
    flags: u64,
    sp: *vm.GuestSpace,
) passthrough.MapMmioOutcome {
    var a = sbi_iface.MapChildMmioArgs{
        .child_id = CID_CHILD1,
        .host_pa = host_pa,
        .child_gpa = child_gpa,
        .size = size,
        .flags = flags,
    };
    return passthrough.executeMapChildMmio(req, &a, sp, null);
}

pub export fn proof_passthrough_bounds_and_denylist() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);
    passthrough.resetForTest();

    iommu.registerAssignableMmio(MMIO_PA, 2 * PAGE_SIZE);
    iommu.activateFdtAllowlist();

    var child_sp = vm.GuestSpace.initPaging(
        dummyAllocator(),
        false,
        0x8030_0000,
        0x8030_0000,
        PAGE_SIZE,
    ) catch unreachable;

    const F = sbi_iface.MmioPassFlags;
    const case_id = ziguard.anyRange(u8, 0, 7);
    const out: passthrough.MapMmioOutcome = switch (case_id) {
        0 => runCase(
            baseReq(2),
            MMIO_PA,
            MMIO_GPA,
            PAGE_SIZE,
            ~F.VALID_MASK,
            &child_sp,
        ),
        1 => runCase(
            baseReq(2),
            MMIO_PA,
            MMIO_GPA,
            0,
            F.DMA_TRUSTED,
            &child_sp,
        ),
        2 => runCase(
            baseReq(2),
            MMIO_PA + 4,
            MMIO_GPA,
            PAGE_SIZE,
            F.DMA_TRUSTED,
            &child_sp,
        ),
        3 => runCase(
            baseReq(2),
            MMIO_PA,
            sv39x4.MAX_GPA,
            PAGE_SIZE,
            F.DMA_TRUSTED,
            &child_sp,
        ),
        4 => blk: {
            var r = baseReq(2);
            r.child_arch = .riscv32;
            break :blk runCase(
                r,
                MMIO_PA,
                MMIO_GPA,
                PAGE_SIZE,
                F.DMA_TRUSTED,
                &child_sp,
            );
        },
        5 => blk: {
            var r = baseReq(2);
            r.child_dma_trusted = false;
            break :blk runCase(
                r,
                MMIO_PA,
                MMIO_GPA,
                PAGE_SIZE,
                F.READ_ONLY,
                &child_sp,
            );
        },
        6 => runCase(baseReq(2), MMIO_PA, MMIO_GPA, PAGE_SIZE, 0, &child_sp),
        else => blk: {
            var r = baseReq(2);
            r.charter_sealed_or_sealing = true;
            break :blk runCase(
                r,
                MMIO_PA,
                MMIO_GPA,
                PAGE_SIZE,
                F.DMA_TRUSTED,
                &child_sp,
            );
        },
    };
    if (case_id <= 3) {
        ziguard.assert(
            out.err == sbi_core.SBI_ERR_INVALID_PARAM,
            "INV-PAS-007: invalid flags/size/align/GPA gives INVALID_PARAM",
        );
    } else if (case_id == 4) {
        ziguard.assert(
            out.err == sbi_core.SBI_ERR_NOT_SUPPORTED,
            "INV-PAS-007: non-RV64 passthrough fails with NOT_SUPPORTED",
        );
    } else {
        ziguard.assert(
            out.err == sbi_core.SBI_ERR_DENIED,
            "INV-PAS-007: DMA gate & sealed charter fail closed",
        );
    }
    ziguard.assert(
        !passthrough.hasAnyMappedMmioRegions(),
        "INV-PAS-007: rejected passthrough never activates any MMIO slot",
    );

    // Exhaustive host & child forbidden MMIO denylist checks.
    const deny_pa: u64 = switch (ziguard.anyRange(u8, 0, 5)) {
        0 => common.PROOF_HV_BASE,
        1 => common.PROOF_RAM_BASE,
        2 => common.PROOF_CLINT_BASE,
        3 => common.PROOF_PLIC_BASE,
        4 => common.PROOF_UART_BASE,
        else => 0x5000_0000, // Outside FDT allowlist.
    };
    const child_deny_gpa: u64 = switch (ziguard.anyRange(u8, 0, 3)) {
        0 => 0x8030_0000, // Child RAM
        1 => passthrough.VIRT_CLINT_BASE,
        2 => passthrough.VIRT_PLIC_BASE,
        else => passthrough.VIRT_MMIO_BASE,
    };
    ziguard.assert(
        passthrough.overlapsHostForbiddenSpan(
            0x8050_0000,
            PAGE_SIZE,
            0,
            0,
            deny_pa,
            PAGE_SIZE,
        ) and passthrough.overlapsHostForbiddenSpan(
            0x8050_0000,
            PAGE_SIZE,
            0,
            0,
            0x8050_0000,
            PAGE_SIZE,
        ) and !passthrough.overlapsHostForbiddenSpan(
            0x8050_0000,
            PAGE_SIZE,
            0,
            0,
            MMIO_PA,
            PAGE_SIZE,
        ),
        "INV-PAS-007: host denylist blocks HV/RAM/CLINT/PLIC/UART & unallowed",
    );
    ziguard.assert(
        passthrough.overlapsChildForbiddenSpan(
            0x8030_0000,
            PAGE_SIZE,
            child_deny_gpa,
            PAGE_SIZE,
        ) and !passthrough.overlapsChildForbiddenSpan(
            0x8030_0000,
            PAGE_SIZE,
            MMIO_GPA,
            PAGE_SIZE,
        ),
        "INV-PAS-007: child denylist blocks child RAM & virtual devices",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(case_id == 0);
    ziguard.cover(case_id == 4);
    ziguard.cover(case_id == 5);
    ziguard.cover(case_id == 7);
}

pub export fn proof_passthrough_exclusive_ownership() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);
    passthrough.resetForTest();

    iommu.registerAssignableMmio(MMIO_PA, 2 * PAGE_SIZE);
    iommu.activateFdtAllowlist();

    var sp1 = vm.GuestSpace.initPaging(dummyAllocator(), false, 0, 0, 0) catch
        unreachable;
    var sp2 = vm.GuestSpace.initPaging(dummyAllocator(), false, 0, 0, 0) catch
        unreachable;

    const F = sbi_iface.MmioPassFlags;
    const r1_ro = ziguard.any(bool);
    const r2_ro = ziguard.any(bool);

    var args1 = sbi_iface.MapChildMmioArgs{
        .child_id = CID_CHILD1,
        .host_pa = MMIO_PA,
        .child_gpa = MMIO_GPA,
        .size = PAGE_SIZE,
        .flags = if (r1_ro) F.READ_ONLY else F.DMA_TRUSTED,
    };
    const out1 = passthrough.executeMapChildMmio(
        baseReq(2),
        &args1,
        &sp1,
        null,
    );
    ziguard.assert(
        out1.err == sbi_core.SBI_SUCCESS and
            passthrough.hasAnyMappedMmioRegions(),
        "INV-PAS-008: valid assignable MMIO map succeeds & marks active",
    );
    const tr1 = sp1.translateGPA(@intCast(MMIO_GPA));
    ziguard.assert(
        (tr1 catch unreachable) == @as(usize, @intCast(MMIO_PA)),
        "INV-PAS-008: mapped MMIO GPA translates to exact host PA",
    );

    // Cross-guest overlap on same host_pa: exclusive unless BOTH read-only.
    var args2 = sbi_iface.MapChildMmioArgs{
        .child_id = CID_CHILD2,
        .host_pa = MMIO_PA,
        .child_gpa = MMIO_GPA,
        .size = PAGE_SIZE,
        .flags = if (r2_ro) F.READ_ONLY else F.DMA_TRUSTED,
    };
    const out2 = passthrough.executeMapChildMmio(
        baseReq(3),
        &args2,
        &sp2,
        null,
    );
    if (!r1_ro or !r2_ro) {
        ziguard.assert(
            out2.err == sbi_core.SBI_ERR_ALREADY_AVAILABLE,
            "INV-PAS-008: writable host MMIO is mutually exclusive across VMs",
        );
    } else {
        ziguard.assert(
            out2.err == sbi_core.SBI_SUCCESS,
            "INV-PAS-008: shared read-only MMIO across guests is permitted",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(!r1_ro and !r2_ro);
    ziguard.cover(r1_ro and !r2_ro);
    ziguard.cover(!r1_ro and r2_ro);
    ziguard.cover(r1_ro and r2_ro);
}

pub export fn proof_passthrough_release_and_reclaim() void {
    hal.proof.initHavoc();
    window.proof.reset();
    common.setupProofPlatform(null);
    passthrough.resetForTest();

    iommu.registerAssignableMmio(MMIO_PA, 2 * PAGE_SIZE);
    iommu.activateFdtAllowlist();

    var sp1 = vm.GuestSpace.initPaging(dummyAllocator(), false, 0, 0, 0) catch
        unreachable;

    const F = sbi_iface.MmioPassFlags;
    var args1 = sbi_iface.MapChildMmioArgs{
        .child_id = CID_CHILD1,
        .host_pa = MMIO_PA,
        .child_gpa = MMIO_GPA,
        .size = PAGE_SIZE,
        .flags = F.DMA_TRUSTED,
    };
    const out1 = passthrough.executeMapChildMmio(
        baseReq(2),
        &args1,
        &sp1,
        null,
    );
    ziguard.assert(
        out1.err == sbi_core.SBI_SUCCESS and
            passthrough.hasAnyMappedMmioRegions(),
        "INV-PAS-009: MMIO region activates before teardown",
    );

    const sd_before = hal.proof.state.remote_shootdown_count;
    const release_other = ziguard.any(bool);
    if (release_other) {
        passthrough.releaseAllForGuestSpace(99, &sp1);
        const still = sp1.translateGPA(@intCast(MMIO_GPA));
        ziguard.assert(
            (still catch unreachable) == @as(usize, @intCast(MMIO_PA)) and
                passthrough.hasAnyMappedMmioRegions() and
                hal.proof.state.remote_shootdown_count == sd_before,
            "INV-PAS-009: releasing foreign guest leaves owner MMIO intact",
        );
    } else {
        passthrough.releaseAllForGuestSpace(2, &sp1);
        const tr_after = sp1.translateGPA(@intCast(MMIO_GPA));
        ziguard.assert(
            (if (tr_after) |_| false else |e| e == error.TranslationFailed) and
                hal.proof.state.remote_shootdown_count > sd_before and
                !passthrough.hasAnyMappedMmioRegions(),
            "INV-PAS-009: releaseAllForGuestSpace unmaps, shoots down & clears",
        );
    }

    hal.proof.assertQuiescent();

    ziguard.cover(release_other);
    ziguard.cover(!release_other);
}
