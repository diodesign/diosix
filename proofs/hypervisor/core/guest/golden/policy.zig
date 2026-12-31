// Formal verification proofs for golden Steward image policy bounds,
// foreign/carveout exclusion, flat reload bounds, and SHA-384 digest matching
// (`hypervisor/core/guest/golden/policy.zig` & `golden.zig`, INV-GLD-001..006).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const common = @import("models").sv39x4.Platform(hv);
const guest = hv.guest;
const golden = hv.guest_golden;
const policy = hv.guest_golden_policy;
const physmem = hv.physmem;
const sbi_core = hv.sbi;
const sv39x4 = hv.sv39x4;

pub const panic = ziguard.panic;
pub const diosix_proof_harness = true;

pub export fn proof_golden_policy_bounds_and_flags() void {
    // 1. GoldenBlock capacity fits strictly within a 4 KiB physical page.
    ziguard.assert(
        policy.ENTRIES_PER_BLOCK > 0 and
            policy.ENTRIES_PER_BLOCK * @sizeOf(policy.GoldenEntry) +
                @sizeOf(?*anyopaque) + @sizeOf(usize) <= physmem.PageSize,
        "INV-GLD-005: GoldenBlock entries fit strictly within one 4 KiB page",
    );
    const blk_cnt = ziguard.any(usize);
    ziguard.assert(
        policy.isValidBlockCount(blk_cnt) ==
            (blk_cnt <= policy.ENTRIES_PER_BLOCK),
        "INV-GLD-005: isValidBlockCount rejects corrupted counts > capacity",
    );

    // 2. End-to-end security properties of capture & reload planners.
    const gst = ziguard.any(guest.GuestState);
    const valid = ziguard.any(bool);
    const sealed = ziguard.any(bool);
    const lock_sealed = ziguard.any(bool);
    const cap_res = policy.planCaptureAction(gst, valid, sealed, lock_sealed);
    if (gst == .dying) {
        ziguard.assert(
            if (cap_res) |_| false else |e| e == error.GuestDying,
            "INV-GLD-001: dying Steward never captures or seals",
        );
    } else {
        const act = cap_res catch unreachable;
        ziguard.assert(
            !sealed or act == .already_sealed_noop,
            "INV-GLD-001: sealed snapshot is strictly write-once",
        );
        ziguard.assert(
            !(valid and lock_sealed) or act != .capture_fresh,
            "INV-GLD-001: locking valid image never overwrites existing image",
        );
    }

    const digest_ok = ziguard.any(bool);
    const charter_sealed = ziguard.any(bool);
    const rel_res = policy.planReloadAction(
        gst,
        valid,
        digest_ok,
        charter_sealed,
    );
    if (gst == .dying) {
        ziguard.assert(
            if (rel_res) |_| false else |e| e == error.GuestDying,
            "INV-GLD-002: dying Steward fails closed on reload",
        );
    } else {
        const act = rel_res catch unreachable;
        ziguard.assert(
            act != .wipe_and_reload_golden or (valid and digest_ok),
            "INV-GLD-002: golden reload requires valid image AND intact digest",
        );
        ziguard.assert(
            !(valid and !digest_ok) or act == .wipe_and_fail_integrity,
            "INV-GLD-002: corrupt digest always wipes and fails integrity",
        );
        ziguard.assert(
            !(charter_sealed and !valid) or act == .wipe_and_fail_missing,
            "INV-GLD-002: sealed Charter forbids reset without golden image",
        );
    }

    // 3. Foreign child-memory aperture, carveout exclusion, & COW strip.
    common.setupProofPlatform(null);
    const gpa = ziguard.any(usize);
    const hpa = ziguard.any(usize);
    const in_foreign = policy.isForeignMapGpa(gpa);
    ziguard.assert(
        in_foreign == (gpa >= sbi_core.DIOSIX_CHILD_MEM_BASE and
            gpa < sbi_core.DIOSIX_CHILD_MEM_BASE +
                sbi_core.DIOSIX_CHILD_MEM_MAX_SIZE),
        "INV-GLD-004: isForeignMapGpa matches exact child-memory aperture",
    );
    const cap_page = golden.shouldCapturePage(gpa, hpa);
    if (in_foreign) {
        ziguard.assert(
            !cap_page,
            "INV-GLD-004: foreign child-memory pages are never captured",
        );
    }
    if (hpa >= common.PROOF_HV_BASE and
        hpa < common.PROOF_HV_BASE + common.PROOF_CARVEOUT_SIZE)
    {
        ziguard.assert(
            !cap_page,
            "INV-GLD-004: hypervisor carveout pages are never captured",
        );
    }

    const raw_flags = ziguard.any(u64);
    const clean_flags = policy.sanitizeGoldenPteFlags(raw_flags);
    ziguard.assert(
        (clean_flags & sv39x4.PTEFlags.cow) == 0 and
            (clean_flags & ~sv39x4.PTEFlags.cow) ==
                (raw_flags & ~sv39x4.PTEFlags.cow),
        "INV-GLD-004: sanitizeGoldenPteFlags strips COW bit only",
    );

    // 4. Flat wipe bytes & reload/capture offset bounds across full usize.
    const alloc_flag = ziguard.any(bool);
    const alloc_pages = ziguard.any(usize);
    const range_size = ziguard.any(usize);
    const wipe_bytes = policy.computeFlatWipeBytes(
        alloc_flag,
        alloc_pages,
        range_size,
    );
    if (alloc_flag) {
        const prod = std.math.mul(usize, alloc_pages, physmem.PageSize) catch 0;
        ziguard.assert(
            wipe_bytes == prod,
            "INV-GLD-006: computeFlatWipeBytes returns 0 on mul overflow",
        );
    } else {
        ziguard.assert(
            wipe_bytes == range_size,
            "INV-GLD-006: unallocated flat wipe uses range_size",
        );
    }

    const base_gpa = ziguard.any(usize);
    const base_hpa = ziguard.any(usize);
    const dst_opt = policy.validateFlatReloadTarget(
        gpa,
        base_gpa,
        range_size,
        base_hpa,
    );
    if (dst_opt) |dst| {
        const off = gpa - base_gpa;
        ziguard.assert(
            base_hpa != 0 and gpa >= base_gpa and
                (off & (physmem.PageSize - 1)) == 0 and
                off <= range_size and range_size - off >= physmem.PageSize and
                dst == base_hpa + off and dst >= base_hpa,
            "INV-GLD-003: validateFlatReloadTarget ensures aligned HPA",
        );
    }
    const off_in = ziguard.any(usize);
    if (policy.hasFlatCapturePageAt(off_in, range_size)) {
        ziguard.assert(
            off_in <= range_size and range_size - off_in >= physmem.PageSize,
            "INV-GLD-003: hasFlatCapturePageAt guarantees overflow-free page",
        );
    }

    // 5. Symbolic SHA-384 digest equality with arbitrary byte & bit flip.
    var d1: [policy.SHA384_LEN]u8 = undefined;
    for (0..policy.SHA384_LEN) |i| d1[i] = ziguard.any(u8);
    var d2 = d1;
    const flip_idx = ziguard.anyRange(usize, 0, policy.SHA384_LEN - 1);
    const flip_mask = ziguard.any(u8);
    d2[flip_idx] ^= flip_mask;
    ziguard.assert(
        policy.digestMatches(d1, d2) == (flip_mask == 0),
        "INV-GLD-005: digestMatches detects any bit corruption in any byte",
    );
    ziguard.assert(
        policy.mapReloadMapError(error.OutOfMemory) == error.OutOfMemory and
            policy.mapReloadMapError(error.MappingOverlap) ==
                error.MappingOverlap and
            policy.mapReloadMapError(error.InvalidAddress) ==
                error.InvalidAddress and
            policy.mapReloadMapError(error.AccessDenied) ==
                error.AccessDenied and
            policy.mapReloadMapError(error.Unexpected) == error.NotSupported,
        "INV-GLD-005: mapReloadMapError maps unknown errors fail-closed",
    );

    ziguard.cover(cap_page);
    ziguard.cover(!cap_page and in_foreign);
    ziguard.cover(dst_opt != null);
    ziguard.cover(dst_opt == null and base_hpa != 0 and gpa >= base_gpa);
    ziguard.cover(flip_mask != 0);
    ziguard.cover(flip_mask == 0);
}
