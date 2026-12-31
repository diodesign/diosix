// Pure policy, bounds, and state-machine decision kernels for immutable
// SHA-384-verified golden Steward snapshots (`core/guest/golden.zig`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const physmem = @import("../../physmem.zig");
const guest_mod = @import("../../guest.zig");
const sv39x4 = @import("../../../hardware/native/cpu/riscv64/sv39x4.zig");

const Sha384 = std.crypto.hash.sha2.Sha384;
const PTEFlags = sv39x4.PTEFlags;

pub const SHA384_LEN: usize = Sha384.digest_length;

pub const GoldenEntry = struct {
    gpa: usize,
    hpa: usize,
    flags: u64,
};

pub const ENTRIES_PER_BLOCK: usize =
    (physmem.PageSize - @sizeOf(?*anyopaque) - @sizeOf(usize)) /
    @sizeOf(GoldenEntry);

pub const RestoredBootState = struct {
    entry: usize,
    dtb: usize,
};

pub const GoldenError = error{
    GuestDying,
    MissingGoldenImage,
    GoldenIntegrityFailed,
    OutOfMemory,
    InvalidAddress,
    AccessDenied,
    NotSupported,
    MappingOverlap,
};

pub const CaptureAction = enum {
    already_sealed_noop,
    seal_existing_only,
    capture_fresh,
};

pub const ReloadAction = enum {
    wipe_and_fail_integrity,
    wipe_and_fail_missing,
    wipe_and_return_initial,
    wipe_and_reload_golden,
};

/// Decides the capture transition under lock, enforcing write-once immutability
/// once sealed and failing closed on dying guests (DSX-024).
pub fn planCaptureAction(
    state: guest_mod.GuestState,
    valid: bool,
    sealed: bool,
    lock_sealed: bool,
) error{GuestDying}!CaptureAction {
    if (state == .dying) return error.GuestDying;
    if (sealed) return .already_sealed_noop;
    if (valid and lock_sealed) return .seal_existing_only;
    return .capture_fresh;
}

/// Decides the reload transition under lock, failing closed on digest mismatch
/// or missing golden image under a sealed Charter (DSX-024).
pub fn planReloadAction(
    state: guest_mod.GuestState,
    has_golden: bool,
    digest_ok: bool,
    charter_sealed: bool,
) error{GuestDying}!ReloadAction {
    if (state == .dying) return error.GuestDying;
    if (has_golden and !digest_ok) return .wipe_and_fail_integrity;
    if (!has_golden and charter_sealed) return .wipe_and_fail_missing;
    if (!has_golden) return .wipe_and_return_initial;
    return .wipe_and_reload_golden;
}

/// Returns true iff `gpa` lies within the foreign child-memory aperture and
/// must NEVER be captured into a parent Steward's golden image.
pub fn isForeignMapGpa(gpa: usize) bool {
    const sbi_core = @import("../../sbi.zig");
    return gpa >= sbi_core.DIOSIX_CHILD_MEM_BASE and
        gpa < sbi_core.DIOSIX_CHILD_MEM_BASE +
            sbi_core.DIOSIX_CHILD_MEM_MAX_SIZE;
}

/// Strips the COW PTE flag so reloaded golden pages are owned cleanly.
pub fn sanitizeGoldenPteFlags(flags: u64) u64 {
    return flags & ~PTEFlags.cow;
}

/// Validates a `GoldenBlock.count` against block capacity to fail closed on
/// metadata corruption.
pub fn isValidBlockCount(count: usize) bool {
    return count <= ENTRIES_PER_BLOCK;
}

/// Overflow-safe flat/PMP RAM wipe byte length computation.
pub fn computeFlatWipeBytes(
    is_ram_allocated: bool,
    allocated_pages: usize,
    range_size: usize,
) usize {
    if (is_ram_allocated) {
        return std.math.mul(usize, allocated_pages, physmem.PageSize) catch 0;
    }
    return range_size;
}

/// Validates a flat/PMP golden page reload target and returns its exact
/// destination HPA, or `null` if out-of-bounds, unaligned, or overflowing.
pub fn validateFlatReloadTarget(
    gpa: usize,
    base_gpa: usize,
    range_size: usize,
    base_hpa: usize,
) ?usize {
    if (base_hpa == 0 or gpa < base_gpa) return null;
    const off = gpa - base_gpa;
    if ((off & (physmem.PageSize - 1)) != 0) return null;
    const end_off = std.math.add(usize, off, physmem.PageSize) catch
        return null;
    if (end_off > range_size) return null;
    return std.math.add(usize, base_hpa, off) catch null;
}

/// Advances a flat/PMP golden capture offset by one page without overflow.
pub fn hasFlatCapturePageAt(off: usize, range_size: usize) bool {
    const end_off = std.math.add(usize, off, physmem.PageSize) catch
        return false;
    return end_off <= range_size;
}

/// Maps Stage-2 mapping errors into the closed `GoldenError` set.
pub fn mapReloadMapError(err: anyerror) GoldenError {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidAddress => error.InvalidAddress,
        error.AccessDenied => error.AccessDenied,
        error.MappingOverlap => error.MappingOverlap,
        else => error.NotSupported,
    };
}

/// Constant-time SHA-384 digest equality check.
pub fn digestMatches(a: [SHA384_LEN]u8, b: [SHA384_LEN]u8) bool {
    return std.crypto.timing_safe.eql([SHA384_LEN]u8, a, b);
}

/// Transactional wipe-and-reload state-machine kernel (DSX-024): verifies
/// SHA-384 integrity before installing any page, enforces sealed-Charter
/// mandatory golden image presence, wipes dirty RAM before reload, and rolls
/// back partial reloads by re-wiping on any allocation or Stage-2 error.
pub fn wipeAndReloadWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
) GoldenError!RestoredBootState {
    const has_golden = Ops.isGoldenValid(ctx);
    const digest_ok = if (has_golden) Ops.verifyDigest(ctx) else false;
    const action = try planReloadAction(
        Ops.loadState(ctx),
        has_golden,
        digest_ok,
        Ops.isCharterSealed(ctx),
    );
    switch (action) {
        .wipe_and_fail_integrity => {
            Ops.wipeRam(ctx);
            return error.GoldenIntegrityFailed;
        },
        .wipe_and_fail_missing => {
            Ops.wipeRam(ctx);
            return error.MissingGoldenImage;
        },
        .wipe_and_return_initial => {
            Ops.wipeRam(ctx);
            return Ops.loadInitialBootState(ctx);
        },
        .wipe_and_reload_golden => {
            Ops.wipeRam(ctx);
            errdefer Ops.wipeRam(ctx);
            try Ops.reloadGoldenPages(ctx);
            Ops.invalidateTlbs(ctx);
            return Ops.loadGoldenBootState(ctx);
        },
    }
}

test "golden/policy declarations and core decisions" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectError(
        error.GuestDying,
        planCaptureAction(.dying, false, false, true),
    );
    try t.expectEqual(
        CaptureAction.already_sealed_noop,
        try planCaptureAction(.valid, true, true, false),
    );
    try t.expectEqual(
        ReloadAction.wipe_and_fail_integrity,
        try planReloadAction(.valid, true, false, false),
    );
    try t.expectEqual(
        ReloadAction.wipe_and_fail_missing,
        try planReloadAction(.valid, false, false, true),
    );
    try t.expectEqual(
        @as(?usize, null),
        validateFlatReloadTarget(
            std.math.maxInt(usize),
            0,
            std.math.maxInt(usize),
            0x8000_0000,
        ),
    );
}
