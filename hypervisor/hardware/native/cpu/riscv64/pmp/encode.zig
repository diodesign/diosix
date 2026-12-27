// Pure RISC-V Physical Memory Protection (PMP) TOR/NAPOT encoder & evaluator.
//
// Shared by `pmp.zig`, `pmp/shield.zig`, host unit tests, and CBMC proofs
// (`INV-PMP-001`) with zero HAL or hardware dependencies.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const PMPError = error{
    TooManyRegions,
    InvalidAlignment,
    InvalidFlags,
};

pub const PMPAccess = struct {
    pub const none: u8 = 0;
    pub const read: u8 = 1 << 0;
    pub const write: u8 = 1 << 1;
    pub const execute: u8 = 1 << 2;
    pub const rwx: u8 = read | write | execute;
    pub const tor: u8 = 1 << 3; // Top of Range mode (0x08)
    pub const na4: u8 = 2 << 3; // Naturally Aligned 4-byte mode (0x10)
    pub const napot: u8 = 3 << 3; // Naturally Aligned Power of Two (0x18)
    pub const mode_mask: u8 = 3 << 3; // Bits 4:3
    pub const locked: u8 = 1 << 7; // Lock entry (enforced in M-mode too)
    pub const rwx_mask: u8 = rwx;
    pub const tor_locked_rwx: u8 = rwx | tor | locked;
};

pub const PMP_ADDR_SHIFT: u6 = 2;
pub const PMP_ADDR_BITS: u6 = 54;
pub const PMP_ADDR_MASK: usize = (@as(usize, 1) << PMP_ADDR_BITS) - 1;
pub const PMP_GRANULE_BYTES: usize = 1 << PMP_ADDR_SHIFT;
pub const PMP_ALIGN_MASK: usize = PMP_GRANULE_BYTES - 1;
pub const ENTRIES_PER_PMPCFG: usize = 8;
pub const PMPCFG_ENTRY_BITS: usize = 8;
pub const PMPCFG_ENTRY_MASK: usize = 0xff;
pub const MAX_PMP_ADDR: usize = @as(usize, 1) << 56;
// RV64 pmpaddr CSRs implement 54 address bits (PA[55:2]); bits 63:54 are WARL
// zero, so the largest representable exclusive TOR top is (1 << 56) - 4.
pub const MAX_PMP_TOR_TOP: usize = MAX_PMP_ADDR - PMP_GRANULE_BYTES;

// Maximum number of PMP regions supported (7 TOR regions = 14 entries,
// leaving >= 2 entries so trailing NAPOT deny-all always fits).
pub const MAX_REGIONS: usize = 7;
pub const NUM_PMP_ENTRIES: usize = 16;

pub const Region = struct {
    base: usize,
    size: usize,
    flags: u8,
};

pub const EncodedPmp = struct {
    addrs: [NUM_PMP_ENTRIES]usize = @splat(0),
    cfgs: [NUM_PMP_ENTRIES]u8 = @splat(0),
    count: u8 = 0,
};

/// Rejects the RISC-V privileged-spec reserved `W=1, R=0` PMP permission
/// encoding. Permits `none` (0) for deny rules and all valid R/RW/RX/RWX/X.
pub fn isValidFlags(flags: u8) bool {
    const rwx = flags & PMPAccess.rwx_mask;
    return !((rwx & PMPAccess.write) != 0 and (rwx & PMPAccess.read) == 0);
}

/// Returns true iff `(base, size)` is a non-empty, 4-byte-aligned span whose
/// exclusive top fits within RV64's 54-bit `pmpaddr` TOR range.
pub inline fn isEncodableTorSpan(base: usize, size: usize) bool {
    return size != 0 and
        (base & PMP_ALIGN_MASK) == 0 and
        (size & PMP_ALIGN_MASK) == 0 and
        base <= MAX_PMP_TOR_TOP and
        size <= MAX_PMP_TOR_TOP and
        (base +% size) <= MAX_PMP_TOR_TOP;
}

/// Validates a PMP region for alignment, overflow, and legal RWX flags.
pub fn validateRegion(base: usize, size: usize, flags: u8) PMPError!void {
    if (!isValidFlags(flags)) return PMPError.InvalidFlags;
    const is_full_space = (base == 0 and size == std.math.maxInt(usize));
    if (!is_full_space and !isEncodableTorSpan(base, size)) {
        return PMPError.InvalidAlignment;
    }
}

fn sanitizeRwx(flags: u8) u8 {
    const rwx = flags & PMPAccess.rwx_mask;
    if ((rwx & PMPAccess.write) != 0 and (rwx & PMPAccess.read) == 0) {
        return PMPAccess.none;
    }
    return rwx;
}

/// Encodes up to `MAX_REGIONS` regions into hardware `pmpaddr`/`pmpcfg`
/// entries using fixed `[2*i, 2*i+1]` slot pairs per region. Never sets
/// `PMPAccess.locked`, strips reserved `W && !R` flags, and guarantees room
/// for the trailing NAPOT deny-all entry (`<= 15 <= 16` entries).
pub fn encode(regions: []const Region, append_deny_all: bool) EncodedPmp {
    var enc: EncodedPmp = .{};
    const n: usize = @min(regions.len, MAX_REGIONS);

    inline for (0..MAX_REGIONS) |i| {
        if (i < n) {
            const reg = regions[i];
            const safe_rwx = sanitizeRwx(reg.flags);
            if (reg.base == 0 and reg.size == std.math.maxInt(usize)) {
                enc.addrs[2 * i + 1] = std.math.maxInt(usize);
                enc.cfgs[2 * i + 1] = PMPAccess.napot | safe_rwx;
            } else if (isEncodableTorSpan(reg.base, reg.size)) {
                const top = reg.base +% reg.size;
                enc.addrs[2 * i] = reg.base >> PMP_ADDR_SHIFT;
                enc.addrs[2 * i + 1] = top >> PMP_ADDR_SHIFT;
                enc.cfgs[2 * i + 1] = PMPAccess.tor | safe_rwx;
            }
        }
    }

    var count: u8 = @intCast(n * 2);
    if (append_deny_all) {
        inline for (0..MAX_REGIONS + 1) |k| {
            if (n == k) {
                enc.addrs[2 * k] = std.math.maxInt(usize);
                enc.cfgs[2 * k] = PMPAccess.napot;
            }
        }
        count += 1;
    }

    enc.count = count;
    return enc;
}

/// Pure RV64 privileged-spec first-match PMP evaluator for 56-bit physical
/// address `addr`. Masks `pmpaddr` to RV64's 54 implemented bits (`PA[55:2]`).
/// Returns matched RWX bits (or `PMPAccess.none` on miss).
pub fn evalAccess(enc: *const EncodedPmp, addr: usize) u8 {
    const addr_g = (addr >> PMP_ADDR_SHIFT) & PMP_ADDR_MASK;
    var prev_addr: usize = 0;

    inline for (0..NUM_PMP_ENTRIES) |i| {
        if (i < enc.count) {
            const cfg = enc.cfgs[i];
            const cur = enc.addrs[i] & PMP_ADDR_MASK;
            const mode = cfg & PMPAccess.mode_mask;
            const matched = switch (mode) {
                PMPAccess.none => false,
                PMPAccess.tor => prev_addr <= addr_g and addr_g < cur,
                PMPAccess.na4 => addr_g == cur,
                PMPAccess.napot => if (cur == PMP_ADDR_MASK)
                    true
                else blk: {
                    // RISC-V NAPOT identity: trailing ones up to first 0-bit
                    // match `cur ^ (cur +% 1)`.
                    const mask = ~(cur ^ (cur +% 1));
                    break :blk (addr_g & mask) == (cur & mask);
                },
                else => unreachable,
            };
            if (matched) return cfg & PMPAccess.rwx_mask;
            prev_addr = cur;
        }
    }
    return PMPAccess.none;
}

/// Pure executable invariant predicate for an encoded PMP table (INV-PMP-001).
pub fn satisfiesEncodedInvariant(
    enc: *const EncodedPmp,
    append_deny_all: bool,
) bool {
    if (enc.count > NUM_PMP_ENTRIES) return false;
    const valid_bits: u8 = PMPAccess.rwx_mask | PMPAccess.mode_mask;
    inline for (0..NUM_PMP_ENTRIES) |i| {
        if (i < enc.count) {
            const cfg = enc.cfgs[i];
            if ((cfg & PMPAccess.locked) != 0) return false;
            if ((cfg & ~valid_bits) != 0) return false;
            if (!isValidFlags(cfg)) return false;
            const is_full_napot = (cfg & PMPAccess.mode_mask) ==
                PMPAccess.napot and enc.addrs[i] == std.math.maxInt(usize);
            if (!is_full_napot and (enc.addrs[i] & ~PMP_ADDR_MASK) != 0) {
                return false;
            }
        } else {
            if (enc.cfgs[i] != 0 or enc.addrs[i] != 0) return false;
        }
    }
    if (append_deny_all) {
        if (enc.count == 0) return false;
        const last = enc.count - 1;
        if (enc.addrs[last] != std.math.maxInt(usize)) return false;
        if (enc.cfgs[last] != PMPAccess.napot) return false;
    }
    return true;
}

test "pmp/encode: validates W&&!R, encodes TOR/NAPOT, and evaluates priority" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expectError(
        PMPError.InvalidFlags,
        validateRegion(0x8000_0000, 0x1000, PMPAccess.write),
    );
    try t.expectError(
        PMPError.InvalidFlags,
        validateRegion(
            0x8000_0000,
            0x1000,
            PMPAccess.write | PMPAccess.execute,
        ),
    );
    try validateRegion(0x8000_0000, 0x1000, PMPAccess.none);
    try validateRegion(0x8000_0000, 0x1000, PMPAccess.rwx);

    const regs = [_]Region{
        .{ .base = 0x8000_0000, .size = 0x20_0000, .flags = PMPAccess.none },
        .{ .base = 0x8020_0000, .size = 0x10_0000, .flags = PMPAccess.rwx },
    };
    const enc = encode(&regs, true);
    try t.expect(satisfiesEncodedInvariant(&enc, true));
    try t.expectEqual(@as(u8, 5), enc.count);
    try t.expectEqual(PMPAccess.none, evalAccess(&enc, 0x8000_0000));
    try t.expectEqual(PMPAccess.rwx, evalAccess(&enc, 0x8020_0000));
    try t.expectEqual(PMPAccess.none, evalAccess(&enc, 0x8030_0000));

    // RV64 54-bit pmpaddr boundary: top > MAX_PMP_TOR_TOP must be rejected.
    try t.expectError(
        PMPError.InvalidAlignment,
        validateRegion(MAX_PMP_ADDR - 4, 4, PMPAccess.none),
    );
    try t.expectError(
        PMPError.InvalidAlignment,
        validateRegion(MAX_PMP_ADDR, 0x1000, PMPAccess.none),
    );
    try validateRegion(MAX_PMP_TOR_TOP - 4, 4, PMPAccess.none);
    const hi_regs = [_]Region{
        .{
            .base = MAX_PMP_TOR_TOP - 4,
            .size = 4,
            .flags = PMPAccess.none,
        },
        .{ .base = 0, .size = std.math.maxInt(usize), .flags = PMPAccess.rwx },
    };
    const hi_enc = encode(&hi_regs, false);
    try t.expect(satisfiesEncodedInvariant(&hi_enc, false));
    try t.expectEqual(PMPAccess.none, evalAccess(&hi_enc, MAX_PMP_TOR_TOP - 4));
    try t.expectEqual(PMPAccess.rwx, evalAccess(&hi_enc, MAX_PMP_TOR_TOP));

    // Verify NAPOT mask identity on 8-byte and 16-byte regions.
    var napot_enc: EncodedPmp = .{ .count = 2 };
    // 8-byte [0x1000, 0x1008)
    napot_enc.addrs[0] = (0x1000 >> PMP_ADDR_SHIFT) | 0;
    napot_enc.cfgs[0] = PMPAccess.napot | PMPAccess.read;
    // 16-byte [0x2000, 0x2010)
    napot_enc.addrs[1] = (0x2000 >> PMP_ADDR_SHIFT) | 1;
    napot_enc.cfgs[1] = PMPAccess.napot | PMPAccess.rwx;
    try t.expectEqual(PMPAccess.read, evalAccess(&napot_enc, 0x1000));
    try t.expectEqual(PMPAccess.read, evalAccess(&napot_enc, 0x1007));
    try t.expectEqual(PMPAccess.none, evalAccess(&napot_enc, 0x1008));
    try t.expectEqual(PMPAccess.rwx, evalAccess(&napot_enc, 0x2000));
    try t.expectEqual(PMPAccess.rwx, evalAccess(&napot_enc, 0x200f));
    try t.expectEqual(PMPAccess.none, evalAccess(&napot_enc, 0x2010));
}
