// RISC-V Physical Memory Protection (PMP) management.
// Used as a fallback for guest isolation when the H-extension is missing, and
// for defense-in-depth M-mode shielding when the H-extension is present.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const hal = @import("../../../../core/hal.zig");

pub const encode = @import("pmp/encode.zig");
pub const shield = @import("pmp/shield.zig");

pub const PMPError = encode.PMPError;
pub const PMPAccess = encode.PMPAccess;
pub const PMP_ADDR_SHIFT = encode.PMP_ADDR_SHIFT;
pub const PMP_GRANULE_BYTES = encode.PMP_GRANULE_BYTES;
pub const PMP_ALIGN_MASK = encode.PMP_ALIGN_MASK;
pub const ENTRIES_PER_PMPCFG = encode.ENTRIES_PER_PMPCFG;
pub const PMPCFG_ENTRY_BITS = encode.PMPCFG_ENTRY_BITS;
pub const PMPCFG_ENTRY_MASK = encode.PMPCFG_ENTRY_MASK;
pub const Region = encode.Region;
pub const MAX_REGIONS = encode.MAX_REGIONS;
pub const NUM_PMP_ENTRIES = encode.NUM_PMP_ENTRIES;
pub const EncodedPmp = encode.EncodedPmp;

/// Encodes `regions` through the verified pure encoder and writes every
/// hardware `pmpaddr` / `pmpcfg` entry through the HAL.
pub fn applyRegions(
    regions: []const Region,
    append_deny_all: bool,
    flush_sfence: bool,
) void {
    const enc = encode.encode(regions, append_deny_all);
    hal.clearAllPmp();
    inline for (0..NUM_PMP_ENTRIES) |i| {
        if (i < enc.count) {
            const idx: hal.PmpIndex = @intCast(i);
            hal.writePmpAddr(idx, enc.addrs[i]);
            hal.writePmpCfg(idx, enc.cfgs[i]);
        }
    }
    if (flush_sfence) hal.sfenceVma();
}

pub const PMPConfig = struct {
    regions: std.ArrayList(Region),
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator) !PMPConfig {
        return PMPConfig{
            .regions = std.ArrayList(Region).empty,
            .allocator = allocator,
        };
    }

    pub fn deinit(self: *PMPConfig) void {
        self.regions.deinit(self.allocator);
    }

    pub fn addRegion(
        self: *PMPConfig,
        base: usize,
        size: usize,
        flags: u8,
    ) !void {
        if (self.regions.items.len >= MAX_REGIONS) {
            return PMPError.TooManyRegions;
        }
        try encode.validateRegion(base, size, flags);
        try self.regions.append(self.allocator, .{
            .base = base,
            .size = size,
            .flags = flags,
        });
    }

    /// Applies this PMP configuration to the current physical core with a
    /// trailing NAPOT deny-all entry and `sfence.vma`.
    pub fn apply(self: *PMPConfig) void {
        applyRegions(self.regions.items, true, true);
    }
};

test "PMP configuration regions, capacity limits, and HAL shadow apply" {
    _ = encode;
    _ = shield;
    std.testing.refAllDecls(@This());
    const testing = std.testing;

    hal.mock.reset();
    defer hal.mock.reset();

    var config = try PMPConfig.init(testing.allocator);
    defer config.deinit();

    try testing.expectEqual(@as(usize, 0), config.regions.items.len);

    var i: usize = 0;
    while (i < MAX_REGIONS) : (i += 1) {
        try config.addRegion(
            0x8000_0000 + (i * 0x10_0000),
            0x10_0000,
            PMPAccess.rwx,
        );
    }

    try testing.expectEqual(MAX_REGIONS, config.regions.items.len);
    try testing.expectError(
        error.TooManyRegions,
        config.addRegion(0x9000_0000, 0x10_0000, PMPAccess.rwx),
    );

    const reg0 = config.regions.items[0];
    try testing.expectEqual(@as(usize, 0x8000_0000), reg0.base);
    try testing.expectEqual(@as(usize, 0x10_0000), reg0.size);
    try testing.expectEqual(PMPAccess.rwx, reg0.flags);

    // Enforce 4-byte PMP granularity and legal flags, while permitting the
    // full-address-space NAPOT sentinel (0, maxInt(usize)).
    var align_cfg = try PMPConfig.init(testing.allocator);
    defer align_cfg.deinit();
    try testing.expectError(
        PMPError.InvalidAlignment,
        align_cfg.addRegion(0x8000_0001, 0x1000, PMPAccess.rwx),
    );
    try testing.expectError(
        PMPError.InvalidAlignment,
        align_cfg.addRegion(0x8000_0000, 0x1002, PMPAccess.rwx),
    );
    try testing.expectError(
        PMPError.InvalidAlignment,
        align_cfg.addRegion(0x8000_0000, 0, PMPAccess.rwx),
    );
    try testing.expectError(
        PMPError.InvalidAlignment,
        align_cfg.addRegion(std.math.maxInt(usize) - 3, 8, PMPAccess.rwx),
    );
    try testing.expectError(
        PMPError.InvalidFlags,
        align_cfg.addRegion(0x8000_0000, 0x1000, PMPAccess.write),
    );
    try align_cfg.addRegion(0, std.math.maxInt(usize), PMPAccess.rwx);
    try testing.expectEqual(@as(usize, 1), align_cfg.regions.items.len);

    align_cfg.apply();
    try testing.expect(hal.mock.pmpHasAllMemRwx());
    try testing.expectEqual(@as(usize, 1), hal.mock.pmpApplyCount());
    try testing.expectEqual(
        @as(usize, 1),
        hal.mock.state.sfence_vma_count.load(.acquire),
    );
}
