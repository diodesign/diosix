// RISC-V Physical Memory Protection (PMP) management.
// Used as a fallback for guest isolation when the H-extension is missing.
//
// PMP uses Top-of-Range (TOR) mode which requires two entries per region:
// entry N = base address, entry N+1 = top address with TOR config.
// Typical hardware provides 16 PMP entries, so we support up to 7 regions
// (14 entries) plus one region reserved for the deny-all default.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const riscv = @import("mod.zig");

const is_test = builtin.is_test;

pub var test_apply_count = std.atomic.Value(usize).init(0);
pub var test_last_applied_had_all_mem = std.atomic.Value(bool).init(false);

pub const PMPError = error{
    TooManyRegions,
    InvalidAlignment,
};

pub const PMPAccess = struct {
    pub const none: u8 = 0;
    pub const read: u8 = 1 << 0;
    pub const write: u8 = 1 << 1;
    pub const execute: u8 = 1 << 2;
    pub const rwx: u8 = read | write | execute;
    pub const tor: u8 = 1 << 3; // Top of Range mode
    pub const napot: u8 = 3 << 3; // Naturally Aligned Power of Two mode (0x18)
    pub const locked: u8 = 1 << 7; // Lock entry (enforced in M-mode too)
    pub const rwx_mask: u8 = rwx;
    pub const tor_locked_rwx: u8 = rwx | tor | locked;
};

pub const PMP_ADDR_SHIFT: u6 = 2;
pub const PMP_GRANULE_BYTES: usize = 1 << PMP_ADDR_SHIFT;
pub const PMP_ALIGN_MASK: usize = PMP_GRANULE_BYTES - 1;
pub const ENTRIES_PER_PMPCFG: usize = 8;
pub const PMPCFG_ENTRY_BITS: usize = 8;
pub const PMPCFG_ENTRY_MASK: usize = 0xff;

pub const Region = struct {
    base: usize,
    size: usize,
    flags: u8,
};

// Maximum number of PMP regions we support (7 TOR regions = 14 entries).
pub const MAX_REGIONS: usize = 7;
pub const NUM_PMP_ENTRIES: usize = 16;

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
        const is_full_space = (base == 0 and size == ~@as(usize, 0));
        if (!is_full_space) {
            if (size == 0 or
                (base & PMP_ALIGN_MASK) != 0 or
                (size & PMP_ALIGN_MASK) != 0)
            {
                return PMPError.InvalidAlignment;
            }
            _ = std.math.add(usize, base, size) catch {
                return PMPError.InvalidAlignment;
            };
        }
        try self.regions.append(self.allocator, .{
            .base = base,
            .size = size,
            .flags = flags,
        });
    }

    /// Apply this PMP configuration to the current physical core.
    /// Called during context switch to a guest vcore.
    ///
    /// TOR mode: pmpaddrN = base >> 2, pmpaddrN+1 = (base + size) >> 2,
    /// pmpcfgN+1 = TOR | perms.
    pub fn apply(self: *PMPConfig) void {
        if (is_test) {
            var has_all = false;
            for (self.regions.items) |reg| {
                if (reg.base == 0 and reg.size == ~@as(usize, 0) and
                    (reg.flags & PMPAccess.rwx_mask) != 0)
                {
                    has_all = true;
                    break;
                }
            }
            test_last_applied_had_all_mem.store(has_all, .release);
            _ = test_apply_count.fetchAdd(1, .acq_rel);
            return;
        }

        clearAllPmp();

        var entry: usize = 0;
        for (self.regions.items) |reg| {
            if (reg.base == 0 and reg.size == ~@as(usize, 0)) {
                if (entry >= NUM_PMP_ENTRIES) break;
                writePmpAddr(entry, ~@as(usize, 0));
                const cfg = PMPAccess.napot | (reg.flags & PMPAccess.rwx_mask);
                writePmpCfg(entry, cfg);
                entry += 1;
            } else {
                if (entry + 2 > NUM_PMP_ENTRIES) break;
                const top = std.math.add(usize, reg.base, reg.size) catch break;
                const base_shifted = reg.base >> PMP_ADDR_SHIFT;
                const top_shifted = top >> PMP_ADDR_SHIFT;
                const cfg = PMPAccess.tor | (reg.flags & PMPAccess.rwx_mask);

                writePmpAddr(entry, base_shifted);
                writePmpAddr(entry + 1, top_shifted);
                writePmpCfg(entry + 1, cfg);

                entry += 2;
            }
        }

        // Final entry: deny-all for everything else (NAPOT, no permissions).
        if (entry < NUM_PMP_ENTRIES) {
            writePmpAddr(entry, ~@as(usize, 0));
            writePmpCfg(entry, PMPAccess.napot);
        }

        riscv.sfenceVma();
    }

    pub fn clearAllPmp() void {
        if (comptime is_test) return;
        asm volatile ("csrw pmpcfg0, zero");
        asm volatile ("csrw pmpcfg2, zero");
        asm volatile ("csrw pmpaddr0, zero");
        asm volatile ("csrw pmpaddr1, zero");
        asm volatile ("csrw pmpaddr2, zero");
        asm volatile ("csrw pmpaddr3, zero");
        asm volatile ("csrw pmpaddr4, zero");
        asm volatile ("csrw pmpaddr5, zero");
        asm volatile ("csrw pmpaddr6, zero");
        asm volatile ("csrw pmpaddr7, zero");
        asm volatile ("csrw pmpaddr8, zero");
        asm volatile ("csrw pmpaddr9, zero");
        asm volatile ("csrw pmpaddr10, zero");
        asm volatile ("csrw pmpaddr11, zero");
        asm volatile ("csrw pmpaddr12, zero");
        asm volatile ("csrw pmpaddr13, zero");
        asm volatile ("csrw pmpaddr14, zero");
        asm volatile ("csrw pmpaddr15, zero");
    }

    /// Write a value to pmpaddr[index]. Only entries 0-15 are supported.
    pub fn writePmpAddr(index: usize, value: usize) void {
        if (comptime is_test) return;
        switch (index) {
            0 => asm volatile ("csrw pmpaddr0, %[val]"
                :
                : [val] "r" (value),
            ),
            1 => asm volatile ("csrw pmpaddr1, %[val]"
                :
                : [val] "r" (value),
            ),
            2 => asm volatile ("csrw pmpaddr2, %[val]"
                :
                : [val] "r" (value),
            ),
            3 => asm volatile ("csrw pmpaddr3, %[val]"
                :
                : [val] "r" (value),
            ),
            4 => asm volatile ("csrw pmpaddr4, %[val]"
                :
                : [val] "r" (value),
            ),
            5 => asm volatile ("csrw pmpaddr5, %[val]"
                :
                : [val] "r" (value),
            ),
            6 => asm volatile ("csrw pmpaddr6, %[val]"
                :
                : [val] "r" (value),
            ),
            7 => asm volatile ("csrw pmpaddr7, %[val]"
                :
                : [val] "r" (value),
            ),
            8 => asm volatile ("csrw pmpaddr8, %[val]"
                :
                : [val] "r" (value),
            ),
            9 => asm volatile ("csrw pmpaddr9, %[val]"
                :
                : [val] "r" (value),
            ),
            10 => asm volatile ("csrw pmpaddr10, %[val]"
                :
                : [val] "r" (value),
            ),
            11 => asm volatile ("csrw pmpaddr11, %[val]"
                :
                : [val] "r" (value),
            ),
            12 => asm volatile ("csrw pmpaddr12, %[val]"
                :
                : [val] "r" (value),
            ),
            13 => asm volatile ("csrw pmpaddr13, %[val]"
                :
                : [val] "r" (value),
            ),
            14 => asm volatile ("csrw pmpaddr14, %[val]"
                :
                : [val] "r" (value),
            ),
            15 => asm volatile ("csrw pmpaddr15, %[val]"
                :
                : [val] "r" (value),
            ),
            else => {},
        }
    }

    /// Write configuration for a single PMP entry.
    /// PMP configs are packed 8-per-register in pmpcfg0 (0-7) and
    /// pmpcfg2 (8-15).
    pub fn writePmpCfg(index: usize, cfg: u8) void {
        if (comptime is_test) return;
        if (index >= NUM_PMP_ENTRIES) return;

        const reg_index = index / ENTRIES_PER_PMPCFG;
        const byte_pos: u6 =
            @intCast((index % ENTRIES_PER_PMPCFG) * PMPCFG_ENTRY_BITS);
        const mask = ~(@as(usize, PMPCFG_ENTRY_MASK) << byte_pos);
        const value = @as(usize, cfg) << byte_pos;

        if (reg_index == 0) {
            var current = asm volatile ("csrr %[ret], pmpcfg0"
                : [ret] "=r" (-> usize),
            );
            current = (current & mask) | value;
            asm volatile ("csrw pmpcfg0, %[val]"
                :
                : [val] "r" (current),
            );
        } else {
            var current = asm volatile ("csrr %[ret], pmpcfg2"
                : [ret] "=r" (-> usize),
            );
            current = (current & mask) | value;
            asm volatile ("csrw pmpcfg2, %[val]"
                :
                : [val] "r" (current),
            );
        }
    }
};

test "PMP configuration regions and capacity limits" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;

    var config = try PMPConfig.init(testing.allocator);
    defer config.deinit();

    try testing.expectEqual(@as(usize, 0), config.regions.items.len);

    var i: usize = 0;
    while (i < MAX_REGIONS) : (i += 1) {
        try config.addRegion(
            0x80000000 + (i * 0x100000),
            0x100000,
            PMPAccess.rwx,
        );
    }

    try testing.expectEqual(MAX_REGIONS, config.regions.items.len);

    try testing.expectError(
        error.TooManyRegions,
        config.addRegion(0x90000000, 0x100000, PMPAccess.rwx),
    );

    const reg0 = config.regions.items[0];
    try testing.expectEqual(@as(usize, 0x80000000), reg0.base);
    try testing.expectEqual(@as(usize, 0x100000), reg0.size);
    try testing.expectEqual(PMPAccess.rwx, reg0.flags);

    // Enforce 4-byte PMP granularity on base and size, while permitting the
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
    try align_cfg.addRegion(0, std.math.maxInt(usize), PMPAccess.rwx);
    try testing.expectEqual(@as(usize, 1), align_cfg.regions.items.len);
}
