// Diosix SBI Direct Child Enumeration ABI (`DIOSIX.LIST_CHILDREN`, FID 38).
//
// Enables a promoted Standby Root VM (or any non-jailed parent VM) to
// authoritatively enumerate its active direct child VMs from M-mode after
// failover so `/run/diosix/guests.toml` can be reconstructed without relying
// on ephemeral pre-failover files (DSX-007).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const DIOSIX_FUNC_LIST_CHILDREN: usize = 38;
pub const MAX_LIST_CHILDREN_BATCH: usize = 64;

pub const ChildSummaryFlags = struct {
    pub const TRUSTED: u32 = 1 << 0;
    pub const STEWARD: u32 = 1 << 1;
    pub const STANDBY_ROOT: u32 = 1 << 2;
    pub const CONFIDENTIAL: u32 = 1 << 3;
    pub const NET_ISOLATED: u32 = 1 << 4;
    pub const NET_ROUTER: u32 = 1 << 5;
    pub const DMA_TRUSTED: u32 = 1 << 6;
};

pub const ChildSummary = extern struct {
    cid: u64 = 0,
    vcpus: u64 = 0,
    ram_pages: u64 = 0,
    upstream_cid: u64 = 0,
    pcpu_quota_pct: u32 = 0,
    flags: u32 = 0,
    assigned_ipv4: u32 = 0,
    target_arch: u8 = 0,
    containment_mode: u8 = 0,
    _reserved: [2]u8 = @splat(0),
};

pub const ListChildrenArgs = extern struct {
    entries_ptr: u64 = 0,
    max_entries: u32 = 0,
    start_index: u32 = 0,
    returned_count: u32 = 0,
    total_count: u32 = 0,
    _reserved: u64 = 0,
};

comptime {
    std.debug.assert(@sizeOf(ChildSummary) == 48);
    std.debug.assert(@sizeOf(ListChildrenArgs) == 32);
}

test "interface/sbi/children: fixed-width ABI layouts" {
    try std.testing.expectEqual(@as(usize, 48), @sizeOf(ChildSummary));
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(ListChildrenArgs));
    try std.testing.expectEqual(@as(usize, 38), DIOSIX_FUNC_LIST_CHILDREN);
}
