// Shared SBI Subtree Containment ABI.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const DIOSIX_FUNC_CONTAINMENT: usize = 35;

pub const ContainmentOp = enum(u64) {
    query = 0,
    set_mode = 1,
};

pub const ContainmentMode = enum(u8) {
    normal = 0,
    restricted = 1,
    jail = 2,
};

pub const ContainmentFlags = struct {
    pub const SUBTREE_INHERITED: u32 = 1 << 0;
};

pub const ContainmentArgs = extern struct {
    target_cid: u64 = 0,
    mode: u8 = 0,
    effective_mode: u8 = 0,
    _pad0: [2]u8 = @splat(0),
    flags: u32 = 0,
    containment_epoch: u64 = 0,
    root_heartbeat_ticks: u64 = 0,

    pub fn effectiveMode(self: ContainmentArgs) ContainmentMode {
        return std.enums.fromInt(ContainmentMode, self.effective_mode) orelse
            .jail;
    }
};

comptime {
    std.debug.assert(@sizeOf(ContainmentArgs) == 32);
}

test "sbi/containment: ABI struct size and enums" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(ContainmentArgs));
    try std.testing.expectEqual(@as(u8, 2), @backingInt(ContainmentMode.jail));
}
