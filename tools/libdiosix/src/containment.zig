// Diosix Subtree Containment IOCTL Helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("lib.zig");

pub const IOCTL_GET_CONTAINMENT: u32 = api.IOCTL_BASE + 35;
pub const IOCTL_SET_CONTAINMENT: u32 = api.IOCTL_BASE + 36;
pub const IOCTL_GET_FLOW_STATS: u32 = api.IOCTL_BASE + 38;
pub const SecurityTrapKind = api.SecurityTrapKind;
pub const WAIT_EVENT_SECURITY_TRAP_FLAG = api.WAIT_EVENT_SECURITY_TRAP_FLAG;

pub fn queryContainment(
    client: *api.DiosixClient,
    target_cid: usize,
) !api.ContainmentArgs {
    const fd = try client.getFd();
    var args = api.ContainmentArgs{ .target_cid = target_cid };
    _ = try api.checkIoctlRc(
        linux.ioctl(fd, IOCTL_GET_CONTAINMENT, @intFromPtr(&args)),
    );
    return args;
}

pub fn setContainmentMode(
    client: *api.DiosixClient,
    target_cid: usize,
    mode: api.ContainmentMode,
) !api.ContainmentArgs {
    const fd = try client.getFd();
    var args = api.ContainmentArgs{
        .target_cid = target_cid,
        .mode = @backingInt(mode),
    };
    _ = try api.checkIoctlRc(
        linux.ioctl(fd, IOCTL_SET_CONTAINMENT, @intFromPtr(&args)),
    );
    return args;
}

pub fn queryFlowStats(
    client: *api.DiosixClient,
    target_cid: usize,
) !api.FlowStatsArgs {
    const fd = try client.getFd();
    var args = api.FlowStatsArgs{ .target_cid = target_cid };
    _ = try api.checkIoctlRc(
        linux.ioctl(fd, IOCTL_GET_FLOW_STATS, @intFromPtr(&args)),
    );
    return args;
}

test "libdiosix/containment: ioctl offsets and ABI struct size" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(@as(u32, 0x1023), IOCTL_GET_CONTAINMENT);
    try std.testing.expectEqual(@as(u32, 0x1024), IOCTL_SET_CONTAINMENT);
    try std.testing.expectEqual(@as(u32, 0x1026), IOCTL_GET_FLOW_STATS);
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(api.ContainmentArgs));
    try std.testing.expectEqual(@as(usize, 48), @sizeOf(api.FlowStatsArgs));
}
