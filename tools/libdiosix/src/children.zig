// Diosix Cryptographic Entropy & Direct Child Enumeration IOCTL Helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("lib.zig");
const interface = @import("interface").sbi;

pub const IOCTL_GET_ENTROPY: u32 = api.IOCTL_BASE + 41;
pub const IOCTL_LIST_CHILDREN: u32 = api.IOCTL_BASE + 42;

pub const MAX_ENTROPY_BYTES: usize = interface.MAX_ENTROPY_BYTES;
pub const MAX_LIST_CHILDREN_BATCH: usize = interface.MAX_LIST_CHILDREN_BATCH;
pub const ChildSummaryFlags = interface.ChildSummaryFlags;
pub const ChildSummary = interface.ChildSummary;
pub const ListChildrenArgs = interface.ListChildrenArgs;

pub const EntropyArgs = extern struct {
    data_ptr: u64 = 0,
    len: u64 = 0,
    actual_len: u64 = 0,
};

pub const ListChildrenResult = struct {
    returned: usize,
    total: usize,
};

comptime {
    std.debug.assert(IOCTL_GET_ENTROPY == 0x1029);
    std.debug.assert(IOCTL_LIST_CHILDREN == 0x102a);
    std.debug.assert(MAX_ENTROPY_BYTES == 256);
    std.debug.assert(MAX_LIST_CHILDREN_BATCH == 64);
    std.debug.assert(@sizeOf(EntropyArgs) == 24);
    std.debug.assert(@offsetOf(EntropyArgs, "len") == 8);
    std.debug.assert(@offsetOf(EntropyArgs, "actual_len") == 16);
    std.debug.assert(@sizeOf(ChildSummary) == 48);
    std.debug.assert(@offsetOf(ChildSummary, "pcpu_quota_pct") == 32);
    std.debug.assert(@offsetOf(ChildSummary, "flags") == 36);
    std.debug.assert(@offsetOf(ChildSummary, "assigned_ipv4") == 40);
    std.debug.assert(@offsetOf(ChildSummary, "target_arch") == 44);
    std.debug.assert(@offsetOf(ChildSummary, "containment_mode") == 45);
    std.debug.assert(@sizeOf(ListChildrenArgs) == 32);
    std.debug.assert(@offsetOf(ListChildrenArgs, "max_entries") == 8);
    std.debug.assert(@offsetOf(ListChildrenArgs, "start_index") == 12);
    std.debug.assert(@offsetOf(ListChildrenArgs, "returned_count") == 16);
    std.debug.assert(@offsetOf(ListChildrenArgs, "total_count") == 20);
    std.debug.assert(@offsetOf(ListChildrenArgs, "_reserved") == 24);
}

pub fn getEntropy(client: *api.DiosixClient, out: []u8) !usize {
    if (out.len == 0 or out.len > MAX_ENTROPY_BYTES) return error.InvalidArg;
    const fd = try client.getFd();
    var args = EntropyArgs{
        .data_ptr = @intFromPtr(out.ptr),
        .len = out.len,
        .actual_len = 0,
    };
    _ = try api.checkIoctlRc(
        linux.ioctl(fd, IOCTL_GET_ENTROPY, @intFromPtr(&args)),
    );
    const got = std.math.cast(usize, args.actual_len) orelse
        return error.HypercallFailed;
    return @min(got, out.len);
}

pub fn listChildren(
    client: *api.DiosixClient,
    start_index: u32,
    out_entries: []ChildSummary,
) !ListChildrenResult {
    const fd = try client.getFd();
    const batch_cap: usize = @min(out_entries.len, MAX_LIST_CHILDREN_BATCH);
    var args = ListChildrenArgs{
        .entries_ptr = if (batch_cap > 0) @intFromPtr(out_entries.ptr) else 0,
        .max_entries = @intCast(batch_cap),
        .start_index = start_index,
    };
    _ = try api.checkIoctlRc(
        linux.ioctl(fd, IOCTL_LIST_CHILDREN, @intFromPtr(&args)),
    );
    const returned: usize = @min(@as(usize, args.returned_count), batch_cap);
    return .{
        .returned = returned,
        .total = @as(usize, args.total_count),
    };
}

test "libdiosix/children: ioctl numbers, ABI layouts, and guardrails" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(@as(u32, 0x1029), IOCTL_GET_ENTROPY);
    try std.testing.expectEqual(@as(u32, 0x102a), IOCTL_LIST_CHILDREN);
    try std.testing.expectEqual(@as(usize, 24), @sizeOf(EntropyArgs));
    try std.testing.expectEqual(@as(usize, 48), @sizeOf(ChildSummary));
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(ListChildrenArgs));

    var missing = api.DiosixClient{ .dev_fd = null, .open_err = -2 };
    var empty: [0]u8 = .{};
    var over: [MAX_ENTROPY_BYTES + 1]u8 = @splat(0);
    var ok_buf: [32]u8 = @splat(0);
    try std.testing.expectError(error.InvalidArg, getEntropy(&missing, &empty));
    try std.testing.expectError(error.InvalidArg, getEntropy(&missing, &over));
    try std.testing.expectError(
        error.DeviceNotFound,
        getEntropy(&missing, &ok_buf),
    );

    var entries: [4]ChildSummary = @splat(.{});
    try std.testing.expectError(
        error.DeviceNotFound,
        listChildren(&missing, 0, &entries),
    );
    try std.testing.expectError(
        error.DeviceNotFound,
        listChildren(&missing, 0, &.{}),
    );
}
