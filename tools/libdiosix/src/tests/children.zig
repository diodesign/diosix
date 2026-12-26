// C header and C ABI parity unit tests for GET_ENTROPY and LIST_CHILDREN.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const c = @import("c_diosix");
const lib = @import("../lib.zig");
const c_abi = @import("../c_abi.zig");

comptime {
    std.debug.assert(@sizeOf(lib.EntropyArgs) == 24);
    std.debug.assert(@sizeOf(c.diosix_entropy_args_t) == 24);
    std.debug.assert(
        @offsetOf(lib.EntropyArgs, "len") ==
            @offsetOf(c.diosix_entropy_args_t, "len"),
    );
    std.debug.assert(
        @offsetOf(lib.EntropyArgs, "actual_len") ==
            @offsetOf(c.diosix_entropy_args_t, "actual_len"),
    );

    std.debug.assert(@sizeOf(lib.ChildSummary) == 48);
    std.debug.assert(@sizeOf(c.diosix_child_summary_t) == 48);
    std.debug.assert(
        @offsetOf(lib.ChildSummary, "pcpu_quota_pct") ==
            @offsetOf(c.diosix_child_summary_t, "pcpu_quota_pct"),
    );
    std.debug.assert(
        @offsetOf(lib.ChildSummary, "flags") ==
            @offsetOf(c.diosix_child_summary_t, "flags"),
    );
    std.debug.assert(
        @offsetOf(lib.ChildSummary, "assigned_ipv4") ==
            @offsetOf(c.diosix_child_summary_t, "assigned_ipv4"),
    );
    std.debug.assert(
        @offsetOf(lib.ChildSummary, "target_arch") ==
            @offsetOf(c.diosix_child_summary_t, "target_arch"),
    );
    std.debug.assert(
        @offsetOf(lib.ChildSummary, "containment_mode") ==
            @offsetOf(c.diosix_child_summary_t, "containment_mode"),
    );

    std.debug.assert(@sizeOf(lib.ListChildrenArgs) == 32);
    std.debug.assert(@sizeOf(c.diosix_list_children_args_t) == 32);
    std.debug.assert(
        @offsetOf(lib.ListChildrenArgs, "max_entries") ==
            @offsetOf(c.diosix_list_children_args_t, "max_entries"),
    );
    std.debug.assert(
        @offsetOf(lib.ListChildrenArgs, "start_index") ==
            @offsetOf(c.diosix_list_children_args_t, "start_index"),
    );
    std.debug.assert(
        @offsetOf(lib.ListChildrenArgs, "returned_count") ==
            @offsetOf(c.diosix_list_children_args_t, "returned_count"),
    );
    std.debug.assert(
        @offsetOf(lib.ListChildrenArgs, "total_count") ==
            @offsetOf(c.diosix_list_children_args_t, "total_count"),
    );
    std.debug.assert(
        @offsetOf(lib.ListChildrenArgs, "_reserved") ==
            @offsetOf(c.diosix_list_children_args_t, "_reserved"),
    );
}

test "libdiosix: entropy and list_children ABI constants, ioctls, and flags" {
    try std.testing.expectEqual(@as(u32, 0x1029), lib.IOCTL_GET_ENTROPY);
    try std.testing.expectEqual(@as(u32, 0x102a), lib.IOCTL_LIST_CHILDREN);
    try std.testing.expectEqual(
        lib.MAX_ENTROPY_BYTES,
        @as(usize, c.DIOSIX_MAX_ENTROPY_BYTES),
    );
    try std.testing.expectEqual(
        lib.MAX_LIST_CHILDREN_BATCH,
        @as(usize, c.DIOSIX_MAX_LIST_CHILDREN_BATCH),
    );
    try std.testing.expectEqual(
        lib.ChildSummaryFlags.TRUSTED,
        @as(u32, c.DIOSIX_CHILD_SUMMARY_FLAG_TRUSTED),
    );
    try std.testing.expectEqual(
        lib.ChildSummaryFlags.STEWARD,
        @as(u32, c.DIOSIX_CHILD_SUMMARY_FLAG_STEWARD),
    );
    try std.testing.expectEqual(
        lib.ChildSummaryFlags.STANDBY_ROOT,
        @as(u32, c.DIOSIX_CHILD_SUMMARY_FLAG_STANDBY_ROOT),
    );
    try std.testing.expectEqual(
        lib.ChildSummaryFlags.CONFIDENTIAL,
        @as(u32, c.DIOSIX_CHILD_SUMMARY_FLAG_CONFIDENTIAL),
    );
    try std.testing.expectEqual(
        lib.ChildSummaryFlags.NET_ISOLATED,
        @as(u32, c.DIOSIX_CHILD_SUMMARY_FLAG_NET_ISOLATED),
    );
    try std.testing.expectEqual(
        lib.ChildSummaryFlags.NET_ROUTER,
        @as(u32, c.DIOSIX_CHILD_SUMMARY_FLAG_NET_ROUTER),
    );
    try std.testing.expectEqual(
        lib.ChildSummaryFlags.DMA_TRUSTED,
        @as(u32, c.DIOSIX_CHILD_SUMMARY_FLAG_DMA_TRUSTED),
    );

    var buf: [16]u8 = @splat(0);
    var out_len: usize = 0;
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.ch.diosix_get_entropy(null, &buf, buf.len, &out_len),
    );
    var entries: [2]lib.ChildSummary = @splat(.{});
    var ret_n: usize = 0;
    var tot_n: usize = 0;
    try std.testing.expectEqual(
        c_abi.ERR_INVALID_ARG,
        c_abi.ch.diosix_list_children(
            null,
            0,
            &entries,
            entries.len,
            &ret_n,
            &tot_n,
        ),
    );
}
