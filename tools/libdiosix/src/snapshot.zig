// Diosix Guest Snapshot & Live Arch/Device Checkpoint IOCTL Helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("lib.zig");
const interface = @import("interface").sbi;

pub const IOCTL_SNAPSHOT: u32 = api.IOCTL_BASE + 37;
pub const SnapshotOp = interface.SnapshotOp;
pub const SnapshotArgs = interface.SnapshotArgs;
pub const SnapshotArchState = interface.SnapshotArchState;

pub fn snapshotOp(
    client: *api.DiosixClient,
    target_cid: usize,
    op: SnapshotOp,
    arch_buf: ?[]u8,
) !void {
    const fd = try client.getFd();
    const need_buf = (op == .save_arch or op == .restore_arch);
    var args = SnapshotArgs{
        .target_cid = target_cid,
        .op = @backingInt(op),
    };
    if (need_buf) {
        const buf = arch_buf orelse return error.InvalidArg;
        if (buf.len != @sizeOf(SnapshotArchState)) return error.InvalidArg;
        args.data_ptr = @intFromPtr(buf.ptr);
        args.data_len = buf.len;
    } else if (arch_buf) |b| {
        if (b.len > 0) return error.InvalidArg;
    }
    _ = try api.checkIoctlRc(
        linux.ioctl(fd, IOCTL_SNAPSHOT, @intFromPtr(&args)),
    );
}

test "libdiosix/snapshot: ioctl offset and ABI struct invariants" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(@as(u32, 0x1025), IOCTL_SNAPSHOT);
    try std.testing.expectEqual(@as(usize, 32), @sizeOf(SnapshotArgs));
    try std.testing.expectEqual(
        @as(usize, 15360),
        @sizeOf(SnapshotArchState),
    );
    var client = api.DiosixClient{ .dev_fd = null, .open_err = -2 };
    try std.testing.expectError(
        error.DeviceNotFound,
        snapshotOp(&client, 2, .pause, null),
    );
}
