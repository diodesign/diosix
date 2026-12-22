// Diosix Passthrough (MMIO, DMA RAM Query, & IRQ Delegation) IOCTL Helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("lib.zig");

pub const ChildRamRange = struct {
    gpa_base: u64,
    hpa_base: u64,
    size: usize,
};

pub fn mapChildMmio(
    client: *api.DiosixClient,
    target_cid: usize,
    host_pa: u64,
    child_gpa: u64,
    size: usize,
    flags: u64,
) !void {
    const fd = try client.getFd();
    var args = api.MapChildMmioArgs{
        .child_id = target_cid,
        .host_pa = host_pa,
        .child_gpa = child_gpa,
        .size = size,
        .flags = flags,
    };
    _ = try api.checkIoctlRc(
        linux.ioctl(fd, api.IOCTL_MAP_CHILD_MMIO, @intFromPtr(&args)),
    );
}

pub fn queryChildRam(
    client: *api.DiosixClient,
    target_cid: usize,
) !ChildRamRange {
    const fd = try client.getFd();
    var args = api.MapChildMmioArgs{
        .child_id = target_cid,
        .flags = api.MmioPassFlags.QUERY_RAM,
    };
    _ = try api.checkIoctlRc(
        linux.ioctl(fd, api.IOCTL_MAP_CHILD_MMIO, @intFromPtr(&args)),
    );
    const size = std.math.cast(usize, args.size) orelse
        return error.InvalidArg;
    return .{
        .gpa_base = args.child_gpa,
        .hpa_base = args.host_pa,
        .size = size,
    };
}

pub fn mmapErrnoToError(err: linux.E) error{
    InvalidArg,
    PermissionDenied,
    Busy,
    WouldBlock,
    OutOfMemory,
    HypercallFailed,
} {
    return switch (err) {
        .INVAL => error.InvalidArg,
        .PERM, .ACCES => error.PermissionDenied,
        .BUSY => error.Busy,
        .AGAIN => error.WouldBlock,
        .NOMEM => error.OutOfMemory,
        else => error.HypercallFailed,
    };
}

pub fn mapChildMemory(
    client: *api.DiosixClient,
    target_cid: usize,
    child_gpa: u64,
    parent_gpa: u64,
    size: usize,
    flags: u64,
) ![]u8 {
    const fd = try client.getFd();
    var args = api.MapChildMemArgs{
        .child_id = target_cid,
        .child_gpa = child_gpa,
        .parent_gpa = parent_gpa,
        .size = size,
        .flags = flags,
    };
    _ = try api.checkIoctlRc(
        linux.ioctl(fd, api.IOCTL_MAP_CHILD_MEM, @intFromPtr(&args)),
    );

    const is_ro = (flags & api.MapChildMemFlags.READ_ONLY_NO_ALLOC) != 0;
    const mmap_res = linux.mmap(
        null,
        size,
        .{ .READ = true, .WRITE = !is_ro },
        .{ .TYPE = .SHARED },
        fd,
        @intCast(args.parent_gpa),
    );
    const mmap_err = linux.errno(mmap_res);
    if (mmap_err != .SUCCESS) {
        var unmap_args = api.UnmapChildMemArgs{
            .parent_gpa = args.parent_gpa,
            .size = size,
        };
        _ = linux.ioctl(
            fd,
            api.IOCTL_UNMAP_CHILD_MEM,
            @intFromPtr(&unmap_args),
        );
        return mmapErrnoToError(mmap_err);
    }
    const ptr: [*]u8 = @ptrFromInt(mmap_res);
    return ptr[0..size];
}

pub fn unmapChildMemory(
    client: *api.DiosixClient,
    mapped_slice: []u8,
    parent_gpa: u64,
) !void {
    _ = try api.checkIoctlRc(linux.munmap(mapped_slice.ptr, mapped_slice.len));
    const fd = try client.getFd();
    var args = api.UnmapChildMemArgs{
        .parent_gpa = parent_gpa,
        .size = mapped_slice.len,
    };
    _ = try api.checkIoctlRc(
        linux.ioctl(fd, api.IOCTL_UNMAP_CHILD_MEM, @intFromPtr(&args)),
    );
}

pub fn delegateChildIrq(
    client: *api.DiosixClient,
    target_cid: usize,
    phys_irq: u32,
    virt_irq: u32,
    flags: u64,
) !u32 {
    const fd = try client.getFd();
    var args = api.DelegateChildIrqArgs{
        .child_id = target_cid,
        .phys_irq = phys_irq,
        .virt_irq = virt_irq,
        .flags = flags,
    };
    _ = try api.checkIoctlRc(
        linux.ioctl(fd, api.IOCTL_DELEGATE_CHILD_IRQ, @intFromPtr(&args)),
    );
    return args.virt_irq;
}

test "api/passthrough: ioctl constants and ABI struct sizes" {
    try std.testing.expectEqual(@as(u32, 0x1021), api.IOCTL_MAP_CHILD_MMIO);
    try std.testing.expectEqual(
        @as(u32, 0x1022),
        api.IOCTL_DELEGATE_CHILD_IRQ,
    );
    try std.testing.expectEqual(@as(u64, 1 << 7), api.RunFlags.DMA_TRUSTED);
    try std.testing.expectEqual(
        @as(usize, 40),
        @sizeOf(api.MapChildMmioArgs),
    );
    try std.testing.expectEqual(
        @as(usize, 24),
        @sizeOf(api.DelegateChildIrqArgs),
    );
    try std.testing.expectEqual(
        error.PermissionDenied,
        mmapErrnoToError(.PERM),
    );
    try std.testing.expectEqual(
        error.PermissionDenied,
        mmapErrnoToError(.ACCES),
    );
    try std.testing.expectEqual(error.Busy, mmapErrnoToError(.BUSY));
    try std.testing.expectEqual(error.WouldBlock, mmapErrnoToError(.AGAIN));
    try std.testing.expectEqual(error.InvalidArg, mmapErrnoToError(.INVAL));
    try std.testing.expectEqual(error.OutOfMemory, mmapErrnoToError(.NOMEM));
    try std.testing.expectEqual(
        error.HypercallFailed,
        mmapErrnoToError(.IO),
    );
}
