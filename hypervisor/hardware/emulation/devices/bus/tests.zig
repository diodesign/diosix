// Unit tests for MMIO Bus routing, Goldfish RTC isolation/latching, and
// per-hart PLIC interrupt delivery.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const bus_mod = @import("../bus.zig");
const vuart_mod = @import("../vuart.zig");
const vtimer_mod = @import("../vtimer.zig");
const vpic_mod = @import("../vpic.zig");
const vsock_mod = @import("../vsock.zig");
const vnet_mod = @import("../vnet.zig");
const vcpu_mod = @import("../../vcpu.zig");

const Bus = bus_mod.Bus;

test "MMIO Bus address classification and VirtIO transport probe" {
    const testing = std.testing;
    const eq = testing.expectEqual;

    for ([_]u32{
        0x10000000, 0x10001000, 0x10002000, 0x10003000,
        0x02000000, 0x0c000000, 0x00101000,
    }) |addr| try testing.expect(Bus.isMmioAddr(addr));
    try testing.expect(!Bus.isMmioAddr(0x80000000));

    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var vsock = vsock_mod.VirtioVsock{};
    var net = vnet_mod.VirtioNet{};
    var bus = Bus{
        .uart = &uart,
        .timer = &timer,
        .pic = &pic,
        .vsock = &vsock,
        .net = &net,
    };

    try eq(
        bus_mod.VIRTIO_MMIO_MAGIC,
        bus.read(bus_mod.MMIO_VIRTIO_BASE + 0x000, 4),
    );
    try eq(
        bus_mod.VIRTIO_MMIO_VERSION_2,
        bus.read(bus_mod.MMIO_VIRTIO_BASE + 0x004, 4),
    );
    try eq(
        bus_mod.VIRTIO_MMIO_DEVICE_NONE,
        bus.read(bus_mod.MMIO_VIRTIO_BASE + 0x1008, 4),
    );
    try testing.expect(
        bus.read(bus_mod.MMIO_VIRTIO_BASE + 0x008, 4) !=
            bus_mod.VIRTIO_MMIO_DEVICE_NONE,
    );
    try testing.expect(
        bus.read(bus_mod.MMIO_VIRTIO_BASE + 0x4008, 4) !=
            bus_mod.VIRTIO_MMIO_DEVICE_NONE,
    );
    try eq(
        @as(u64, bus_mod.VIRTIO_MMIO_REG_SHM_NONE),
        bus.read(
            bus_mod.MMIO_VIRTIO_BASE + bus_mod.VIRTIO_MMIO_REG_SHM_LEN_LOW,
            4,
        ),
    );
}

test "Goldfish RTC honors per-VM time_offset and latches TIME_HIGH" {
    const testing = std.testing;
    const saved_t = vcpu_mod.test_host_time;
    const saved_inc = vcpu_mod.test_host_time_auto_inc;
    defer {
        vcpu_mod.test_host_time = saved_t;
        vcpu_mod.test_host_time_auto_inc = saved_inc;
    }

    var uart1 = vuart_mod.VirtualUart{};
    var timer1 = vtimer_mod.VirtualTimer{};
    var pic1 = vpic_mod.VirtualPlic{};
    var bus1 = Bus{ .uart = &uart1, .timer = &timer1, .pic = &pic1 };

    var uart2 = vuart_mod.VirtualUart{};
    var timer2 = vtimer_mod.VirtualTimer{};
    var pic2 = vpic_mod.VirtualPlic{};
    var bus2 = Bus{ .uart = &uart2, .timer = &timer2, .pic = &pic2 };

    // Choose ticks right below a 32-bit ns rollover:
    // 42_949_672 * 100 = 4_294_967_200 = 0x0000_0000_ffff_ffa0.
    // + 2 ticks -> 4_294_967_400 = 0x0000_0001_0000_0068.
    const pre_wrap_ticks: u64 = 42_949_672;
    vcpu_mod.test_host_time_auto_inc = 0;
    vcpu_mod.test_host_time = pre_wrap_ticks + 1000;
    timer1.setTimeOffset(1000);
    timer2.setTimeOffset(pre_wrap_ticks + 900);

    const low1 = bus1.read(bus_mod.MMIO_RTC_BASE + bus_mod.RTC_TIME_LOW, 4);
    const low2 = bus2.read(bus_mod.MMIO_RTC_BASE + bus_mod.RTC_TIME_LOW, 4);
    try testing.expectEqual(@as(u32, 0xffff_ffa0), low1);
    try testing.expectEqual(@as(u32, 100 * 100), low2);

    // Advance host clock past 32-bit ns wrap before reading TIME_HIGH.
    vcpu_mod.test_host_time = pre_wrap_ticks + 1002;
    const high1 = bus1.read(bus_mod.MMIO_RTC_BASE + bus_mod.RTC_TIME_HIGH, 4);
    try testing.expectEqual(@as(u32, 0), high1);

    // Next TIME_LOW read latches the post-wrap high word (1).
    const low1_next =
        bus1.read(bus_mod.MMIO_RTC_BASE + bus_mod.RTC_TIME_LOW, 4);
    const high1_next =
        bus1.read(bus_mod.MMIO_RTC_BASE + bus_mod.RTC_TIME_HIGH, 4);
    try testing.expectEqual(@as(u32, 0x0000_0068), low1_next);
    try testing.expectEqual(@as(u32, 1), high1_next);
}

test "Bus.syncDeviceIrqsForHart scopes external IRQ delivery per hart" {
    const testing = std.testing;
    var uart = vuart_mod.VirtualUart{};
    var timer = vtimer_mod.VirtualTimer{};
    var pic = vpic_mod.VirtualPlic{};
    var vsock = vsock_mod.VirtioVsock{};
    var bus = Bus{
        .uart = &uart,
        .timer = &timer,
        .pic = &pic,
        .vsock = &vsock,
    };

    // Enable IRQ_VIRTIO_VSOCK (1) on hart 0 (context 1) only, prio 5.
    pic.write(bus_mod.IRQ_VIRTIO_VSOCK * vpic_mod.BYTES_PER_WORD, 5);
    pic.write(
        vpic_mod.PLIC_ENABLE_BASE + (1 * vpic_mod.PLIC_ENABLE_CTX_STRIDE),
        @as(u32, 1) << bus_mod.IRQ_VIRTIO_VSOCK,
    );
    @atomicStore(u32, &vsock.interrupt_status, 1, .seq_cst);

    try testing.expect(bus.syncDeviceIrqsForHart(0));
    try testing.expect(!bus.syncDeviceIrqsForHart(1));

    @atomicStore(u32, &vsock.interrupt_status, 0, .seq_cst);
    try testing.expect(!bus.syncDeviceIrqsForHart(0));
}
