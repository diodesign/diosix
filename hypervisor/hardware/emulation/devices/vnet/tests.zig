// Unit tests for VirtIO-net MAC config, RX/TX delivery, atomic readiness,
// and concurrent reset generation safety during TX callbacks (DSX-083).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const bus = @import("../bus.zig");
const vsock_mod = @import("../vsock.zig");
const vnet_mod = @import("../vnet.zig");
const MemoryAccessor = vsock_mod.MemoryAccessor;
const VirtqDesc = bus.VirtqDesc;
const VirtioNet = vnet_mod.VirtioNet;

const MOCK_RAM_BYTES: usize = 65536;

const MockRam = struct {
    buffer: [MOCK_RAM_BYTES]u8 = @splat(0),
    last_tx_len: usize = 0,
    last_tx: [64]u8 = @splat(0),
    tx_count: usize = 0,
    reset_on_tx: ?*VirtioNet = null,

    fn read(ctx: *anyopaque, gpa: u64, buf: []u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        const end = std.math.add(u64, gpa, buf.len) catch return false;
        if (end > self.buffer.len) return false;
        @memcpy(buf, self.buffer[@intCast(gpa)..@intCast(end)]);
        return true;
    }

    fn write(ctx: *anyopaque, gpa: u64, buf: []const u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        const end = std.math.add(u64, gpa, buf.len) catch return false;
        if (end > self.buffer.len) return false;
        @memcpy(self.buffer[@intCast(gpa)..@intCast(end)], buf);
        return true;
    }

    fn onTx(ctx: *anyopaque, frame: []const u8) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        const n = @min(frame.len, self.last_tx.len);
        @memcpy(self.last_tx[0..n], frame[0..n]);
        self.last_tx_len = n;
        self.tx_count += 1;
        if (self.reset_on_tx) |dev| {
            // Simulate concurrent guest STATUS=0 reset while tx_fn runs.
            dev.writeReg(bus.VIRTIO_MMIO_REG_STATUS, 0);
        }
    }
};

test "VirtIO-net MAC config read, TX callback, and RX frame delivery" {
    const testing = std.testing;
    var ram = MockRam{};
    const mem = MemoryAccessor{
        .ctx = &ram,
        .readFn = MockRam.read,
        .writeFn = MockRam.write,
    };
    var vnet = VirtioNet.init(0x0203, mem);
    vnet.tx_ctx = &ram;
    vnet.tx_fn = MockRam.onTx;

    try testing.expectEqual(vnet_mod.VIRTIO_ID_NET, vnet.readReg(0x008));
    try testing.expect(!vnet.isRxReady());
    const m0: u8 = @truncate(vnet.readReg(0x100));
    const m1: u8 = @truncate(vnet.readReg(0x101));
    const m4: u8 = @truncate(vnet.readReg(0x104));
    const m5: u8 = @truncate(vnet.readReg(0x105));
    try testing.expectEqual(@as(u8, 0x02), m0);
    try testing.expectEqual(@as(u8, 0x00), m1);
    try testing.expectEqual(@as(u8, 0x02), m4);
    try testing.expectEqual(@as(u8, 0x03), m5);

    // Configure RX queue through MMIO registers to verify atomic rx_ready_flag.
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, vnet_mod.QUEUE_INDEX_RX);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x1000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0x2000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0x3000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);
    try testing.expect(vnet.isRxReady());

    const rx_d = VirtqDesc{
        .addr = 0x4000,
        .len = 2048,
        .flags = bus.VIRTQ_DESC_F_WRITE,
        .next = 0,
    };
    _ = mem.write(0x1000, std.mem.asBytes(&rx_d));
    const head: u16 = 0;
    const avail: u16 = 1;
    _ = mem.write(0x2004, std.mem.asBytes(&head));
    _ = mem.write(0x2002, std.mem.asBytes(&avail));

    try testing.expect(vnet.deliverRxFrameNotify("ETH-TEST-FRAME").delivered);
    try testing.expectEqualStrings(
        "ETH-TEST-FRAME",
        ram.buffer[0x4000 + vnet_mod.VIRTIO_NET_HDR_SIZE ..][0..14],
    );

    const avail_no_irq = bus.VIRTQ_AVAIL_F_NO_INTERRUPT;
    vnet.writeReg(bus.VIRTIO_MMIO_REG_INTERRUPT_ACK, 1);
    var used_flags: u16 = 0;
    _ = mem.read(0x3000, std.mem.asBytes(&used_flags));
    try testing.expectEqual(bus.VIRTQ_USED_F_NO_NOTIFY, used_flags);

    _ = mem.write(0x2000, std.mem.asBytes(&avail_no_irq));
    const head1: u16 = 0;
    const avail2: u16 = 2;
    _ = mem.write(0x2006, std.mem.asBytes(&head1));
    _ = mem.write(0x2002, std.mem.asBytes(&avail2));
    const r2 = vnet.deliverRxFrameNotify("SUPPRESSED");
    try testing.expect(r2.delivered and !r2.notify);
    try testing.expectEqual(@as(u32, 0), vnet.interrupt_status);

    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, vnet_mod.QUEUE_INDEX_TX);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x5000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0x6000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0x7000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);
    const tx_d = VirtqDesc{ .addr = 0x8000, .len = 26, .flags = 0, .next = 0 };
    _ = mem.write(0x5000, std.mem.asBytes(&tx_d));
    const tx_off = 0x8000 + vnet_mod.VIRTIO_NET_HDR_SIZE;
    @memcpy(ram.buffer[tx_off..][0..14], "TX-NO-IRQ-PKT!");
    _ = mem.write(0x6000, std.mem.asBytes(&avail_no_irq));
    _ = mem.write(0x6004, std.mem.asBytes(&head));
    _ = mem.write(0x6002, std.mem.asBytes(&avail));
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NOTIFY, vnet_mod.QUEUE_INDEX_TX);
    try testing.expectEqualStrings("TX-NO-IRQ-PKT!", ram.last_tx[0..14]);
    try testing.expectEqual(@as(u32, 0), vnet.interrupt_status);
}

test "DSX-083: VirtIO-net aborts TX loop cleanly on concurrent STATUS=0 reset" {
    const testing = std.testing;
    var ram = MockRam{};
    const mem = MemoryAccessor{
        .ctx = &ram,
        .readFn = MockRam.read,
        .writeFn = MockRam.write,
    };
    var vnet = VirtioNet.init(0x0204, mem);
    vnet.tx_ctx = &ram;
    vnet.tx_fn = MockRam.onTx;
    ram.reset_on_tx = &vnet;

    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, vnet_mod.QUEUE_INDEX_TX);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x5000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0x6000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0x7000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);

    const tx_d = VirtqDesc{ .addr = 0x8000, .len = 26, .flags = 0, .next = 0 };
    _ = mem.write(0x5000, std.mem.asBytes(&tx_d));
    @memcpy(
        ram.buffer[0x8000 + vnet_mod.VIRTIO_NET_HDR_SIZE ..][0..14],
        "RESET-MID-TX!!",
    );
    const h0: u16 = 0;
    const avail_two: u16 = 2;
    _ = mem.write(0x6004, std.mem.asBytes(&h0));
    _ = mem.write(0x6006, std.mem.asBytes(&h0));
    _ = mem.write(0x6002, std.mem.asBytes(&avail_two));

    const gen_before = vnet.reset_gen.load(.acquire);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NOTIFY, vnet_mod.QUEUE_INDEX_TX);
    // Reset during frame 1 must increment reset_gen, stop frame 2, and leave
    // interrupt_status clear.
    try testing.expectEqual(@as(usize, 1), ram.tx_count);
    try testing.expect(vnet.reset_gen.load(.acquire) != gen_before);
    try testing.expect(!vnet.isRxReady());
    try testing.expectEqual(@as(u32, 0), vnet.interrupt_status);
}

test "VirtIO-net walks 3+ scatter-gather descriptor chains on TX and RX" {
    const testing = std.testing;
    var ram = MockRam{};
    const mem = MemoryAccessor{
        .ctx = &ram,
        .readFn = MockRam.read,
        .writeFn = MockRam.write,
    };
    var vnet = VirtioNet.init(0x0205, mem);
    vnet.tx_ctx = &ram;
    vnet.tx_fn = MockRam.onTx;

    // 4-descriptor TX chain: hdr(12B) -> frag1(6B) -> frag2(6B) -> frag3(6B).
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, vnet_mod.QUEUE_INDEX_TX);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x5000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0x6000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0x7000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);

    const tx0 = VirtqDesc{
        .addr = 0x8000,
        .len = vnet_mod.VIRTIO_NET_HDR_SIZE,
        .flags = bus.VIRTQ_DESC_F_NEXT,
        .next = 1,
    };
    const tx1 = VirtqDesc{
        .addr = 0x8100,
        .len = 6,
        .flags = bus.VIRTQ_DESC_F_NEXT,
        .next = 2,
    };
    const tx2 = VirtqDesc{
        .addr = 0x8200,
        .len = 6,
        .flags = bus.VIRTQ_DESC_F_NEXT,
        .next = 3,
    };
    const tx3 = VirtqDesc{ .addr = 0x8300, .len = 6, .flags = 0, .next = 0 };
    _ = mem.write(0x5000, std.mem.asBytes(&tx0));
    _ = mem.write(0x5010, std.mem.asBytes(&tx1));
    _ = mem.write(0x5020, std.mem.asBytes(&tx2));
    _ = mem.write(0x5030, std.mem.asBytes(&tx3));
    _ = mem.write(0x8100, "HEADER");
    _ = mem.write(0x8200, "-MIDDL");
    _ = mem.write(0x8300, "E-TAIL");
    const h0: u16 = 0;
    const avail1: u16 = 1;
    _ = mem.write(0x6004, std.mem.asBytes(&h0));
    _ = mem.write(0x6002, std.mem.asBytes(&avail1));

    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NOTIFY, vnet_mod.QUEUE_INDEX_TX);
    try testing.expectEqual(@as(usize, 18), ram.last_tx_len);
    try testing.expectEqualStrings("HEADER-MIDDLE-TAIL", ram.last_tx[0..18]);

    // 4-descriptor RX chain: hdr(12B) -> buf1(5B) -> buf2(5B) -> buf3(8B).
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, vnet_mod.QUEUE_INDEX_RX);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x1000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0x2000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0x3000);
    vnet.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);

    const w_next = bus.VIRTQ_DESC_F_WRITE | bus.VIRTQ_DESC_F_NEXT;
    const rx0 = VirtqDesc{
        .addr = 0x4000,
        .len = vnet_mod.VIRTIO_NET_HDR_SIZE,
        .flags = w_next,
        .next = 1,
    };
    const rx1 = VirtqDesc{
        .addr = 0x4100,
        .len = 5,
        .flags = w_next,
        .next = 2,
    };
    const rx2 = VirtqDesc{
        .addr = 0x4200,
        .len = 5,
        .flags = w_next,
        .next = 3,
    };
    const rx3 = VirtqDesc{
        .addr = 0x4300,
        .len = 8,
        .flags = bus.VIRTQ_DESC_F_WRITE,
        .next = 0,
    };
    _ = mem.write(0x1000, std.mem.asBytes(&rx0));
    _ = mem.write(0x1010, std.mem.asBytes(&rx1));
    _ = mem.write(0x1020, std.mem.asBytes(&rx2));
    _ = mem.write(0x1030, std.mem.asBytes(&rx3));
    _ = mem.write(0x2004, std.mem.asBytes(&h0));
    _ = mem.write(0x2002, std.mem.asBytes(&avail1));

    const res = vnet.deliverRxFrameNotify("SCATTER-GATHER-RX!");
    try testing.expect(res.delivered);
    try testing.expectEqualStrings("SCATT", ram.buffer[0x4100..][0..5]);
    try testing.expectEqualStrings("ER-GA", ram.buffer[0x4200..][0..5]);
    try testing.expectEqualStrings("THER-RX!", ram.buffer[0x4300..][0..8]);
}
