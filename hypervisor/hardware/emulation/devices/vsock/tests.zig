// Unit tests for VirtIO-vsock routing, queue bounds, reset safety, and
// multi-descriptor scatter-gather chains.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const bus = @import("../bus.zig");
const vsock_mod = @import("../vsock.zig");
const VirtioVsock = vsock_mod.VirtioVsock;
const VirtioVsockHdr = vsock_mod.VirtioVsockHdr;
const MemoryAccessor = vsock_mod.MemoryAccessor;
const VirtqDesc = bus.VirtqDesc;

const MOCK_RAM_BYTES: usize = 65536;

const MockRam = struct {
    buffer: [MOCK_RAM_BYTES]u8 = @splat(0),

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

    fn accessor(self: *@This()) MemoryAccessor {
        return .{ .ctx = self, .readFn = read, .writeFn = write };
    }
};

test "VirtIO-vsock inter-VM packet routing and queue bounds" {
    const testing = std.testing;
    var router = vsock_mod.VsockRouter{};
    var ram1 = MockRam{};
    var ram2 = MockRam{};
    const mem1 = ram1.accessor();
    const mem2 = ram2.accessor();

    var root_vsock = VirtioVsock{
        .guest_cid = 1,
        .mem = mem1,
        .router = &router,
    };
    var guest_vsock = VirtioVsock{
        .guest_cid = 2,
        .mem = mem2,
        .router = &router,
    };

    router.register(&root_vsock);
    router.register(&guest_vsock);

    guest_vsock.queues[vsock_mod.QUEUE_INDEX_RX] = .{
        .ready = true,
        .desc_gpa = 0x1000,
        .driver_gpa = 0x2000,
        .device_gpa = 0x3000,
        .last_avail_idx = 0,
        .last_used_idx = 0,
    };

    const rx_desc = VirtqDesc{
        .addr = 0x4000,
        .len = 2048,
        .flags = bus.VIRTQ_DESC_F_WRITE,
        .next = 0,
    };
    _ = mem2.write(0x1000, std.mem.asBytes(&rx_desc));
    const rx_desc_head: u16 = 0;
    _ = mem2.write(0x2004, std.mem.asBytes(&rx_desc_head));
    const avail_idx: u16 = 1;
    _ = mem2.write(0x2002, std.mem.asBytes(&avail_idx));

    const tx_hdr = VirtioVsockHdr{
        .src_cid = 1,
        .dst_cid = 2,
        .src_port = 1024,
        .dst_port = 22,
        .len = 5,
        .type = vsock_mod.VIRTIO_VSOCK_TYPE_STREAM,
        .op = vsock_mod.VIRTIO_VSOCK_OP_RW,
        .flags = 0,
        .buf_alloc = 65536,
        .fwd_cnt = 0,
    };

    const routed = router.routePacket(&root_vsock, &tx_hdr, "HELLO");
    try testing.expect(routed);

    var received_hdr: VirtioVsockHdr = undefined;
    _ = mem2.read(0x4000, std.mem.asBytes(&received_hdr));
    try testing.expectEqual(@as(u64, 1), received_hdr.src_cid);
    try testing.expectEqual(@as(u64, 2), received_hdr.dst_cid);
    try testing.expectEqual(@as(u32, 1024), received_hdr.src_port);
    try testing.expectEqual(@as(u32, 22), received_hdr.dst_port);
    try testing.expectEqual(vsock_mod.VIRTIO_VSOCK_OP_RW, received_hdr.op);

    var received_payload: [5]u8 = undefined;
    _ = mem2.read(0x4000 + @sizeOf(VirtioVsockHdr), &received_payload);
    try testing.expectEqualStrings("HELLO", &received_payload);
    try testing.expect(guest_vsock.interrupt_status & 1 != 0);

    // Safety against zero queue size and OOB descriptor heads.
    var ram3 = MockRam{};
    const mem3 = ram3.accessor();
    var vsock = VirtioVsock.init(3, mem3);
    vsock.writeReg(0x030, vsock_mod.QUEUE_INDEX_TX);
    vsock.writeReg(0x038, 0);
    try testing.expect(vsock.queues[vsock_mod.QUEUE_INDEX_TX].num > 0);

    vsock.queues[vsock_mod.QUEUE_INDEX_TX].num = 0;
    vsock.queues[vsock_mod.QUEUE_INDEX_TX].ready = true;
    vsock.processTx();

    vsock.queues[vsock_mod.QUEUE_INDEX_TX] = .{
        .num = 16,
        .ready = true,
        .desc_gpa = 0x1000,
        .driver_gpa = 0x2000,
        .device_gpa = 0x3000,
    };
    const bad_avail_idx: u16 = 1;
    _ = mem3.write(0x2002, std.mem.asBytes(&bad_avail_idx));
    const bad_desc_head: u16 = 999;
    _ = mem3.write(0x2004, std.mem.asBytes(&bad_desc_head));

    vsock.processTx();
    try testing.expectEqual(
        @as(u16, 0),
        vsock.queues[vsock_mod.QUEUE_INDEX_TX].last_used_idx,
    );
}

test "DSX-083: VirtIO-vsock aborts TX loop cleanly on concurrent reset" {
    const testing = std.testing;
    const MockCtx = struct {
        buf: [MOCK_RAM_BYTES]u8 = @splat(0),
        tx_calls: usize = 0,
        reenable_after_reset: bool = false,

        fn read(ctx: *anyopaque, gpa: u64, dst: []u8) bool {
            const s: *@This() = @ptrCast(@alignCast(ctx));
            const end = std.math.add(u64, gpa, dst.len) catch return false;
            if (end > s.buf.len) return false;
            @memcpy(dst, s.buf[@intCast(gpa)..@intCast(end)]);
            return true;
        }

        fn write(ctx: *anyopaque, gpa: u64, src: []const u8) bool {
            const s: *@This() = @ptrCast(@alignCast(ctx));
            const end = std.math.add(u64, gpa, src.len) catch return false;
            if (end > s.buf.len) return false;
            @memcpy(s.buf[@intCast(gpa)..@intCast(end)], src);
            return true;
        }

        fn routeAndReset(
            dev: *VirtioVsock,
            _: *const VirtioVsockHdr,
            _: []const u8,
        ) bool {
            const s: *@This() = @ptrCast(@alignCast(dev.mem.?.ctx));
            s.tx_calls += 1;
            dev.writeReg(bus.VIRTIO_MMIO_REG_STATUS, 0);
            if (s.reenable_after_reset) {
                dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, 1);
                dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x9000);
                dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0xa000);
                dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0xb000);
                dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);
            }
            return true;
        }
    };

    var ctx = MockCtx{};
    const mem = MemoryAccessor{
        .ctx = &ctx,
        .readFn = MockCtx.read,
        .writeFn = MockCtx.write,
    };
    var vsock = VirtioVsock{
        .guest_cid = 4,
        .mem = mem,
        .router = null,
        .route_fn = MockCtx.routeAndReset,
    };

    const setupTx = struct {
        fn run(v: *VirtioVsock, m: MemoryAccessor) void {
            v.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, 1);
            v.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x1000);
            v.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0x2000);
            v.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0x3000);
            v.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);
            const pkt_hdr = VirtioVsockHdr{
                .src_cid = 4,
                .dst_cid = 1,
                .src_port = 1000,
                .dst_port = 2000,
                .len = 0,
                .type = vsock_mod.VIRTIO_VSOCK_TYPE_STREAM,
                .op = vsock_mod.VIRTIO_VSOCK_OP_RW,
                .flags = 0,
                .buf_alloc = 65536,
                .fwd_cnt = 0,
            };
            _ = m.write(0x4000, std.mem.asBytes(&pkt_hdr));
            const tx_d = VirtqDesc{
                .addr = 0x4000,
                .len = @sizeOf(VirtioVsockHdr),
                .flags = 0,
                .next = 0,
            };
            _ = m.write(0x1000, std.mem.asBytes(&tx_d));
            const h0: u16 = 0;
            const avail_two: u16 = 2;
            _ = m.write(0x2004, std.mem.asBytes(&h0));
            _ = m.write(0x2006, std.mem.asBytes(&h0));
            _ = m.write(0x2002, std.mem.asBytes(&avail_two));
        }
    }.run;

    setupTx(&vsock, mem);
    const gen0 = vsock.reset_gen.load(.acquire);
    vsock.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NOTIFY, 1);
    try testing.expectEqual(@as(usize, 1), ctx.tx_calls);
    try testing.expect(vsock.reset_gen.load(.acquire) != gen0);
    try testing.expectEqual(@as(u16, 0), vsock.queues[1].last_avail_idx);
    try testing.expectEqual(@as(u32, 0), vsock.interrupt_status);

    ctx.tx_calls = 0;
    ctx.reenable_after_reset = true;
    setupTx(&vsock, mem);
    const gen1 = vsock.reset_gen.load(.acquire);
    vsock.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NOTIFY, 1);
    try testing.expectEqual(@as(usize, 1), ctx.tx_calls);
    try testing.expect(vsock.reset_gen.load(.acquire) != gen1);
    try testing.expect(vsock.queues[1].ready);
    try testing.expectEqual(@as(u16, 0), vsock.queues[1].last_avail_idx);
    try testing.expectEqual(@as(u16, 0), vsock.queues[1].last_used_idx);
    try testing.expectEqual(@as(u32, 0), vsock.interrupt_status);

    vsock.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NOTIFY, 1);
    try testing.expectEqual(@as(u32, 0), vsock.interrupt_status);
}

test "VirtIO-vsock walks 3+ scatter-gather descriptor chains on TX and RX" {
    const testing = std.testing;
    var router = vsock_mod.VsockRouter{};
    var ram_tx = MockRam{};
    var ram_rx = MockRam{};
    const mem_tx = ram_tx.accessor();
    const mem_rx = ram_rx.accessor();

    var tx_dev = VirtioVsock{
        .guest_cid = 2,
        .mem = mem_tx,
        .router = &router,
    };
    var rx_dev = VirtioVsock{
        .guest_cid = 3,
        .mem = mem_rx,
        .router = &router,
    };
    router.register(&tx_dev);
    router.register(&rx_dev);

    // 4-descriptor TX chain: hdr(44B) -> p1(4B) -> p2(5B) -> p3(5B).
    tx_dev.queues[vsock_mod.QUEUE_INDEX_TX] = .{
        .num = 16,
        .ready = true,
        .desc_gpa = 0x1000,
        .driver_gpa = 0x2000,
        .device_gpa = 0x3000,
    };
    const tx_hdr = VirtioVsockHdr{
        .src_cid = 2,
        .dst_cid = 3,
        .src_port = 500,
        .dst_port = 600,
        .len = 14,
        .type = vsock_mod.VIRTIO_VSOCK_TYPE_STREAM,
        .op = vsock_mod.VIRTIO_VSOCK_OP_RW,
        .flags = 0,
        .buf_alloc = 4096,
        .fwd_cnt = 0,
    };
    _ = mem_tx.write(0x4000, std.mem.asBytes(&tx_hdr));
    _ = mem_tx.write(0x4100, "PART");
    _ = mem_tx.write(0x4200, "1-PAR");
    _ = mem_tx.write(0x4300, "T2-OK");
    const td0 = VirtqDesc{
        .addr = 0x4000,
        .len = @sizeOf(VirtioVsockHdr),
        .flags = bus.VIRTQ_DESC_F_NEXT,
        .next = 1,
    };
    const td1 = VirtqDesc{
        .addr = 0x4100,
        .len = 4,
        .flags = bus.VIRTQ_DESC_F_NEXT,
        .next = 2,
    };
    const td2 = VirtqDesc{
        .addr = 0x4200,
        .len = 5,
        .flags = bus.VIRTQ_DESC_F_NEXT,
        .next = 3,
    };
    const td3 = VirtqDesc{ .addr = 0x4300, .len = 5, .flags = 0, .next = 0 };
    _ = mem_tx.write(0x1000, std.mem.asBytes(&td0));
    _ = mem_tx.write(0x1010, std.mem.asBytes(&td1));
    _ = mem_tx.write(0x1020, std.mem.asBytes(&td2));
    _ = mem_tx.write(0x1030, std.mem.asBytes(&td3));
    const h0: u16 = 0;
    const avail1: u16 = 1;
    _ = mem_tx.write(0x2004, std.mem.asBytes(&h0));
    _ = mem_tx.write(0x2002, std.mem.asBytes(&avail1));

    // 4-descriptor RX chain: hdr(44B) -> r1(5B) -> r2(4B) -> r3(5B).
    rx_dev.queues[vsock_mod.QUEUE_INDEX_RX] = .{
        .num = 16,
        .ready = true,
        .desc_gpa = 0x1000,
        .driver_gpa = 0x2000,
        .device_gpa = 0x3000,
    };
    const w_next = bus.VIRTQ_DESC_F_WRITE | bus.VIRTQ_DESC_F_NEXT;
    const rd0 = VirtqDesc{
        .addr = 0x4000,
        .len = @sizeOf(VirtioVsockHdr),
        .flags = w_next,
        .next = 1,
    };
    const rd1 = VirtqDesc{
        .addr = 0x4100,
        .len = 5,
        .flags = w_next,
        .next = 2,
    };
    const rd2 = VirtqDesc{
        .addr = 0x4200,
        .len = 4,
        .flags = w_next,
        .next = 3,
    };
    const rd3 = VirtqDesc{
        .addr = 0x4300,
        .len = 5,
        .flags = bus.VIRTQ_DESC_F_WRITE,
        .next = 0,
    };
    _ = mem_rx.write(0x1000, std.mem.asBytes(&rd0));
    _ = mem_rx.write(0x1010, std.mem.asBytes(&rd1));
    _ = mem_rx.write(0x1020, std.mem.asBytes(&rd2));
    _ = mem_rx.write(0x1030, std.mem.asBytes(&rd3));
    _ = mem_rx.write(0x2004, std.mem.asBytes(&h0));
    _ = mem_rx.write(0x2002, std.mem.asBytes(&avail1));

    tx_dev.processTx();

    var got_hdr: VirtioVsockHdr = undefined;
    _ = mem_rx.read(0x4000, std.mem.asBytes(&got_hdr));
    try testing.expectEqual(@as(u32, 14), got_hdr.len);
    try testing.expectEqualStrings("PART1", ram_rx.buffer[0x4100..][0..5]);
    try testing.expectEqualStrings("-PAR", ram_rx.buffer[0x4200..][0..4]);
    try testing.expectEqualStrings("T2-OK", ram_rx.buffer[0x4300..][0..5]);
}
