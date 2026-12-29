// Formal proofs for VirtIO-net and VirtIO-vsock virtqueue chain termination,
// overflow-safe GPA arithmetic, and DMA-within-RAM bounds (INV-DEV-004).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const emu = @import("emulation");
const bus = emu.bus;
const vnet = emu.vnet;
const vsock = emu.vsock;
const VirtioNet = emu.VirtioNet;
const VirtioVsock = emu.VirtioVsock;
const VirtioVsockHdr = emu.VirtioVsockHdr;
const MemoryAccessor = emu.MemoryAccessor;

pub const panic = ziguard.panic;

// Structured bounded 256-byte guest RAM model (q.num = 2):
//   [0x00..0x20): 2 descriptors (32B)
//   [0x20..0x30): avail ring (flags=2B, idx=2B, ring[0]=2B)
//   [0x30..0x50): used ring
//   [0x50..0xf0): guest payload / header buffers
const DEV_RAM_BYTES: u64 = 256;

const StructuredDevRam = struct {
    descs: [2]bus.VirtqDesc = undefined,
    vsock_hdr: VirtioVsockHdr = std.mem.zeroes(VirtioVsockHdr),
    is_vsock: bool = false,
    avail_flags: u16 = 0,
    avail_idx: u16 = 1,
    avail_head: u16 = 0,
    oob_rejected: bool = false,
    writes_done: usize = 0,

    fn read(ctx: *anyopaque, gpa: u64, dst: []u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        const end = std.math.add(u64, gpa, dst.len) catch {
            self.oob_rejected = true;
            return false;
        };
        if (end > DEV_RAM_BYTES) {
            self.oob_rejected = true;
            return false;
        }
        if (gpa == 0x00 and dst.len == @sizeOf(bus.VirtqDesc)) {
            @memmove(dst, std.mem.asBytes(&self.descs[0]));
        } else if (gpa == 0x10 and dst.len == @sizeOf(bus.VirtqDesc)) {
            @memmove(dst, std.mem.asBytes(&self.descs[1]));
        } else if (gpa == 0x20 and dst.len == @sizeOf(u16)) {
            @memmove(dst, std.mem.asBytes(&self.avail_flags));
        } else if (gpa == 0x22 and dst.len == @sizeOf(u16)) {
            @memmove(dst, std.mem.asBytes(&self.avail_idx));
        } else if (gpa == 0x24 and dst.len == @sizeOf(u16)) {
            @memmove(dst, std.mem.asBytes(&self.avail_head));
        } else if (self.is_vsock and dst.len == @sizeOf(VirtioVsockHdr)) {
            if (gpa == 0x50) {
                @memmove(dst, std.mem.asBytes(&self.vsock_hdr));
            } else {
                const zero_hdr = std.mem.zeroes(VirtioVsockHdr);
                @memmove(dst, std.mem.asBytes(&zero_hdr));
            }
        }
        return true;
    }

    fn write(ctx: *anyopaque, gpa: u64, src: []const u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        const end = std.math.add(u64, gpa, src.len) catch {
            self.oob_rejected = true;
            return false;
        };
        if (end > DEV_RAM_BYTES) {
            self.oob_rejected = true;
            return false;
        }
        self.writes_done += 1;
        return true;
    }

    fn accessor(self: *@This()) MemoryAccessor {
        return .{ .ctx = self, .readFn = read, .writeFn = write };
    }
};

const TxSink = struct {
    called: bool = false,
    last_len: usize = 0,

    fn onTx(ctx: *anyopaque, frame: []const u8) void {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        self.called = true;
        self.last_len = frame.len;
    }
};

pub export fn proof_vnet_tx_chain_and_dma_bounds() void {
    const tx_d0 = bus.VirtqDesc{
        .addr = if (ziguard.any(bool)) 0x50 else ziguard.any(u64),
        .len = ziguard.any(u32),
        .flags = ziguard.any(u16),
        .next = ziguard.anyRange(u16, 0, 3),
    };
    const tx_d1 = bus.VirtqDesc{
        .addr = if (ziguard.any(bool)) 0x80 else ziguard.any(u64),
        .len = ziguard.any(u32),
        .flags = ziguard.any(u16),
        .next = ziguard.anyRange(u16, 0, 3),
    };

    var ram = StructuredDevRam{ .descs = .{ tx_d0, tx_d1 } };
    const mem = ram.accessor();
    var sink = TxSink{};

    var net = VirtioNet.init(0x0102, mem);
    net.tx_ctx = &sink;
    net.tx_fn = TxSink.onTx;

    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, vnet.QUEUE_INDEX_TX);
    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NUM, 2);
    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x00);
    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0x20);
    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0x30);
    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);

    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NOTIFY, vnet.QUEUE_INDEX_TX);

    ziguard.assert(
        net.queues[vnet.QUEUE_INDEX_TX].last_used_idx == 1,
        "INV-DEV-004: VirtioNet TX terminates and advances used_idx",
    );
    if (sink.called) {
        ziguard.assert(
            sink.last_len > 0 and sink.last_len <= vnet.MAX_ETH_FRAME_BYTES,
            "INV-DEV-004: VirtioNet TX frame length strictly within MTU",
        );
    }
    const tx_wraps = tx_d0.addr >= (0xffff_ffff_ffff_ffff - 12);
    if (tx_wraps and (tx_d0.flags & bus.VIRTQ_DESC_F_NEXT) == 0) {
        ziguard.assert(
            !sink.called,
            "INV-DEV-004: VirtioNet TX rejects wrapping u64 descriptor GPA",
        );
    }

    ziguard.cover(sink.called);
    ziguard.cover(tx_wraps and !sink.called);
    ziguard.cover((tx_d0.flags & bus.VIRTQ_DESC_F_NEXT) != 0 and
        tx_d0.next == 0);
}

pub export fn proof_vnet_rx_chain_and_dma_bounds() void {
    const rx_d0 = bus.VirtqDesc{
        .addr = if (ziguard.any(bool)) 0x50 else ziguard.any(u64),
        .len = ziguard.any(u32),
        .flags = ziguard.any(u16),
        .next = ziguard.anyRange(u16, 0, 3),
    };
    const rx_d1 = bus.VirtqDesc{
        .addr = 0x90,
        .len = 32,
        .flags = ziguard.any(u16),
        .next = 0,
    };

    var ram = StructuredDevRam{ .descs = .{ rx_d0, rx_d1 } };
    const mem = ram.accessor();
    var net = VirtioNet.init(0x0102, mem);

    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, vnet.QUEUE_INDEX_RX);
    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NUM, 2);
    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x00);
    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0x20);
    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0x30);
    net.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);

    const frame = [_]u8{ 0xde, 0xad, 0xbe, 0xef };
    const rx_res = net.deliverRxFrameNotify(&frame);
    if ((rx_d0.flags & bus.VIRTQ_DESC_F_WRITE) == 0 or
        rx_d0.len < vnet.VIRTIO_NET_HDR_SIZE)
    {
        ziguard.assert(
            !rx_res.delivered,
            "INV-DEV-004: VirtioNet RX rejects read-only or undersized desc",
        );
    }
    if (rx_res.delivered) {
        ziguard.assert(
            net.queues[vnet.QUEUE_INDEX_RX].last_used_idx == 1,
            "INV-DEV-004: delivered VirtioNet RX advances used_idx by 1",
        );
    }

    ziguard.cover(rx_res.delivered);
    ziguard.cover(!rx_res.delivered and
        (rx_d0.flags & bus.VIRTQ_DESC_F_WRITE) == 0);
    ziguard.cover(ram.oob_rejected);
}

var vsock_routed_ok: bool = false;
var vsock_routed_len: usize = 0;
var vsock_routed_hdr_len: u32 = 0;

fn mockVsockRoute(
    _: *VirtioVsock,
    hdr: *const VirtioVsockHdr,
    payload: []const u8,
) bool {
    vsock_routed_ok = true;
    vsock_routed_len = payload.len;
    vsock_routed_hdr_len = hdr.len;
    return true;
}

pub export fn proof_vsock_tx_chain_and_dma_bounds() void {
    vsock_routed_ok = false;
    vsock_routed_len = 0;
    vsock_routed_hdr_len = 0;

    const tx_hdr = VirtioVsockHdr{
        .src_cid = 2,
        .dst_cid = 3,
        .src_port = 100,
        .dst_port = 200,
        .len = ziguard.any(u32),
        .type = vsock.VIRTIO_VSOCK_TYPE_STREAM,
        .op = vsock.VIRTIO_VSOCK_OP_RW,
        .flags = 0,
        .buf_alloc = 4096,
        .fwd_cnt = 0,
    };
    const tx_d0 = bus.VirtqDesc{
        .addr = if (ziguard.any(bool)) 0x50 else ziguard.any(u64),
        .len = ziguard.any(u32),
        .flags = ziguard.any(u16),
        .next = ziguard.anyRange(u16, 0, 3),
    };
    const tx_d1 = bus.VirtqDesc{
        .addr = if (ziguard.any(bool)) 0xa0 else ziguard.any(u64),
        .len = ziguard.any(u32),
        .flags = ziguard.any(u16),
        .next = 0,
    };

    var ram = StructuredDevRam{
        .descs = .{ tx_d0, tx_d1 },
        .vsock_hdr = tx_hdr,
        .is_vsock = true,
    };
    const mem = ram.accessor();

    var dev = VirtioVsock.init(2, mem);
    dev.router = null;
    dev.route_fn = mockVsockRoute;

    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, vsock.QUEUE_INDEX_TX);
    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NUM, 2);
    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x00);
    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0x20);
    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0x30);
    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);

    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NOTIFY, vsock.QUEUE_INDEX_TX);

    ziguard.assert(
        dev.queues[vsock.QUEUE_INDEX_TX].last_used_idx == 1,
        "INV-DEV-004: VirtioVsock TX terminates and completes used ring",
    );
    if (vsock_routed_ok) {
        ziguard.assert(
            vsock_routed_len <= vsock.MAX_PACKET_PAYLOAD and
                vsock_routed_len <= vsock_routed_hdr_len,
            "INV-DEV-004: VirtioVsock TX payload bounded by hdr.len and MAX",
        );
    }

    ziguard.cover(vsock_routed_ok and vsock_routed_len > 0);
    ziguard.cover(!vsock_routed_ok);
    ziguard.cover(ram.oob_rejected);
}

pub export fn proof_vsock_rx_chain_and_dma_bounds() void {
    const hdr = VirtioVsockHdr{
        .src_cid = 2,
        .dst_cid = 3,
        .src_port = 100,
        .dst_port = 200,
        .len = 4,
        .type = vsock.VIRTIO_VSOCK_TYPE_STREAM,
        .op = vsock.VIRTIO_VSOCK_OP_RW,
        .flags = 0,
        .buf_alloc = 4096,
        .fwd_cnt = 0,
    };
    const rx_d0 = bus.VirtqDesc{
        .addr = if (ziguard.any(bool)) 0x50 else ziguard.any(u64),
        .len = ziguard.any(u32),
        .flags = ziguard.any(u16),
        .next = ziguard.anyRange(u16, 0, 3),
    };
    const rx_d1 = bus.VirtqDesc{
        .addr = 0xa0,
        .len = 16,
        .flags = ziguard.any(u16),
        .next = 0,
    };

    var ram = StructuredDevRam{ .descs = .{ rx_d0, rx_d1 } };
    const mem = ram.accessor();
    var dev = VirtioVsock.init(2, mem);
    dev.router = null;

    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, vsock.QUEUE_INDEX_RX);
    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NUM, 2);
    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x00);
    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0x20);
    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0x30);
    dev.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);

    const payload = [_]u8{ 'O', 'K', '!', 0 };
    const delivered = dev.deliverRxPacket(&hdr, &payload);
    if ((rx_d0.flags & bus.VIRTQ_DESC_F_WRITE) == 0 or
        rx_d0.len < @sizeOf(VirtioVsockHdr))
    {
        ziguard.assert(
            !delivered,
            "INV-DEV-004: VirtioVsock RX rejects read-only or short desc",
        );
    }
    if (delivered) {
        ziguard.assert(
            dev.queues[vsock.QUEUE_INDEX_RX].last_used_idx == 1,
            "INV-DEV-004: delivered VirtioVsock RX advances used_idx by 1",
        );
    }

    ziguard.cover(delivered);
    ziguard.cover(!delivered and (rx_d0.flags & bus.VIRTQ_DESC_F_WRITE) == 0);
    ziguard.cover(ram.oob_rejected);
}
