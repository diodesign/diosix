// Formal proofs for VirtIO-blk backing probe, descriptor chain termination,
// read-only enforcement, and DMA-within-RAM bounds (INV-DEV-003).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const emu = @import("emulation");
const bus = emu.bus;
const vblk = emu.vblk;
const VirtioBlk = emu.VirtioBlk;
const MemoryAccessor = emu.MemoryAccessor;

pub const panic = ziguard.panic;

const PROBE_HDR_GPA: u64 = vblk.SHIM_HEADER_OFFSET;

const ProbeRam = struct {
    hdr: [24]u8 = @splat(0),
    base_gpa: u64 = 0,

    fn read(ctx: *anyopaque, gpa: u64, dst: []u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        const want = std.math.add(
            u64,
            self.base_gpa,
            PROBE_HDR_GPA,
        ) catch return false;
        if (gpa != want or dst.len != self.hdr.len) return false;
        @memmove(dst, &self.hdr);
        return true;
    }

    fn write(_: *anyopaque, _: u64, _: []const u8) bool {
        return false;
    }

    fn accessor(self: *@This()) MemoryAccessor {
        return .{ .ctx = self, .readFn = read, .writeFn = write };
    }
};

pub export fn proof_vblk_backing_probe_and_mmio() void {
    var pram = ProbeRam{ .base_gpa = 0x8000_0000 };
    const magic = if (ziguard.any(bool))
        vblk.SHIM_HEADER_MAGIC
    else
        ziguard.any(u64);
    const payload_off = ziguard.any(u64);
    const payload_len = ziguard.any(u64);
    const ram_size = ziguard.any(u64);

    std.mem.writeInt(u64, pram.hdr[0..8], magic, .little);
    std.mem.writeInt(u64, pram.hdr[8..16], payload_off, .little);
    std.mem.writeInt(u64, pram.hdr[16..24], payload_len, .little);

    var blk = VirtioBlk.init(pram.base_gpa, pram.accessor());
    ziguard.assert(
        blk.readReg(bus.VIRTIO_MMIO_REG_DEVICE_ID) ==
            bus.VIRTIO_MMIO_DEVICE_NONE,
        "INV-DEV-003: unprobed VirtioBlk reports DEVICE_NONE before boot",
    );

    blk.probeBackingFromBootRam(ram_size);
    ziguard.assert(
        blk.backing_locked,
        "INV-DEV-003: probeBackingFromBootRam locks backing permanently",
    );
    if (blk.capacity_bytes > 0) {
        ziguard.assert(
            magic == vblk.SHIM_HEADER_MAGIC and payload_off != 0 and
                payload_len >= vblk.SECTOR_SIZE,
            "INV-DEV-003: accepted backing requires valid magic and >= 1 sec",
        );
        ziguard.assert(
            (blk.capacity_bytes & (vblk.SECTOR_SIZE - 1)) == 0,
            "INV-DEV-003: accepted capacity_bytes is 512B sector aligned",
        );
        ziguard.assert(
            blk.backing_gpa == pram.base_gpa + payload_off,
            "INV-DEV-003: backing_gpa equals base_gpa + payload_off",
        );
        if (ram_size > 0) {
            ziguard.assert(
                payload_off + blk.capacity_bytes <= ram_size,
                "INV-DEV-003: accepted backing fits strictly inside ram_size",
            );
        }
        ziguard.assert(
            blk.readReg(bus.VIRTIO_MMIO_REG_DEVICE_ID) == vblk.VIRTIO_ID_BLK,
            "INV-DEV-003: configured VirtioBlk exposes VIRTIO_ID_BLK",
        );
    }

    const locked_cap = blk.capacity_bytes;
    const locked_gpa = blk.backing_gpa;
    blk.probeBackingFromBootRam(0);
    ziguard.assert(
        blk.capacity_bytes == locked_cap and blk.backing_gpa == locked_gpa,
        "INV-DEV-003: locked VirtioBlk ignores subsequent boot-RAM probes",
    );

    blk.interrupt_status = 1;
    blk.writeReg(bus.VIRTIO_MMIO_REG_STATUS, 0);
    ziguard.assert(
        blk.status == 0 and blk.interrupt_status == 0 and !blk.queues[0].ready,
        "INV-DEV-003: writing STATUS=0 resets VirtioBlk queues and IRQ",
    );

    ziguard.cover(blk.capacity_bytes > 0 and ram_size > 0);
    ziguard.cover(blk.capacity_bytes == 0 and magic == vblk.SHIM_HEADER_MAGIC);
    ziguard.cover(blk.capacity_bytes == 0 and magic != vblk.SHIM_HEADER_MAGIC);
}

// Structured bounded guest RAM model (1024B total):
//   [0x000..0x030): 3 VirtqDesc entries
//   [0x040..0x050): avail ring (flags, idx, ring[0])
//   [0x060..0x080): used ring
//   [0x090..0x0a0): VirtioBlkReqHdr (16B)
//   [0x0a0..0x0c0): guest DMA scratch & status byte (0x0b8)
//   [0x200..0x400): 1-sector (512B) backing storage window
const BLK_RAM_BYTES: u64 = 1024;
const BLK_BACKING_GPA: u64 = 0x200;
const BLK_BACKING_CAP: u64 = 512;

const StructuredBlkRam = struct {
    descs: [3]bus.VirtqDesc = undefined,
    req_hdr: vblk.VirtioBlkReqHdr = undefined,
    avail_flags: u16 = 0,
    avail_idx: u16 = 1,
    avail_head: u16 = 0,
    status_byte: u8 = 0xff,
    backing_written: bool = false,
    dma_oob_observed: bool = false,

    fn read(ctx: *anyopaque, gpa: u64, dst: []u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        const end = std.math.add(u64, gpa, dst.len) catch {
            self.dma_oob_observed = true;
            return false;
        };
        if (end > BLK_RAM_BYTES) {
            self.dma_oob_observed = true;
            return false;
        }
        if (gpa == 0x000 and dst.len == @sizeOf(bus.VirtqDesc)) {
            @memmove(dst, std.mem.asBytes(&self.descs[0]));
        } else if (gpa == 0x010 and dst.len == @sizeOf(bus.VirtqDesc)) {
            @memmove(dst, std.mem.asBytes(&self.descs[1]));
        } else if (gpa == 0x020 and dst.len == @sizeOf(bus.VirtqDesc)) {
            @memmove(dst, std.mem.asBytes(&self.descs[2]));
        } else if (gpa == 0x040 and dst.len == @sizeOf(u16)) {
            @memmove(dst, std.mem.asBytes(&self.avail_flags));
        } else if (gpa == 0x042 and dst.len == @sizeOf(u16)) {
            @memmove(dst, std.mem.asBytes(&self.avail_idx));
        } else if (gpa == 0x044 and dst.len == @sizeOf(u16)) {
            @memmove(dst, std.mem.asBytes(&self.avail_head));
        } else if (gpa == 0x090 and dst.len == @sizeOf(vblk.VirtioBlkReqHdr)) {
            @memmove(dst, std.mem.asBytes(&self.req_hdr));
        }
        return true;
    }

    fn write(ctx: *anyopaque, gpa: u64, src: []const u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        const end = std.math.add(u64, gpa, src.len) catch {
            self.dma_oob_observed = true;
            return false;
        };
        if (end > BLK_RAM_BYTES) {
            self.dma_oob_observed = true;
            return false;
        }
        if (end > BLK_BACKING_GPA and gpa < BLK_BACKING_GPA + BLK_BACKING_CAP) {
            self.backing_written = true;
        }
        if (gpa == 0x0b8 and src.len == 1) {
            self.status_byte = src[0];
        }
        return true;
    }

    fn accessor(self: *@This()) MemoryAccessor {
        return .{ .ctx = self, .readFn = read, .writeFn = write };
    }
};

pub export fn proof_vblk_chain_termination_and_dma_bounds() void {
    const ro = ziguard.any(bool);
    const req_hdr = vblk.VirtioBlkReqHdr{
        .req_type = ziguard.any(u32),
        .ioprio = 0,
        .sector = ziguard.any(u64),
    };
    const d1 = bus.VirtqDesc{
        .addr = if (ziguard.any(bool)) 0x0a0 else ziguard.any(u64),
        .len = ziguard.any(u32),
        .flags = ziguard.any(u16),
        .next = ziguard.anyRange(u16, 0, 4),
    };

    var ram = StructuredBlkRam{
        .descs = .{
            .{
                .addr = 0x090,
                .len = @sizeOf(vblk.VirtioBlkReqHdr),
                .flags = bus.VIRTQ_DESC_F_NEXT,
                .next = 1,
            },
            d1,
            .{
                .addr = 0x0b8,
                .len = 1,
                .flags = bus.VIRTQ_DESC_F_WRITE,
                .next = 0,
            },
        },
        .req_hdr = req_hdr,
    };
    const mem = ram.accessor();

    var blk = VirtioBlk.init(0, mem);
    blk.configureBacking(BLK_BACKING_GPA, BLK_BACKING_CAP, ro);

    blk.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_SEL, 0);
    blk.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NUM, 3);
    blk.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW, 0x000);
    blk.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DRIVER_LOW, 0x040);
    blk.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_DEVICE_LOW, 0x060);
    blk.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_READY, 1);

    blk.writeReg(bus.VIRTIO_MMIO_REG_QUEUE_NOTIFY, vblk.QUEUE_INDEX_REQ);

    ziguard.assert(
        blk.queues[0].last_avail_idx == 1 and blk.queues[0].last_used_idx == 1,
        "INV-DEV-003: processQueue terminates and completes 1 used entry",
    );
    const d1_disjoint = d1.addr < BLK_BACKING_GPA and
        @as(u64, d1.len) <= (BLK_BACKING_GPA - d1.addr);
    if (ro and d1_disjoint) {
        ziguard.assert(
            !ram.backing_written,
            "INV-DEV-003: read-only VirtioBlk never writes backing storage",
        );
    }

    ziguard.cover(!ro and req_hdr.req_type == vblk.VIRTIO_BLK_T_OUT and
        ram.backing_written);
    ziguard.cover(ro and req_hdr.req_type == vblk.VIRTIO_BLK_T_OUT and
        !ram.backing_written);
    ziguard.cover(req_hdr.req_type == vblk.VIRTIO_BLK_T_IN and
        ram.status_byte == vblk.VIRTIO_BLK_S_OK);
    ziguard.cover((d1.flags & bus.VIRTQ_DESC_F_NEXT) != 0 and d1.next == 1);
    ziguard.cover(ram.dma_oob_observed);
}
