// Formal proofs for Virtual MMIO Bus address routing, VirtIO transport
// register invariants, and split-virtqueue ring helpers (INV-DEV-001).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const emu = @import("emulation");
const bus = emu.bus;
const Bus = emu.Bus;
const VirtioBlk = emu.VirtioBlk;
const MemoryAccessor = emu.MemoryAccessor;

pub const panic = ziguard.panic;

pub export fn proof_bus_mmio_ranges_and_helpers() void {
    // 1. Address classification: exact 5 windows, pairwise disjoint, no RAM.
    const addr = ziguard.any(u32);
    const in_uart = addr >= bus.MMIO_UART_BASE and
        addr < bus.MMIO_UART_BASE + bus.MMIO_UART_SIZE;
    const in_virtio =
        addr >= bus.MMIO_VIRTIO_BASE and addr < bus.MMIO_VIRTIO_END;
    const in_clint = addr >= bus.MMIO_CLINT_BASE and
        addr < bus.MMIO_CLINT_BASE + bus.MMIO_CLINT_SIZE;
    const in_plic = addr >= bus.MMIO_PLIC_BASE and addr < bus.MMIO_PLIC_END;
    const in_rtc = addr >= bus.MMIO_RTC_BASE and addr < bus.MMIO_TEST_RTC_END;
    const in_test = addr >= bus.MMIO_TEST_RTC_BASE and addr < bus.MMIO_RTC_BASE;

    const hit_count: u8 = @as(u8, @intFromBool(in_uart)) +
        @as(u8, @intFromBool(in_virtio)) +
        @as(u8, @intFromBool(in_clint)) +
        @as(u8, @intFromBool(in_plic)) +
        @as(u8, @intFromBool(in_rtc)) +
        @as(u8, @intFromBool(in_test));

    ziguard.assert(
        hit_count <= 1,
        "INV-DEV-001: all MMIO address windows are pairwise disjoint",
    );
    const target = bus.classifyMmio(addr);
    ziguard.assert(
        Bus.isMmioAddr(addr) == (hit_count == 1) and
            (target != .none) == Bus.isMmioAddr(addr),
        "INV-DEV-001: classifyMmio and isMmioAddr match exact MMIO windows",
    );
    if (addr >= 0x8000_0000 or addr < bus.MMIO_TEST_RTC_BASE) {
        ziguard.assert(
            !Bus.isMmioAddr(addr) and target == .none,
            "INV-DEV-001: guest RAM and zero page are never MMIO",
        );
    }

    // VirtIO slot/offset decomposition is total on the VirtIO window.
    const slot_opt = bus.virtioSlotOffset(addr);
    if (in_virtio) {
        ziguard.assert(
            slot_opt != null and slot_opt.?.slot < 8 and
                slot_opt.?.reg < bus.VIRTIO_SLOT_STRIDE,
            "INV-DEV-001: VirtIO addresses decompose to slot < 8 and reg < 4K",
        );
    } else {
        ziguard.assert(
            slot_opt == null,
            "INV-DEV-001: non-VirtIO addresses return null from slot decoder",
        );
    }

    // 2. 64-bit split register helpers preserve the opposite 32-bit word.
    const cur64 = ziguard.any(u64);
    const lo32 = ziguard.any(u32);
    const hi32 = ziguard.any(u32);
    const with_lo = bus.setLow32(cur64, lo32);
    const with_hi = bus.setHigh32(cur64, hi32);
    ziguard.assert(
        @as(u32, @truncate(with_lo)) == lo32 and
            (with_lo & bus.HIGH_WORD_MASK) == (cur64 & bus.HIGH_WORD_MASK),
        "INV-DEV-001: setLow32 updates low 32 bits and preserves high 32",
    );
    ziguard.assert(
        @as(u32, @truncate(with_hi >> bus.HIGH_WORD_SHIFT)) == hi32 and
            (with_hi & bus.LOW_WORD_MASK) == (cur64 & bus.LOW_WORD_MASK),
        "INV-DEV-001: setHigh32 updates high 32 bits and preserves low 32",
    );

    // 3. VirtIO common transport register bounds and active-queue immutability.
    var blk = VirtioBlk.init(0, null);
    const sel = ziguard.any(u32);
    _ = bus.writeVirtioQueueAndFeatureRegLocked(
        &blk,
        emu.vblk.NUM_QUEUES,
        emu.vblk.QUEUE_SIZE_MAX,
        bus.VIRTIO_MMIO_REG_QUEUE_SEL,
        sel,
    );
    const qmax = bus.readVirtioCommon(
        &blk,
        emu.vblk.VIRTIO_ID_BLK,
        emu.vblk.NUM_QUEUES,
        emu.vblk.QUEUE_SIZE_MAX,
        0,
        bus.VIRTIO_MMIO_REG_QUEUE_NUM_MAX,
    ).?;
    ziguard.assert(
        qmax == (if (sel < emu.vblk.NUM_QUEUES)
            emu.vblk.QUEUE_SIZE_MAX
        else
            0),
        "INV-DEV-001: invalid queue_sel reports QueueNumMax == 0",
    );

    blk.queue_sel = 0;
    const req_num = ziguard.any(u32);
    _ = bus.writeVirtioQueueAndFeatureRegLocked(
        &blk,
        1,
        emu.vblk.QUEUE_SIZE_MAX,
        bus.VIRTIO_MMIO_REG_QUEUE_NUM,
        req_num,
    );
    ziguard.assert(
        blk.queues[0].num > 0 and blk.queues[0].num <= emu.vblk.QUEUE_SIZE_MAX,
        "INV-DEV-001: QUEUE_NUM always clamped within [1, QUEUE_SIZE_MAX]",
    );

    const desc_hi = ziguard.any(u32);
    const desc_lo = ziguard.any(u32);
    _ = bus.writeVirtioQueueAndFeatureRegLocked(
        &blk,
        1,
        emu.vblk.QUEUE_SIZE_MAX,
        bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW,
        desc_lo,
    );
    _ = bus.writeVirtioQueueAndFeatureRegLocked(
        &blk,
        1,
        emu.vblk.QUEUE_SIZE_MAX,
        bus.VIRTIO_MMIO_REG_QUEUE_DESC_HIGH,
        desc_hi,
    );
    _ = bus.writeVirtioQueueAndFeatureRegLocked(
        &blk,
        1,
        emu.vblk.QUEUE_SIZE_MAX,
        bus.VIRTIO_MMIO_REG_QUEUE_READY,
        1,
    );
    if (blk.queues[0].ready) {
        const desc_sz = @as(u64, blk.queues[0].num) * @sizeOf(bus.VirtqDesc);
        ziguard.assert(
            blk.queues[0].desc_gpa <= (0xffff_ffff_ffff_ffff - desc_sz),
            "INV-DEV-001: QUEUE_READY=1 rejects overflowing desc_gpa",
        );
        const locked_desc = blk.queues[0].desc_gpa;
        _ = bus.writeVirtioQueueAndFeatureRegLocked(
            &blk,
            1,
            emu.vblk.QUEUE_SIZE_MAX,
            bus.VIRTIO_MMIO_REG_QUEUE_DESC_LOW,
            desc_lo ^ 0x1000,
        );
        ziguard.assert(
            blk.queues[0].desc_gpa == locked_desc,
            "INV-DEV-001: active virtqueue ignores ring address mutations",
        );
    }

    ziguard.cover(in_uart);
    ziguard.cover(in_virtio);
    ziguard.cover(in_plic);
    ziguard.cover(in_rtc);
    ziguard.cover(!Bus.isMmioAddr(addr));
    ziguard.cover(blk.queues[0].ready);
    ziguard.cover(!blk.queues[0].ready);
}

const RingMock = struct {
    avail_flags: u16 = 0,
    read_ok: bool = true,
    used_flags: u16 = 0,
    used_idx: u16 = 0,
    last_elem: bus.VirtqUsedElem = .{ .id = 0, .len = 0 },
    last_write_gpa: u64 = 0,
    all_writes_in_range: bool = true,
    device_gpa: u64 = 0x2000,
    used_ring_end: u64 = 0x2000 + 4 + (8 * @sizeOf(bus.VirtqUsedElem)),

    fn read(ctx: *anyopaque, gpa: u64, dst: []u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        _ = gpa;
        if (!self.read_ok or dst.len != @sizeOf(u16)) return false;
        @memmove(dst, std.mem.asBytes(&self.avail_flags));
        return true;
    }

    fn write(ctx: *anyopaque, gpa: u64, src: []const u8) bool {
        const self: *@This() = @ptrCast(@alignCast(ctx));
        const end = std.math.add(u64, gpa, src.len) catch {
            self.all_writes_in_range = false;
            return false;
        };
        if (gpa < self.device_gpa or end > self.used_ring_end) {
            self.all_writes_in_range = false;
            return false;
        }
        self.last_write_gpa = gpa;
        if (gpa == self.device_gpa and src.len == @sizeOf(u16)) {
            @memmove(std.mem.asBytes(&self.used_flags), src);
        } else if (gpa == self.device_gpa + bus.VIRTQ_RING_IDX_OFFSET and
            src.len == @sizeOf(u16))
        {
            @memmove(std.mem.asBytes(&self.used_idx), src);
        } else if (src.len == @sizeOf(bus.VirtqUsedElem)) {
            @memmove(std.mem.asBytes(&self.last_elem), src);
        }
        return true;
    }

    fn accessor(self: *@This()) MemoryAccessor {
        return .{ .ctx = self, .readFn = read, .writeFn = write };
    }
};

pub export fn proof_bus_virtq_ring_helpers() void {
    var rm = RingMock{
        .avail_flags = ziguard.any(u16),
        .read_ok = ziguard.any(bool),
    };
    const mem = rm.accessor();

    var q = bus.VirtQueueConfig(8){
        .num = ziguard.anyRange(u16, 1, 8),
        .ready = true,
        .desc_gpa = 0x1000,
        .driver_gpa = 0x1800,
        .device_gpa = 0x2000,
        .last_avail_idx = ziguard.any(u16),
        .last_used_idx = ziguard.any(u16),
    };
    rm.used_ring_end =
        q.device_gpa + bus.VIRTQ_RING_ELEMS_OFFSET +
        (@as(u64, q.num) * @sizeOf(bus.VirtqUsedElem));

    // 1. virtqShouldInterrupt respects VIRTQ_AVAIL_F_NO_INTERRUPT and fails
    // open (returns true) when avail.flags cannot be read.
    const irq = bus.virtqShouldInterrupt(mem, &q);
    if (!rm.read_ok) {
        ziguard.assert(
            irq,
            "INV-DEV-001: virtqShouldInterrupt defaults true on read fault",
        );
    } else {
        ziguard.assert(
            irq == ((rm.avail_flags & bus.VIRTQ_AVAIL_F_NO_INTERRUPT) == 0),
            "INV-DEV-001: virtqShouldInterrupt honors NO_INTERRUPT flag",
        );
    }

    // 2. virtqSetUsedFlags writes exact flags within used ring header.
    const uf = ziguard.any(u16);
    bus.virtqSetUsedFlags(mem, &q, uf);
    ziguard.assert(
        rm.used_flags == uf and rm.all_writes_in_range,
        "INV-DEV-001: virtqSetUsedFlags updates used.flags in bounds",
    );

    // 3. pushVirtqUsed writes slot (last_used_idx % num), wraps indices +1,
    // and never writes outside the used ring.
    const old_avail = q.last_avail_idx;
    const old_used = q.last_used_idx;
    const head_id = ziguard.any(u16);
    const wlen = ziguard.any(u32);
    bus.pushVirtqUsed(mem, &q, head_id, wlen);
    ziguard.assert(
        rm.all_writes_in_range,
        "INV-DEV-001: pushVirtqUsed writes strictly within used ring bounds",
    );
    ziguard.assert(
        q.last_avail_idx == (old_avail +% 1) and
            q.last_used_idx == (old_used +% 1) and
            rm.used_idx == q.last_used_idx,
        "INV-DEV-001: pushVirtqUsed advances avail/used indices by 1",
    );
    ziguard.assert(
        rm.last_elem.id == head_id and rm.last_elem.len == wlen,
        "INV-DEV-001: pushVirtqUsed records exact head_idx and written_len",
    );

    ziguard.cover(!rm.read_ok and irq);
    ziguard.cover(rm.read_ok and !irq);
    ziguard.cover(rm.read_ok and irq);
    ziguard.cover(old_used == 0xffff and q.last_used_idx == 0);
}
