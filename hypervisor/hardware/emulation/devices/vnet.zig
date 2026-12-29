// VirtIO-net (Virtual Network Device) Emulation
// Implements VirtIO 1.1 / 1.2 Device ID 1 (VIRTIO_ID_NET) for standard
// Ethernet frame RX/TX bridged to the hypervisor's L2 virtual switch.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sync = @import("../sync.zig");
const bus = @import("bus.zig");
const vsock_mod = @import("vsock.zig");
const MemoryAccessor = vsock_mod.MemoryAccessor;
const VirtqDesc = bus.VirtqDesc;
const VirtqUsedElem = bus.VirtqUsedElem;

pub const VIRTIO_ID_NET: u32 = 1;
pub const VIRTIO_VENDOR_ID: u32 = bus.VIRTIO_MMIO_VENDOR_QEMU;
pub const VIRTIO_MAGIC: u32 = bus.VIRTIO_MMIO_MAGIC;
pub const VIRTIO_VERSION: u32 = bus.VIRTIO_MMIO_VERSION_2;

pub const QUEUE_SIZE_MAX: u16 = 128;
pub const NUM_QUEUES: usize = 2; // 0 = rx, 1 = tx.
pub const QUEUE_INDEX_RX: usize = 0;
pub const QUEUE_INDEX_TX: usize = 1;

pub const VIRTIO_NET_F_MAC: u32 = 1 << 5;
pub const VIRTIO_NET_F_STATUS: u32 = 1 << 16;
pub const VIRTIO_NET_S_LINK_UP: u16 = 1;

pub const VIRTIO_NET_HDR_SIZE: usize = 12;
pub const LEGACY_NET_HDR_SIZE: usize = 10;
pub const MAX_ETH_FRAME_BYTES: usize = 1536;
pub const CONFIG_SPACE_BYTES: u32 = 8;

/// Locally administered Diosix OUI prefix `02:00:00:00:<cid_hi>:<cid_lo>`.
pub const DEFAULT_MAC_PREFIX = [4]u8{ 0x02, 0x00, 0x00, 0x00 };

pub const VirtioNetHdr = extern struct {
    flags: u8 = 0,
    gso_type: u8 = 0,
    hdr_len: u16 align(1) = 0,
    gso_size: u16 align(1) = 0,
    csum_start: u16 align(1) = 0,
    csum_offset: u16 align(1) = 0,
    num_buffers: u16 align(1) = 1,
};

comptime {
    std.debug.assert(@sizeOf(VirtioNetHdr) == VIRTIO_NET_HDR_SIZE);
}

pub const VirtQueue = bus.VirtQueueConfig(QUEUE_SIZE_MAX);

pub const RxResult = struct {
    delivered: bool,
    notify: bool,
};

pub const VirtioNet = struct {
    guest_cid: u64 = 1,
    mac: [6]u8 = .{ 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 },
    status: u32 = 0,
    device_features_sel: u32 = 0,
    driver_features_sel: u32 = 0,
    driver_features: u64 = 0,
    queue_sel: u32 = 0,
    interrupt_status: u32 = 0,
    queues: [NUM_QUEUES]VirtQueue = @splat(.{}),
    mem: ?MemoryAccessor = null,
    tx_ctx: ?*anyopaque = null,
    tx_fn: ?*const fn (ctx: *anyopaque, frame: []const u8) void = null,
    rx_lock: sync.SpinLock = .{},
    tx_lock: sync.SpinLock = .{},
    rx_ready_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    reset_gen: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    pub fn init(cid: u64, mem: ?MemoryAccessor) VirtioNet {
        var mac: [6]u8 = undefined;
        @memmove(mac[0..4], &DEFAULT_MAC_PREFIX);
        mac[4] = @truncate(cid >> 8);
        mac[5] = @truncate(cid);
        return .{
            .guest_cid = cid,
            .mac = mac,
            .mem = mem,
        };
    }

    /// Updates the atomic RX-readiness snapshot while `rx_lock` is held.
    pub fn syncRxReadyFlagLocked(self: *VirtioNet) void {
        const rx_q = &self.queues[QUEUE_INDEX_RX];
        const ok = rx_q.ready and rx_q.num > 0 and
            rx_q.driver_gpa != 0 and rx_q.device_gpa != 0;
        self.rx_ready_flag.store(ok, .release);
    }

    pub fn isRxReady(self: *const VirtioNet) bool {
        return self.rx_ready_flag.load(.acquire);
    }

    pub fn readReg(self: *VirtioNet, offset: u32) u32 {
        const tx_prev = self.tx_lock.lock();
        defer self.tx_lock.unlock(tx_prev);
        const rx_prev = self.rx_lock.lock();
        defer self.rx_lock.unlock(rx_prev);

        if (offset == bus.VIRTIO_MMIO_REG_DEVICE_FEATURES) {
            if (self.device_features_sel == 0) {
                return VIRTIO_NET_F_MAC | VIRTIO_NET_F_STATUS;
            }
            if (self.device_features_sel == bus.VIRTIO_F_VERSION_1_SEL) {
                return bus.VIRTIO_F_VERSION_1_BIT;
            }
            return 0;
        }

        const irq = @atomicLoad(u32, &self.interrupt_status, .seq_cst);
        if (bus.readVirtioCommon(
            self,
            VIRTIO_ID_NET,
            NUM_QUEUES,
            QUEUE_SIZE_MAX,
            irq,
            offset,
        )) |common| return common;

        if (offset >= bus.VIRTIO_MMIO_REG_CONFIG_BASE and
            offset < bus.VIRTIO_MMIO_REG_CONFIG_BASE + CONFIG_SPACE_BYTES)
        {
            var cfg: [CONFIG_SPACE_BYTES]u8 = @splat(0);
            @memmove(cfg[0..6], &self.mac);
            std.mem.writeInt(u16, cfg[6..8], VIRTIO_NET_S_LINK_UP, .little);
            const rel: usize = @intCast(
                offset - bus.VIRTIO_MMIO_REG_CONFIG_BASE,
            );
            var word: [4]u8 = @splat(0);
            const copy_len = @min(@as(usize, 4), cfg.len - rel);
            @memmove(word[0..copy_len], cfg[rel .. rel + copy_len]);
            return std.mem.readInt(u32, &word, .little);
        }
        return 0;
    }

    pub fn writeReg(self: *VirtioNet, offset: u32, val: u32) void {
        if (offset == bus.VIRTIO_MMIO_REG_QUEUE_NOTIFY) {
            if (val == QUEUE_INDEX_TX) self.processTx();
            return;
        }
        if (offset == bus.VIRTIO_MMIO_REG_INTERRUPT_ACK) {
            _ = @atomicRmw(
                u32,
                &self.interrupt_status,
                .And,
                ~val,
                .seq_cst,
            );
            return;
        }

        const tx_prev = self.tx_lock.lock();
        defer self.tx_lock.unlock(tx_prev);
        const rx_prev = self.rx_lock.lock();
        defer self.rx_lock.unlock(rx_prev);

        if (bus.writeVirtioQueueAndFeatureRegLocked(
            self,
            NUM_QUEUES,
            QUEUE_SIZE_MAX,
            offset,
            val,
        )) {
            self.syncRxReadyFlagLocked();
            if (offset == bus.VIRTIO_MMIO_REG_QUEUE_READY and
                self.queue_sel == QUEUE_INDEX_RX and
                self.queues[QUEUE_INDEX_RX].ready)
            {
                if (self.mem) |mem| {
                    bus.virtqSetUsedFlags(
                        mem,
                        &self.queues[QUEUE_INDEX_RX],
                        bus.VIRTQ_USED_F_NO_NOTIFY,
                    );
                }
            }
            return;
        }

        if (offset == bus.VIRTIO_MMIO_REG_STATUS) {
            self.status = val;
            if (val == 0) {
                for (&self.queues) |*q| q.* = .{};
                self.rx_ready_flag.store(false, .release);
                _ = self.reset_gen.fetchAdd(1, .acq_rel);
                @atomicStore(u32, &self.interrupt_status, 0, .seq_cst);
            }
        }
    }

    pub fn processTx(self: *VirtioNet) void {
        var tx_prev = self.tx_lock.lock();
        var tx_locked = true;
        defer if (tx_locked) self.tx_lock.unlock(tx_prev);

        const gen_start = self.reset_gen.load(.acquire);
        const mem = self.mem orelse return;
        const tx_q = &self.queues[QUEUE_INDEX_TX];
        if (!tx_q.ready or tx_q.num == 0 or
            tx_q.driver_gpa == 0 or tx_q.device_gpa == 0)
        {
            return;
        }

        var avail_idx: u16 = 0;
        if (!mem.read(
            tx_q.driver_gpa +% bus.VIRTQ_RING_IDX_OFFSET,
            std.mem.asBytes(&avail_idx),
        )) return;

        var processed: u16 = 0;
        while (tx_q.last_avail_idx != avail_idx and
            processed < tx_q.num) : (processed += 1)
        {
            bus.memoryBarrier();
            const slot = tx_q.last_avail_idx % tx_q.num;
            var head_idx: u16 = 0;
            const entry_off = bus.VIRTQ_RING_ELEMS_OFFSET +%
                (@as(u64, slot) *% @sizeOf(u16));
            if (!mem.read(
                tx_q.driver_gpa +% entry_off,
                std.mem.asBytes(&head_idx),
            )) break;
            if (head_idx >= tx_q.num) break;

            var desc: VirtqDesc = undefined;
            if (!mem.read(
                tx_q.desc_gpa +% (@as(u64, head_idx) *% @sizeOf(VirtqDesc)),
                std.mem.asBytes(&desc),
            )) break;

            var frame_buf: [MAX_ETH_FRAME_BYTES]u8 = undefined;
            var frame_len: usize = 0;

            var hdr_rem: usize = if (desc.len == LEGACY_NET_HDR_SIZE and
                (desc.flags & bus.VIRTQ_DESC_F_NEXT) != 0)
                LEGACY_NET_HDR_SIZE
            else
                VIRTIO_NET_HDR_SIZE;
            var cur_desc = desc;
            var hops: u16 = 0;
            while (hops < tx_q.num) : (hops += 1) {
                var d_off: usize = 0;
                const d_len: usize = cur_desc.len;
                if (hdr_rem > 0) {
                    const skip: usize = @min(hdr_rem, d_len);
                    hdr_rem -= skip;
                    d_off += skip;
                }
                if (hdr_rem == 0 and d_off < d_len and
                    frame_len < frame_buf.len)
                {
                    const avail_bytes: usize = d_len - d_off;
                    const copy_len: usize = @min(
                        avail_bytes,
                        frame_buf.len - frame_len,
                    );
                    const payload_gpa = std.math.add(
                        u64,
                        cur_desc.addr,
                        d_off,
                    ) catch {
                        frame_len = 0;
                        break;
                    };
                    if (!mem.read(
                        payload_gpa,
                        frame_buf[frame_len .. frame_len + copy_len],
                    )) {
                        frame_len = 0;
                        break;
                    }
                    frame_len += copy_len;
                }
                if ((cur_desc.flags & bus.VIRTQ_DESC_F_NEXT) == 0) break;
                if (cur_desc.next >= tx_q.num) break;
                if (hops + 1 >= tx_q.num) break;
                if (!mem.read(
                    tx_q.desc_gpa +%
                        (@as(u64, cur_desc.next) *% @sizeOf(VirtqDesc)),
                    std.mem.asBytes(&cur_desc),
                )) {
                    frame_len = 0;
                    break;
                }
            }

            bus.pushVirtqUsed(mem, tx_q, head_idx, 0);
            if (frame_len > 0) {
                if (self.tx_fn) |tf| {
                    if (self.tx_ctx) |ctx| {
                        self.tx_lock.unlock(tx_prev);
                        tx_locked = false;
                        tf(ctx, frame_buf[0..frame_len]);
                        tx_prev = self.tx_lock.lock();
                        tx_locked = true;
                        if (self.reset_gen.load(.acquire) != gen_start or
                            !tx_q.ready or tx_q.num == 0 or
                            tx_q.driver_gpa == 0 or tx_q.device_gpa == 0)
                        {
                            break;
                        }
                        if (!mem.read(
                            tx_q.driver_gpa +% bus.VIRTQ_RING_IDX_OFFSET,
                            std.mem.asBytes(&avail_idx),
                        )) break;
                    }
                }
            }
        }

        if (self.reset_gen.load(.acquire) == gen_start and
            processed > 0 and bus.virtqShouldInterrupt(mem, tx_q))
        {
            _ = @atomicRmw(u32, &self.interrupt_status, .Or, 1, .seq_cst);
        }
    }

    pub fn deliverRxFrameNotify(self: *VirtioNet, frame: []const u8) RxResult {
        const drop = RxResult{ .delivered = false, .notify = false };
        if (frame.len == 0 or frame.len > MAX_ETH_FRAME_BYTES) return drop;

        const rx_prev = self.rx_lock.lock();
        defer self.rx_lock.unlock(rx_prev);

        const mem = self.mem orelse return drop;
        const rx_q = &self.queues[QUEUE_INDEX_RX];
        if (!rx_q.ready or rx_q.num == 0 or
            rx_q.driver_gpa == 0 or rx_q.device_gpa == 0)
        {
            return drop;
        }
        bus.virtqSetUsedFlags(mem, rx_q, bus.VIRTQ_USED_F_NO_NOTIFY);

        var avail_idx: u16 = 0;
        if (!mem.read(
            rx_q.driver_gpa +% bus.VIRTQ_RING_IDX_OFFSET,
            std.mem.asBytes(&avail_idx),
        )) return drop;
        if (rx_q.last_avail_idx == avail_idx) return drop;
        bus.memoryBarrier();

        const slot = rx_q.last_avail_idx % rx_q.num;
        var head_idx: u16 = 0;
        const entry_off = bus.VIRTQ_RING_ELEMS_OFFSET +%
            (@as(u64, slot) *% @sizeOf(u16));
        if (!mem.read(
            rx_q.driver_gpa +% entry_off,
            std.mem.asBytes(&head_idx),
        )) return drop;
        if (head_idx >= rx_q.num) return drop;

        var desc: VirtqDesc = undefined;
        if (!mem.read(
            rx_q.desc_gpa +% (@as(u64, head_idx) *% @sizeOf(VirtqDesc)),
            std.mem.asBytes(&desc),
        )) return drop;
        if ((desc.flags & bus.VIRTQ_DESC_F_WRITE) == 0 or
            desc.len < VIRTIO_NET_HDR_SIZE)
        {
            return drop;
        }

        const hdr = VirtioNetHdr{};
        if (!mem.write(desc.addr, std.mem.asBytes(&hdr))) return drop;

        var payload_written: usize = 0;
        if (desc.len > VIRTIO_NET_HDR_SIZE) {
            const head_room: usize = desc.len - VIRTIO_NET_HDR_SIZE;
            const copy_len: usize = @min(head_room, frame.len);
            const head_gpa = std.math.add(
                u64,
                desc.addr,
                VIRTIO_NET_HDR_SIZE,
            ) catch return drop;
            if (!mem.write(head_gpa, frame[0..copy_len])) return drop;
            payload_written = copy_len;
        }

        var cur_desc = desc;
        var hops: u16 = 1;
        while (payload_written < frame.len and
            (cur_desc.flags & bus.VIRTQ_DESC_F_NEXT) != 0 and
            hops < rx_q.num) : (hops += 1)
        {
            if (cur_desc.next >= rx_q.num) return drop;
            var next_desc: VirtqDesc = undefined;
            if (!mem.read(
                rx_q.desc_gpa +%
                    (@as(u64, cur_desc.next) *% @sizeOf(VirtqDesc)),
                std.mem.asBytes(&next_desc),
            )) return drop;
            if ((next_desc.flags & bus.VIRTQ_DESC_F_WRITE) == 0) return drop;
            if (next_desc.len > 0) {
                const copy_len: usize = @min(
                    @as(usize, next_desc.len),
                    frame.len - payload_written,
                );
                if (!mem.write(
                    next_desc.addr,
                    frame[payload_written .. payload_written + copy_len],
                )) return drop;
                payload_written += copy_len;
            }
            cur_desc = next_desc;
        }
        if (payload_written < frame.len) return drop;

        const total_len: u32 = @intCast(VIRTIO_NET_HDR_SIZE + payload_written);
        bus.pushVirtqUsed(mem, rx_q, head_idx, total_len);
        const notify = bus.virtqShouldInterrupt(mem, rx_q);
        if (notify) {
            _ = @atomicRmw(u32, &self.interrupt_status, .Or, 1, .seq_cst);
        }
        return .{ .delivered = true, .notify = notify };
    }
};

test "VirtIO-net tests" {
    std.testing.refAllDecls(@This());
    _ = @import("vnet/tests.zig");
}
