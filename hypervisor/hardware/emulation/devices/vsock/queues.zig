// VirtIO-vsock TX and RX Virtqueue Processing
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

pub fn processTx(self: *VirtioVsock) void {
    var tx_prev = self.tx_lock.lock();
    var tx_locked = true;
    defer if (tx_locked) self.tx_lock.unlock(tx_prev);

    const gen_start = self.reset_gen.load(.acquire);
    const mem = self.mem orelse return;
    const tx_q = &self.queues[vsock_mod.QUEUE_INDEX_TX];
    if (!tx_q.ready or tx_q.num == 0 or
        tx_q.driver_gpa == 0 or tx_q.device_gpa == 0)
    {
        return;
    }

    var avail_idx: u16 = 0;
    if (!mem.read(
        tx_q.driver_gpa +% bus.VIRTQ_RING_IDX_OFFSET,
        std.mem.asBytes(&avail_idx),
    )) {
        return;
    }

    var processed_count: u16 = 0;
    while (tx_q.last_avail_idx != avail_idx and
        processed_count < tx_q.num)
    {
        bus.memoryBarrier();
        const ring_slot = tx_q.last_avail_idx % tx_q.num;
        var desc_head_idx: u16 = 0;
        const ring_entry_offset = bus.VIRTQ_RING_ELEMS_OFFSET +%
            (@as(u64, ring_slot) *% @sizeOf(u16));
        if (!mem.read(
            tx_q.driver_gpa +% ring_entry_offset,
            std.mem.asBytes(&desc_head_idx),
        )) break;

        if (desc_head_idx >= tx_q.num) break;

        var desc: VirtqDesc = undefined;
        const desc_offset = @as(u64, desc_head_idx) *% @sizeOf(VirtqDesc);
        const desc_addr = tx_q.desc_gpa +% desc_offset;
        if (!mem.read(desc_addr, std.mem.asBytes(&desc))) break;

        var have_pkt = false;
        var hdr: VirtioVsockHdr = undefined;
        var payload_buf: [vsock_mod.MAX_PACKET_PAYLOAD]u8 = undefined;
        var payload_len_out: usize = 0;

        if (desc.len >= @sizeOf(VirtioVsockHdr)) {
            if (mem.read(desc.addr, std.mem.asBytes(&hdr))) {
                const payload_len: usize = @min(hdr.len, payload_buf.len);
                if (payload_len > 0) {
                    payload_len_out = gatherTxPayload(
                        mem,
                        tx_q,
                        desc,
                        payload_buf[0..payload_len],
                    );
                }
                have_pkt = true;
            }
        }

        bus.pushVirtqUsed(mem, tx_q, desc_head_idx, 0);
        processed_count += 1;
        if (have_pkt) {
            const payload_slice = payload_buf[0..payload_len_out];
            if (self.route_fn != null or self.router != null) {
                self.tx_lock.unlock(tx_prev);
                tx_locked = false;
                if (self.route_fn) |rf| {
                    _ = rf(self, &hdr, payload_slice);
                } else if (self.router) |r| {
                    _ = r.routePacket(self, &hdr, payload_slice);
                }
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

    if (self.reset_gen.load(.acquire) == gen_start and
        processed_count > 0 and bus.virtqShouldInterrupt(mem, tx_q))
    {
        _ = @atomicRmw(u32, &self.interrupt_status, .Or, 1, .seq_cst);
    }
}

fn gatherTxPayload(
    mem: MemoryAccessor,
    tx_q: *const vsock_mod.VirtQueue,
    head_desc: VirtqDesc,
    dst: []u8,
) usize {
    var written: usize = 0;
    if (head_desc.len > @sizeOf(VirtioVsockHdr)) {
        const avail_in_head: usize = @min(
            dst.len,
            head_desc.len - @sizeOf(VirtioVsockHdr),
        );
        const pay_gpa = std.math.add(
            u64,
            head_desc.addr,
            @sizeOf(VirtioVsockHdr),
        ) catch return 0;
        if (!mem.read(pay_gpa, dst[0..avail_in_head])) return 0;
        written = avail_in_head;
    }

    var cur_desc = head_desc;
    var hops: u16 = 1;
    while (written < dst.len and
        (cur_desc.flags & bus.VIRTQ_DESC_F_NEXT) != 0 and
        hops < tx_q.num) : (hops += 1)
    {
        if (cur_desc.next >= tx_q.num) break;
        var next_desc: VirtqDesc = undefined;
        const next_off = @as(u64, cur_desc.next) *% @sizeOf(VirtqDesc);
        if (!mem.read(
            tx_q.desc_gpa +% next_off,
            std.mem.asBytes(&next_desc),
        )) break;
        if (next_desc.len > 0) {
            const copy_len: usize = @min(
                dst.len - written,
                @as(usize, next_desc.len),
            );
            if (!mem.read(
                next_desc.addr,
                dst[written .. written + copy_len],
            )) break;
            written += copy_len;
        }
        cur_desc = next_desc;
    }
    return written;
}

pub fn deliverRxPacket(
    self: *VirtioVsock,
    hdr: *const VirtioVsockHdr,
    payload: []const u8,
) bool {
    const rx_prev = self.rx_lock.lock();
    defer self.rx_lock.unlock(rx_prev);

    const mem = self.mem orelse return false;
    const rx_q = &self.queues[vsock_mod.QUEUE_INDEX_RX];
    if (!rx_q.ready or rx_q.num == 0 or
        rx_q.driver_gpa == 0 or rx_q.device_gpa == 0)
    {
        return false;
    }

    var avail_idx: u16 = 0;
    if (!mem.read(
        rx_q.driver_gpa +% bus.VIRTQ_RING_IDX_OFFSET,
        std.mem.asBytes(&avail_idx),
    )) {
        return false;
    }
    if (rx_q.last_avail_idx == avail_idx) return false;

    const ring_slot = rx_q.last_avail_idx % rx_q.num;
    var desc_head_idx: u16 = 0;
    const ring_entry_offset = bus.VIRTQ_RING_ELEMS_OFFSET +%
        (@as(u64, ring_slot) *% @sizeOf(u16));
    if (!mem.read(
        rx_q.driver_gpa +% ring_entry_offset,
        std.mem.asBytes(&desc_head_idx),
    )) return false;

    if (desc_head_idx >= rx_q.num) return false;

    var desc: VirtqDesc = undefined;
    const desc_offset = @as(u64, desc_head_idx) *% @sizeOf(VirtqDesc);
    const desc_addr = rx_q.desc_gpa +% desc_offset;
    if (!mem.read(desc_addr, std.mem.asBytes(&desc))) return false;

    if (desc.len < @sizeOf(VirtioVsockHdr)) return false;
    if ((desc.flags & bus.VIRTQ_DESC_F_WRITE) == 0) return false;

    var rx_hdr = hdr.*;
    var payload_written: usize = 0;

    if (payload.len > 0) {
        if (desc.len > @sizeOf(VirtioVsockHdr)) {
            const head_room: usize = @min(
                payload.len,
                desc.len - @sizeOf(VirtioVsockHdr),
            );
            if (std.math.add(
                u64,
                desc.addr,
                @sizeOf(VirtioVsockHdr),
            )) |pay_gpa| {
                if (mem.write(pay_gpa, payload[0..head_room])) {
                    payload_written = head_room;
                }
            } else |_| {}
        }
        var cur_desc = desc;
        var hops: u16 = 1;
        while (payload_written < payload.len and
            (cur_desc.flags & bus.VIRTQ_DESC_F_NEXT) != 0 and
            hops < rx_q.num) : (hops += 1)
        {
            if (cur_desc.next >= rx_q.num) break;
            var next_desc: VirtqDesc = undefined;
            const next_off = @as(u64, cur_desc.next) *% @sizeOf(VirtqDesc);
            if (!mem.read(
                rx_q.desc_gpa +% next_off,
                std.mem.asBytes(&next_desc),
            )) break;
            if ((next_desc.flags & bus.VIRTQ_DESC_F_WRITE) == 0) break;
            if (next_desc.len > 0) {
                const copy_len: usize = @min(
                    payload.len - payload_written,
                    @as(usize, next_desc.len),
                );
                if (!mem.write(
                    next_desc.addr,
                    payload[payload_written .. payload_written + copy_len],
                )) break;
                payload_written += copy_len;
            }
            cur_desc = next_desc;
        }
    }

    rx_hdr.len = @truncate(payload_written);
    if (!mem.write(desc.addr, std.mem.asBytes(&rx_hdr))) return false;

    const total_written: u32 =
        @sizeOf(VirtioVsockHdr) + @as(u32, @truncate(payload_written));
    bus.pushVirtqUsed(mem, rx_q, desc_head_idx, total_written);

    if (bus.virtqShouldInterrupt(mem, rx_q)) {
        _ = @atomicRmw(u32, &self.interrupt_status, .Or, 1, .seq_cst);
    }
    return true;
}

test "vsock/queues declarations" {
    std.testing.refAllDecls(@This());
    _ = @import("tests.zig");
}
