// Bounded M-mode control RPC queue with unspoofable `src_cid` tagging.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const atomic = @import("../../atomic.zig");
const vm_space = @import("../../vm.zig");
const sbi = @import("interface").sbi;

pub const MAX_PACKET_LEN: usize = 1536;
pub const MAX_CTRL_PACKETS: usize = 16;
pub const MAX_CTRL_PER_SENDER: usize = 2;

/// Bounded M-mode control RPC queue with unspoofable `src_cid` tagging and
/// per-sender fairness so one noisy child cannot evict sibling replies.
pub fn CtrlQueueCap(
    comptime cap: usize,
    comptime max_pkt_len: usize,
    comptime max_per_sender: usize,
) type {
    comptime {
        std.debug.assert(cap > 0);
        std.debug.assert(max_pkt_len > 0);
        std.debug.assert(max_pkt_len <= std.math.maxInt(u16));
        std.debug.assert(max_per_sender > 0 and max_per_sender <= cap);
    }
    return struct {
        const Self = @This();

        src_cids: [cap]u64 = @splat(0),
        lens: [cap]u16 = @splat(0),
        data: [cap * max_pkt_len]u8 = undefined,
        head: usize = 0,
        tail: usize = 0,
        count: usize = 0,
        lock: atomic.SpinLock = atomic.SpinLock.init(),

        fn zeroSlot(self: *Self, idx: usize) void {
            const base = idx * max_pkt_len;
            const clear_len: usize = @min(
                @as(usize, self.lens[idx]),
                max_pkt_len,
            );
            for (0..clear_len) |k| self.data[base + k] = 0;
            self.src_cids[idx] = 0;
            self.lens[idx] = 0;
        }

        fn removeAtLocked(self: *Self, offset: usize) void {
            var j = offset;
            while (j + 1 < self.count) : (j += 1) {
                const cur_i = (self.tail + j) % cap;
                const nxt_i = (self.tail + j + 1) % cap;
                const cur_base = cur_i * max_pkt_len;
                const nxt_base = nxt_i * max_pkt_len;
                const prev_len: usize = @min(
                    @as(usize, self.lens[cur_i]),
                    max_pkt_len,
                );
                const next_len: usize = @min(
                    @as(usize, self.lens[nxt_i]),
                    max_pkt_len,
                );
                self.src_cids[cur_i] = self.src_cids[nxt_i];
                self.lens[cur_i] = self.lens[nxt_i];
                for (0..next_len) |k| {
                    self.data[cur_base + k] = self.data[nxt_base + k];
                }
                if (prev_len > next_len) {
                    for (next_len..prev_len) |k| self.data[cur_base + k] = 0;
                }
            }
            self.head = (self.head + cap - 1) % cap;
            self.count -= 1;
            self.zeroSlot(self.head);
        }

        pub fn push(self: *Self, src_cid: u64, data: []const u8) bool {
            if (data.len == 0 or data.len > max_pkt_len) return false;
            const s = self.lock.lock();
            defer self.lock.unlock(s);

            var same_cnt: usize = 0;
            var oldest_same: ?usize = null;
            for (0..self.count) |i| {
                const idx = (self.tail + i) % cap;
                if (self.src_cids[idx] == src_cid) {
                    if (oldest_same == null) oldest_same = i;
                    same_cnt += 1;
                }
            }
            if (same_cnt >= max_per_sender) {
                self.removeAtLocked(oldest_same.?);
            } else if (self.count >= cap) {
                if (src_cid == sbi.CID_PARENT) {
                    self.zeroSlot(self.tail);
                    self.tail = (self.tail + 1) % cap;
                    self.count -= 1;
                } else {
                    return false;
                }
            }
            const base = self.head * max_pkt_len;
            self.src_cids[self.head] = src_cid;
            self.lens[self.head] = @intCast(data.len);
            for (0..data.len) |k| self.data[base + k] = data[k];
            self.head = (self.head + 1) % cap;
            self.count += 1;
            return true;
        }

        /// Fault-atomic filtered pop: removes the first matching entry iff
        /// `Ops.write(ctx, payload)` succeeds.
        pub fn popFilteredWith(
            self: *Self,
            filter_cid: usize,
            max_len: usize,
            comptime Ops: type,
            ctx: Ops.Ctx,
        ) Ops.Err!usize {
            if (max_len == 0) return 0;
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            var match_off: ?usize = null;
            for (0..self.count) |i| {
                const idx = (self.tail + i) % cap;
                if (filter_cid == 0 or self.src_cids[idx] == filter_cid) {
                    match_off = i;
                    break;
                }
            }
            const off = match_off orelse return 0;
            const idx = (self.tail + off) % cap;
            const base = idx * max_pkt_len;
            const copy_len: usize = @min(
                max_len,
                @min(@as(usize, self.lens[idx]), max_pkt_len),
            );
            try Ops.write(ctx, self.data[base .. base + copy_len]);
            self.removeAtLocked(off);
            return copy_len;
        }

        pub fn popFilteredToGuest(
            self: *Self,
            filter_cid: usize,
            space: *vm_space.GuestSpace,
            gpa: usize,
            max_len: usize,
        ) !usize {
            const GuestSink = struct {
                pub const Ctx = struct {
                    space: *vm_space.GuestSpace,
                    gpa: usize,
                };
                pub const Err = anyerror;
                pub fn write(c: Ctx, bytes: []const u8) Err!void {
                    try c.space.copyToGuest(c.gpa, bytes);
                }
            };
            return self.popFilteredWith(
                filter_cid,
                max_len,
                GuestSink,
                .{ .space = space, .gpa = gpa },
            );
        }

        pub fn popFiltered(
            self: *Self,
            filter_cid: usize,
            out_buf: []u8,
        ) ?struct { src_cid: u64, len: usize } {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            for (0..self.count) |i| {
                const idx = (self.tail + i) % cap;
                if (filter_cid == 0 or self.src_cids[idx] == filter_cid) {
                    const base = idx * max_pkt_len;
                    const n: usize = @min(
                        out_buf.len,
                        @min(@as(usize, self.lens[idx]), max_pkt_len),
                    );
                    const sc = self.src_cids[idx];
                    for (0..n) |k| out_buf[k] = self.data[base + k];
                    self.removeAtLocked(i);
                    return .{ .src_cid = sc, .len = n };
                }
            }
            return null;
        }

        pub fn purgeCid(self: *Self, cid: usize) void {
            if (cid == 0) return;
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            const old_count = self.count;
            var kept: usize = 0;
            for (0..old_count) |i| {
                const src = (self.tail + i) % cap;
                if (self.src_cids[src] != cid) {
                    const dst = (self.tail + kept) % cap;
                    if (dst != src) {
                        const src_base = src * max_pkt_len;
                        const dst_base = dst * max_pkt_len;
                        const prev_len: usize = @min(
                            @as(usize, self.lens[dst]),
                            max_pkt_len,
                        );
                        const next_len: usize = @min(
                            @as(usize, self.lens[src]),
                            max_pkt_len,
                        );
                        self.src_cids[dst] = self.src_cids[src];
                        self.lens[dst] = self.lens[src];
                        for (0..next_len) |k| {
                            self.data[dst_base + k] = self.data[src_base + k];
                        }
                        if (prev_len > next_len) {
                            for (next_len..prev_len) |k| {
                                self.data[dst_base + k] = 0;
                            }
                        }
                    }
                    kept += 1;
                }
            }
            for (kept..old_count) |i| {
                self.zeroSlot((self.tail + i) % cap);
            }
            self.count = kept;
            self.head = (self.tail + kept) % cap;
        }

        pub fn clear(self: *Self) void {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            for (0..self.count) |i| {
                self.zeroSlot((self.tail + i) % cap);
            }
            self.head = 0;
            self.tail = 0;
            self.count = 0;
        }

        pub fn getCount(self: *Self) usize {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            return self.count;
        }
    };
}

pub const CtrlQueue = CtrlQueueCap(
    MAX_CTRL_PACKETS,
    MAX_PACKET_LEN,
    MAX_CTRL_PER_SENDER,
);

test "CtrlQueue per-sender fairness, parent priority & purge" {
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    var out: [16]u8 = undefined;

    var cq = CtrlQueue{};
    try testing.expect(cq.push(2, "c2-a"));
    try testing.expect(cq.push(2, "c2-b"));
    try testing.expect(cq.push(2, "c2-c"));
    try testing.expectEqual(@as(usize, 2), cq.getCount());
    try testing.expect(cq.push(3, "c3-a"));
    const p3 = cq.popFiltered(3, &out).?;
    try testing.expectEqual(@as(u64, 3), p3.src_cid);
    try testing.expectEqualStrings("c3-a", out[0..p3.len]);
    const p2 = cq.popFiltered(2, &out).?;
    try testing.expectEqualStrings("c2-b", out[0..p2.len]);
    cq.purgeCid(2);
    try testing.expectEqual(@as(usize, 0), cq.getCount());
    for (0..8) |idx| {
        const cid: u64 = 10 + idx;
        try testing.expect(cq.push(cid, "x1"));
        try testing.expect(cq.push(cid, "x2"));
    }
    try testing.expectEqual(MAX_CTRL_PACKETS, cq.getCount());
    try testing.expect(!cq.push(99, "overflow"));
    try testing.expect(cq.push(sbi.CID_PARENT, "parent-prio"));
    try testing.expectEqual(MAX_CTRL_PACKETS, cq.getCount());
}
