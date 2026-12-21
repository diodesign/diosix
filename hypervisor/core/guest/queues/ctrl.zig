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

pub const CtrlMessage = struct {
    src_cid: u64 = 0,
    len: u16 = 0,
    data: [MAX_PACKET_LEN]u8 = undefined,
};

/// Bounded M-mode control RPC queue with unspoofable `src_cid` tagging and
/// per-sender fairness so one noisy child cannot evict sibling replies.
pub const CtrlQueue = struct {
    items: [MAX_CTRL_PACKETS]CtrlMessage = undefined,
    head: usize = 0,
    tail: usize = 0,
    count: usize = 0,
    lock: atomic.SpinLock = atomic.SpinLock.init(),

    fn removeAtLocked(self: *CtrlQueue, offset: usize) void {
        var j = offset;
        while (j + 1 < self.count) : (j += 1) {
            const cur_i = (self.tail + j) % MAX_CTRL_PACKETS;
            const nxt_i = (self.tail + j + 1) % MAX_CTRL_PACKETS;
            self.items[cur_i] = self.items[nxt_i];
        }
        self.head = (self.head + MAX_CTRL_PACKETS - 1) % MAX_CTRL_PACKETS;
        self.count -= 1;
    }

    pub fn push(self: *CtrlQueue, src_cid: u64, data: []const u8) bool {
        if (data.len == 0 or data.len > MAX_PACKET_LEN) return false;
        const s = self.lock.lock();
        defer self.lock.unlock(s);

        var same_cnt: usize = 0;
        var oldest_same: ?usize = null;
        for (0..self.count) |i| {
            const idx = (self.tail + i) % MAX_CTRL_PACKETS;
            if (self.items[idx].src_cid == src_cid) {
                if (oldest_same == null) oldest_same = i;
                same_cnt += 1;
            }
        }
        if (same_cnt >= MAX_CTRL_PER_SENDER) {
            self.removeAtLocked(oldest_same.?);
        } else if (self.count >= MAX_CTRL_PACKETS) {
            if (src_cid == sbi.CID_PARENT) {
                self.tail = (self.tail + 1) % MAX_CTRL_PACKETS;
                self.count -= 1;
            } else {
                return false;
            }
        }
        var msg = &self.items[self.head];
        msg.src_cid = src_cid;
        msg.len = @truncate(data.len);
        @memcpy(msg.data[0..data.len], data);
        self.head = (self.head + 1) % MAX_CTRL_PACKETS;
        self.count += 1;
        return true;
    }

    pub fn popFilteredToGuest(
        self: *CtrlQueue,
        filter_cid: usize,
        space: *vm_space.GuestSpace,
        gpa: usize,
        max_len: usize,
    ) !usize {
        if (max_len == 0) return 0;
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        var match_off: ?usize = null;
        for (0..self.count) |i| {
            const idx = (self.tail + i) % MAX_CTRL_PACKETS;
            if (filter_cid == 0 or self.items[idx].src_cid == filter_cid) {
                match_off = i;
                break;
            }
        }
        const off = match_off orelse return 0;
        const msg = &self.items[(self.tail + off) % MAX_CTRL_PACKETS];
        const copy_len: usize = @min(max_len, @as(usize, msg.len));
        try space.copyToGuest(gpa, msg.data[0..copy_len]);
        self.removeAtLocked(off);
        return copy_len;
    }

    pub fn popFiltered(
        self: *CtrlQueue,
        filter_cid: usize,
        out_buf: []u8,
    ) ?struct { src_cid: u64, len: usize } {
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        for (0..self.count) |i| {
            const idx = (self.tail + i) % MAX_CTRL_PACKETS;
            if (filter_cid == 0 or self.items[idx].src_cid == filter_cid) {
                const msg = &self.items[idx];
                const n: usize = @min(out_buf.len, @as(usize, msg.len));
                const sc = msg.src_cid;
                @memcpy(out_buf[0..n], msg.data[0..n]);
                self.removeAtLocked(i);
                return .{ .src_cid = sc, .len = n };
            }
        }
        return null;
    }

    pub fn purgeCid(self: *CtrlQueue, cid: usize) void {
        if (cid == 0) return;
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        var i: usize = 0;
        while (i < self.count) {
            const idx = (self.tail + i) % MAX_CTRL_PACKETS;
            if (self.items[idx].src_cid == cid) {
                self.removeAtLocked(i);
            } else {
                i += 1;
            }
        }
    }

    pub fn clear(self: *CtrlQueue) void {
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        self.head = 0;
        self.tail = 0;
        self.count = 0;
    }

    pub fn getCount(self: *CtrlQueue) usize {
        const s = self.lock.lock();
        defer self.lock.unlock(s);
        return self.count;
    }
};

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
