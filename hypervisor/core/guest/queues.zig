// Asynchronous event, network packet, and console ring buffers for Guest VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const atomic = @import("../atomic.zig");
const vm_space = @import("../vm.zig");
const guest_mod = @import("../guest.zig");
const sbi = @import("interface").sbi;
pub const ctrl = @import("queues/ctrl.zig");

pub const max_events: usize = 32;
pub const MAX_PACKET_LEN: usize = ctrl.MAX_PACKET_LEN;
pub const MAX_NET_PACKETS: usize = 192;
pub const MAX_WHISPER_PACKETS: usize = 32;
pub const MAX_CTRL_PACKETS: usize = ctrl.MAX_CTRL_PACKETS;
pub const MAX_CTRL_PER_SENDER: usize = ctrl.MAX_CTRL_PER_SENDER;
pub const CtrlMessage = ctrl.CtrlMessage;
pub const CtrlQueue = ctrl.CtrlQueue;
pub const CONSOLE_TX_CAPACITY: usize = 8192;
pub const CONSOLE_RX_CAPACITY: usize = 512;

pub fn EventQueueCap(comptime cap: usize) type {
    comptime {
        std.debug.assert(cap > 0);
    }
    return struct {
        const Self = @This();
        events: [cap]sbi.Event = std.mem.zeroes([cap]sbi.Event),
        head: usize = 0,
        tail: usize = 0,
        count: usize = 0,
        lock: atomic.SpinLock = atomic.SpinLock.init(),

        pub fn push(self: *Self, ev: sbi.Event) void {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            if (self.count >= cap) {
                self.tail = (self.tail + 1) % cap;
                self.count -= 1;
            }
            self.events[self.head] = ev;
            self.head = (self.head + 1) % cap;
            self.count += 1;
        }

        fn peekFilteredLocked(
            self: *const Self,
            filter_cid: usize,
        ) ?sbi.Event {
            if (self.count == 0) return null;
            if (filter_cid == 0) return self.events[self.tail];
            for (0..self.count) |i| {
                const idx = (self.tail + i) % cap;
                if (self.events[idx].cid == filter_cid) {
                    return self.events[idx];
                }
            }
            return null;
        }

        pub fn peekFiltered(self: *Self, filter_cid: usize) ?sbi.Event {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            return self.peekFilteredLocked(filter_cid);
        }

        pub fn clear(self: *Self) void {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            self.head = 0;
            self.tail = 0;
            self.count = 0;
        }

        pub fn purgeCid(self: *Self, cid: usize) void {
            if (cid == 0) return;
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            var kept: usize = 0;
            for (0..self.count) |i| {
                const src = (self.tail + i) % cap;
                const ev = self.events[src];
                if (ev.cid != cid) {
                    const dst = (self.tail + kept) % cap;
                    if (dst != src) self.events[dst] = ev;
                    kept += 1;
                }
            }
            self.count = kept;
            self.head = (self.tail + kept) % cap;
        }

        fn popFilteredLocked(self: *Self, filter_cid: usize) ?sbi.Event {
            if (self.count == 0) return null;
            if (filter_cid == 0) {
                const ev = self.events[self.tail];
                self.tail = (self.tail + 1) % cap;
                self.count -= 1;
                return ev;
            }
            for (0..self.count) |i| {
                const idx = (self.tail + i) % cap;
                if (self.events[idx].cid == filter_cid) {
                    const found = self.events[idx];
                    var j = i;
                    while (j + 1 < self.count) : (j += 1) {
                        const cur_slot = (self.tail + j) % cap;
                        const next_slot = (self.tail + j + 1) % cap;
                        self.events[cur_slot] = self.events[next_slot];
                    }
                    self.head = (self.head + cap - 1) % cap;
                    self.count -= 1;
                    return found;
                }
            }
            return null;
        }

        pub fn pop(self: *Self) ?sbi.Event {
            return self.popFiltered(0);
        }

        pub fn popFiltered(self: *Self, filter_cid: usize) ?sbi.Event {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            return self.popFilteredLocked(filter_cid);
        }

        pub fn popIfWritten(
            self: *Self,
            filter_cid: usize,
            g: *guest_mod.Guest,
            event_gpa: usize,
        ) !bool {
            const s = self.lock.lock();
            defer self.lock.unlock(s);

            const ev = self.peekFilteredLocked(filter_cid) orelse return false;
            try g.space.writeGuestStruct(sbi.Event, event_gpa, ev);
            _ = self.popFilteredLocked(filter_cid);
            return true;
        }

        pub fn getCount(self: *Self) usize {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            return self.count;
        }
    };
}

pub const max_security_events: usize = 64;
pub const EventQueue = EventQueueCap(max_events);
pub const SecurityEventQueue = EventQueueCap(max_security_events);

pub fn PacketQueueCap(comptime cap: usize) type {
    comptime {
        std.debug.assert(cap > 0);
    }
    return struct {
        const Self = @This();
        lens: [cap]u16 = @splat(0),
        data: [cap * MAX_PACKET_LEN]u8 = undefined,
        head: usize = 0,
        tail: usize = 0,
        count: usize = 0,
        lock: atomic.SpinLock = atomic.SpinLock.init(),

        pub fn push(self: *Self, data: []const u8) bool {
            if (data.len == 0 or data.len > MAX_PACKET_LEN) return false;
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            if (self.count >= cap) {
                // Drop oldest packet on overflow.
                self.tail = (self.tail + 1) % cap;
                self.count -= 1;
            }
            const base = self.head * MAX_PACKET_LEN;
            self.lens[self.head] = @truncate(data.len);
            for (0..data.len) |i| self.data[base + i] = data[i];
            self.head = (self.head + 1) % cap;
            self.count += 1;
            return true;
        }

        pub fn pop(self: *Self, out_buf: []u8) ?usize {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            if (self.count == 0) return null;
            const base = self.tail * MAX_PACKET_LEN;
            const copy_len: usize = @min(
                out_buf.len,
                @as(usize, self.lens[self.tail]),
            );
            for (0..copy_len) |i| out_buf[i] = self.data[base + i];
            self.tail = (self.tail + 1) % cap;
            self.count -= 1;
            return copy_len;
        }

        pub fn popToGuest(
            self: *Self,
            space: *vm_space.GuestSpace,
            gpa: usize,
            max_len: usize,
        ) !usize {
            if (max_len == 0) return 0;
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            if (self.count == 0) return 0;
            const base = self.tail * MAX_PACKET_LEN;
            const copy_len: usize = @min(
                max_len,
                @as(usize, self.lens[self.tail]),
            );
            try space.copyToGuest(gpa, self.data[base .. base + copy_len]);
            self.tail = (self.tail + 1) % cap;
            self.count -= 1;
            return copy_len;
        }

        pub fn clear(self: *Self) void {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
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

pub const PacketQueue = PacketQueueCap(MAX_NET_PACKETS);
pub const WhisperQueue = PacketQueueCap(MAX_WHISPER_PACKETS);

pub fn ConsoleRing(comptime capacity: usize) type {
    comptime {
        std.debug.assert(capacity > 0);
    }
    return struct {
        const Self = @This();
        data: [capacity]u8 = @splat(0),
        head: usize = 0,
        tail: usize = 0,
        count: usize = 0,
        lock: atomic.SpinLock = atomic.SpinLock.init(),

        fn pushByteLocked(self: *Self, byte: u8) void {
            if (self.count >= capacity) {
                self.tail = (self.tail + 1) % capacity;
                self.count -= 1;
            }
            self.data[self.head] = byte;
            self.head = (self.head + 1) % capacity;
            self.count += 1;
        }

        pub fn pushByte(self: *Self, byte: u8) void {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            self.pushByteLocked(byte);
        }

        pub fn pushSlice(self: *Self, bytes: []const u8) usize {
            if (bytes.len == 0) return 0;
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            for (bytes) |b| self.pushByteLocked(b);
            return bytes.len;
        }

        pub fn popByte(self: *Self) ?u8 {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            if (self.count == 0) return null;
            const b = self.data[self.tail];
            self.tail = (self.tail + 1) % capacity;
            self.count -= 1;
            return b;
        }

        pub fn popSlice(self: *Self, out: []u8) usize {
            if (out.len == 0) return 0;
            const s = self.lock.lock();
            defer self.lock.unlock(s);
            const n: usize = @min(out.len, self.count);
            for (0..n) |i| {
                out[i] = self.data[self.tail];
                self.tail = (self.tail + 1) % capacity;
            }
            self.count -= n;
            return n;
        }

        pub fn clear(self: *Self) void {
            const s = self.lock.lock();
            defer self.lock.unlock(s);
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

pub const ConsoleTxRing = ConsoleRing(CONSOLE_TX_CAPACITY);
pub const ConsoleRxRing = ConsoleRing(CONSOLE_RX_CAPACITY);

test "EventQueue filtered polling by CID and PacketQueue FIFO semantics" {
    _ = ctrl;
    std.testing.refAllDecls(@This());
    const testing = std.testing;

    var q = EventQueue{};
    q.push(.{ .cid = 10, .event_type = 1, .exit_code = 0 });
    q.push(.{ .cid = 20, .event_type = 2, .exit_code = 1 });
    q.push(.{ .cid = 30, .event_type = 3, .exit_code = 2 });
    try testing.expectEqual(@as(usize, 3), q.count);

    const peek20 = q.peekFiltered(20);
    try testing.expect(peek20 != null);
    try testing.expectEqual(@as(u64, 20), peek20.?.cid);
    try testing.expectEqual(@as(usize, 3), q.count);
    try testing.expect(q.peekFiltered(99) == null);

    const pop20 = q.popFiltered(20);
    try testing.expect(pop20 != null);
    try testing.expectEqual(@as(u64, 20), pop20.?.cid);
    try testing.expectEqual(@as(usize, 2), q.count);

    const pop10 = q.popFiltered(0);
    try testing.expectEqual(@as(u64, 10), pop10.?.cid);
    const pop30 = q.popFiltered(0);
    try testing.expectEqual(@as(u64, 30), pop30.?.cid);
    try testing.expect(q.popFiltered(0) == null);
    try testing.expectEqual(@as(usize, 0), q.count);

    var pq = PacketQueue{};
    try testing.expect(!pq.push(""));
    try testing.expect(pq.push("hello"));
    try testing.expectEqual(@as(usize, 1), pq.getCount());
    var out: [16]u8 = undefined;
    const n = pq.pop(&out).?;
    try testing.expectEqualStrings("hello", out[0..n]);
    try testing.expectEqual(@as(usize, 0), pq.getCount());

    var cr = ConsoleRing(8){};
    _ = cr.pushSlice("abcdefghij");
    try testing.expectEqual(@as(usize, 8), cr.getCount());
    const popped = cr.popSlice(&out);
    try testing.expectEqualStrings("cdefghij", out[0..popped]);
    try testing.expectEqual(@as(usize, 0), cr.getCount());
}
