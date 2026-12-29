// Per-Guest Two-Column Atomic LR/SC Reservation Table for Emulated Harts.
//
// Scoped strictly per-Guest (zero global cross-VM collisions) with an atomic
// `jit_write_gen` counter so JIT stores and AMOs invalidate active LR/SC
// reservations in O(1) without breaking SMP RV32 atomicity.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const sync = @import("sync.zig");

pub const STATIC_RESERVATION_HARTS: usize = 32;
pub const DYNAMIC_POOL_CAPACITY: usize = 128;
pub const CACHE_LINE_SIZE: usize = 64;
pub const CACHE_LINE_MASK: usize = CACHE_LINE_SIZE - 1;

pub const DynamicReservationNode = struct {
    hart_id: usize = 0,
    reservation_addr: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    reservation_gen: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    next: ?*DynamicReservationNode = null,
};

pub const ReservationRow = struct {
    static_addr: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    static_gen: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    dynamic_head: ?*DynamicReservationNode = null,
};

/// Per-VM two-column atomic LR/SC reservation table parameterized by static
/// hart count and dynamic pool capacity:
/// - Column 1: Static atomic slots for virtual harts `0..static_harts - 1`.
/// - Column 2: Linked-list hash buckets for virtual harts `>= static_harts`.
pub fn ReservationTableCap(
    comptime static_harts: usize,
    comptime dynamic_cap: usize,
) type {
    comptime {
        std.debug.assert(static_harts > 0);
        std.debug.assert(dynamic_cap > 0);
    }
    return struct {
        const Self = @This();
        pub const STATIC_HARTS: usize = static_harts;
        pub const DYNAMIC_CAP: usize = dynamic_cap;

        rows: [static_harts]ReservationRow = blk: {
            var arr: [static_harts]ReservationRow = undefined;
            for (&arr) |*elem| elem.* = .{};
            break :blk arr;
        },
        dynamic_pool: [dynamic_cap]DynamicReservationNode = @splat(.{}),
        dynamic_pool_count: usize = 0,
        lock: sync.SpinLock = .{},
        /// Incremented atomically by JIT stores/AMOs (`amoadd.w`) so any active
        /// LR reservation in this VM fails its subsequent SC cleanly.
        jit_write_gen: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

        pub fn jitWriteGenPtr(self: *Self) u64 {
            return @intFromPtr(&self.jit_write_gen.raw);
        }

        pub fn bumpJitWriteGen(self: *Self) void {
            _ = self.jit_write_gen.fetchAdd(1, .acq_rel);
        }

        fn getOrCreateDynamicNode(
            self: *Self,
            hart_id: usize,
        ) ?*DynamicReservationNode {
            const prev = self.lock.lock();
            defer self.lock.unlock(prev);

            const bucket = hart_id % static_harts;
            var curr = self.rows[bucket].dynamic_head;
            while (curr) |node| {
                if (node.hart_id == hart_id) return node;
                curr = node.next;
            }

            if (self.dynamic_pool_count < self.dynamic_pool.len) {
                const idx = self.dynamic_pool_count;
                self.dynamic_pool_count += 1;
                const node = &self.dynamic_pool[idx];
                node.* = .{
                    .hart_id = hart_id,
                    .reservation_addr = std.atomic.Value(usize).init(0),
                    .reservation_gen = std.atomic.Value(u32).init(0),
                    .next = self.rows[bucket].dynamic_head,
                };
                self.rows[bucket].dynamic_head = node;
                return node;
            }
            return null;
        }

        pub fn setReservation(
            self: *Self,
            hart_id: usize,
            paddr: usize,
        ) void {
            const line = paddr & ~CACHE_LINE_MASK;
            const gen = self.jit_write_gen.load(.acquire);
            if (hart_id < static_harts) {
                self.rows[hart_id].static_gen.store(gen, .release);
                self.rows[hart_id].static_addr.store(line, .release);
                return;
            }
            if (self.getOrCreateDynamicNode(hart_id)) |node| {
                node.reservation_gen.store(gen, .release);
                node.reservation_addr.store(line, .release);
            }
        }

        pub fn checkAndClearReservation(
            self: *Self,
            hart_id: usize,
            paddr: usize,
        ) bool {
            const line = paddr & ~CACHE_LINE_MASK;
            if (hart_id < static_harts) {
                const cur = self.rows[hart_id].static_addr.swap(0, .acq_rel);
                const saved_gen = self.rows[hart_id].static_gen.load(.acquire);
                const now_gen = self.jit_write_gen.load(.acquire);
                return (cur == line and line != 0 and now_gen == saved_gen);
            }
            const prev = self.lock.lock();
            defer self.lock.unlock(prev);

            const bucket = hart_id % static_harts;
            var curr = self.rows[bucket].dynamic_head;
            while (curr) |node| {
                if (node.hart_id == hart_id) {
                    const cur = node.reservation_addr.swap(0, .acq_rel);
                    const saved_gen = node.reservation_gen.load(.acquire);
                    const now_gen = self.jit_write_gen.load(.acquire);
                    return (cur == line and line != 0 and now_gen == saved_gen);
                }
                curr = node.next;
            }
            return false;
        }

        pub fn clearReservation(self: *Self, hart_id: usize) void {
            if (hart_id < static_harts) {
                self.rows[hart_id].static_addr.store(0, .release);
                return;
            }
            const prev = self.lock.lock();
            defer self.lock.unlock(prev);

            const bucket = hart_id % static_harts;
            var curr = self.rows[bucket].dynamic_head;
            while (curr) |node| {
                if (node.hart_id == hart_id) {
                    node.reservation_addr.store(0, .release);
                    return;
                }
                curr = node.next;
            }
        }

        pub fn invalidate(self: *Self, paddr: usize) void {
            const line = paddr & ~CACHE_LINE_MASK;
            for (0..static_harts) |i| {
                if (self.rows[i].static_addr.load(.acquire) == line) {
                    _ = self.rows[i].static_addr.cmpxchgStrong(
                        line,
                        0,
                        .acq_rel,
                        .monotonic,
                    );
                }
            }
            const prev = self.lock.lock();
            defer self.lock.unlock(prev);

            for (0..static_harts) |b| {
                var curr = self.rows[b].dynamic_head;
                while (curr) |node| {
                    if (node.reservation_addr.load(.acquire) == line) {
                        _ = node.reservation_addr.cmpxchgStrong(
                            line,
                            0,
                            .acq_rel,
                            .monotonic,
                        );
                    }
                    curr = node.next;
                }
            }
        }

        pub fn reset(self: *Self) void {
            const prev = self.lock.lock();
            defer self.lock.unlock(prev);

            for (0..static_harts) |i| {
                self.rows[i].static_addr.store(0, .release);
                self.rows[i].static_gen.store(0, .release);
                self.rows[i].dynamic_head = null;
            }
            self.dynamic_pool_count = 0;
            self.jit_write_gen.store(0, .release);
        }
    };
}

pub const ReservationTable = ReservationTableCap(
    STATIC_RESERVATION_HARTS,
    DYNAMIC_POOL_CAPACITY,
);

test "DSX-081: per-VM ReservationTable isolation & JIT write generation" {
    const testing = std.testing;
    testing.refAllDecls(@This());

    var vm_a = ReservationTable{};
    var vm_b = ReservationTable{};

    const paddr_a: usize = 0x8020_1040;
    const paddr_b: usize = 0x9020_1040;

    // 1. Same hart_id (0) across two VMs never collides or starves sibling VM.
    vm_a.setReservation(0, paddr_a);
    vm_b.setReservation(0, paddr_b);
    try testing.expect(vm_a.checkAndClearReservation(0, paddr_a));
    try testing.expect(vm_b.checkAndClearReservation(0, paddr_b));

    // 2. JIT store/AMO generation bump invalidates active LR in same VM only.
    vm_a.setReservation(5, paddr_a);
    vm_b.setReservation(5, paddr_b);
    vm_a.bumpJitWriteGen();
    try testing.expect(!vm_a.checkAndClearReservation(5, paddr_a));
    try testing.expect(vm_b.checkAndClearReservation(5, paddr_b));

    // 3. Dynamic harts >= 32 and same-cache-line invalidation.
    vm_a.setReservation(38, paddr_a);
    vm_a.setReservation(70, paddr_a + CACHE_LINE_SIZE);
    vm_a.invalidate(paddr_a + 0x10);
    try testing.expect(!vm_a.checkAndClearReservation(38, paddr_a));
    try testing.expect(
        vm_a.checkAndClearReservation(70, paddr_a + CACHE_LINE_SIZE),
    );
}
