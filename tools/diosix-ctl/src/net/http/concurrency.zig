// Bounded Non-Blocking Worker Pool & Per-CID Connection Limiter.
//
// Prevents single-threaded head-of-line DoS across host control-plane daemons
// (:53, :8080, :8081, :8485, decoy) by bounding total concurrent workers and
// capping per-CID in-flight connections (`DSX-043`, `DSX-051`, `DSX-095`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");

/// Lightweight Linux futex mutex (`0` unlocked, `1` locked, `2` contended).
pub const Mutex = struct {
    state: std.atomic.Value(u32) = .init(0),

    pub fn lock(self: *Mutex) void {
        if (self.state.cmpxchgWeak(0, 1, .acquire, .monotonic) == null) return;
        while (self.state.swap(2, .acquire) != 0) {
            _ = linux.futex_4arg(
                &self.state.raw,
                .{ .cmd = .WAIT, .private = true },
                2,
                null,
            );
        }
    }

    pub fn unlock(self: *Mutex) void {
        if (self.state.swap(0, .release) == 2) {
            _ = linux.futex_3arg(
                &self.state.raw,
                .{ .cmd = .WAKE, .private = true },
                1,
            );
        }
    }
};

pub const MAX_TRACKED_CALLERS: usize = 64;
pub const UNKNOWN_CALLER_KEY: usize = std.math.maxInt(usize);

const CallerSlot = struct {
    in_use: bool = false,
    key: usize = 0,
    active: usize = 0,
};

pub fn BoundedConnLimiter(comptime max_callers: usize) type {
    return struct {
        const Self = @This();
        mu: Mutex = .{},
        max_total: usize = 16,
        max_per_child_cid: usize = 2,
        max_per_local: usize = 6,
        active_total: usize = 0,
        slots: [max_callers]CallerSlot = @splat(.{}),

        fn limitForKey(self: *const Self, key: usize) usize {
            if (key == common.CID_PARENT or key == common.CID_SELF) {
                return self.max_per_local;
            }
            return self.max_per_child_cid;
        }

        pub fn tryAcquireLocked(self: *Self, key_opt: ?usize) bool {
            const key = key_opt orelse UNKNOWN_CALLER_KEY;
            if (self.active_total >= self.max_total) return false;
            const cap = self.limitForKey(key);
            if (cap == 0) return false;

            var free_idx: ?usize = null;
            for (&self.slots, 0..) |*s, idx| {
                if (!s.in_use) {
                    if (free_idx == null) free_idx = idx;
                    continue;
                }
                if (s.key == key) {
                    if (s.active >= cap) return false;
                    s.active += 1;
                    self.active_total += 1;
                    return true;
                }
            }
            const dst = free_idx orelse return false;
            self.slots[dst] = .{ .in_use = true, .key = key, .active = 1 };
            self.active_total += 1;
            return true;
        }

        pub fn tryAcquire(self: *Self, key_opt: ?usize) bool {
            self.mu.lock();
            defer self.mu.unlock();
            return self.tryAcquireLocked(key_opt);
        }

        pub fn releaseLocked(self: *Self, key_opt: ?usize) void {
            const key = key_opt orelse UNKNOWN_CALLER_KEY;
            if (self.active_total > 0) self.active_total -= 1;
            for (&self.slots) |*s| {
                if (!s.in_use or s.key != key) continue;
                if (s.active > 1) {
                    s.active -= 1;
                } else {
                    s.* = .{};
                }
                return;
            }
        }

        pub fn release(self: *Self, key_opt: ?usize) void {
            self.mu.lock();
            defer self.mu.unlock();
            self.releaseLocked(key_opt);
        }

        pub fn activeCount(self: *Self) usize {
            self.mu.lock();
            defer self.mu.unlock();
            return self.active_total;
        }
    };
}

pub const ConnLimiter = BoundedConnLimiter(MAX_TRACKED_CALLERS);

/// Spawns a detached bounded worker thread for `func(arg)` if the limiter
/// allows it; otherwise returns `error.TooManyConnections` immediately.
pub fn spawnBounded(
    limiter: *ConnLimiter,
    key_opt: ?usize,
    comptime func: anytype,
    arg: anytype,
) !void {
    if (!limiter.tryAcquire(key_opt)) return error.TooManyConnections;
    const Wrap = struct {
        fn run(lim: *ConnLimiter, k: ?usize, a: @TypeOf(arg)) void {
            defer lim.release(k);
            func(a);
        }
    };
    const thr = std.Thread.spawn(
        .{},
        Wrap.run,
        .{ limiter, key_opt, arg },
    ) catch |err| {
        limiter.release(key_opt);
        return err;
    };
    thr.detach();
}

test "net/http/concurrency: per-CID cap isolates noisy VM from siblings" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var lim = ConnLimiter{ .max_total = 6, .max_per_child_cid = 2 };

    // Child CID 2 consumes its 2-connection cap; 3rd is immediately rejected.
    try t.expect(lim.tryAcquire(2));
    try t.expect(lim.tryAcquire(2));
    try t.expect(!lim.tryAcquire(2));

    // Sibling CID 3 and Root CID 0 remain unaffected.
    try t.expect(lim.tryAcquire(3));
    try t.expect(lim.tryAcquire(0));
    try t.expectEqual(@as(usize, 4), lim.activeCount());

    lim.release(2);
    try t.expect(lim.tryAcquire(2));
    lim.release(2);
    lim.release(2);
    lim.release(3);
    lim.release(0);
    try t.expectEqual(@as(usize, 0), lim.activeCount());

    // GAP-063: cap == 0 must return false immediately without acquiring.
    var zero_lim = ConnLimiter{ .max_total = 4, .max_per_child_cid = 0 };
    try t.expect(!zero_lim.tryAcquire(2));
    try t.expectEqual(@as(usize, 0), zero_lim.activeCount());
}
