// Broker Per-Route Framing Caps, 2-Tier Emergency Pool & Monotonic Rate Limits.
//
// Reserves 2 dedicated emergency connection slots (out of 10 total) and an
// isolated rate-limit bucket for `hold_vm` so saturated normal requests can
// NEVER starve an Andon-cord quarantine hold.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const net_http = @import("../../net/http.zig");
const types = @import("types.zig");

pub const MAX_HEADER_BYTES: usize = 8 * 1024;
pub const MAX_NORMAL_CONNS: usize = 8;
pub const MAX_RESERVED_HOLD_CONNS: usize = 2;
pub const MAX_TOTAL_CONNS: usize = MAX_NORMAL_CONNS + MAX_RESERVED_HOLD_CONNS;
pub const MAX_CONCURRENT_INSPECT: usize = 4;
pub const WORKER_STACK_BYTES: usize = 256 * 1024;

pub const RATE_WINDOW_SEC: i64 = 60;
pub const RATE_MAX_BUCKETS: usize = 64;
pub const HOLD_ESCALATION_MAX_PER_MIN: usize = 30;
pub const TERM_WINDOW_SEC: i64 = 600;
pub const MAX_TRACKED_UNITS: usize = 16;
pub const MAX_UNIT_TERMS: usize = 32;

pub const RouteLimits = struct {
    max_body: usize,
    hdr_deadline_sec: i64,
    body_deadline_sec: i64,
    exec_timeout_ms: i64,
    client_timeout_sec: i64,
    rate_per_min: usize,
    min_gap_sec: i64 = 0,
};

pub fn limitsFor(route: types.BrokerRoute) RouteLimits {
    return switch (route) {
        .@"/v1/healthz" => .{
            .max_body = 0,
            .hdr_deadline_sec = 2,
            .body_deadline_sec = 2,
            .exec_timeout_ms = 2_000,
            .client_timeout_sec = 3,
            .rate_per_min = 0,
        },
        .@"/v1/lifecycle/spawn" => .{
            .max_body = 8 * 1024,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 5,
            .exec_timeout_ms = 90_000,
            .client_timeout_sec = 95,
            .rate_per_min = 6,
        },
        .@"/v1/lifecycle/reconcile" => .{
            .max_body = 64,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 5,
            .exec_timeout_ms = 180_000,
            .client_timeout_sec = 185,
            .rate_per_min = 20,
            .min_gap_sec = 2,
        },
        .@"/v1/lifecycle/stop" => .{
            .max_body = 1024,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 5,
            .exec_timeout_ms = 30_000,
            .client_timeout_sec = 35,
            .rate_per_min = 10,
        },
        .@"/v1/lifecycle/hold" => .{
            .max_body = 1024,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 5,
            .exec_timeout_ms = 15_000,
            .client_timeout_sec = 20,
            .rate_per_min = 15,
        },
        .@"/v1/lifecycle/grant-quota" => .{
            .max_body = 1024,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 5,
            .exec_timeout_ms = 15_000,
            .client_timeout_sec = 20,
            .rate_per_min = 15,
        },
        .@"/v1/lifecycle/charter/deploy" => .{
            .max_body = 64,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 5,
            .exec_timeout_ms = 30_000,
            .client_timeout_sec = 35,
            .rate_per_min = 6,
        },
        .@"/v1/lifecycle/charter/vote" => .{
            .max_body = 256 * 1024,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 10,
            .exec_timeout_ms = 20_000,
            .client_timeout_sec = 25,
            .rate_per_min = 6,
        },
        .@"/v1/lifecycle/install-pkg" => .{
            .max_body = 512,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 5,
            .exec_timeout_ms = 60_000,
            .client_timeout_sec = 65,
            .rate_per_min = 6,
        },
        .@"/v1/lifecycle/delegate-task" => .{
            .max_body = 64 * 1024,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 5,
            .exec_timeout_ms = 15_000,
            .client_timeout_sec = 20,
            .rate_per_min = 20,
        },
        .@"/v1/lifecycle/child-ctrl" => .{
            .max_body = 1024,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 5,
            .exec_timeout_ms = 15_000,
            .client_timeout_sec = 20,
            .rate_per_min = 30,
        },
        .@"/v1/lifecycle/inspect" => .{
            .max_body = 2 * 1024,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 5,
            .exec_timeout_ms = 15_000,
            .client_timeout_sec = 20,
            .rate_per_min = 60,
        },
        .@"/v1/lifecycle/self-sync" => .{
            .max_body = 64,
            .hdr_deadline_sec = 3,
            .body_deadline_sec = 5,
            .exec_timeout_ms = 20_000,
            .client_timeout_sec = 25,
            .rate_per_min = 12,
            .min_gap_sec = 5,
        },
    };
}

pub const ConnTier = enum {
    normal,
    reserved_hold,
};

pub const ConnPool = struct {
    mu: net_http.Mutex = .{},
    total_active: usize = 0,
    normal_active: usize = 0,
    reserved_hold_active: usize = 0,
    inspect_active: usize = 0,

    pub fn tryAcceptUnlocked(self: *ConnPool) bool {
        if (self.total_active >= MAX_TOTAL_CONNS) return false;
        self.total_active += 1;
        return true;
    }

    pub fn tryAccept(self: *ConnPool) bool {
        self.mu.lock();
        defer self.mu.unlock();
        return self.tryAcceptUnlocked();
    }

    pub fn releaseAcceptedUnlocked(self: *ConnPool) void {
        self.total_active -|= 1;
    }

    pub fn releaseAccepted(self: *ConnPool) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.releaseAcceptedUnlocked();
    }

    pub fn tryAcquireRouteUnlocked(self: *ConnPool, is_hold: bool) ?ConnTier {
        if (self.normal_active < MAX_NORMAL_CONNS) {
            self.normal_active += 1;
            return .normal;
        }
        if (is_hold and self.reserved_hold_active < MAX_RESERVED_HOLD_CONNS) {
            self.reserved_hold_active += 1;
            return .reserved_hold;
        }
        return null;
    }

    pub fn tryAcquireRoute(self: *ConnPool, is_hold: bool) ?ConnTier {
        self.mu.lock();
        defer self.mu.unlock();
        return self.tryAcquireRouteUnlocked(is_hold);
    }

    pub fn releaseRouteUnlocked(self: *ConnPool, tier: ConnTier) void {
        switch (tier) {
            .normal => self.normal_active -|= 1,
            .reserved_hold => self.reserved_hold_active -|= 1,
        }
    }

    pub fn releaseRoute(self: *ConnPool, tier: ConnTier) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.releaseRouteUnlocked(tier);
    }

    pub fn tryAcquireInspectUnlocked(self: *ConnPool) bool {
        if (self.inspect_active >= MAX_CONCURRENT_INSPECT) return false;
        self.inspect_active += 1;
        return true;
    }

    pub fn tryAcquireInspect(self: *ConnPool) bool {
        self.mu.lock();
        defer self.mu.unlock();
        return self.tryAcquireInspectUnlocked();
    }

    pub fn releaseInspectUnlocked(self: *ConnPool) void {
        self.inspect_active -|= 1;
    }

    pub fn releaseInspect(self: *ConnPool) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.releaseInspectUnlocked();
    }

    pub fn activeCount(self: *ConnPool) usize {
        self.mu.lock();
        defer self.mu.unlock();
        return self.total_active;
    }
};

const OpBucket = struct {
    stamps: [RATE_MAX_BUCKETS]i64 = @splat(0),
    count: usize = 0,
    last_ts: i64 = -1,

    fn prune(self: *OpBucket, now_sec: i64) void {
        var keep: usize = 0;
        for (self.stamps[0..self.count]) |ts| {
            if (now_sec >= ts and (now_sec -| ts) < RATE_WINDOW_SEC) {
                self.stamps[keep] = ts;
                keep += 1;
            }
        }
        self.count = keep;
    }

    fn record(self: *OpBucket, now_sec: i64) void {
        if (self.count < self.stamps.len) {
            self.stamps[self.count] = now_sec;
            self.count += 1;
        }
        self.last_ts = now_sec;
    }
};

const ROUTE_COUNT = std.enums.values(types.BrokerRoute).len;

pub const RateLimiter = struct {
    mu: net_http.Mutex = .{},
    buckets: [ROUTE_COUNT]OpBucket = @splat(.{}),

    pub fn allowAtUnlocked(
        self: *RateLimiter,
        route: types.BrokerRoute,
        now_sec: i64,
        jail_escalation: bool,
    ) bool {
        const lim = limitsFor(route);
        if (lim.rate_per_min == 0) return true;
        const b = &self.buckets[@backingInt(route)];
        b.prune(now_sec);
        if (lim.min_gap_sec > 0 and b.last_ts >= 0) {
            if (now_sec >= b.last_ts and
                (now_sec -| b.last_ts) < lim.min_gap_sec)
            {
                return false;
            }
        }
        const cap: usize = if (route == .@"/v1/lifecycle/hold" and
            jail_escalation)
            HOLD_ESCALATION_MAX_PER_MIN
        else
            lim.rate_per_min;
        if (b.count >= cap) return false;
        b.record(now_sec);
        return true;
    }

    pub fn allowAt(
        self: *RateLimiter,
        route: types.BrokerRoute,
        now_sec: i64,
        jail_escalation: bool,
    ) bool {
        if (limitsFor(route).rate_per_min == 0) return true;
        self.mu.lock();
        defer self.mu.unlock();
        return self.allowAtUnlocked(route, now_sec, jail_escalation);
    }
};

const UnitTermEntry = struct {
    id_buf: [64]u8 = @splat(0),
    id_len: usize = 0,
    stamps: [MAX_UNIT_TERMS]i64 = @splat(0),
    count: usize = 0,

    fn prune(self: *UnitTermEntry, now_sec: i64) void {
        var keep: usize = 0;
        for (self.stamps[0..self.count]) |ts| {
            if (now_sec >= ts and (now_sec -| ts) < TERM_WINDOW_SEC) {
                self.stamps[keep] = ts;
                keep += 1;
            }
        }
        self.count = keep;
    }
};

/// Sliding 10-minute termination counter per Charter unit ID (`vm_mu`-guarded).
pub const UnitTermWindow = struct {
    entries: [MAX_TRACKED_UNITS]UnitTermEntry = @splat(.{}),
    entry_count: usize = 0,

    fn findOrCreate(
        self: *UnitTermWindow,
        unit_id: []const u8,
    ) ?*UnitTermEntry {
        for (self.entries[0..self.entry_count]) |*e| {
            if (std.mem.eql(u8, e.id_buf[0..e.id_len], unit_id)) return e;
        }
        if (self.entry_count >= MAX_TRACKED_UNITS or unit_id.len > 64) {
            return null;
        }
        const slot = &self.entries[self.entry_count];
        slot.* = .{};
        @memmove(slot.id_buf[0..unit_id.len], unit_id);
        slot.id_len = unit_id.len;
        self.entry_count += 1;
        return slot;
    }

    pub fn recentCount(
        self: *UnitTermWindow,
        unit_id: []const u8,
        now_sec: i64,
    ) usize {
        for (self.entries[0..self.entry_count]) |*e| {
            if (std.mem.eql(u8, e.id_buf[0..e.id_len], unit_id)) {
                e.prune(now_sec);
                return e.count;
            }
        }
        return 0;
    }

    pub fn record(
        self: *UnitTermWindow,
        unit_id: []const u8,
        now_sec: i64,
    ) void {
        const e = self.findOrCreate(unit_id) orelse return;
        e.prune(now_sec);
        if (e.count < MAX_UNIT_TERMS) {
            e.stamps[e.count] = now_sec;
            e.count += 1;
        }
    }
};

test "agent/broker/limits: 2-tier emergency hold slots & monotonic limits" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    // 1. Saturate all 8 normal slots; 9th non-hold denied, 9th/10th hold ok!
    var pool = ConnPool{};
    var i: usize = 0;
    while (i < MAX_NORMAL_CONNS) : (i += 1) {
        try t.expect(pool.tryAccept());
        try t.expectEqual(ConnTier.normal, pool.tryAcquireRoute(false).?);
    }
    try t.expect(pool.tryAccept());
    try t.expect(pool.tryAcquireRoute(false) == null);
    pool.releaseAccepted();

    try t.expect(pool.tryAccept());
    try t.expectEqual(ConnTier.reserved_hold, pool.tryAcquireRoute(true).?);
    try t.expect(pool.tryAccept());
    try t.expectEqual(ConnTier.reserved_hold, pool.tryAcquireRoute(true).?);
    // 11th connection hits MAX_TOTAL_CONNS.
    try t.expect(!pool.tryAccept());

    // 2. Per-op rate limits isolate hold from exhausted spawn bucket.
    var rl = RateLimiter{};
    var s: usize = 0;
    while (s < 6) : (s += 1) {
        try t.expect(rl.allowAt(.@"/v1/lifecycle/spawn", 100, false));
    }
    try t.expect(!rl.allowAt(.@"/v1/lifecycle/spawn", 100, false));
    // Hold bucket is completely unaffected.
    try t.expect(rl.allowAt(.@"/v1/lifecycle/hold", 100, false));
    // Rollover after 60s re-allows spawn; rollback (now < ts) doesn't panic.
    try t.expect(rl.allowAt(.@"/v1/lifecycle/spawn", 160, false));
    try t.expect(rl.allowAt(.@"/v1/lifecycle/spawn", 50, false));

    // Reconcile enforces min 2s gap.
    try t.expect(rl.allowAt(.@"/v1/lifecycle/reconcile", 200, false));
    try t.expect(!rl.allowAt(.@"/v1/lifecycle/reconcile", 201, false));
    try t.expect(rl.allowAt(.@"/v1/lifecycle/reconcile", 202, false));

    // 3. 10-minute unit termination window slides cleanly.
    var tw = UnitTermWindow{};
    tw.record("edge-http", 1000);
    tw.record("edge-http", 1200);
    try t.expectEqual(@as(usize, 2), tw.recentCount("edge-http", 1599));
    try t.expectEqual(@as(usize, 1), tw.recentCount("edge-http", 1600));
    try t.expectEqual(@as(usize, 0), tw.recentCount("edge-http", 1800));
}
