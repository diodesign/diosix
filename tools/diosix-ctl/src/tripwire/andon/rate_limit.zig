// Per-CID Non-Jail Tripwire Event Rate Limiter (DSX-045).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");

const NON_JAIL_WINDOW_SEC: i64 = 60;
const MAX_DUP_NON_JAIL_PER_WIN: usize = 3;
const MAX_CID_NON_JAIL_PER_WIN: usize = 30;
const MAX_CID_SLOTS: usize = 64;
const MAX_KIND_SLOTS: usize = 16;

pub const RateLimitDecision = enum {
    allow,
    overflow_summary,
    drop,
};

const KindCounter = struct {
    kind_hash: u64 = 0,
    count: usize = 0,
};

const CidRateSlot = struct {
    active: bool = false,
    path_hash: u64 = 0,
    cid: usize = 0,
    window_start: i64 = 0,
    total_count: usize = 0,
    overflow_emitted: bool = false,
    kinds: [MAX_KIND_SLOTS]KindCounter = @splat(.{}),
};

pub const PerCidRateLimiter = struct {
    mu: net_http.Mutex = .{},
    slots: [MAX_CID_SLOTS]CidRateSlot = @splat(.{}),

    pub fn checkAt(
        self: *PerCidRateLimiter,
        now_mono: i64,
        events_path: []const u8,
        child_cid: usize,
        kind_name: []const u8,
    ) RateLimitDecision {
        self.mu.lock();
        defer self.mu.unlock();

        const p_hash = std.hash.Wyhash.hash(0, events_path);
        const k_hash = std.hash.Wyhash.hash(1, kind_name);

        var idx: ?usize = null;
        var empty_idx: ?usize = null;
        var oldest_idx: usize = 0;
        for (self.slots, 0..) |s, i| {
            if (s.active and s.path_hash == p_hash and s.cid == child_cid) {
                idx = i;
                break;
            }
            if (!s.active and empty_idx == null) empty_idx = i;
            if (s.window_start < self.slots[oldest_idx].window_start) {
                oldest_idx = i;
            }
        }
        const slot_i = idx orelse empty_idx orelse oldest_idx;
        var slot = &self.slots[slot_i];
        if (!slot.active or slot.path_hash != p_hash or slot.cid != child_cid or
            now_mono -| slot.window_start >= NON_JAIL_WINDOW_SEC)
        {
            slot.* = .{
                .active = true,
                .path_hash = p_hash,
                .cid = child_cid,
                .window_start = now_mono,
            };
        }

        if (slot.total_count >= MAX_CID_NON_JAIL_PER_WIN) {
            if (!slot.overflow_emitted) {
                slot.overflow_emitted = true;
                return .overflow_summary;
            }
            return .drop;
        }

        var kind_i: ?usize = null;
        var free_k: ?usize = null;
        for (slot.kinds, 0..) |kc, i| {
            if (kc.count > 0 and kc.kind_hash == k_hash) {
                kind_i = i;
                break;
            }
            if (kc.count == 0 and free_k == null) free_k = i;
        }
        if (kind_i) |ki| {
            if (slot.kinds[ki].count >= MAX_DUP_NON_JAIL_PER_WIN) {
                if (!slot.overflow_emitted) {
                    slot.overflow_emitted = true;
                    return .overflow_summary;
                }
                return .drop;
            }
            slot.kinds[ki].count += 1;
        } else if (free_k) |fk| {
            slot.kinds[fk] = .{ .kind_hash = k_hash, .count = 1 };
        }
        slot.total_count += 1;
        return .allow;
    }
};

var global_rate_limiter: PerCidRateLimiter = .{};

pub fn checkNonJailRateLimit(
    events_path: []const u8,
    child_cid: usize,
    kind_name: []const u8,
) RateLimitDecision {
    return global_rate_limiter.checkAt(
        common.nowMonotonicSec(),
        events_path,
        child_cid,
        kind_name,
    );
}

test "tripwire/andon/rate_limit: per-CID isolation and window reset" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var rl = PerCidRateLimiter{};
    var kind_buf: [32]u8 = undefined;
    var overflow_seen = false;
    var i: usize = 0;
    while (i < 40) : (i += 1) {
        const k = try std.fmt.bufPrint(&kind_buf, "k{d}", .{i % 12});
        const d = rl.checkAt(1000, "/tmp/ev.jsonl", 2, k);
        if (d == .overflow_summary) overflow_seen = true;
    }
    try t.expect(overflow_seen);
    try t.expectEqual(
        RateLimitDecision.drop,
        rl.checkAt(1000, "/tmp/ev.jsonl", 2, "fresh_kind"),
    );
    try t.expectEqual(
        RateLimitDecision.allow,
        rl.checkAt(1000, "/tmp/ev.jsonl", 3, "dns_policy_violation"),
    );
    try t.expectEqual(
        RateLimitDecision.allow,
        rl.checkAt(1061, "/tmp/ev.jsonl", 2, "k0"),
    );
}
