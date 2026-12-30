// Persisted Per-CID Non-Jail Tripwire Event Rate Limiter (DSX-045, GAP-122).
//
// Persists window counters into a private sibling state file (`<events>.rl`)
// under the caller's `TRIPWIRE_LOCK_PATH` exclusive lock so multi-process
// tripwire writers share a single monotonic rate-limit window.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");

pub const NON_JAIL_WINDOW_SEC: i64 = 60;
pub const MAX_DUP_NON_JAIL_PER_WIN: usize = 3;
pub const MAX_CID_NON_JAIL_PER_WIN: usize = 30;
const MAX_CID_SLOTS: usize = 64;
const MAX_KIND_SLOTS: usize = 16;
const MAX_RL_STATE_BYTES: usize = 64 * 1024;

pub const RateLimitDecision = enum {
    allow,
    overflow_summary,
    drop,
};

pub const KindCounter = struct {
    kind_hash: u64 = 0,
    count: usize = 0,
};

pub fn BoundedPerCidRateLimiter(
    comptime max_cids: usize,
    comptime max_kinds: usize,
) type {
    return struct {
        const Self = @This();
        pub const Slot = struct {
            active: bool = false,
            path_hash: u64 = 0,
            cid: usize = 0,
            window_start: i64 = 0,
            total_count: usize = 0,
            overflow_emitted: bool = false,
            kinds: [max_kinds]KindCounter = @splat(.{}),
        };

        mu: net_http.Mutex = .{},
        slots: [max_cids]Slot = @splat(.{}),

        pub fn checkAt(
            self: *Self,
            now_mono: i64,
            events_path: []const u8,
            child_cid: usize,
            kind_name: []const u8,
        ) RateLimitDecision {
            self.mu.lock();
            defer self.mu.unlock();
            return self.checkUnlocked(
                now_mono,
                events_path,
                child_cid,
                kind_name,
            );
        }

        pub fn checkUnlocked(
            self: *Self,
            now_mono: i64,
            events_path: []const u8,
            child_cid: usize,
            kind_name: []const u8,
        ) RateLimitDecision {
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
            if (!slot.active or slot.path_hash != p_hash or
                slot.cid != child_cid or
                now_mono < slot.window_start or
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

        pub fn loadFromText(self: *Self, raw: []const u8) void {
            var slot_idx: usize = 0;
            var lines = std.mem.splitScalar(u8, raw, '\n');
            while (lines.next()) |line_raw| {
                if (slot_idx >= max_cids) break;
                const line = common.trimWhitespace(line_raw);
                if (line.len == 0 or line[0] == '#') continue;
                var cols = std.mem.splitScalar(u8, line, '\t');
                const ph_s = cols.next() orelse continue;
                const cid_s = cols.next() orelse continue;
                const ws_s = cols.next() orelse continue;
                const tot_s = cols.next() orelse continue;
                const ovf_s = cols.next() orelse continue;
                const kinds_s = cols.next() orelse "";

                var slot = Slot{
                    .active = true,
                    .path_hash = std.fmt.parseInt(u64, ph_s, 16) catch continue,
                    .cid = std.fmt.parseInt(usize, cid_s, 10) catch continue,
                    .window_start = std.fmt.parseInt(i64, ws_s, 10) catch
                        continue,
                    .total_count = std.fmt.parseInt(usize, tot_s, 10) catch
                        continue,
                    .overflow_emitted = std.mem.eql(u8, ovf_s, "1"),
                };
                var ki: usize = 0;
                var kit = std.mem.splitScalar(u8, kinds_s, ',');
                while (kit.next()) |pair| {
                    if (ki >= max_kinds) break;
                    const sep = std.mem.indexOfScalar(u8, pair, ':') orelse
                        continue;
                    const kh = std.fmt.parseInt(u64, pair[0..sep], 16) catch
                        continue;
                    const kc = std.fmt.parseInt(
                        usize,
                        pair[sep + 1 ..],
                        10,
                    ) catch continue;
                    if (kc == 0) continue;
                    slot.kinds[ki] = .{ .kind_hash = kh, .count = kc };
                    ki += 1;
                }
                self.slots[slot_idx] = slot;
                slot_idx += 1;
            }
        }

        pub fn formatTextAlloc(
            self: *const Self,
            allocator: std.mem.Allocator,
            now_mono: i64,
        ) ![]u8 {
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            for (self.slots) |s| {
                if (!s.active) continue;
                if (now_mono < s.window_start or
                    now_mono -| s.window_start >= NON_JAIL_WINDOW_SEC) continue;
                const hdr = try allocator.print(
                    "{x}\t{d}\t{d}\t{d}\t{d}\t",
                    .{
                        s.path_hash,
                        s.cid,
                        s.window_start,
                        s.total_count,
                        @intFromBool(s.overflow_emitted),
                    },
                );
                defer allocator.free(hdr);
                try out.appendSlice(allocator, hdr);
                var first_k = true;
                for (s.kinds) |kc| {
                    if (kc.count == 0) continue;
                    if (!first_k) try out.append(allocator, ',');
                    first_k = false;
                    const pair = try allocator.print(
                        "{x}:{d}",
                        .{ kc.kind_hash, kc.count },
                    );
                    defer allocator.free(pair);
                    try out.appendSlice(allocator, pair);
                }
                try out.append(allocator, '\n');
            }
            return out.toOwnedSlice(allocator);
        }
    };
}

pub const PerCidRateLimiter = BoundedPerCidRateLimiter(
    MAX_CID_SLOTS,
    MAX_KIND_SLOTS,
);

var persist_mu: net_http.Mutex = .{};

/// Evaluates and atomically persists per-CID rate-limit state at `state_path`.
/// Production callers hold `TRIPWIRE_LOCK_PATH` across ledger updates so
/// multi-process writers share the exact same monotonic window (GAP-122).
pub fn checkPersistedAt(
    allocator: std.mem.Allocator,
    state_path: []const u8,
    now_mono: i64,
    events_path: []const u8,
    child_cid: usize,
    kind_name: []const u8,
) RateLimitDecision {
    persist_mu.lock();
    defer persist_mu.unlock();

    var rl = PerCidRateLimiter{};
    if (common.readBinaryFile(state_path, MAX_RL_STATE_BYTES)) |raw| {
        defer common.unmapBinaryFile(raw);
        rl.loadFromText(raw);
    } else |_| {}

    const dec = rl.checkUnlocked(now_mono, events_path, child_cid, kind_name);
    if (rl.formatTextAlloc(allocator, now_mono)) |txt| {
        defer allocator.free(txt);
        common.ensurePrivateParentDir(state_path);
        common.writePrivateFile(state_path, txt) catch {};
    } else |_| {}
    return dec;
}

pub fn checkNonJailRateLimit(
    events_path: []const u8,
    child_cid: usize,
    kind_name: []const u8,
) RateLimitDecision {
    var sbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const state_path = std.fmt.bufPrint(&sbuf, "{s}.rl", .{events_path}) catch
        return .drop;
    return checkPersistedAt(
        std.heap.page_allocator,
        state_path,
        common.nowMonotonicSec(),
        events_path,
        child_cid,
        kind_name,
    );
}

test "tripwire/andon/rate_limit: per-CID isolation & persisted multi-process" {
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

    // GAP-122: multi-process writers share persisted state on disk.
    const sp = ".zig-cache/test-tw-ratelimit.rl";
    _ = linux.unlink(sp);
    defer _ = linux.unlink(sp);
    const evp = "/var/lib/diosix/tripwire/events.jsonl";
    for (0..MAX_DUP_NON_JAIL_PER_WIN) |_| {
        try t.expectEqual(
            RateLimitDecision.allow,
            checkPersistedAt(t.allocator, sp, 5000, evp, 2, "dns_policy"),
        );
    }
    // Simulated second process reloads from disk and hits overflow then drop.
    try t.expectEqual(
        RateLimitDecision.overflow_summary,
        checkPersistedAt(t.allocator, sp, 5005, evp, 2, "dns_policy"),
    );
    try t.expectEqual(
        RateLimitDecision.drop,
        checkPersistedAt(t.allocator, sp, 5010, evp, 2, "dns_policy"),
    );
    // Sibling CID 3 remains unaffected; CID 2 resets after 60s window.
    try t.expectEqual(
        RateLimitDecision.allow,
        checkPersistedAt(t.allocator, sp, 5010, evp, 3, "dns_policy"),
    );
    try t.expectEqual(
        RateLimitDecision.allow,
        checkPersistedAt(t.allocator, sp, 5065, evp, 2, "dns_policy"),
    );
}
