// Per-CID Isolated DNS Subdomain Fanout & Sustained Tunnel Tracker.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const FANOUT_SLOTS: usize = 128;
pub const MAX_PER_CID_SLOTS: usize = 16;
pub const MAX_TRACKED_SUBS: usize = 24;
pub const TUNNEL_ESCALATION_SLOTS: usize = 64;
pub const SUSTAINED_TUNNEL_THRESHOLD: u8 = 3;
pub const SUSTAINED_WINDOW_SEC: i64 = 300;

pub const FanoutDecision = struct {
    triggered: bool = false,
    emit_alert: bool = false,
};

const FanoutSlot = struct {
    used: bool = false,
    cid: usize = 0,
    base_hash: u64 = 0,
    win_start: i64 = 0,
    last_seen: i64 = 0,
    alerted: bool = false,
    sub_count: u8 = 0,
    subs: [MAX_TRACKED_SUBS]u64 = @splat(0),
};

pub const FanoutTracker = struct {
    locked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    slots: [FANOUT_SLOTS]FanoutSlot = @splat(.{}),

    fn pickSlotLocked(
        self: *FanoutTracker,
        cid: usize,
        base_hash: u64,
        now_ts: i64,
    ) usize {
        var cid_count: usize = 0;
        var free_idx: ?usize = null;
        var cid_oldest_idx: ?usize = null;
        var cid_oldest_ts: i64 = std.math.maxInt(i64);
        var global_oldest_idx: usize = 0;
        var global_oldest_ts: i64 = std.math.maxInt(i64);

        for (&self.slots, 0..) |*s, idx| {
            if (!s.used) {
                if (free_idx == null) free_idx = idx;
                continue;
            }
            if (s.cid == cid and s.base_hash == base_hash) return idx;
            if (s.cid == cid) {
                if (now_ts -| s.win_start >= 60) {
                    s.used = false;
                    if (free_idx == null) free_idx = idx;
                    continue;
                }
                cid_count += 1;
                if (s.last_seen < cid_oldest_ts) {
                    cid_oldest_ts = s.last_seen;
                    cid_oldest_idx = idx;
                }
            }
            if (s.last_seen < global_oldest_ts) {
                global_oldest_ts = s.last_seen;
                global_oldest_idx = idx;
            }
        }
        // Cap per-CID slots so one noisy VM cannot evict sibling trackers.
        if (cid_count >= MAX_PER_CID_SLOTS) {
            if (cid_oldest_idx) |ci| return ci;
        }
        return free_idx orelse global_oldest_idx;
    }

    pub fn record(
        self: *FanoutTracker,
        cid: usize,
        base_hash: u64,
        sub_hash: u64,
        now_mono_sec: i64,
        threshold: usize,
    ) FanoutDecision {
        if (threshold == 0 or sub_hash == 0) return .{};
        while (self.locked.swap(true, .acquire)) std.atomic.spinLoopHint();
        defer self.locked.store(false, .release);

        const si = self.pickSlotLocked(cid, base_hash, now_mono_sec);
        var slot = &self.slots[si];
        if (!slot.used or slot.cid != cid or slot.base_hash != base_hash or
            now_mono_sec -| slot.win_start >= 60)
        {
            slot.* = .{
                .used = true,
                .cid = cid,
                .base_hash = base_hash,
                .win_start = now_mono_sec,
                .last_seen = now_mono_sec,
                .alerted = false,
                .sub_count = 0,
                .subs = @splat(0),
            };
        }
        slot.last_seen = now_mono_sec;
        for (slot.subs[0..slot.sub_count]) |h| {
            if (h == sub_hash) {
                return .{ .triggered = slot.alerted, .emit_alert = false };
            }
        }
        if (slot.sub_count < MAX_TRACKED_SUBS) {
            slot.subs[slot.sub_count] = sub_hash;
            slot.sub_count += 1;
        }
        const eff_thr: usize = @min(threshold, MAX_TRACKED_SUBS);
        if (slot.sub_count >= eff_thr) {
            const first = !slot.alerted;
            slot.alerted = true;
            return .{ .triggered = true, .emit_alert = first };
        }
        return .{ .triggered = slot.alerted, .emit_alert = false };
    }
};

const EscalationSlot = struct {
    used: bool = false,
    cid: usize = 0,
    win_start: i64 = 0,
    last_seen: i64 = 0,
    hits: u8 = 0,
};

pub const TunnelEscalationTracker = struct {
    locked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    slots: [TUNNEL_ESCALATION_SLOTS]EscalationSlot = @splat(.{}),

    pub fn record(
        self: *TunnelEscalationTracker,
        cid: usize,
        now_mono_sec: i64,
    ) bool {
        if (cid == 0) return false;
        while (self.locked.swap(true, .acquire)) std.atomic.spinLoopHint();
        defer self.locked.store(false, .release);

        var match_idx: ?usize = null;
        var oldest_idx: usize = 0;
        var oldest_ts: i64 = std.math.maxInt(i64);
        for (&self.slots, 0..) |*s, idx| {
            if (!s.used) {
                match_idx = idx;
                break;
            }
            if (s.cid == cid) {
                match_idx = idx;
                break;
            }
            if (s.last_seen < oldest_ts) {
                oldest_ts = s.last_seen;
                oldest_idx = idx;
            }
        }
        const si = match_idx orelse oldest_idx;
        var slot = &self.slots[si];
        if (!slot.used or slot.cid != cid or
            now_mono_sec -| slot.win_start >= SUSTAINED_WINDOW_SEC)
        {
            slot.* = .{
                .used = true,
                .cid = cid,
                .win_start = now_mono_sec,
                .last_seen = now_mono_sec,
                .hits = 0,
            };
        }
        slot.last_seen = now_mono_sec;
        if (slot.hits < 255) slot.hits += 1;
        return slot.hits >= SUSTAINED_TUNNEL_THRESHOLD;
    }
};

test "dns/fanout: per-CID isolation latched block and sustained escalation" {
    const t = std.testing;
    var trk = FanoutTracker{};

    // Fill CID 2 past threshold (15) and confirm #16..#18 stay blocked.
    var i: u64 = 1;
    while (i <= 14) : (i += 1) {
        const d = trk.record(2, 0xaa, i, 100, 15);
        try t.expect(!d.triggered);
    }
    const d15 = trk.record(2, 0xaa, 15, 100, 15);
    try t.expect(d15.triggered and d15.emit_alert);
    const d16 = trk.record(2, 0xaa, 16, 101, 15);
    try t.expect(d16.triggered and !d16.emit_alert);
    const d_dup = trk.record(2, 0xaa, 2, 101, 15);
    try t.expect(d_dup.triggered and !d_dup.emit_alert);

    // Noisy CID 3 flooding 200 distinct base domains must not evict CID 2.
    var b: u64 = 1000;
    while (b < 1200) : (b += 1) {
        _ = trk.record(3, b, 1, 102, 15);
    }
    const d17 = trk.record(2, 0xaa, 17, 103, 15);
    try t.expect(d17.triggered);

    var esc = TunnelEscalationTracker{};
    try t.expect(!esc.record(5, 100));
    try t.expect(!esc.record(5, 105));
    try t.expect(esc.record(5, 110));
    std.testing.refAllDecls(@This());
}
