// Per-CID Isolated DNS Subdomain Fanout & Sustained Tunnel Tracker.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const FANOUT_SLOTS: usize = 128;
pub const MAX_PER_CID_SLOTS: usize = 16;
pub const MAX_TRACKED_SUBS: usize = 24;
pub const GLOBAL_CID_SLOTS: usize = 64;
pub const MAX_GLOBAL_DISTINCT: usize = 32;
pub const MAX_PTR_DISTINCT: usize = 16;
pub const MAX_PTR_IP4_PER_MIN: usize = 8;
pub const MAX_PTR_IP6_PER_MIN: usize = 4;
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

const GlobalCidSlot = struct {
    used: bool = false,
    cid: usize = 0,
    win_start: i64 = 0,
    last_seen: i64 = 0,
    alerted: bool = false,
    ptr_alerted: bool = false,
    q_count: u8 = 0,
    ptr4_count: u8 = 0,
    ptr6_count: u8 = 0,
    ptr_hash_count: u8 = 0,
    hashes: [MAX_GLOBAL_DISTINCT]u64 = @splat(0),
    ptr_hashes: [MAX_PTR_DISTINCT]u64 = @splat(0),
};

pub const FanoutTracker = struct {
    locked: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    slots: [FANOUT_SLOTS]FanoutSlot = @splat(.{}),
    global_slots: [GLOBAL_CID_SLOTS]GlobalCidSlot = @splat(.{}),

    fn pickGlobalSlotLocked(
        self: *FanoutTracker,
        cid: usize,
        now_ts: i64,
    ) *GlobalCidSlot {
        var free_idx: ?usize = null;
        var oldest_idx: usize = 0;
        var oldest_ts: i64 = std.math.maxInt(i64);
        for (&self.global_slots, 0..) |*s, idx| {
            if (!s.used) {
                if (free_idx == null) free_idx = idx;
                continue;
            }
            if (s.cid == cid) return s;
            if (now_ts -| s.win_start >= 60) {
                s.used = false;
                if (free_idx == null) free_idx = idx;
                continue;
            }
            if (s.last_seen < oldest_ts) {
                oldest_ts = s.last_seen;
                oldest_idx = idx;
            }
        }
        return &self.global_slots[free_idx orelse oldest_idx];
    }

    fn resetGlobalIfExpired(
        slot: *GlobalCidSlot,
        cid: usize,
        now_ts: i64,
    ) void {
        if (!slot.used or slot.cid != cid or now_ts -| slot.win_start >= 60) {
            slot.* = .{
                .used = true,
                .cid = cid,
                .win_start = now_ts,
                .last_seen = now_ts,
            };
        }
        slot.last_seen = now_ts;
    }

    /// Rate-limits `.in-addr.arpa` and `.ip6.arpa` PTR queries per CID so
    /// 128-bit `.ip6.arpa` covert channels cannot bypass fanout (`DSX-042`).
    pub fn recordPtr(
        self: *FanoutTracker,
        cid: usize,
        qhash: u64,
        now_mono_sec: i64,
        is_ip6: bool,
    ) FanoutDecision {
        while (self.locked.swap(true, .acquire)) std.atomic.spinLoopHint();
        defer self.locked.store(false, .release);

        const g = self.pickGlobalSlotLocked(cid, now_mono_sec);
        resetGlobalIfExpired(g, cid, now_mono_sec);
        for (g.ptr_hashes[0..g.ptr_hash_count]) |h| {
            if (h == qhash) {
                return .{ .triggered = g.ptr_alerted, .emit_alert = false };
            }
        }
        if (g.ptr_hash_count < MAX_PTR_DISTINCT) {
            g.ptr_hashes[g.ptr_hash_count] = qhash;
            g.ptr_hash_count += 1;
        }
        if (is_ip6) {
            if (g.ptr6_count < 255) g.ptr6_count += 1;
            if (g.ptr6_count > MAX_PTR_IP6_PER_MIN) {
                const first = !g.ptr_alerted;
                g.ptr_alerted = true;
                return .{ .triggered = true, .emit_alert = first };
            }
        } else {
            if (g.ptr4_count < 255) g.ptr4_count += 1;
            if (g.ptr4_count > MAX_PTR_IP4_PER_MIN) {
                const first = !g.ptr_alerted;
                g.ptr_alerted = true;
                return .{ .triggered = true, .emit_alert = first };
            }
        }
        return .{ .triggered = g.ptr_alerted, .emit_alert = false };
    }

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
        if (threshold == 0 or (base_hash == 0 and sub_hash == 0)) return .{};
        while (self.locked.swap(true, .acquire)) std.atomic.spinLoopHint();
        defer self.locked.store(false, .release);

        var slot_alerted = false;
        if (sub_hash != 0) {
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
            slot_alerted = slot.alerted;
        }
        // Global per-CID distinct-query cap across all domains, including
        // 2-label rotation where `sub_hash == 0` (GAP-062 / DSX-042).
        const g = self.pickGlobalSlotLocked(cid, now_mono_sec);
        resetGlobalIfExpired(g, cid, now_mono_sec);
        const combo_h = if (sub_hash != 0)
            base_hash ^ (sub_hash *% 0x9e37_79b9_7f4a_7c15)
        else
            base_hash;
        var seen_g = false;
        for (g.hashes[0..g.q_count]) |h| {
            if (h == combo_h) {
                seen_g = true;
                break;
            }
        }
        if (seen_g) {
            return .{
                .triggered = slot_alerted or g.alerted,
                .emit_alert = false,
            };
        }
        if (g.q_count < MAX_GLOBAL_DISTINCT) {
            g.hashes[g.q_count] = combo_h;
            g.q_count += 1;
        }
        const g_thr: usize = @min(
            @max(threshold *| 2, 24),
            MAX_GLOBAL_DISTINCT,
        );
        if (g.q_count >= g_thr) {
            const first = !g.alerted;
            g.alerted = true;
            return .{ .triggered = true, .emit_alert = first };
        }
        return .{ .triggered = slot_alerted or g.alerted, .emit_alert = false };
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

    // DSX-042: multi-domain rotation hits global per-CID cap; ip6 PTR capped.
    var g_hit = false;
    var d_i: u64 = 1;
    while (d_i <= 32) : (d_i += 1) {
        if (trk.record(7, 5000 + d_i, d_i, 300, 15).triggered) g_hit = true;
    }
    try t.expect(g_hit);
    var p_i: u64 = 1;
    var p_hit = false;
    while (p_i <= 6) : (p_i += 1) {
        if (trk.recordPtr(8, p_i, 300, true).triggered) p_hit = true;
    }
    try t.expect(p_hit);

    // GAP-062: 2-label domain rotation (sub_hash == 0) hits global CID cap.
    var two_lbl_hit = false;
    var k: u64 = 1;
    while (k <= 32) : (k += 1) {
        if (trk.record(11, 9000 + k, 0, 400, 15).triggered) two_lbl_hit = true;
    }
    try t.expect(two_lbl_hit);
    // Repeated single 2-label domain does not trigger global cap.
    var rep_hit = false;
    var r: usize = 0;
    while (r < 40) : (r += 1) {
        if (trk.record(12, 0xbeef, 0, 400, 15).triggered) rep_hit = true;
    }
    try t.expect(!rep_hit);

    // GAP-064: 32 regular queries must not pollute PTR dedup ring.
    var reg_i: u64 = 1;
    while (reg_i <= 32) : (reg_i += 1) {
        _ = trk.record(13, 7000 + reg_i, reg_i, 500, 15);
    }
    var ptr_rep: usize = 0;
    while (ptr_rep < 12) : (ptr_rep += 1) {
        const pd = trk.recordPtr(13, 0xface, 500, true);
        try t.expect(!pd.triggered);
    }
    std.testing.refAllDecls(@This());
}
