// Signed Rotation Anchors, Numbered Archives & Per-CID Rate Limiting.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");
const canary = @import("../canary.zig");

const HmacSha384 = std.crypto.auth.hmac.sha2.HmacSha384;

pub const SHA384_HEX_LEN: usize =
    std.crypto.hash.sha2.Sha384.digest_length * 2;
pub const HMAC384_HEX_LEN: usize = HmacSha384.mac_length * 2;
pub const GENESIS_HASH: [SHA384_HEX_LEN]u8 = @splat('0');
pub const MAX_LEDGER_BYTES: usize = 4 * 1024 * 1024;
pub const ROTATE_THRESHOLD_BYTES: usize = MAX_LEDGER_BYTES - 64 * 1024;
pub const ANCHOR_PREFIX = "# anchor seq=";
pub const MAX_ARCHIVE_SEGMENTS: usize = 8;

const NON_JAIL_WINDOW_SEC: i64 = 60;
const MAX_DUP_NON_JAIL_PER_WIN: usize = 3;
const MAX_CID_NON_JAIL_PER_WIN: usize = 30;
const MAX_CID_SLOTS: usize = 64;
const MAX_KIND_SLOTS: usize = 16;

pub const StoredEvent = struct {
    seq: u64,
    ts: i64,
    source_tier: []const u8,
    kind: []const u8,
    child_cid: usize,
    vm_name: []const u8,
    contained: bool,
    snapshot: []const u8,
    detail: []const u8,
    prev_hash: [SHA384_HEX_LEN]u8,
    hash: [SHA384_HEX_LEN]u8,
};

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

    pub fn reset(self: *PerCidRateLimiter) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.slots = @splat(.{});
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

pub fn resetGlobalRateLimiterForTest() void {
    global_rate_limiter.reset();
}

pub fn isLowerHexExact(s: []const u8, expected_len: usize) bool {
    if (s.len != expected_len) return false;
    for (s) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!ok) return false;
    }
    return true;
}

pub fn resolveLedgerSecretPath(
    events_path: []const u8,
    buf: *[common.MAX_PATH_LEN]u8,
) ?[]const u8 {
    if (std.mem.eql(u8, events_path, sysconfig.TRIPWIRE_EVENTS_PATH)) {
        return sysconfig.TRIPWIRE_SECRET_PATH;
    }
    return std.fmt.bufPrint(buf, "{s}.key", .{events_path}) catch null;
}

pub fn loadLedgerSecret(
    events_path: []const u8,
    out: *[canary.SECRET_BYTES]u8,
) bool {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const sp = resolveLedgerSecretPath(events_path, &pbuf) orelse return false;
    return canary.loadSecretIntoAtPath(sp, out);
}

pub fn ensureLedgerSecret(
    events_path: []const u8,
    out: *[canary.SECRET_BYTES]u8,
) !void {
    if (loadLedgerSecret(events_path, out)) return;
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const sp = resolveLedgerSecretPath(events_path, &pbuf) orelse
        return error.PathTooLong;
    common.ensurePrivateParentDir(sp);
    errdefer std.crypto.secureZero(u8, out);
    try common.generateEntropyBytes(out);
    var hex_buf: [canary.SECRET_HEX_LEN + 1]u8 = undefined;
    defer std.crypto.secureZero(u8, &hex_buf);
    _ = common.bytesToHex(out, hex_buf[0..canary.SECRET_HEX_LEN]);
    hex_buf[canary.SECRET_HEX_LEN] = '\n';
    try common.writePrivateFile(sp, &hex_buf);
}

pub fn computeRowMacHex(
    secret: *const [canary.SECRET_BYTES]u8,
    seq: u64,
    event_hash: *const [SHA384_HEX_LEN]u8,
    out_mac: *[HMAC384_HEX_LEN]u8,
) void {
    var msg_buf: [160]u8 = undefined;
    const msg = std.fmt.bufPrint(
        &msg_buf,
        "diosix-tripwire-row-v2:{d}:{s}",
        .{ seq, event_hash.* },
    ) catch return;
    var mac: [HmacSha384.mac_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    HmacSha384.create(&mac, msg, secret);
    _ = common.bytesToHex(&mac, out_mac);
}

pub fn computeAnchorMacHex(
    secret: *const [canary.SECRET_BYTES]u8,
    seq: u64,
    anchor_hash: *const [SHA384_HEX_LEN]u8,
    out_mac: *[HMAC384_HEX_LEN]u8,
) void {
    var msg_buf: [160]u8 = undefined;
    const msg = std.fmt.bufPrint(
        &msg_buf,
        "diosix-tripwire-anchor-v2:{d}:{s}",
        .{ seq, anchor_hash.* },
    ) catch return;
    var mac: [HmacSha384.mac_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    HmacSha384.create(&mac, msg, secret);
    _ = common.bytesToHex(&mac, out_mac);
}

pub fn parseAnchorLine(
    line: []const u8,
    seq_out: *u64,
    hash_out: *[SHA384_HEX_LEN]u8,
    mac_out: *[HMAC384_HEX_LEN]u8,
) bool {
    if (!std.mem.startsWith(u8, line, ANCHOR_PREFIX)) return false;
    const rest = line[ANCHOR_PREFIX.len..];
    const h_sep = std.mem.indexOf(u8, rest, " hash=") orelse return false;
    const seq = std.fmt.parseInt(u64, rest[0..h_sep], 10) catch return false;
    const after_h = rest[h_sep + " hash=".len ..];
    const m_sep = std.mem.indexOf(u8, after_h, " mac=") orelse return false;
    const hash_s = after_h[0..m_sep];
    const mac_s = after_h[m_sep + " mac=".len ..];
    if (seq == 0 or !isLowerHexExact(hash_s, SHA384_HEX_LEN) or
        !isLowerHexExact(mac_s, HMAC384_HEX_LEN))
    {
        return false;
    }
    seq_out.* = seq;
    @memcpy(hash_out, hash_s);
    @memcpy(mac_out, mac_s);
    return true;
}

pub fn verifyAnchorLineMac(
    secret: *const [canary.SECRET_BYTES]u8,
    seq: u64,
    anchor_hash: *const [SHA384_HEX_LEN]u8,
    mac_hex: *const [HMAC384_HEX_LEN]u8,
) bool {
    var exp: [HMAC384_HEX_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &exp);
    computeAnchorMacHex(secret, seq, anchor_hash, &exp);
    return std.crypto.timing_safe.eql([HMAC384_HEX_LEN]u8, exp, mac_hex.*);
}

const ArchiveRowHead = struct {
    seq: u64,
    hash: []const u8,
    mac: []const u8 = "",
};

/// Verifies `{events_path}.1` ends with `(anchor_seq, anchor_hash)` and a
/// valid HMAC-SHA384 row MAC whenever `.1` is present on disk.
pub fn verifyPrevArchiveMatchesAnchor(
    allocator: std.mem.Allocator,
    events_path: []const u8,
    anchor_seq: u64,
    anchor_hash: *const [SHA384_HEX_LEN]u8,
    sec: *const [canary.SECRET_BYTES]u8,
) bool {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const prev_p = std.fmt.bufPrint(&pbuf, "{s}.1", .{events_path}) catch
        return false;
    const raw = common.readBinaryFile(prev_p, MAX_LEDGER_BYTES) catch |e| {
        return e == error.FileNotFound;
    };
    defer common.unmapBinaryFile(raw);

    var last_line: []const u8 = "";
    var it = std.mem.splitScalar(u8, raw, '\n');
    while (it.next()) |ln| {
        const tr = common.trimWhitespace(ln);
        if (tr.len > 0 and tr[0] != '#') last_line = tr;
    }
    if (last_line.len == 0) return false;
    const parsed = std.json.parseFromSlice(
        ArchiveRowHead,
        allocator,
        last_line,
        .{ .ignore_unknown_fields = true },
    ) catch return false;
    defer parsed.deinit();
    const r = parsed.value;
    if (r.seq != anchor_seq or r.hash.len != SHA384_HEX_LEN or
        !std.mem.eql(u8, r.hash, anchor_hash) or
        r.mac.len != HMAC384_HEX_LEN)
    {
        return false;
    }
    var exp_mac: [HMAC384_HEX_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &exp_mac);
    computeRowMacHex(sec, r.seq, anchor_hash, &exp_mac);
    const act_mac: [HMAC384_HEX_LEN]u8 = r.mac[0..HMAC384_HEX_LEN].*;
    return std.crypto.timing_safe.eql([HMAC384_HEX_LEN]u8, exp_mac, act_mac);
}

fn shiftNumberedArchivesLocked(events_path: []const u8) void {
    var idx: usize = MAX_ARCHIVE_SEGMENTS;
    while (idx > 1) : (idx -= 1) {
        var src_s: [common.MAX_PATH_LEN]u8 = undefined;
        var dst_s: [common.MAX_PATH_LEN]u8 = undefined;
        const src = std.fmt.bufPrint(
            &src_s,
            "{s}.{d}",
            .{ events_path, idx - 1 },
        ) catch continue;
        const dst = std.fmt.bufPrint(
            &dst_s,
            "{s}.{d}",
            .{ events_path, idx },
        ) catch continue;
        var sz: [common.MAX_PATH_LEN]u8 = undefined;
        var dz: [common.MAX_PATH_LEN]u8 = undefined;
        const src_z = common.toPathZ(src, &sz) orelse continue;
        const dst_z = common.toPathZ(dst, &dz) orelse continue;
        _ = linux.rename(src_z.ptr, dst_z.ptr);
    }
}

pub fn rotateLedgerSegmentLocked(
    events_path: []const u8,
    head_seq: u64,
    head_hash: *const [SHA384_HEX_LEN]u8,
) !void {
    var sec: [canary.SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &sec);
    try ensureLedgerSecret(events_path, &sec);

    shiftNumberedArchivesLocked(events_path);

    var src_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const src_z = common.toPathZ(events_path, &src_buf) orelse
        return error.PathTooLong;
    var rot_str_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const rot_str = std.fmt.bufPrint(
        &rot_str_buf,
        "{s}.1",
        .{events_path},
    ) catch return error.PathTooLong;
    var dst_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const dst_z = common.toPathZ(rot_str, &dst_buf) orelse
        return error.PathTooLong;
    if (@as(isize, @bitCast(linux.rename(src_z.ptr, dst_z.ptr))) < 0) {
        return error.RenameFailed;
    }

    var mac: [HMAC384_HEX_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    computeAnchorMacHex(&sec, head_seq, head_hash, &mac);

    var anchor_buf: [288]u8 = undefined;
    const anchor = std.fmt.bufPrint(
        &anchor_buf,
        "{s}{d} hash={s} mac={s}\n",
        .{ ANCHOR_PREFIX, head_seq, head_hash.*, mac },
    ) catch return error.InvalidArg;
    try common.writePrivateFile(events_path, anchor);
}

test "tripwire/andon/ledger_rotate: signed anchors & per-CID rate limits" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const sec: [canary.SECRET_BYTES]u8 = @splat(0x5a);
    const h: [SHA384_HEX_LEN]u8 = @splat('a');
    var mac: [HMAC384_HEX_LEN]u8 = undefined;
    computeAnchorMacHex(&sec, 42, &h, &mac);

    var line_buf: [288]u8 = undefined;
    const line = try std.fmt.bufPrint(
        &line_buf,
        "{s}42 hash={s} mac={s}",
        .{ ANCHOR_PREFIX, h, mac },
    );
    var seq: u64 = 0;
    var parsed_h: [SHA384_HEX_LEN]u8 = undefined;
    var parsed_m: [HMAC384_HEX_LEN]u8 = undefined;
    try t.expect(parseAnchorLine(line, &seq, &parsed_h, &parsed_m));
    try t.expectEqual(@as(u64, 42), seq);
    try t.expect(verifyAnchorLineMac(&sec, seq, &parsed_h, &parsed_m));

    // Unsigned or tampered anchor MUST be rejected.
    try t.expect(!parseAnchorLine(
        "# anchor seq=42 hash=" ++ &h,
        &seq,
        &parsed_h,
        &parsed_m,
    ));
    parsed_m[0] = if (parsed_m[0] == '0') '1' else '0';
    try t.expect(!verifyAnchorLineMac(&sec, seq, &parsed_h, &parsed_m));

    // DSX-045: Per-CID rate limiter isolates noisy CID 2 from CID 3.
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
    // Monotonic window expiry resets CID 2.
    try t.expectEqual(
        RateLimitDecision.allow,
        rl.checkAt(1061, "/tmp/ev.jsonl", 2, "k0"),
    );
}
