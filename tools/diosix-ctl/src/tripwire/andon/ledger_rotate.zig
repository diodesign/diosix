// Signed Rotation Anchors, Numbered Archives & Per-CID Rate Limiting.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const canary = @import("../canary.zig");
pub const rate_limit = @import("rate_limit.zig");

const HmacSha384 = std.crypto.auth.hmac.sha2.HmacSha384;

pub const SHA384_HEX_LEN: usize =
    std.crypto.hash.sha2.Sha384.digest_length * 2;
pub const HMAC384_HEX_LEN: usize = HmacSha384.mac_length * 2;
pub const GENESIS_HASH: [SHA384_HEX_LEN]u8 = @splat('0');
pub const MAX_LEDGER_BYTES: usize = 4 * 1024 * 1024;
pub const ROTATE_THRESHOLD_BYTES: usize = MAX_LEDGER_BYTES - 64 * 1024;
pub const ANCHOR_PREFIX = "# anchor seq=";
pub const MAX_ARCHIVE_SEGMENTS: usize = 8;

pub const RateLimitDecision = rate_limit.RateLimitDecision;
pub const PerCidRateLimiter = rate_limit.PerCidRateLimiter;
pub const checkPersistedAt = rate_limit.checkPersistedAt;
pub const checkNonJailRateLimit = rate_limit.checkNonJailRateLimit;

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

pub const RecoveredAnchor = struct {
    seq: u64,
    hash: [SHA384_HEX_LEN]u8,
};

fn readVerifiedTailRow(
    allocator: std.mem.Allocator,
    raw: []const u8,
    sec: *const [canary.SECRET_BYTES]u8,
) ?RecoveredAnchor {
    var last_line: []const u8 = "";
    var it = std.mem.splitScalar(u8, raw, '\n');
    while (it.next()) |ln| {
        const tr = common.trimWhitespace(ln);
        if (tr.len > 0 and tr[0] != '#') last_line = tr;
    }
    if (last_line.len == 0) return null;
    const parsed = std.json.parseFromSlice(
        ArchiveRowHead,
        allocator,
        last_line,
        .{ .ignore_unknown_fields = true },
    ) catch return null;
    defer parsed.deinit();
    const r = parsed.value;
    if (r.seq == 0 or r.hash.len != SHA384_HEX_LEN or
        !isLowerHexExact(r.hash, SHA384_HEX_LEN) or
        r.mac.len != HMAC384_HEX_LEN)
    {
        return null;
    }
    const hash_arr: [SHA384_HEX_LEN]u8 = r.hash[0..SHA384_HEX_LEN].*;
    var exp_mac: [HMAC384_HEX_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &exp_mac);
    computeRowMacHex(sec, r.seq, &hash_arr, &exp_mac);
    const act_mac: [HMAC384_HEX_LEN]u8 = r.mac[0..HMAC384_HEX_LEN].*;
    if (!std.crypto.timing_safe.eql([HMAC384_HEX_LEN]u8, exp_mac, act_mac)) {
        return null;
    }
    return .{ .seq = r.seq, .hash = hash_arr };
}

fn firstNonEmptyLine(raw: []const u8) []const u8 {
    var it = std.mem.splitScalar(u8, raw, '\n');
    while (it.next()) |ln| {
        const tr = common.trimWhitespace(ln);
        if (tr.len > 0) return tr;
    }
    return "";
}

/// Recovers `(seq, hash)` from `{events_path}.1` after a crash between
/// `rename(events.jsonl, .1)` and anchor creation (`GAP-084`). Returns `null`
/// if `.1` does not exist; returns `error.CorruptLedger` if `.1` is invalid.
pub fn recoverAnchorFromPrevArchive(
    allocator: std.mem.Allocator,
    events_path: []const u8,
) !?RecoveredAnchor {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const prev_p = std.fmt.bufPrint(&pbuf, "{s}.1", .{events_path}) catch
        return error.CorruptLedger;
    const raw = common.readBinaryFile(prev_p, MAX_LEDGER_BYTES) catch |e| {
        if (e == error.FileNotFound) return null;
        return error.CorruptLedger;
    };
    defer common.unmapBinaryFile(raw);

    var sec: [canary.SECRET_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &sec);
    if (!loadLedgerSecret(events_path, &sec)) return error.CorruptLedger;
    const tail = readVerifiedTailRow(allocator, raw, &sec) orelse
        return error.CorruptLedger;
    if (!verifyPrevArchiveMatchesAnchor(
        allocator,
        events_path,
        tail.seq,
        &tail.hash,
        &sec,
    )) return error.CorruptLedger;
    return tail;
}

/// Writes a signed `# anchor` header file for `events_path`.
pub fn writeAnchorFileLocked(
    events_path: []const u8,
    sec: *const [canary.SECRET_BYTES]u8,
    head_seq: u64,
    head_hash: *const [SHA384_HEX_LEN]u8,
) !void {
    var mac: [HMAC384_HEX_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    computeAnchorMacHex(sec, head_seq, head_hash, &mac);

    var anchor_buf: [288]u8 = undefined;
    const anchor = std.fmt.bufPrint(
        &anchor_buf,
        "{s}{d} hash={s} mac={s}\n",
        .{ ANCHOR_PREFIX, head_seq, head_hash.*, mac },
    ) catch return error.InvalidArg;
    try common.writePrivateFile(events_path, anchor);
}

/// Verifies archive segments `.1`..`.8` anchor-to-tail continuity and HMACs
/// whenever present on disk (`GAP-086`).
pub fn verifyPrevArchiveMatchesAnchor(
    allocator: std.mem.Allocator,
    events_path: []const u8,
    anchor_seq: u64,
    anchor_hash: *const [SHA384_HEX_LEN]u8,
    sec: *const [canary.SECRET_BYTES]u8,
) bool {
    var exp_seq = anchor_seq;
    var exp_hash = anchor_hash.*;
    var seg_idx: usize = 1;
    while (seg_idx <= MAX_ARCHIVE_SEGMENTS) : (seg_idx += 1) {
        var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
        const seg_p = std.fmt.bufPrint(
            &pbuf,
            "{s}.{d}",
            .{ events_path, seg_idx },
        ) catch return false;
        const raw = common.readBinaryFile(seg_p, MAX_LEDGER_BYTES) catch |e| {
            if (e == error.FileNotFound) return true;
            return false;
        };
        defer common.unmapBinaryFile(raw);

        const tail = readVerifiedTailRow(allocator, raw, sec) orelse
            return false;
        if (tail.seq != exp_seq or !std.mem.eql(u8, &tail.hash, &exp_hash)) {
            return false;
        }
        const first = firstNonEmptyLine(raw);
        if (!std.mem.startsWith(u8, first, "#")) return true;
        var next_seq: u64 = 0;
        var next_h: [SHA384_HEX_LEN]u8 = undefined;
        var next_m: [HMAC384_HEX_LEN]u8 = undefined;
        if (!parseAnchorLine(first, &next_seq, &next_h, &next_m) or
            !verifyAnchorLineMac(sec, next_seq, &next_h, &next_m))
        {
            return false;
        }
        exp_seq = next_seq;
        exp_hash = next_h;
    }
    return true;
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
    try writeAnchorFileLocked(events_path, &sec, head_seq, head_hash);
}

test "tripwire/andon/ledger_rotate: signed anchors & rate_limit wiring" {
    _ = rate_limit;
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

    try t.expect(!parseAnchorLine(
        "# anchor seq=42 hash=" ++ &h,
        &seq,
        &parsed_h,
        &parsed_m,
    ));
    parsed_m[0] = if (parsed_m[0] == '0') '1' else '0';
    try t.expect(!verifyAnchorLineMac(&sec, seq, &parsed_h, &parsed_m));
}
