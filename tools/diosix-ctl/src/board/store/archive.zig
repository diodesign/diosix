// MAC-Anchored Compaction & Numbered Archive Rotation for Message Board.
//
// Prevents silent FIFO audit history erasure and arbitrary `seq > 1` anchor
// forgery by archiving compacted segments to `.1`..`.8` and authenticating
// active chain anchors with keyed HMAC-SHA384 (`DSX-095`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const policy = @import("policy.zig");
const provenance = @import("../provenance.zig");
const visibility = @import("../visibility.zig");

const HmacSha384 = std.crypto.auth.hmac.sha2.HmacSha384;
pub const SHA256_HEX_LEN = policy.SHA256_HEX_LEN;
pub const ANCHOR_MAC_HEX_LEN: usize = HmacSha384.mac_length * 2;
pub const BOARD_ANCHOR_PREFIX = "# board-anchor seq=";
const BOARD_KEY_PATH = "/run/diosix/board.key";
const MAX_BOARD_ARCHIVES: usize = 8;

pub fn resolveLockPath(
    store_path: []const u8,
    buf: *[common.MAX_PATH_LEN]u8,
) ?[]const u8 {
    if (std.mem.eql(u8, store_path, sysconfig.BOARD_STORE_PATH)) {
        return sysconfig.BOARD_LOCK_PATH;
    }
    return std.fmt.bufPrint(buf, "{s}.lock", .{store_path}) catch null;
}

fn resolveBoardKeyPath(
    store_path: []const u8,
    buf: *[common.MAX_PATH_LEN]u8,
) ?[]const u8 {
    if (std.mem.eql(u8, store_path, sysconfig.BOARD_STORE_PATH)) {
        return BOARD_KEY_PATH;
    }
    return std.fmt.bufPrint(buf, "{s}.key", .{store_path}) catch null;
}

fn loadBoardKey(store_path: []const u8, out: *[32]u8) bool {
    var kb: [common.MAX_PATH_LEN]u8 = undefined;
    const kp = resolveBoardKeyPath(store_path, &kb) orelse return false;
    const raw = common.readBinaryFile(kp, 128) catch return false;
    defer common.zeroAndUnmapBinaryFile(raw);
    const tr = common.trimWhitespace(raw);
    if (tr.len != 64) return false;
    _ = std.fmt.hexToBytes(out, tr) catch {
        std.crypto.secureZero(u8, out);
        return false;
    };
    return true;
}

fn ensureBoardKey(store_path: []const u8, out: *[32]u8) !void {
    if (loadBoardKey(store_path, out)) return;
    var kb: [common.MAX_PATH_LEN]u8 = undefined;
    const kp = resolveBoardKeyPath(store_path, &kb) orelse
        return error.PathTooLong;
    common.ensurePrivateParentDir(kp);
    errdefer std.crypto.secureZero(u8, out);
    try common.generateEntropyBytes(out);
    var hb: [65]u8 = undefined;
    defer std.crypto.secureZero(u8, &hb);
    _ = common.bytesToHex(out, hb[0..64]);
    hb[64] = '\n';
    try common.writePrivateFile(kp, &hb);
}

fn computeBoardAnchorMac(
    key: *const [32]u8,
    seq: u64,
    hash: *const [SHA256_HEX_LEN]u8,
    out_mac: *[ANCHOR_MAC_HEX_LEN]u8,
) void {
    var mb: [128]u8 = undefined;
    const msg = std.fmt.bufPrint(
        &mb,
        "diosix-board-anchor-v1:{d}:{s}",
        .{ seq, hash.* },
    ) catch return;
    var mac: [HmacSha384.mac_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &mac);
    HmacSha384.create(&mac, msg, key);
    _ = common.bytesToHex(&mac, out_mac);
}

fn isLowerHex(s: []const u8, n: usize) bool {
    if (s.len != n) return false;
    for (s) |c| {
        if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return false;
    }
    return true;
}

/// Parses and verifies `# board-anchor seq=<N> hash=<64h> mac=<96h>`.
pub fn parseAndVerifyBoardAnchor(
    store_path: []const u8,
    line: []const u8,
    seq_out: *u64,
    hash_out: *[SHA256_HEX_LEN]u8,
) bool {
    if (!std.mem.startsWith(u8, line, BOARD_ANCHOR_PREFIX)) return false;
    const rest = line[BOARD_ANCHOR_PREFIX.len..];
    const hs = std.mem.indexOf(u8, rest, " hash=") orelse return false;
    const seq = std.fmt.parseInt(u64, rest[0..hs], 10) catch return false;
    const after_h = rest[hs + " hash=".len ..];
    const ms = std.mem.indexOf(u8, after_h, " mac=") orelse return false;
    const h_s = after_h[0..ms];
    const m_s = after_h[ms + " mac=".len ..];
    if (seq == 0 or !isLowerHex(h_s, SHA256_HEX_LEN) or
        !isLowerHex(m_s, ANCHOR_MAC_HEX_LEN)) return false;

    var key: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    if (!loadBoardKey(store_path, &key)) return false;

    var h_arr: [SHA256_HEX_LEN]u8 = h_s[0..SHA256_HEX_LEN].*;
    var exp_mac: [ANCHOR_MAC_HEX_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &exp_mac);
    computeBoardAnchorMac(&key, seq, &h_arr, &exp_mac);
    const act_mac: [ANCHOR_MAC_HEX_LEN]u8 = m_s[0..ANCHOR_MAC_HEX_LEN].*;
    if (!std.crypto.timing_safe.eql([ANCHOR_MAC_HEX_LEN]u8, exp_mac, act_mac)) {
        return false;
    }
    seq_out.* = seq;
    hash_out.* = h_arr;
    return true;
}

fn formatEntriesJsonlAlloc(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    entries: []const visibility.BoardEntry,
) !void {
    for (entries) |e| {
        const t_e = try common.escapeJsonAlloc(allocator, e.topic);
        defer allocator.free(t_e);
        const b_e = try common.escapeJsonAlloc(allocator, e.body);
        defer allocator.free(b_e);
        const inp_e = try provenance.appendInputsJsonAlloc(allocator, e.inputs);
        defer allocator.free(inp_e);
        const ln = try allocator.print(
            "{{\"seq\":{d},\"ts\":{d},\"author_cid\":{d}," ++
                "\"target_cid\":{d},\"topic\":\"{s}\"," ++
                "\"prev_hash\":\"{s}\",\"hash\":\"{s}\"," ++
                "\"body\":\"{s}\"{s}}}\n",
            .{
                e.seq,  e.ts, e.author_cid, e.target_cid, t_e, e.prev_hash,
                e.hash, b_e,  inp_e,
            },
        );
        defer allocator.free(ln);
        try out.appendSlice(allocator, ln);
    }
}

fn shiftBoardArchivesLocked(store_path: []const u8) void {
    var idx: usize = MAX_BOARD_ARCHIVES;
    while (idx > 1) : (idx -= 1) {
        var sb: [common.MAX_PATH_LEN]u8 = undefined;
        var db: [common.MAX_PATH_LEN]u8 = undefined;
        const sp = std.fmt.bufPrint(&sb, "{s}.{d}", .{
            store_path,
            idx - 1,
        }) catch continue;
        const dp = std.fmt.bufPrint(&db, "{s}.{d}", .{ store_path, idx }) catch
            continue;
        var sz: [common.MAX_PATH_LEN]u8 = undefined;
        var dz: [common.MAX_PATH_LEN]u8 = undefined;
        const src_z = common.toPathZ(sp, &sz) orelse continue;
        const dst_z = common.toPathZ(dp, &dz) orelse continue;
        _ = linux.rename(src_z.ptr, dst_z.ptr);
    }
}

/// Archives rotated entries into numbered `.1`..`.8` files and anchors the
/// compacted active file with an HMAC-SHA384 `# board-anchor` header.
pub fn writeCompactedStoreLocked(
    allocator: std.mem.Allocator,
    store_path: []const u8,
    archived_entries: []const visibility.BoardEntry,
    keep_entries: []const visibility.BoardEntry,
    new_line: ?[]const u8,
) !void {
    if (archived_entries.len > 0) {
        shiftBoardArchivesLocked(store_path);
        var arch: std.ArrayList(u8) = .empty;
        defer arch.deinit(allocator);
        try formatEntriesJsonlAlloc(allocator, &arch, archived_entries);
        var a1b: [common.MAX_PATH_LEN]u8 = undefined;
        const a1 = std.fmt.bufPrint(&a1b, "{s}.1", .{store_path}) catch
            return error.PathTooLong;
        try common.writePrivateFile(a1, arch.items);
    }

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    const anchor_opt: ?struct { seq: u64, hash: [SHA256_HEX_LEN]u8 } =
        if (keep_entries.len > 0 and keep_entries[0].seq > 1)
            .{
                .seq = keep_entries[0].seq - 1,
                .hash = keep_entries[0].prev_hash,
            }
        else if (keep_entries.len == 0 and archived_entries.len > 0)
            .{
                .seq = archived_entries[archived_entries.len - 1].seq,
                .hash = archived_entries[archived_entries.len - 1].hash,
            }
        else
            null;
    if (anchor_opt) |anc| {
        var key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        try ensureBoardKey(store_path, &key);
        var mac: [ANCHOR_MAC_HEX_LEN]u8 = undefined;
        defer std.crypto.secureZero(u8, &mac);
        computeBoardAnchorMac(&key, anc.seq, &anc.hash, &mac);
        const anchor = try allocator.print(
            "{s}{d} hash={s} mac={s}\n",
            .{ BOARD_ANCHOR_PREFIX, anc.seq, anc.hash, mac },
        );
        defer allocator.free(anchor);
        try out.appendSlice(allocator, anchor);
    }
    try formatEntriesJsonlAlloc(allocator, &out, keep_entries);
    if (new_line) |nl| {
        try out.appendSlice(allocator, nl);
        try out.append(allocator, '\n');
    }
    try common.writePrivateFile(store_path, out.items);
}

test "board/store/archive: verifies signed anchor & rejects forged MAC" {
    std.testing.refAllDecls(@This());
    const sp = ".zig-cache/test-board-arch-unit.jsonl";
    const kp = ".zig-cache/test-board-arch-unit.jsonl.key";
    _ = linux.unlink(kp);
    defer _ = linux.unlink(kp);

    var key: [32]u8 = undefined;
    try ensureBoardKey(sp, &key);
    const h: [SHA256_HEX_LEN]u8 = @splat('c');
    var mac: [ANCHOR_MAC_HEX_LEN]u8 = undefined;
    computeBoardAnchorMac(&key, 5, &h, &mac);

    var buf: [256]u8 = undefined;
    const good = try std.fmt.bufPrint(
        &buf,
        "{s}5 hash={s} mac={s}",
        .{ BOARD_ANCHOR_PREFIX, h, mac },
    );
    var seq: u64 = 0;
    var out_h: [SHA256_HEX_LEN]u8 = undefined;
    try std.testing.expect(parseAndVerifyBoardAnchor(sp, good, &seq, &out_h));
    try std.testing.expectEqual(@as(u64, 5), seq);

    mac[0] = if (mac[0] == 'a') 'b' else 'a';
    const bad = try std.fmt.bufPrint(
        &buf,
        "{s}5 hash={s} mac={s}",
        .{ BOARD_ANCHOR_PREFIX, h, mac },
    );
    try std.testing.expect(!parseAndVerifyBoardAnchor(sp, bad, &seq, &out_h));
}
