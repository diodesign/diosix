// Segment Rotation, Anchor Continuity & Rate Limiting for Tripwire Ledger.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");

pub const SHA384_HEX_LEN: usize =
    std.crypto.hash.sha2.Sha384.digest_length * 2;
pub const GENESIS_HASH: [SHA384_HEX_LEN]u8 = @splat('0');
pub const MAX_LEDGER_BYTES: usize = 4 * 1024 * 1024;
pub const ROTATE_THRESHOLD_BYTES: usize = MAX_LEDGER_BYTES - 64 * 1024;
pub const ANCHOR_PREFIX = "# anchor seq=";

const NON_JAIL_WINDOW_SEC: i64 = 60;
const MAX_DUP_NON_JAIL_PER_WIN: usize = 3;
const MAX_TOTAL_NON_JAIL_PER_WIN: usize = 30;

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

pub fn parseAnchorLine(
    line: []const u8,
    seq_out: *u64,
    hash_out: *[SHA384_HEX_LEN]u8,
) bool {
    if (!std.mem.startsWith(u8, line, ANCHOR_PREFIX)) return false;
    const rest = line[ANCHOR_PREFIX.len..];
    const sep = std.mem.indexOf(u8, rest, " hash=") orelse return false;
    const seq = std.fmt.parseInt(u64, rest[0..sep], 10) catch return false;
    const hash_s = rest[sep + " hash=".len ..];
    if (seq == 0 or !isLowerHexExact(hash_s, SHA384_HEX_LEN)) return false;
    seq_out.* = seq;
    @memcpy(hash_out, hash_s);
    return true;
}

pub fn isNonJailRateLimited(
    events: []const StoredEvent,
    ts: i64,
    kind_name: []const u8,
    child_cid: usize,
) bool {
    var dup_cnt: usize = 0;
    var total_cnt: usize = 0;
    var i = events.len;
    while (i > 0) {
        i -= 1;
        const ev = events[i];
        if (ts -| ev.ts >= NON_JAIL_WINDOW_SEC) break;
        if (ev.contained) continue;
        total_cnt += 1;
        if (total_cnt >= MAX_TOTAL_NON_JAIL_PER_WIN) return true;
        if (ev.child_cid == child_cid and std.mem.eql(u8, ev.kind, kind_name)) {
            dup_cnt += 1;
            if (dup_cnt >= MAX_DUP_NON_JAIL_PER_WIN) return true;
        }
    }
    return false;
}

pub fn rotateLedgerSegmentLocked(
    events_path: []const u8,
    head_seq: u64,
    head_hash: *const [SHA384_HEX_LEN]u8,
) !void {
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
    var anchor_buf: [160]u8 = undefined;
    const anchor = std.fmt.bufPrint(
        &anchor_buf,
        "{s}{d} hash={s}\n",
        .{ ANCHOR_PREFIX, head_seq, head_hash.* },
    ) catch return error.InvalidArg;
    try common.writePrivateFile(events_path, anchor);
}

test "tripwire/andon/ledger_rotate: parses valid and rejects bogus anchors" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var seq: u64 = 0;
    var h: [SHA384_HEX_LEN]u8 = undefined;
    const good_hex: [SHA384_HEX_LEN]u8 = @splat('a');
    try t.expect(
        parseAnchorLine("# anchor seq=42 hash=" ++ &good_hex, &seq, &h),
    );
    try t.expectEqual(@as(u64, 42), seq);
    try t.expect(
        !parseAnchorLine("# anchor seq=0 hash=" ++ &good_hex, &seq, &h),
    );
    try t.expect(!parseAnchorLine("# anchor seq=1 hash=short", &seq, &h));
}
