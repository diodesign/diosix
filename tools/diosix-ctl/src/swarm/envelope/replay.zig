// Replay Cache for Authenticated ML-KEM-1024 + ML-DSA-87 Swarm Envelopes.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");

pub const REPLAY_TTL_SEC: i64 = 120;
const MAX_REPLAY_CACHE_BYTES: usize = 512 * 1024;
const MAX_REPLAY_ENTRIES: usize = 2048;

const ReplayEntry = struct {
    sender_hash: []const u8,
    ts: i64,
    nonce_hex: []const u8,
};

fn freeEntries(
    allocator: std.mem.Allocator,
    list: *std.ArrayList(ReplayEntry),
) void {
    for (list.items) |e| {
        allocator.free(e.sender_hash);
        allocator.free(e.nonce_hex);
    }
    list.deinit(allocator);
}

fn isCanonicalLowerHex(s: []const u8) bool {
    if (s.len == 0 or (s.len % 2) != 0) return false;
    for (s) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!ok) return false;
    }
    return true;
}

pub fn checkAndRecordNonceAtPath(
    allocator: std.mem.Allocator,
    cache_path: []const u8,
    lock_path: []const u8,
    sender_hash_hex: []const u8,
    timestamp_sec: i64,
    nonce_hex: []const u8,
    now_sec: i64,
) !void {
    // DSX-039: enforce strict canonical lowercase hex without whitespace.
    if (!isCanonicalLowerHex(sender_hash_hex) or
        !isCanonicalLowerHex(nonce_hex))
    {
        return error.InvalidHex;
    }
    common.ensureParentDir(lock_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();

    var entries: std.ArrayList(ReplayEntry) = .empty;
    defer freeEntries(allocator, &entries);

    const raw_opt = common.readBinaryFile(
        cache_path,
        MAX_REPLAY_CACHE_BYTES,
    ) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    defer if (raw_opt) |raw| common.unmapBinaryFile(raw);

    const min_ts = now_sec - REPLAY_TTL_SEC;
    if (raw_opt) |raw| {
        var lines = std.mem.splitScalar(u8, raw, '\n');
        while (lines.next()) |raw_l| {
            const line = common.trimWhitespace(raw_l);
            if (line.len == 0 or line[0] == '#') continue;
            var tok = std.mem.tokenizeScalar(u8, line, ' ');
            const sh = tok.next() orelse continue;
            const ts_s = tok.next() orelse continue;
            const nh = tok.next() orelse continue;
            const ts = std.fmt.parseInt(i64, ts_s, 10) catch continue;
            if (ts < min_ts) continue;
            if (std.mem.eql(u8, sh, sender_hash_hex) and
                std.mem.eql(u8, nh, nonce_hex))
            {
                return error.ReplayedEnvelope;
            }
            const sh_d = try allocator.dupe(u8, sh);
            errdefer allocator.free(sh_d);
            const nh_d = try allocator.dupe(u8, nh);
            errdefer allocator.free(nh_d);
            try entries.append(allocator, .{
                .sender_hash = sh_d,
                .ts = ts,
                .nonce_hex = nh_d,
            });
        }
    }

    // DSX-039: fail closed rather than FIFO-evicting unexpired nonces.
    if (entries.items.len >= MAX_REPLAY_ENTRIES) {
        return error.ReplayCacheFull;
    }
    common.ensureParentDir(cache_path);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    for (entries.items) |e| {
        const row = try allocator.print(
            "{s} {d} {s}\n",
            .{ e.sender_hash, e.ts, e.nonce_hex },
        );
        defer allocator.free(row);
        try out.appendSlice(allocator, row);
    }
    const cur_row = try allocator.print(
        "{s} {d} {s}\n",
        .{ sender_hash_hex, timestamp_sec, nonce_hex },
    );
    defer allocator.free(cur_row);
    try out.appendSlice(allocator, cur_row);
    try common.writePrivateFile(cache_path, out.items);
}

test "swarm/envelope/replay: blocks duplicates & expires stale entries" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const cp = ".zig-cache/test-swarm-replay.cache";
    const lp = ".zig-cache/test-swarm-replay.lock";
    _ = linux.unlink(cp);
    _ = linux.unlink(lp);
    defer _ = linux.unlink(cp);
    defer _ = linux.unlink(lp);

    try checkAndRecordNonceAtPath(
        t.allocator,
        cp,
        lp,
        "aa",
        1000,
        "1122",
        1000,
    );
    try t.expectError(
        error.ReplayedEnvelope,
        checkAndRecordNonceAtPath(
            t.allocator,
            cp,
            lp,
            "aa",
            1005,
            "1122",
            1005,
        ),
    );
    try checkAndRecordNonceAtPath(
        t.allocator,
        cp,
        lp,
        "aa",
        1200,
        "1122",
        1200,
    );

    // DSX-039: reject uppercase/whitespace hex in replay cache checks.
    try t.expectError(
        error.InvalidHex,
        checkAndRecordNonceAtPath(
            t.allocator,
            cp,
            lp,
            "aa",
            1201,
            "11AA",
            1201,
        ),
    );
    try t.expectError(
        error.InvalidHex,
        checkAndRecordNonceAtPath(
            t.allocator,
            cp,
            lp,
            "aa",
            1201,
            " 1122",
            1201,
        ),
    );
    try t.expectError(
        error.InvalidHex,
        checkAndRecordNonceAtPath(
            t.allocator,
            cp,
            lp,
            "AA",
            1201,
            "3344",
            1201,
        ),
    );
}
