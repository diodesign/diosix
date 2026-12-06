// Bounded FIFO Voted Charter SHA-384 History Tracking.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");

const AGENT_VOTED_PATH = sysconfig.AGENT_VOTED_PATH;
const MAX_VOTED_FILE_BYTES: usize = 64 * 1024;
const MAX_VOTED_ENTRIES: usize = 256;

fn hasVotedSha384InText(raw: []const u8, sha_hex: []const u8) bool {
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_l| {
        const line = common.trimWhitespace(raw_l);
        if (std.mem.eql(u8, line, sha_hex)) return true;
    }
    return false;
}

pub fn hasVotedSha384AtPath(
    path: []const u8,
    lock_path: []const u8,
    sha_hex: []const u8,
) bool {
    var lk = common.FileLock.acquireShared(lock_path) catch return true;
    defer lk.release();
    const raw = common.readBinaryFile(
        path,
        MAX_VOTED_FILE_BYTES,
    ) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return true,
    };
    defer common.unmapBinaryFile(raw);
    return hasVotedSha384InText(raw, sha_hex);
}

pub fn hasVotedSha384(sha_hex: []const u8) bool {
    return hasVotedSha384AtPath(
        AGENT_VOTED_PATH,
        sysconfig.AGENT_STATE_LOCK_PATH,
        sha_hex,
    );
}

pub fn recordVotedSha384AtPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    lock_path: []const u8,
    sha_hex: []const u8,
) void {
    common.ensureParentDir(lock_path);
    var lk = common.FileLock.acquireExclusive(lock_path) catch return;
    defer lk.release();
    common.ensureParentDir(path);
    const old = common.readBinaryFile(path, MAX_VOTED_FILE_BYTES) catch |err|
        switch (err) {
            error.FileNotFound => null,
            else => return,
        };
    defer if (old) |o| common.unmapBinaryFile(o);
    const prev = if (old) |o| o else "";
    if (hasVotedSha384InText(prev, sha_hex)) return;

    var kept: std.ArrayList([]const u8) = .empty;
    defer kept.deinit(allocator);
    var it = std.mem.splitScalar(u8, prev, '\n');
    while (it.next()) |raw_l| {
        const t = common.trimWhitespace(raw_l);
        if (t.len > 0) kept.append(allocator, t) catch return;
    }
    const drop: usize = if (kept.items.len >= MAX_VOTED_ENTRIES)
        kept.items.len - MAX_VOTED_ENTRIES + 1
    else
        0;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    for (kept.items[drop..]) |item| {
        out.appendSlice(allocator, item) catch return;
        out.append(allocator, '\n') catch return;
    }
    out.appendSlice(allocator, sha_hex) catch return;
    out.append(allocator, '\n') catch return;
    common.writePrivateFile(path, out.items) catch {};
}

pub fn recordVotedSha384(
    allocator: std.mem.Allocator,
    sha_hex: []const u8,
) void {
    recordVotedSha384AtPath(
        allocator,
        AGENT_VOTED_PATH,
        sysconfig.AGENT_STATE_LOCK_PATH,
        sha_hex,
    );
}

test "agent/loop/history: locked bounded FIFO vote digest store" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const vp = ".zig-cache/test-voted-sha384.txt";
    const lp = ".zig-cache/test-voted-sha384.lock";
    _ = linux.unlink(vp);
    _ = linux.unlink(lp);
    defer _ = linux.unlink(vp);
    defer _ = linux.unlink(lp);
    for (0..MAX_VOTED_ENTRIES + 5) |idx| {
        const h = try t.allocator.print("{d:0>8}", .{idx});
        defer t.allocator.free(h);
        recordVotedSha384AtPath(t.allocator, vp, lp, h);
    }
    try t.expect(!hasVotedSha384AtPath(vp, lp, "00000000"));
    try t.expect(hasVotedSha384AtPath(vp, lp, "00000260"));
}
