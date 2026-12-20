// Atomic DNS Guard Statistics Persistence (CSPRNG Temp Files, DSX-117).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");

pub const DnsStats = struct {
    queries_total: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    local_hits: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    forwarded: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    policy_refused: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    tripwires_fired: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

    pub fn snapshot(self: *const DnsStats) StatsView {
        return .{
            .queries_total = self.queries_total.load(.acquire),
            .local_hits = self.local_hits.load(.acquire),
            .forwarded = self.forwarded.load(.acquire),
            .policy_refused = self.policy_refused.load(.acquire),
            .tripwires_fired = self.tripwires_fired.load(.acquire),
        };
    }
};

pub const StatsView = struct {
    queries_total: u64 = 0,
    local_hits: u64 = 0,
    forwarded: u64 = 0,
    policy_refused: u64 = 0,
    tripwires_fired: u64 = 0,
};

/// Atomically persists DNS counters using CSPRNG `O_CREAT|O_EXCL|O_NOFOLLOW`
/// temp files via `common.writePrivateFile` (no predictable `.tmp.<pid>`).
pub fn writeStatsFile(stats: *const DnsStats, path: []const u8) void {
    const v = stats.snapshot();
    var buf: [192]u8 = undefined;
    const body = std.fmt.bufPrint(
        &buf,
        "queries={d}\nlocal={d}\nforwarded={d}\nrefused={d}\ntripwires={d}\n",
        .{
            v.queries_total,
            v.local_hits,
            v.forwarded,
            v.policy_refused,
            v.tripwires_fired,
        },
    ) catch return;
    common.ensurePrivateParentDir(path);
    common.writePrivateFile(path, body) catch {};
}

pub fn maybeWriteStatsFile(
    stats: *const DnsStats,
    path: []const u8,
    last_ms: *i64,
    pending: *u32,
    force: bool,
) void {
    pending.* +|= 1;
    const now_ms = common.nowMonotonicMs();
    if (!force and pending.* < 32 and now_ms -| last_ms.* < 2000) return;
    writeStatsFile(stats, path);
    last_ms.* = now_ms;
    pending.* = 0;
}

const StatsKey = enum { queries, local, forwarded, refused, tripwires };

pub fn readStatsFile(path: []const u8) StatsView {
    var v = StatsView{};
    const raw = common.readBinaryFile(path, 4096) catch return v;
    defer common.unmapBinaryFile(raw);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |lr| {
        const line = common.trimWhitespace(lr);
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = std.meta.stringToEnum(StatsKey, line[0..eq]) orelse continue;
        const n = std.fmt.parseInt(u64, line[eq + 1 ..], 10) catch continue;
        switch (k) {
            .queries => v.queries_total = n,
            .local => v.local_hits = n,
            .forwarded => v.forwarded = n,
            .refused => v.policy_refused = n,
            .tripwires => v.tripwires_fired = n,
        }
    }
    return v;
}

test "dns/report/stats: DSX-117 stale .tmp.<pid> does not block stats write" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const dir = "/tmp/diosix-dns-stats-unit";
    const st_p = dir ++ "/stats.tab";
    _ = linux.mkdir(dir, 0o700);
    var stale_buf: [128]u8 = undefined;
    const stale_p = try std.fmt.bufPrint(&stale_buf, "{s}.tmp.{d}", .{
        st_p, linux.getpid(),
    });
    var szb: [common.MAX_PATH_LEN]u8 = undefined;
    const sz = common.toPathZ(stale_p, &szb).?;
    defer {
        _ = linux.unlink(st_p);
        _ = linux.unlink(sz.ptr);
        _ = linux.rmdir(dir);
    }
    try common.writePrivateFile(stale_p, "stale");
    var st = DnsStats{};
    _ = st.queries_total.fetchAdd(3, .monotonic);
    _ = st.tripwires_fired.fetchAdd(1, .monotonic);
    writeStatsFile(&st, st_p);
    const loaded = readStatsFile(st_p);
    try t.expectEqual(@as(u64, 3), loaded.queries_total);
    try t.expectEqual(@as(u64, 1), loaded.tripwires_fired);
}
