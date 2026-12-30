// IDS State Persistence, Config Parser, Flow & Heartbeat Analyzers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const fence = @import("../../agent/fence.zig");
const common = @import("../../common.zig");
const registry = @import("../../registry.zig");
pub const cfg_mod = @import("config.zig");

pub const IdsConfig = cfg_mod.IdsConfig;
pub const loadIdsConfigFromPath = cfg_mod.loadIdsConfigFromPath;

const WINDOW_SECS: i64 = 60;
const HB_RATE_LIMIT_SEC: i64 = 2;

pub const HbRow = struct {
    cid: usize,
    last_ts: i64,
    alerted: bool,
};

pub fn readHbRows(allocator: std.mem.Allocator, path: []const u8) ![]HbRow {
    const raw = common.readBinaryFile(path, 65536) catch |e| {
        if (e == error.FileNotFound) return try allocator.alloc(HbRow, 0);
        return e;
    };
    defer common.unmapBinaryFile(raw);
    var list: std.ArrayListUnmanaged(HbRow) = .empty;
    errdefer list.deinit(allocator);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = common.trimWhitespace(line_raw);
        if (line.len == 0) continue;
        var tok = std.mem.tokenizeScalar(u8, line, ' ');
        const cs = tok.next() orelse continue;
        const ts_s = tok.next() orelse continue;
        const cid = std.fmt.parseInt(usize, cs, 10) catch continue;
        const ts = std.fmt.parseInt(i64, ts_s, 10) catch continue;
        const al = std.fmt.parseInt(u8, tok.next() orelse "0", 10) catch 0;
        try list.append(allocator, .{
            .cid = cid,
            .last_ts = ts,
            .alerted = al != 0,
        });
    }
    return try list.toOwnedSlice(allocator);
}

fn writeHbRows(
    allocator: std.mem.Allocator,
    path: []const u8,
    rows: []const HbRow,
) !void {
    common.ensureParentDir(path);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);
    for (rows) |r| {
        const ln = try allocator.print("{d} {d} {d}\n", .{
            r.cid,
            r.last_ts,
            @intFromBool(r.alerted),
        });
        defer allocator.free(ln);
        try out.appendSlice(allocator, ln);
    }
    try common.writePrivateFile(path, out.items);
}

pub fn recordChildHeartbeatAtPath(
    allocator: std.mem.Allocator,
    hb_path: []const u8,
    cid: usize,
    now_ts: i64,
) !void {
    const old = try readHbRows(allocator, hb_path);
    defer allocator.free(old);
    var next: std.ArrayListUnmanaged(HbRow) = .empty;
    defer next.deinit(allocator);
    var found = false;
    for (old) |r| {
        if (r.cid == cid) {
            if (!r.alerted and now_ts >= r.last_ts and
                now_ts -| r.last_ts < HB_RATE_LIMIT_SEC)
            {
                return;
            }
            try next.append(allocator, .{
                .cid = cid,
                .last_ts = now_ts,
                .alerted = false,
            });
            found = true;
        } else {
            try next.append(allocator, r);
        }
    }
    if (!found) {
        try next.append(allocator, .{
            .cid = cid,
            .last_ts = now_ts,
            .alerted = false,
        });
    }
    try writeHbRows(allocator, hb_path, next.items);
}

/// Seeds an initial monotonic heartbeat timestamp for newly spawned agents.
pub fn recordChildSpawnAtPath(
    allocator: std.mem.Allocator,
    hb_path: []const u8,
    cid: usize,
    seed_ts: i64,
) !void {
    return recordChildHeartbeatAtPath(allocator, hb_path, cid, seed_ts);
}

pub const FlowRow = struct {
    cid: usize,
    win_start: i64,
    base_tx: u64,
    last_tx: u64,
    alerted: bool,
};

pub const FlowSample = struct {
    cid: usize,
    tx_bytes: u64,
    is_protected: bool = false,
};

pub const SpikeFinding = struct {
    cid: usize,
    delta_bytes: u64,
    is_protected: bool = false,
};

fn readFlowRows(allocator: std.mem.Allocator, path: []const u8) ![]FlowRow {
    const raw = common.readBinaryFile(path, 65536) catch |e| {
        if (e == error.FileNotFound) return try allocator.alloc(FlowRow, 0);
        return e;
    };
    defer common.unmapBinaryFile(raw);
    var list: std.ArrayListUnmanaged(FlowRow) = .empty;
    errdefer list.deinit(allocator);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = common.trimWhitespace(line_raw);
        if (line.len == 0) continue;
        var tok = std.mem.tokenizeScalar(u8, line, ' ');
        const cs = tok.next() orelse continue;
        const cid = std.fmt.parseInt(usize, cs, 10) catch continue;
        const ws = std.fmt.parseInt(i64, tok.next() orelse continue, 10) catch
            continue;
        const bt = std.fmt.parseInt(u64, tok.next() orelse continue, 10) catch
            continue;
        const lt = std.fmt.parseInt(u64, tok.next() orelse continue, 10) catch
            continue;
        const al = std.fmt.parseInt(u8, tok.next() orelse "0", 10) catch 0;
        try list.append(allocator, .{
            .cid = cid,
            .win_start = ws,
            .base_tx = bt,
            .last_tx = lt,
            .alerted = al != 0,
        });
    }
    return try list.toOwnedSlice(allocator);
}

fn writeFlowRows(
    allocator: std.mem.Allocator,
    path: []const u8,
    rows: []const FlowRow,
) !void {
    common.ensureParentDir(path);
    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);
    for (rows) |r| {
        const ln = try allocator.print("{d} {d} {d} {d} {d}\n", .{
            r.cid,
            r.win_start,
            r.base_tx,
            r.last_tx,
            @intFromBool(r.alerted),
        });
        defer allocator.free(ln);
        try out.appendSlice(allocator, ln);
    }
    try common.writePrivateFile(path, out.items);
}

pub fn updateFlowAndDetectSpikes(
    allocator: std.mem.Allocator,
    flow_path: []const u8,
    samples: []const FlowSample,
    now_ts: i64,
    spike_kb: u64,
    spikes_out: *std.ArrayListUnmanaged(SpikeFinding),
) !void {
    const old = try readFlowRows(allocator, flow_path);
    defer allocator.free(old);
    var next: std.ArrayListUnmanaged(FlowRow) = .empty;
    defer next.deinit(allocator);

    const thresh_bytes: u64 = spike_kb *| 1024;
    for (samples) |s| {
        var row = FlowRow{
            .cid = s.cid,
            .win_start = now_ts,
            .base_tx = s.tx_bytes,
            .last_tx = s.tx_bytes,
            .alerted = false,
        };
        var eval_delta: u64 = 0;
        var already_alerted = false;
        for (old) |prev| {
            if (prev.cid == s.cid) {
                if (s.tx_bytes >= prev.last_tx) {
                    eval_delta = s.tx_bytes -| prev.base_tx;
                    already_alerted = prev.alerted;
                    if (now_ts >= prev.win_start and
                        now_ts -| prev.win_start < WINDOW_SECS)
                    {
                        row = prev;
                        row.last_tx = s.tx_bytes;
                    }
                }
                break;
            }
        }
        if (spike_kb > 0 and !already_alerted and eval_delta >= thresh_bytes) {
            row.alerted = true;
            try spikes_out.append(allocator, .{
                .cid = s.cid,
                .delta_bytes = eval_delta,
                .is_protected = s.is_protected,
            });
        }
        try next.append(allocator, row);
    }
    try writeFlowRows(allocator, flow_path, next.items);
}

pub fn purgeCidIdsStateAtPaths(
    allocator: std.mem.Allocator,
    hb_path: []const u8,
    flow_path: []const u8,
    cid: usize,
) !void {
    const hbs = try readHbRows(allocator, hb_path);
    defer allocator.free(hbs);
    var next_hb: std.ArrayListUnmanaged(HbRow) = .empty;
    defer next_hb.deinit(allocator);
    var changed_hb = false;
    for (hbs) |r| {
        if (r.cid == cid) {
            changed_hb = true;
            continue;
        }
        try next_hb.append(allocator, r);
    }
    if (changed_hb) try writeHbRows(allocator, hb_path, next_hb.items);

    const flows = try readFlowRows(allocator, flow_path);
    defer allocator.free(flows);
    var next_fl: std.ArrayListUnmanaged(FlowRow) = .empty;
    defer next_fl.deinit(allocator);
    var changed_fl = false;
    for (flows) |r| {
        if (r.cid == cid) {
            changed_fl = true;
            continue;
        }
        try next_fl.append(allocator, r);
    }
    if (changed_fl) try writeFlowRows(allocator, flow_path, next_fl.items);
}

/// Checks live containment status from both the hold ledger and M-mode.
pub fn isCidCurrentlyJailed(
    allocator: std.mem.Allocator,
    client_opt: ?*api.DiosixClient,
    holds_path: []const u8,
    holds_lock_path: []const u8,
    cid: usize,
) bool {
    if (cid < common.CID_FIRST_CHILD) return false;
    if (fence.queryHoldAtPath(
        allocator,
        holds_path,
        holds_lock_path,
        @intCast(cid),
    )) |hr| {
        if (hr.mode == .jail) return true;
    }
    if (client_opt) |c| {
        if (c.dev_fd != null) {
            if (c.queryContainment(cid)) |ci| {
                if (ci.effectiveMode() == .jail) return true;
            } else |_| {}
        }
    }
    return false;
}

pub const MissedHbFinding = struct {
    cid: usize,
    age_sec: i64,
    is_protected: bool = false,
};

pub fn scanMissedHeartbeatsAtPaths(
    allocator: std.mem.Allocator,
    client_opt: ?*api.DiosixClient,
    hb_path: []const u8,
    registry_path: []const u8,
    holds_path: []const u8,
    holds_lock_path: []const u8,
    now_ts: i64,
    timeout_sec: i64,
    out_missed: *std.ArrayListUnmanaged(MissedHbFinding),
) !void {
    if (timeout_sec <= 0) return;
    const old = try readHbRows(allocator, hb_path);
    defer allocator.free(old);
    if (old.len == 0) return;

    const reg = common.readBinaryFile(
        registry_path,
        common.MAX_MANIFEST_SIZE,
    ) catch return;
    defer common.unmapBinaryFile(reg);

    var next: std.ArrayListUnmanaged(HbRow) = .empty;
    defer next.deinit(allocator);

    for (old) |row| {
        var matched: ?registry.GuestRegistryEntry = null;
        var it = registry.GuestRegistryIter.init(reg);
        while (it.next()) |e| {
            if (e.cid == row.cid) {
                matched = e;
                break;
            }
        }
        const entry = matched orelse continue;
        if (!std.mem.eql(u8, entry.status, "running")) continue;
        const prot = entry.confidential or entry.steward or
            entry.standby_root or std.mem.eql(u8, entry.trust, "trusted");
        var updated = row;
        const jailed = isCidCurrentlyJailed(
            allocator,
            client_opt,
            holds_path,
            holds_lock_path,
            row.cid,
        );
        // DSX-090: monitor protected/Steward VMs in alert-only mode instead of
        // blinding IDS to compromised Stewards or trusted VMs.
        if (!jailed and row.last_ts > 0 and !row.alerted and
            now_ts > row.last_ts and now_ts - row.last_ts > timeout_sec)
        {
            updated.alerted = true;
            try out_missed.append(allocator, .{
                .cid = row.cid,
                .age_sec = now_ts - row.last_ts,
                .is_protected = prot,
            });
        }
        try next.append(allocator, updated);
    }
    try writeHbRows(allocator, hb_path, next.items);
}

test "ids store boundary spike, live containment & missed heartbeat" {
    const a = std.testing.allocator;
    _ = linux.mkdir("/tmp/diosix-tw-ids-test", 0o700);
    const flow_p = "/tmp/diosix-tw-ids-test/flow.tab";
    const hb_p = "/tmp/diosix-tw-ids-test/hb.tab";
    const reg_p = "/tmp/diosix-tw-ids-test/guests.toml";
    const hold_p = "/tmp/diosix-tw-ids-test/holds.txt";
    const hlk_p = "/tmp/diosix-tw-ids-test/holds.lock";
    for ([_][]const u8{ flow_p, hb_p, reg_p, hold_p, hlk_p }) |p| {
        fence.wipeStatePaths(&.{p});
    }
    defer {
        for ([_][]const u8{ flow_p, hb_p, reg_p, hold_p, hlk_p }) |p| {
            fence.wipeStatePaths(&.{p});
        }
        _ = linux.rmdir("/tmp/diosix-tw-ids-test");
    }

    var spikes: std.ArrayListUnmanaged(SpikeFinding) = .empty;
    defer spikes.deinit(a);
    try updateFlowAndDetectSpikes(
        a,
        flow_p,
        &.{.{ .cid = 2, .tx_bytes = 1024 }},
        1000,
        16,
        &spikes,
    );
    try std.testing.expectEqual(@as(usize, 0), spikes.items.len);
    // Burst evaluated even across expired 60s window boundary.
    try updateFlowAndDetectSpikes(
        a,
        flow_p,
        &.{.{ .cid = 2, .tx_bytes = 25000 }},
        1065,
        16,
        &spikes,
    );
    try std.testing.expectEqual(@as(usize, 1), spikes.items.len);
    try std.testing.expectEqual(@as(usize, 2), spikes.items[0].cid);

    try common.writePrivateFile(
        reg_p,
        "[[guests]]\ncid = 2\nname = \"alive-2\"\nstatus = \"running\"\n\n" ++
            "[[guests]]\ncid = 3\nname = \"stopped-3\"\n" ++
            "status = \"stopped\"\n\n" ++
            "[[guests]]\ncid = 4\nname = \"stew-4\"\nstatus = \"running\"\n" ++
            "steward = true\n",
    );
    try recordChildHeartbeatAtPath(a, hb_p, 2, 100);
    try recordChildHeartbeatAtPath(a, hb_p, 3, 100);
    try recordChildHeartbeatAtPath(a, hb_p, 4, 100);
    var missed: std.ArrayListUnmanaged(MissedHbFinding) = .empty;
    defer missed.deinit(a);
    try scanMissedHeartbeatsAtPaths(
        a,
        null,
        hb_p,
        reg_p,
        hold_p,
        hlk_p,
        120,
        8,
        &missed,
    );
    // DSX-090: both normal child (cid=2) and Steward (cid=4, alert-only) fire.
    try std.testing.expectEqual(@as(usize, 2), missed.items.len);
    try std.testing.expectEqual(@as(usize, 2), missed.items[0].cid);
    try std.testing.expect(!missed.items[0].is_protected);
    try std.testing.expectEqual(@as(usize, 4), missed.items[1].cid);
    try std.testing.expect(missed.items[1].is_protected);

    try purgeCidIdsStateAtPaths(a, hb_p, flow_p, 2);
    const rem = try readHbRows(a, hb_p);
    defer a.free(rem);
    try std.testing.expectEqual(@as(usize, 1), rem.len);
    try std.testing.expectEqual(@as(usize, 4), rem[0].cid);
    try purgeCidIdsStateAtPaths(a, hb_p, flow_p, 4);
    const rem2 = try readHbRows(a, hb_p);
    defer a.free(rem2);
    try std.testing.expectEqual(@as(usize, 0), rem2.len);
    std.testing.refAllDecls(@This());
}
