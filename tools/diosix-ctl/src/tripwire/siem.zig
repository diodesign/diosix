// SIEM Export Orchestrator: Config, Cursor Persistence and Flush Engine.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");
const ledger = @import("andon/ledger.zig");
pub const taxonomy = @import("siem/taxonomy.zig");
pub const format = @import("siem/format.zig");
pub const sink = @import("siem/sink.zig");
pub const cursor = @import("siem/cursor.zig");

pub const SinkCursors = cursor.SinkCursors;
pub const readCursorsAtPath = cursor.readCursorsAtPath;
pub const readCursorAtPath = cursor.readCursorAtPath;
pub const writeCursorsAtPath = cursor.writeCursorsAtPath;
pub const writeCursorAtPath = cursor.writeCursorAtPath;

pub const SiemFormat = enum {
    ocsf,
    syslog,
    cef,
};

pub const SiemConfig = struct {
    ocsf_path: []u8 = &.{},
    cef_path: []u8 = &.{},
    syslog_url: []u8 = &.{},
    webhook_url: []u8 = &.{},
    webhook_secret: []u8 = &.{},
    allow_insecure: bool = false,

    pub fn deinit(self: *SiemConfig, allocator: std.mem.Allocator) void {
        if (self.ocsf_path.len > 0) allocator.free(self.ocsf_path);
        if (self.cef_path.len > 0) allocator.free(self.cef_path);
        if (self.syslog_url.len > 0) allocator.free(self.syslog_url);
        if (self.webhook_url.len > 0) allocator.free(self.webhook_url);
        if (self.webhook_secret.len > 0) {
            std.crypto.secureZero(u8, self.webhook_secret);
            allocator.free(self.webhook_secret);
        }
        self.* = .{};
    }

    pub fn hasAnySink(self: *const SiemConfig) bool {
        return self.ocsf_path.len > 0 or
            self.cef_path.len > 0 or
            self.syslog_url.len > 0 or
            self.webhook_url.len > 0;
    }
};

pub const FlushSummary = struct {
    exported: usize = 0,
    cursor_before: u64 = 0,
    cursor_after: u64 = 0,
    ocsf_sent: usize = 0,
    cef_sent: usize = 0,
    syslog_sent: usize = 0,
    webhook_sent: usize = 0,
    sink_errors: usize = 0,
};

const ConfigKey = enum {
    siem_ocsf_path,
    ocsf_path,
    siem_cef_path,
    cef_path,
    siem_syslog_url,
    syslog_url,
    siem_webhook_url,
    webhook_url,
    siem_webhook_secret,
    webhook_secret,
    siem_allow_insecure,
    allow_insecure,
};

fn assignDup(
    allocator: std.mem.Allocator,
    slot: *[]u8,
    val: []const u8,
    secret: bool,
) void {
    if (slot.*.len > 0) {
        if (secret) std.crypto.secureZero(u8, slot.*);
        allocator.free(slot.*);
    }
    slot.* = allocator.dupe(u8, val) catch &.{};
}

pub fn loadSiemConfigFromPath(
    allocator: std.mem.Allocator,
    path: []const u8,
) SiemConfig {
    var cfg = SiemConfig{};
    const raw = common.readBinaryFile(path, 65536) catch return cfg;
    defer common.unmapBinaryFile(raw);

    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = common.stripTomlComment(line_raw);
        if (line.len == 0 or line[0] == '[') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = common.trimWhitespace(line[0..eq]);
        const v_raw = common.trimWhitespace(line[eq + 1 ..]);
        const v = common.unquoteToml(v_raw);
        if (v.len == 0) continue;
        const dk = std.meta.stringToEnum(ConfigKey, k) orelse continue;
        switch (dk) {
            .siem_ocsf_path, .ocsf_path => {
                assignDup(allocator, &cfg.ocsf_path, v, false);
            },
            .siem_cef_path, .cef_path => {
                assignDup(allocator, &cfg.cef_path, v, false);
            },
            .siem_syslog_url, .syslog_url => {
                assignDup(allocator, &cfg.syslog_url, v, false);
            },
            .siem_webhook_url, .webhook_url => {
                assignDup(allocator, &cfg.webhook_url, v, false);
            },
            .siem_webhook_secret, .webhook_secret => {
                assignDup(allocator, &cfg.webhook_secret, v, true);
            },
            .siem_allow_insecure, .allow_insecure => {
                cfg.allow_insecure = std.ascii.eqlIgnoreCase(v, "true") or
                    std.mem.eql(u8, v, "1");
            },
        }
    }
    return cfg;
}

pub fn minActiveCursor(cfg: *const SiemConfig, cur: SinkCursors) u64 {
    return cursor.minSelectedCursor(.{
        cfg.ocsf_path.len > 0,
        cfg.cef_path.len > 0,
        cfg.syslog_url.len > 0,
        cfg.webhook_url.len > 0,
    }, cur);
}

pub fn flushSinksFromCursorsAtPaths(
    allocator: std.mem.Allocator,
    cfg: *const SiemConfig,
    events_path: []const u8,
    cursor_path: []const u8,
    secret_path: []const u8,
    override_cursors: ?SinkCursors,
    update_cursor: bool,
) !FlushSummary {
    var res = try ledger.loadAndVerifyEventsAtPath(allocator, events_path);
    defer res.deinit(allocator);
    if (!res.chain_valid) return error.InvalidEventChain;

    const stored_cur = readCursorsAtPath(cursor_path);
    const cur_start = override_cursors orelse stored_cur;
    const before_min = minActiveCursor(cfg, cur_start);
    var summary = FlushSummary{
        .cursor_before = before_min,
        .cursor_after = before_min,
    };
    if (!cfg.hasAnySink()) return summary;

    var wh_pending: std.ArrayListUnmanaged(ledger.StoredEvent) = .empty;
    defer wh_pending.deinit(allocator);
    var ok_ocsf = true;
    var ok_cef = true;
    var ok_syslog = true;
    var ok_webhook = true;
    var max_ocsf = cur_start.ocsf;
    var max_cef = cur_start.cef;
    var max_syslog = cur_start.syslog;
    var max_webhook = cur_start.webhook;

    var tcp_sys_fd: ?i32 = null;
    defer if (tcp_sys_fd) |fd| {
        _ = linux.close(fd);
    };
    const syslog_is_tcp = cfg.syslog_url.len > 0 and
        std.mem.startsWith(u8, cfg.syslog_url, "tcp://");

    for (res.events.items) |ev| {
        var touched = false;
        if (cfg.ocsf_path.len > 0 and ev.seq > cur_start.ocsf) {
            touched = true;
            if (ev.seq > max_ocsf) max_ocsf = ev.seq;
            if (format.formatOcsfJsonAlloc(allocator, ev)) |line| {
                defer allocator.free(line);
                if (sink.appendLineToFile(cfg.ocsf_path, line)) {
                    summary.ocsf_sent += 1;
                } else |_| {
                    ok_ocsf = false;
                    summary.sink_errors += 1;
                }
            } else |_| {
                ok_ocsf = false;
                summary.sink_errors += 1;
            }
        }
        if (cfg.cef_path.len > 0 and ev.seq > cur_start.cef) {
            touched = true;
            if (ev.seq > max_cef) max_cef = ev.seq;
            if (format.formatCefAlloc(allocator, ev)) |line| {
                defer allocator.free(line);
                if (sink.appendLineToFile(cfg.cef_path, line)) {
                    summary.cef_sent += 1;
                } else |_| {
                    ok_cef = false;
                    summary.sink_errors += 1;
                }
            } else |_| {
                ok_cef = false;
                summary.sink_errors += 1;
            }
        }
        if (cfg.syslog_url.len > 0 and ev.seq > cur_start.syslog) {
            touched = true;
            if (ev.seq > max_syslog) max_syslog = ev.seq;
            if (format.formatSyslogRfc5424Alloc(allocator, ev)) |line| {
                defer allocator.free(line);
                if (syslog_is_tcp) {
                    if (tcp_sys_fd == null) {
                        tcp_sys_fd = sink.openTcpSyslogFdWithPolicy(
                            cfg.syslog_url,
                            cfg.allow_insecure,
                        ) catch null;
                    }
                    if (tcp_sys_fd) |fd| {
                        if (sink.sendSyslogTcpFd(fd, line)) {
                            summary.syslog_sent += 1;
                        } else |_| {
                            _ = linux.close(fd);
                            tcp_sys_fd = null;
                            ok_syslog = false;
                            summary.sink_errors += 1;
                        }
                    } else {
                        ok_syslog = false;
                        summary.sink_errors += 1;
                    }
                } else if (sink.sendSyslogLineWithPolicy(
                    allocator,
                    cfg.syslog_url,
                    line,
                    cfg.allow_insecure,
                )) {
                    summary.syslog_sent += 1;
                } else |_| {
                    ok_syslog = false;
                    summary.sink_errors += 1;
                }
            } else |_| {
                ok_syslog = false;
                summary.sink_errors += 1;
            }
        }
        if (cfg.webhook_url.len > 0 and ev.seq > cur_start.webhook) {
            touched = true;
            if (ev.seq > max_webhook) max_webhook = ev.seq;
            try wh_pending.append(allocator, ev);
        }
        if (touched) summary.exported += 1;
    }

    if (cfg.webhook_url.len > 0 and wh_pending.items.len > 0) {
        const wh_secret = try cursor.ensureWebhookSecretAlloc(
            allocator,
            cfg.webhook_secret,
            secret_path,
        );
        defer {
            std.crypto.secureZero(u8, wh_secret);
            allocator.free(wh_secret);
        }
        const batch = try format.formatWebhookBatchAlloc(
            allocator,
            wh_pending.items,
        );
        defer allocator.free(batch);
        if (sink.postWebhookBatchWithPolicy(
            allocator,
            cfg.webhook_url,
            wh_secret,
            batch,
            cfg.allow_insecure,
        )) {
            summary.webhook_sent = wh_pending.items.len;
        } else |_| {
            ok_webhook = false;
            summary.sink_errors += 1;
        }
    }

    if (update_cursor) {
        var cur_after = stored_cur;
        if (ok_ocsf and max_ocsf > cur_after.ocsf) cur_after.ocsf = max_ocsf;
        if (ok_cef and max_cef > cur_after.cef) cur_after.cef = max_cef;
        if (ok_syslog and max_syslog > cur_after.syslog) {
            cur_after.syslog = max_syslog;
        }
        if (ok_webhook and max_webhook > cur_after.webhook) {
            cur_after.webhook = max_webhook;
        }
        try writeCursorsAtPath(cursor_path, cur_after);
        summary.cursor_after = minActiveCursor(cfg, cur_after);
    }
    return summary;
}

pub fn flushSinksAtPaths(
    allocator: std.mem.Allocator,
    cfg: *const SiemConfig,
    events_path: []const u8,
    cursor_path: []const u8,
    secret_path: []const u8,
    update_cursor: bool,
) !FlushSummary {
    return flushSinksFromCursorsAtPaths(
        allocator,
        cfg,
        events_path,
        cursor_path,
        secret_path,
        null,
        update_cursor,
    );
}

fn runFlushWorkerLocked(
    allocator: std.mem.Allocator,
    cfg: *const SiemConfig,
) void {
    common.ensurePrivateParentDir(sysconfig.TRIPWIRE_SIEM_LOCK_PATH);
    var lk = common.FileLock.tryAcquireExclusive(
        sysconfig.TRIPWIRE_SIEM_LOCK_PATH,
    ) catch return;
    defer lk.release();
    _ = flushSinksAtPaths(
        allocator,
        cfg,
        sysconfig.TRIPWIRE_EVENTS_PATH,
        sysconfig.TRIPWIRE_SIEM_CURSOR_PATH,
        sysconfig.TRIPWIRE_WEBHOOK_SECRET_PATH,
        true,
    ) catch {};
}

pub fn autoFlushBestEffort(allocator: std.mem.Allocator) void {
    var cfg = loadSiemConfigFromPath(allocator, sysconfig.TRIPWIRE_CONFIG_PATH);
    defer cfg.deinit(allocator);
    if (!cfg.hasAnySink()) return;

    common.ensurePrivateParentDir(sysconfig.TRIPWIRE_SIEM_LOCK_PATH);
    var probe = common.FileLock.tryAcquireExclusive(
        sysconfig.TRIPWIRE_SIEM_LOCK_PATH,
    ) catch return;
    if (builtin.is_test) {
        defer probe.release();
        _ = flushSinksAtPaths(
            allocator,
            &cfg,
            sysconfig.TRIPWIRE_EVENTS_PATH,
            sysconfig.TRIPWIRE_SIEM_CURSOR_PATH,
            sysconfig.TRIPWIRE_WEBHOOK_SECRET_PATH,
            true,
        ) catch {};
        return;
    }
    probe.release();

    const pid1_s: isize = @bitCast(linux.fork());
    if (pid1_s < 0) return;
    if (pid1_s == 0) {
        _ = linux.setsid();
        const pid2_s: isize = @bitCast(linux.fork());
        if (pid2_s == 0) {
            const dn: isize = @bitCast(
                linux.open(sysconfig.DEV_NULL_PATH, .{ .ACCMODE = .RDWR }, 0),
            );
            if (dn >= 0) {
                const dfd: i32 = @intCast(dn);
                _ = linux.dup2(dfd, 0);
                _ = linux.dup2(dfd, 1);
                _ = linux.dup2(dfd, 2);
                if (dfd > 2) _ = linux.close(dfd);
            }
            runFlushWorkerLocked(allocator, &cfg);
        }
        linux.exit_group(0);
    }
    var st: i32 = 0;
    const pid1: i32 = @intCast(pid1_s);
    while (true) {
        const ws: isize = @bitCast(linux.waitpid(pid1, &st, 0));
        if (ws >= 0 or ws != -@as(isize, @backingInt(linux.E.INTR))) break;
    }
}

fn cleanTestDir() void {
    const paths = [_][*:0]const u8{
        "/tmp/diosix-tw-siem-test/tripwire.toml",
        "/tmp/diosix-tw-siem-test/events.jsonl",
        "/tmp/diosix-tw-siem-test/events.jsonl.key",
        "/tmp/diosix-tw-siem-test/events.jsonl.lock",
        "/tmp/diosix-tw-siem-test/siem.cursor",
        "/tmp/diosix-tw-siem-test/wh.secret",
        "/tmp/diosix-tw-siem-test/out.ocsf.jsonl",
        "/tmp/diosix-tw-siem-test/out.cef",
    };
    for (paths) |p| _ = linux.unlink(p);
    _ = linux.rmdir("/tmp/diosix-tw-siem-test");
}

test "siem config cursor and OCSF CEF flush round-trip" {
    const a = std.testing.allocator;
    cleanTestDir();
    _ = linux.mkdir("/tmp/diosix-tw-siem-test", 0o700);
    defer cleanTestDir();

    const toml_p = "/tmp/diosix-tw-siem-test/tripwire.toml";
    const ev_p = "/tmp/diosix-tw-siem-test/events.jsonl";
    const ev_lk = "/tmp/diosix-tw-siem-test/events.lock";
    const cur_p = "/tmp/diosix-tw-siem-test/siem.cursor";
    const sec_p = "/tmp/diosix-tw-siem-test/wh.secret";
    const ocsf_p = "/tmp/diosix-tw-siem-test/out.ocsf.jsonl";
    const cef_p = "/tmp/diosix-tw-siem-test/out.cef";
    defer _ = linux.unlink(ev_lk);

    try common.writePrivateFile(
        toml_p,
        "[siem]\n" ++
            "siem_ocsf_path = \"/tmp/diosix-tw-siem-test/out.ocsf.jsonl\"\n" ++
            "siem_cef_path = \"/tmp/diosix-tw-siem-test/out.cef\"\n",
    );
    var cfg = loadSiemConfigFromPath(a, toml_p);
    defer cfg.deinit(a);
    try std.testing.expectEqualStrings(ocsf_p, cfg.ocsf_path);
    try std.testing.expectEqualStrings(cef_p, cfg.cef_path);

    _ = try ledger.appendEventAtPath(
        a,
        ev_p,
        ev_lk,
        1796472000,
        .mmode,
        .east_west_lateral_scan,
        4,
        "w-4",
        true,
        "",
        "peers=3",
    );
    _ = try ledger.appendEventAtPath(
        a,
        ev_p,
        ev_lk,
        1796472001,
        .parent_bridge,
        .egress_volume_spike,
        5,
        "w-5",
        false,
        "",
        "tx=2048KB",
    );

    const f1 = try flushSinksAtPaths(a, &cfg, ev_p, cur_p, sec_p, true);
    try std.testing.expectEqual(@as(usize, 2), f1.exported);
    try std.testing.expectEqual(@as(u64, 2), f1.cursor_after);
    try std.testing.expectEqual(@as(usize, 2), f1.ocsf_sent);
    try std.testing.expectEqual(@as(usize, 2), f1.cef_sent);

    const f2 = try flushSinksAtPaths(a, &cfg, ev_p, cur_p, sec_p, true);
    try std.testing.expectEqual(@as(usize, 0), f2.exported);

    const ocsf_raw = try common.readBinaryFile(ocsf_p, 16384);
    defer common.unmapBinaryFile(ocsf_raw);
    try std.testing.expect(
        std.mem.indexOf(u8, ocsf_raw, "\"class_uid\":2004") != null,
    );
    std.testing.refAllDecls(@This());
}
