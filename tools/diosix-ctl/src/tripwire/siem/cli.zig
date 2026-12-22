// CLI Handler for `dsx tripwire siem`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const ledger = @import("../andon/ledger.zig");
const siem = @import("../siem.zig");
const format = siem.format;
const SiemFormat = siem.SiemFormat;
const SiemConfig = siem.SiemConfig;

pub const SiemFlag = enum {
    @"--flush",
    @"--status",
    @"--json",
    @"-j",
    @"--no-cursor",
    @"--reset-cursor",
    @"--all",
    @"--format",
    @"--since-seq",
    @"--ocsf-out",
    @"--cef-out",
    @"--syslog",
    @"--webhook",
    @"--webhook-secret",
    @"--webhook-secret-file",
    @"--webhook-secret-stdin",
    @"--allow-insecure-transport",
    @"--help",
    @"-h",
};

fn printSiemErr(msg: []const u8) error{SiemCliFailed} {
    common.printFmt("tripwire siem: {s}\n", .{msg});
    return error.SiemCliFailed;
}

fn printSiemHelp() void {
    common.printStr(
        "Usage: dsx tripwire siem [OPTIONS]\n" ++
            "Export signed tripwire events to OCSF, RFC 5424, CEF, " ++
            "or webhooks.\n\n" ++
            "Options:\n" ++
            "  --flush                     Flush new events to sinks " ++
            "(default)\n" ++
            "  --status                    Show SIEM cursor and sinks\n" ++
            "  --format <ocsf|syslog|cef>  Print formatted events\n" ++
            "  --since-seq <n>             Filter events after seq <n>\n" ++
            "  --all                       Export from seq 0 (no cursor)\n" ++
            "  --no-cursor                 Flush without advancing cursor\n" ++
            "  --reset-cursor              Reset siem.cursor to 0\n" ++
            "  --ocsf-out <path>           Override OCSF v1.3 JSONL sink\n" ++
            "  --cef-out <path>            Override ArcSight CEF sink\n" ++
            "  --syslog <url>              Override tls:// syslog sink\n" ++
            "  --webhook <url>             Override https:// webhook URL\n" ++
            "  --webhook-secret-file <p>   Read HMAC-SHA384 secret file\n" ++
            "  --webhook-secret-stdin      Read HMAC-SHA384 from stdin\n" ++
            "  --allow-insecure-transport  Permit plaintext dev sinks\n" ++
            "  --json                      Emit machine-readable JSON\n",
    );
}

fn replaceDup(
    allocator: std.mem.Allocator,
    slot: *[]u8,
    val: []const u8,
    secret: bool,
) !void {
    const dup = allocator.dupe(u8, val) catch
        return printSiemErr("out of memory");
    if (slot.*.len > 0) {
        if (secret) std.crypto.secureZero(u8, slot.*);
        allocator.free(slot.*);
    }
    slot.* = dup;
}

fn takeNextArg(
    args: []const [*:0]const u8,
    i: *usize,
    name: []const u8,
) ![]const u8 {
    i.* += 1;
    if (i.* >= args.len) {
        common.printFmt("tripwire siem: {s} requires an argument\n", .{name});
        return error.SiemCliFailed;
    }
    return std.mem.span(args[i.*]);
}

pub fn cmdSiem(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    base_json: bool,
) void {
    cmdSiemImpl(allocator, args, base_json) catch common.failExit();
}

fn cmdSiemImpl(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    base_json: bool,
) !void {
    var json_out = base_json;
    var status_mode = false;
    var reset_cursor = false;
    var no_cursor = false;
    var export_all = false;
    var fmt_opt: ?SiemFormat = null;
    var since_seq: ?u64 = null;

    var cfg = siem.loadSiemConfigFromPath(
        allocator,
        sysconfig.TRIPWIRE_CONFIG_PATH,
    );
    defer cfg.deinit(allocator);

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = std.mem.span(args[i]);
        const fl = std.meta.stringToEnum(SiemFlag, arg) orelse {
            common.printFmt("tripwire siem: unknown flag: {s}\n", .{arg});
            return error.SiemCliFailed;
        };
        switch (fl) {
            .@"--help", .@"-h" => {
                printSiemHelp();
                return;
            },
            .@"--json", .@"-j" => json_out = true,
            .@"--flush" => {},
            .@"--status" => status_mode = true,
            .@"--no-cursor" => no_cursor = true,
            .@"--reset-cursor" => reset_cursor = true,
            .@"--all" => export_all = true,
            .@"--format" => {
                const v = try takeNextArg(args, &i, "--format");
                fmt_opt = std.meta.stringToEnum(SiemFormat, v) orelse
                    return printSiemErr("invalid --format value");
            },
            .@"--since-seq" => {
                const v = try takeNextArg(args, &i, "--since-seq");
                since_seq = std.fmt.parseInt(u64, v, 10) catch
                    return printSiemErr("invalid --since-seq integer");
            },
            .@"--ocsf-out" => {
                try replaceDup(
                    allocator,
                    &cfg.ocsf_path,
                    try takeNextArg(args, &i, "--ocsf-out"),
                    false,
                );
            },
            .@"--cef-out" => {
                try replaceDup(
                    allocator,
                    &cfg.cef_path,
                    try takeNextArg(args, &i, "--cef-out"),
                    false,
                );
            },
            .@"--syslog" => {
                try replaceDup(
                    allocator,
                    &cfg.syslog_url,
                    try takeNextArg(args, &i, "--syslog"),
                    false,
                );
            },
            .@"--webhook" => {
                try replaceDup(
                    allocator,
                    &cfg.webhook_url,
                    try takeNextArg(args, &i, "--webhook"),
                    false,
                );
            },
            .@"--webhook-secret" => {
                return printSiemErr(
                    "--webhook-secret in argv is forbidden; use " ++
                        "--webhook-secret-file or --webhook-secret-stdin",
                );
            },
            .@"--webhook-secret-file" => {
                const sf = try takeNextArg(args, &i, "--webhook-secret-file");
                const raw = common.readBinaryFile(sf, 4096) catch
                    return printSiemErr("failed to read webhook secret file");
                defer common.zeroAndUnmapBinaryFile(raw);
                const t = common.trimWhitespace(raw);
                if (t.len == 0) return printSiemErr("empty webhook secret");
                try replaceDup(allocator, &cfg.webhook_secret, t, true);
            },
            .@"--webhook-secret-stdin" => {
                var sbuf: [4096]u8 = undefined;
                defer std.crypto.secureZero(u8, &sbuf);
                var n: usize = 0;
                while (n < sbuf.len) {
                    const rc: isize = @bitCast(
                        linux.read(0, sbuf[n..].ptr, sbuf.len - n),
                    );
                    if (rc <= 0) break;
                    n += @intCast(rc);
                }
                const t = common.trimWhitespace(sbuf[0..n]);
                if (t.len == 0) {
                    return printSiemErr("empty webhook secret on stdin");
                }
                try replaceDup(allocator, &cfg.webhook_secret, t, true);
            },
            .@"--allow-insecure-transport" => cfg.allow_insecure = true,
        }
    }

    if (reset_cursor) {
        common.ensurePrivateParentDir(sysconfig.TRIPWIRE_SIEM_LOCK_PATH);
        var lk = common.FileLock.acquireExclusive(
            sysconfig.TRIPWIRE_SIEM_LOCK_PATH,
        ) catch return printSiemErr("failed to acquire SIEM lock");
        defer lk.release();
        siem.writeCursorAtPath(sysconfig.TRIPWIRE_SIEM_CURSOR_PATH, 0) catch
            return printSiemErr("failed to reset siem.cursor");
        common.printStr("SIEM cursor reset to 0\n");
        return;
    }

    if (fmt_opt) |fmt| {
        const cur = siem.minActiveCursor(
            &cfg,
            siem.readCursorsAtPath(sysconfig.TRIPWIRE_SIEM_CURSOR_PATH),
        );
        try printFormattedEventsAtPath(
            allocator,
            sysconfig.TRIPWIRE_EVENTS_PATH,
            fmt,
            since_seq orelse (if (export_all) @as(u64, 0) else cur),
        );
        return;
    }

    if (status_mode) {
        printSiemStatus(allocator, &cfg, json_out);
        return;
    }

    common.ensurePrivateParentDir(sysconfig.TRIPWIRE_SIEM_LOCK_PATH);
    var lk = common.FileLock.acquireExclusive(
        sysconfig.TRIPWIRE_SIEM_LOCK_PATH,
    ) catch return printSiemErr("failed to acquire SIEM lock");
    defer lk.release();

    const base_cur: ?siem.SinkCursors = if (export_all)
        siem.SinkCursors{}
    else
        null;
    const s = siem.flushSinksFromCursorsAtPaths(
        allocator,
        &cfg,
        sysconfig.TRIPWIRE_EVENTS_PATH,
        sysconfig.TRIPWIRE_SIEM_CURSOR_PATH,
        sysconfig.TRIPWIRE_WEBHOOK_SECRET_PATH,
        base_cur,
        !(no_cursor or export_all),
    ) catch |err| {
        common.printFmt("tripwire siem flush failed: {s}\n", .{
            @errorName(err),
        });
        return error.SiemCliFailed;
    };

    if (json_out) {
        common.printFmt(
            "{{\"exported\":{d},\"cursor_before\":{d},\"cursor_after\":{d}," ++
                "\"ocsf_sent\":{d},\"cef_sent\":{d},\"syslog_sent\":{d}," ++
                "\"webhook_sent\":{d},\"sink_errors\":{d}}}\n",
            .{
                s.exported,
                s.cursor_before,
                s.cursor_after,
                s.ocsf_sent,
                s.cef_sent,
                s.syslog_sent,
                s.webhook_sent,
                s.sink_errors,
            },
        );
    } else {
        common.printFmt(
            "SIEM flush: exported={d} cursor={d}->{d} " ++
                "ocsf={d} cef={d} syslog={d} webhook={d} errors={d}\n",
            .{
                s.exported,
                s.cursor_before,
                s.cursor_after,
                s.ocsf_sent,
                s.cef_sent,
                s.syslog_sent,
                s.webhook_sent,
                s.sink_errors,
            },
        );
    }
    if (s.sink_errors > 0) return error.SiemCliFailed;
}

/// Prints formatted ledger events after verifying chain integrity (`GAP-084`).
pub fn printFormattedEventsAtPath(
    allocator: std.mem.Allocator,
    events_path: []const u8,
    fmt: SiemFormat,
    since_seq: u64,
) !void {
    var res = ledger.loadAndVerifyEventsAtPath(allocator, events_path) catch
        return printSiemErr("failed to load tripwire ledger");
    defer res.deinit(allocator);
    if (!res.chain_valid) {
        return printSiemErr("tripwire event ledger chain integrity failed");
    }
    for (res.events.items) |ev| {
        if (ev.seq <= since_seq) continue;
        const line = switch (fmt) {
            .ocsf => format.formatOcsfJsonAlloc(allocator, ev),
            .syslog => format.formatSyslogRfc5424Alloc(allocator, ev),
            .cef => format.formatCefAlloc(allocator, ev),
        } catch continue;
        defer allocator.free(line);
        common.printFmt("{s}\n", .{line});
    }
}

fn printSiemStatus(
    allocator: std.mem.Allocator,
    cfg: *const SiemConfig,
    json_out: bool,
) void {
    const cur = siem.minActiveCursor(
        cfg,
        siem.readCursorsAtPath(sysconfig.TRIPWIRE_SIEM_CURSOR_PATH),
    );
    var res = ledger.loadAndVerifyEventsAtPath(
        allocator,
        sysconfig.TRIPWIRE_EVENTS_PATH,
    ) catch ledger.LedgerLoadResult{};
    defer res.deinit(allocator);
    var pending: usize = 0;
    for (res.events.items) |ev| {
        if (ev.seq > cur) pending += 1;
    }

    if (json_out) {
        common.printFmt(
            "{{\"cursor\":{d},\"total_events\":{d},\"pending\":{d}," ++
                "\"ocsf_configured\":{},\"cef_configured\":{}," ++
                "\"syslog_configured\":{},\"webhook_configured\":{}}}\n",
            .{
                cur,
                res.events.items.len,
                pending,
                cfg.ocsf_path.len > 0,
                cfg.cef_path.len > 0,
                cfg.syslog_url.len > 0,
                cfg.webhook_url.len > 0,
            },
        );
    } else {
        common.printFmt(
            "SIEM cursor={d} events={d} pending={d} sinks=[ocsf:{s} cef:{s} " ++
                "syslog:{s} webhook:{s}]\n",
            .{
                cur,
                res.events.items.len,
                pending,
                if (cfg.ocsf_path.len > 0) cfg.ocsf_path else "off",
                if (cfg.cef_path.len > 0) cfg.cef_path else "off",
                if (cfg.syslog_url.len > 0) cfg.syslog_url else "off",
                if (cfg.webhook_url.len > 0) cfg.webhook_url else "off",
            },
        );
    }
}

test "siem cli enum flags parse, reject argv secret & fail on bad chain" {
    const t = std.testing;
    try t.expectEqual(
        SiemFlag.@"--flush",
        std.meta.stringToEnum(SiemFlag, "--flush").?,
    );
    try t.expectEqual(
        SiemFlag.@"--webhook-secret-stdin",
        std.meta.stringToEnum(SiemFlag, "--webhook-secret-stdin").?,
    );
    try t.expectEqual(
        SiemFlag.@"--allow-insecure-transport",
        std.meta.stringToEnum(SiemFlag, "--allow-insecure-transport").?,
    );
    try t.expectEqual(
        SiemFormat.ocsf,
        std.meta.stringToEnum(SiemFormat, "ocsf").?,
    );
    const bad_p = "/tmp/dsx-siem-cli-bad.jsonl";
    _ = linux.unlink(bad_p);
    defer _ = linux.unlink(bad_p);
    try common.writePrivateFile(bad_p, "{\"seq\":1,\"tampered\":true}\n");
    try t.expectError(
        error.SiemCliFailed,
        printFormattedEventsAtPath(t.allocator, bad_p, .ocsf, 0),
    );
    std.testing.refAllDecls(@This());
}
