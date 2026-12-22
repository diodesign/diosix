// Isolated Non-Network Root Security Watchdog (`diosix-watchdog`).
//
// Decouples M-mode security trap draining (`DSX-051`) and IDS flow/heartbeat
// polling from network-facing HTTP/DNS/decoy daemons so traffic floods, slow
// clients, or mirror OOM crashes on `:8080` can never blind containment.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const andon = @import("andon.zig");
const ids = @import("ids.zig");

pub const WATCHDOG_PID_PATH = "/run/diosix/watchdog.pid";
pub const WATCHDOG_LOCK_PATH = "/run/diosix/watchdog.lock";
pub const WATCHDOG_LOG_PATH = "/var/log/diosix-watchdog.log";
pub const TRAP_POLL_INTERVAL_MS: u64 = 250;
pub const IDS_SCAN_INTERVAL_SEC: i64 = 2;

pub const TickStats = struct {
    traps: usize = 0,
    ids_alerts: usize = 0,
};

var stop_requested = std.atomic.Value(bool).init(false);

fn handleStopSignal(_: linux.SIG) callconv(.c) void {
    stop_requested.store(true, .release);
}

fn installStopHandlers() void {
    const sa: linux.Sigaction = .{
        .handler = .{ .handler = handleStopSignal },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    _ = linux.sigaction(linux.SIG.TERM, &sa, null);
    _ = linux.sigaction(linux.SIG.INT, &sa, null);
}

fn sleepMs(ms: u64) void {
    const ts = linux.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    _ = linux.nanosleep(&ts, null);
}

fn daemonizeWatchdog() !bool {
    common.ensurePrivateParentDir(WATCHDOG_PID_PATH);
    common.ensurePrivateParentDir(WATCHDOG_LOG_PATH);
    var lk = try common.FileLock.acquireExclusive(WATCHDOG_LOCK_PATH);
    if (net_http.isPidFileRunning(WATCHDOG_PID_PATH) != null) {
        lk.release();
        return false;
    }

    const pid_s: isize = @bitCast(linux.fork());
    if (pid_s < 0) {
        lk.release();
        return error.ForkFailed;
    }
    if (pid_s > 0) {
        net_http.writePidFile(WATCHDOG_PID_PATH, @intCast(pid_s));
        lk.release();
        return false;
    }
    lk.release();

    _ = linux.setsid();
    const nfd_s: isize = @bitCast(linux.open(
        sysconfig.DEV_NULL_PATH,
        .{ .ACCMODE = .RDONLY, .CLOEXEC = true },
        0,
    ));
    if (nfd_s >= 0) {
        const nfd: i32 = @intCast(nfd_s);
        _ = linux.dup2(nfd, linux.STDIN_FILENO);
        if (nfd > 2) _ = linux.close(nfd);
    }
    var lbuf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(WATCHDOG_LOG_PATH, &lbuf)) |lz| {
        const lfd_s: isize = @bitCast(linux.open(
            lz.ptr,
            .{
                .ACCMODE = .WRONLY,
                .CREAT = true,
                .APPEND = true,
                .NOFOLLOW = true,
                .CLOEXEC = true,
            },
            common.PRIVATE_FILE_MODE,
        ));
        if (lfd_s >= 0) {
            const lfd: i32 = @intCast(lfd_s);
            _ = linux.dup2(lfd, linux.STDOUT_FILENO);
            _ = linux.dup2(lfd, linux.STDERR_FILENO);
            if (lfd > 2) _ = linux.close(lfd);
        }
    }
    return true;
}

/// Executes one non-network watchdog tick: drains M-mode traps and runs IDS.
pub fn runOnce(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) TickStats {
    return .{
        .traps = andon.pollAndActOnMmodeTraps(allocator, client),
        .ids_alerts = ids.pollFlowAndHeartbeats(allocator, client),
    };
}

/// Runs the isolated non-network watchdog loop until SIGTERM/SIGINT.
pub fn runWatchdogLoop(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    daemon: bool,
) !void {
    if (daemon) {
        const am_child = try daemonizeWatchdog();
        if (!am_child) return;
    } else {
        common.ensurePrivateParentDir(WATCHDOG_PID_PATH);
        var lk = try common.FileLock.acquireExclusive(WATCHDOG_LOCK_PATH);
        defer lk.release();
        if (net_http.isPidFileRunning(WATCHDOG_PID_PATH) != null) return;
        net_http.writePidFile(WATCHDOG_PID_PATH, linux.getpid());
    }
    defer _ = linux.unlink(WATCHDOG_PID_PATH);
    stop_requested.store(false, .release);
    installStopHandlers();

    var last_ids_mono: i64 = -IDS_SCAN_INTERVAL_SEC;
    while (!stop_requested.load(.acquire)) {
        _ = andon.pollAndActOnMmodeTraps(allocator, client);
        const now = common.nowMonotonicSec();
        if (now -| last_ids_mono >= IDS_SCAN_INTERVAL_SEC) {
            _ = ids.pollFlowAndHeartbeats(allocator, client);
            last_ids_mono = now;
        }
        sleepMs(TRAP_POLL_INTERVAL_MS);
    }
}

/// Best-effort spawns `dsx watchdog --daemon` as a standalone non-network
/// supervisor process if not already running (called by host service boot).
pub fn ensureWatchdogDaemonStarted() void {
    if (builtin.is_test or linux.geteuid() != 0) return;
    if (net_http.isPidFileRunning(WATCHDOG_PID_PATH) != null) return;
    const dsx_bin = sysconfig.resolveDsxBin();
    const argv: [*:null]const ?[*:0]const u8 = &[_:null]?[*:0]const u8{
        dsx_bin.ptr, "watchdog", "--daemon", null,
    };
    _ = common.runSubprocess(argv);
}

const WatchdogAction = enum {
    serve,
    @"--daemon",
    @"--once",
    status,
    help,
    @"--help",
    @"-h",
};

fn printStatus(json_out: bool) void {
    const pid = net_http.isPidFileRunning(WATCHDOG_PID_PATH);
    if (json_out) {
        common.printFmt(
            "{{\"running\":{},\"pid\":{d},\"poll_ms\":{d}," ++
                "\"ids_interval_sec\":{d}}}\n",
            .{
                pid != null,
                pid orelse 0,
                TRAP_POLL_INTERVAL_MS,
                IDS_SCAN_INTERVAL_SEC,
            },
        );
    } else {
        common.printFmt(
            "diosix-watchdog: running={} (pid={d}, trap_poll={d}ms, " ++
                "ids={d}s)\n",
            .{
                pid != null,
                pid orelse 0,
                TRAP_POLL_INTERVAL_MS,
                IDS_SCAN_INTERVAL_SEC,
            },
        );
    }
}

fn printUsage() void {
    common.printFmt(
        "Usage: {s} watchdog <serve [--daemon]|--daemon|--once|status>\n",
        .{common.getExeName()},
    );
}

pub fn cmdWatchdog(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    const allocator = std.heap.page_allocator;
    if (args.len == 0) {
        printUsage();
        return;
    }
    var json_out = false;
    var serve_req = false;
    var daemon = false;
    var once = false;
    var status = false;
    for (args) |a| {
        const s = std.mem.span(a);
        if (common.isJsonFlag(s)) {
            json_out = true;
            continue;
        }
        const act = std.meta.stringToEnum(WatchdogAction, s) orelse {
            common.printFmt("watchdog: unknown option '{s}'\n", .{s});
            printUsage();
            return common.failExit();
        };
        switch (act) {
            .serve => serve_req = true,
            .@"--daemon" => {
                serve_req = true;
                daemon = true;
            },
            .@"--once" => once = true,
            .status => status = true,
            .help, .@"--help", .@"-h" => {
                printUsage();
                return;
            },
        }
    }
    if (status) {
        printStatus(json_out);
        return;
    }
    if (once) {
        const st = runOnce(allocator, client);
        if (json_out) {
            common.printFmt(
                "{{\"traps\":{d},\"ids_alerts\":{d}}}\n",
                .{ st.traps, st.ids_alerts },
            );
        } else {
            common.printFmt(
                "diosix-watchdog tick: traps={d} ids_alerts={d}\n",
                .{ st.traps, st.ids_alerts },
            );
        }
        return;
    }
    if (!serve_req) {
        printUsage();
        return;
    }
    try runWatchdogLoop(allocator, client, daemon);
}

test "tripwire/watchdog: non-network tick, action enum & PID path" {
    std.testing.refAllDecls(@This());
    var client = api.DiosixClient.initWithPath("/nonexistent/diosix");
    defer client.deinit();
    const st = runOnce(std.testing.allocator, &client);
    try std.testing.expectEqual(@as(usize, 0), st.traps);
    try std.testing.expectEqual(@as(usize, 0), st.ids_alerts);
    try std.testing.expectEqual(
        WatchdogAction.@"--daemon",
        std.meta.stringToEnum(WatchdogAction, "--daemon").?,
    );
    try std.testing.expect(TRAP_POLL_INTERVAL_MS <= 500);
}
