// Privilege-Separated UID 0 Lifecycle Broker CLI & Daemon Lifecycle.
//
// Provides `dsx agent broker [--daemon|--ping|status|stop]` and standalone
// helper hooks used by `agent/daemon.zig` when operators start UID 1000 agents.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");

pub const client = @import("broker/client.zig");
pub const inspect = @import("broker/inspect.zig");
pub const limits = @import("broker/limits.zig");
pub const ops = @import("broker/ops.zig");
pub const policy = @import("broker/policy.zig");
pub const server = @import("broker/server.zig");
pub const target = @import("broker/target.zig");
pub const trusted_file = @import("broker/trusted_file.zig");
pub const types = @import("broker/types.zig");
pub const vm = @import("broker/vm.zig");

const BrokerArg = enum {
    @"--daemon",
    @"-d",
    @"--ping",
    status,
    stop,
    @"--json",
    @"-j",
};

fn sleepMs(ms: usize) void {
    var ts = linux.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    _ = linux.nanosleep(&ts, null);
}

/// Gracefully stops the running lifecycle broker using PID + starttime check.
pub fn stopBrokerDaemon() bool {
    var stopped = false;
    if (net_http.isPidFileRunning(sysconfig.LIFECYCLE_PID_PATH)) |pid| {
        const sig0: linux.SIG = @fromBackingInt(@intCast(0));
        _ = linux.kill(pid, linux.SIG.TERM);
        var i: usize = 0;
        while (i < 15) : (i += 1) {
            if (@as(isize, @bitCast(linux.kill(pid, sig0))) < 0) break;
            sleepMs(100);
        }
        if (@as(isize, @bitCast(linux.kill(pid, sig0))) == 0) {
            _ = linux.kill(pid, linux.SIG.KILL);
        }
        stopped = true;
    }
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(sysconfig.LIFECYCLE_PID_PATH, &pbuf)) |pz| {
        _ = linux.unlink(pz.ptr);
    }
    return stopped;
}

/// Ensures `dsx agent broker --daemon` is running and responds to `--ping`
/// within 2s (called while UID 0 before dropping to UID 1000).
pub fn ensureBrokerDaemonStarted() void {
    if (builtin.is_test or linux.geteuid() != 0) return;
    const alloc = std.heap.page_allocator;
    if (net_http.isPidFileRunning(sysconfig.LIFECYCLE_PID_PATH) != null and
        client.ping(alloc))
    {
        return;
    }
    const dsx_bin = sysconfig.resolveDsxBin();
    const argv = [_:null]?[*:0]const u8{
        dsx_bin.ptr, "agent", "broker", "--daemon", null,
    };
    _ = common.runSubprocess(&argv);
    var i: usize = 0;
    while (i < 20) : (i += 1) {
        if (client.ping(alloc)) return;
        sleepMs(100);
    }
}

pub fn cmdBroker(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var daemon = false;
    var do_ping = false;
    var do_status = false;
    var do_stop = false;

    for (args[1..]) |a| {
        const s = std.mem.span(a);
        const opt = std.meta.stringToEnum(BrokerArg, s) orelse {
            common.printFmt("Error: Unknown broker option '{s}'.\n", .{s});
            return common.failExit();
        };
        switch (opt) {
            .@"--daemon", .@"-d" => daemon = true,
            .@"--ping" => do_ping = true,
            .status => do_status = true,
            .stop => do_stop = true,
            .@"--json", .@"-j" => {},
        }
    }

    if (do_ping) {
        if (client.ping(allocator)) {
            if (json_f) common.printStr("{\"ok\":true}\n");
            return;
        }
        if (json_f) common.printStr("{\"ok\":false}\n");
        return common.failExit();
    }
    if (do_status) {
        const pid_opt = net_http.isPidFileRunning(sysconfig.LIFECYCLE_PID_PATH);
        const healthy = pid_opt != null and client.ping(allocator);
        if (json_f) {
            common.printFmt(
                "{{\"running\":{},\"healthy\":{},\"pid\":{d}," ++
                    "\"socket\":\"{s}\"}}\n",
                .{
                    pid_opt != null,
                    healthy,
                    pid_opt orelse 0,
                    sysconfig.LIFECYCLE_SOCK_PATH,
                },
            );
        } else if (pid_opt) |pid| {
            common.printFmt(
                "broker: running pid={d} healthy={}\n",
                .{ pid, healthy },
            );
        } else {
            common.printStr("broker: stopped\n");
        }
        return;
    }
    if (do_stop) {
        const stopped = stopBrokerDaemon();
        if (json_f) {
            common.printFmt(
                "{{\"status\":\"stopped\",\"was_running\":{}}}\n",
                .{stopped},
            );
        } else if (stopped) {
            common.printStr("✓ Stopped lifecycle broker.\n");
        } else {
            common.printStr("Lifecycle broker is already stopped.\n");
        }
        return;
    }

    server.runBrokerServer(daemon) catch |e| {
        common.printApiError("Start lifecycle broker", e);
        common.failExit();
    };
}

test "agent/broker: wires all broker submodule tests" {
    std.testing.refAllDecls(@This());
    _ = client;
    _ = inspect;
    _ = limits;
    _ = ops;
    _ = policy;
    _ = server;
    _ = target;
    _ = trusted_file;
    _ = types;
    _ = vm;
    try std.testing.expectEqual(
        BrokerArg.@"--ping",
        std.meta.stringToEnum(BrokerArg, "--ping").?,
    );
}
