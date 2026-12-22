// Message Board Status and Moderation Policy Subcommands (`dsx board`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const pkg = @import("../pkg.zig");
const sysconfig = @import("../sysconfig.zig");
const board_client = @import("client.zig");
const board_provenance = @import("provenance.zig");
const store = @import("store.zig");

const MAX_BOARD_HTTP_BYTES: usize = 4 * 1024 * 1024;

pub const AdminOption = enum {
    @"--parent",
    @"--local",
    @"--port",
    @"-p",
    @"--json",
    @"-j",
    @"--forward",
    @"--backward",
    @"--allow-topics",
    @"--mute",
    @"--unmute",
};

fn takeArg(
    args: []const [*:0]const u8,
    idx: *usize,
    flag: []const u8,
) ![]const u8 {
    if (idx.* + 1 >= args.len) {
        common.printFmt("Error: Missing value for {s}.\n", .{flag});
        return error.InvalidArgument;
    }
    idx.* += 1;
    return std.mem.span(args[idx.*]);
}

fn cmdStatusImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    var parent_override: ?bool = null;
    var port: u16 = sysconfig.DEFAULT_BOARD_PORT;
    var json_flag = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(AdminOption, s) orelse {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            return error.InvalidArgument;
        };
        switch (opt) {
            .@"--parent" => parent_override = true,
            .@"--local" => parent_override = false,
            .@"--port", .@"-p" => {
                const ps = try takeArg(args, &i, s);
                port = std.fmt.parseInt(u16, ps, 10) catch {
                    common.printFmt("Error: Invalid port '{s}'.\n", .{ps});
                    return error.InvalidArgument;
                };
                if (port == 0) return error.InvalidArgument;
            },
            .@"--json", .@"-j" => json_flag = true,
            else => {
                common.printFmt("Error: Option '{s}' invalid for status.\n", .{
                    s,
                });
                return error.InvalidArgument;
            },
        }
    }

    const use_parent = parent_override orelse net_http.isHasParent(client);
    const resp = board_client.request(
        allocator,
        client,
        use_parent,
        port,
        "GET",
        "/v1/status",
        null,
        "",
        MAX_BOARD_HTTP_BYTES,
    ) catch |err| {
        common.printApiError("Query board status", err);
        return err;
    };
    defer resp.deinit(allocator);
    if (resp.status >= 400) {
        common.printFmt("Error: Board returned HTTP {d}.\n", .{resp.status});
        return error.BoardRejected;
    }
    if (json_flag) {
        common.printStr(resp.body);
        return;
    }
    const local_pid = net_http.isPidFileRunning(sysconfig.BOARD_PID_PATH);
    const sb = common.sanitizeForTtyAlloc(allocator, resp.body) catch null;
    defer if (sb) |s| allocator.free(s);
    common.printFmt("Local board daemon: {s}\nBoard response    : {s}\n", .{
        if (local_pid != null) "running" else "stopped",
        sb orelse "",
    });
}

pub fn cmdStatus(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) void {
    cmdStatusImpl(allocator, client, args) catch common.failExit();
}

fn cmdPolicyImpl(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
) !void {
    var lk = common.FileLock.acquireExclusive(
        sysconfig.BOARD_LOCK_PATH,
    ) catch |e| {
        common.printApiError("Lock board policy", e);
        return e;
    };
    defer lk.release();

    var pol = store.loadPolicy(
        allocator,
        sysconfig.BOARD_POLICY_PATH,
    ) catch |e| {
        common.printApiError("Load board policy", e);
        return e;
    };
    defer pol.deinit(allocator);
    var changed = false;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(AdminOption, s) orelse {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            return error.InvalidArgument;
        };
        switch (opt) {
            .@"--allow-topics" => {
                const val = try takeArg(args, &i, s);
                for (pol.allowed_topics.items) |t| allocator.free(t);
                pol.allowed_topics.clearRetainingCapacity();
                if (std.mem.eql(u8, val, "*")) {
                    pol.allow_all_topics = true;
                } else {
                    pol.allow_all_topics = false;
                    var it = std.mem.splitScalar(u8, val, ',');
                    while (it.next()) |raw_t| {
                        const t = common.trimWhitespace(raw_t);
                        if (t.len == 0) continue;
                        if (!store.isValidTopic(t)) {
                            common.printFmt("Error: Invalid topic '{s}'.\n", .{
                                t,
                            });
                            return error.InvalidTopic;
                        }
                        const dt = try allocator.dupe(u8, t);
                        errdefer allocator.free(dt);
                        try pol.allowed_topics.append(allocator, dt);
                    }
                }
                changed = true;
            },
            .@"--mute" => {
                const val = try takeArg(args, &i, s);
                const c = pkg.resolveChildTargetCid(val) orelse {
                    common.printFmt("Error: Unknown child VM '{s}'.\n", .{val});
                    return error.UnknownChild;
                };
                try pol.muteCid(allocator, c);
                changed = true;
            },
            .@"--unmute" => {
                const val = try takeArg(args, &i, s);
                const c = pkg.resolveChildTargetCid(val) orelse {
                    common.printFmt("Error: Unknown child VM '{s}'.\n", .{val});
                    return error.UnknownChild;
                };
                pol.unmuteCid(c);
                changed = true;
            },
            else => {
                common.printFmt("Error: Option '{s}' invalid for policy.\n", .{
                    s,
                });
                return error.InvalidArgument;
            },
        }
    }
    if (changed) {
        store.savePolicy(
            allocator,
            sysconfig.BOARD_POLICY_PATH,
            &pol,
        ) catch |e| {
            common.printApiError("Save board policy", e);
            return e;
        };
        common.printStr("✓ Updated local board policy.\n");
        return;
    }
    common.printFmt("max_body_bytes = {d}\nallow_all_topics = {}\n", .{
        pol.max_body_bytes, pol.allow_all_topics,
    });
}

pub fn cmdPolicy(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
) void {
    cmdPolicyImpl(allocator, args) catch common.failExit();
}

fn cmdTraceImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    var tgt_opt: ?[]const u8 = null;
    var dir: board_provenance.TraceDirection = .forward;
    var parent_override: ?bool = null;
    var port: u16 = sysconfig.DEFAULT_BOARD_PORT;
    var json_flag = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.meta.stringToEnum(AdminOption, s)) |opt| {
            switch (opt) {
                .@"--forward" => dir = .forward,
                .@"--backward" => dir = .backward,
                .@"--parent" => parent_override = true,
                .@"--local" => parent_override = false,
                .@"--port", .@"-p" => {
                    const ps = try takeArg(args, &i, s);
                    port = std.fmt.parseInt(u16, ps, 10) catch {
                        common.printFmt("Error: Invalid port '{s}'.\n", .{ps});
                        return error.InvalidArgument;
                    };
                    if (port == 0) return error.InvalidArgument;
                },
                .@"--json", .@"-j" => json_flag = true,
                else => {
                    common.printFmt("Error: Option '{s}' invalid.\n", .{s});
                    return error.InvalidArgument;
                },
            }
        } else if (std.mem.startsWith(u8, s, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            return error.InvalidArgument;
        } else if (tgt_opt == null) {
            tgt_opt = s;
        }
    }
    const target = tgt_opt orelse {
        common.printStr("Usage: dsx board trace <seq|hash> [options]\n");
        return error.InvalidArgument;
    };
    board_provenance.cmdTrace(
        allocator,
        client,
        target,
        dir,
        parent_override,
        port,
        json_flag,
    ) catch |err| {
        common.printApiError("Trace board provenance", err);
        return err;
    };
}

pub fn cmdTraceSubcmd(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) void {
    cmdTraceImpl(allocator, client, args) catch common.failExit();
}

test "board/admin: validates missing option values" {
    std.testing.refAllDecls(@This());
    const args = [_][*:0]const u8{ "policy", "--mute" };
    var idx: usize = 1;
    try std.testing.expectError(
        error.InvalidArgument,
        takeArg(&args, &idx, "--mute"),
    );
}
