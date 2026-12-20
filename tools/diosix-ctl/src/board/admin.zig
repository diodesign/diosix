// Message Board Status and Moderation Policy Subcommands (`dsx board`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const pkg = @import("../pkg.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");
const board_client = @import("client.zig");
const store = @import("store.zig");

const MAX_BOARD_HTTP_BYTES: usize = 4 * 1024 * 1024;

pub const AdminOption = enum {
    @"--parent",
    @"--local",
    @"--port",
    @"-p",
    @"--json",
    @"-j",
    @"--allow-topics",
    @"--mute",
    @"--unmute",
};

fn failExit() void {
    if (!@import("builtin").is_test) std.process.exit(1);
}

pub fn resolveEndpointIp(client: *api.DiosixClient, use_parent: bool) u32 {
    if (!use_parent) return ssh.parseIpv4("127.0.0.1") orelse 0;
    return net_http.resolveParentIpv4(client);
}

pub fn cmdStatus(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) void {
    var parent_override: ?bool = null;
    var port: u16 = sysconfig.DEFAULT_BOARD_PORT;
    var json_flag = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(AdminOption, s) orelse continue;
        switch (opt) {
            .@"--parent" => parent_override = true,
            .@"--local" => parent_override = false,
            .@"--port", .@"-p" => if (i + 1 < args.len) {
                i += 1;
                port = std.fmt.parseInt(
                    u16,
                    std.mem.span(args[i]),
                    10,
                ) catch sysconfig.DEFAULT_BOARD_PORT;
            },
            .@"--json", .@"-j" => json_flag = true,
            else => {},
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
        return failExit();
    };
    defer resp.deinit(allocator);
    if (resp.status >= 400) {
        common.printFmt("Error: Board returned HTTP {d}.\n", .{resp.status});
        return failExit();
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

pub fn cmdPolicy(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
) void {
    var lk = common.FileLock.acquireExclusive(
        sysconfig.BOARD_LOCK_PATH,
    ) catch |e| {
        common.printApiError("Lock board policy", e);
        return failExit();
    };
    defer lk.release();

    var pol = store.loadPolicy(
        allocator,
        sysconfig.BOARD_POLICY_PATH,
    ) catch |e| {
        common.printApiError("Load board policy", e);
        return failExit();
    };
    defer pol.deinit(allocator);
    var changed = false;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(AdminOption, s) orelse continue;
        switch (opt) {
            .@"--allow-topics" => if (i + 1 < args.len) {
                i += 1;
                const val = std.mem.span(args[i]);
                for (pol.allowed_topics.items) |t| allocator.free(t);
                pol.allowed_topics.clearRetainingCapacity();
                if (std.mem.eql(u8, val, "*")) {
                    pol.allow_all_topics = true;
                } else {
                    pol.allow_all_topics = false;
                    var it = std.mem.splitScalar(u8, val, ',');
                    while (it.next()) |raw_t| {
                        const t = common.trimWhitespace(raw_t);
                        if (store.isValidTopic(t)) {
                            const dt = allocator.dupe(u8, t) catch return;
                            pol.allowed_topics.append(allocator, dt) catch
                                return;
                        }
                    }
                }
                changed = true;
            },
            .@"--mute" => if (i + 1 < args.len) {
                i += 1;
                if (pkg.resolveChildTargetCid(std.mem.span(args[i]))) |c| {
                    pol.muteCid(allocator, c) catch return;
                    changed = true;
                }
            },
            .@"--unmute" => if (i + 1 < args.len) {
                i += 1;
                if (pkg.resolveChildTargetCid(std.mem.span(args[i]))) |c| {
                    pol.unmuteCid(c);
                    changed = true;
                }
            },
            else => {},
        }
    }
    if (changed) {
        store.savePolicy(
            allocator,
            sysconfig.BOARD_POLICY_PATH,
            &pol,
        ) catch |e| {
            common.printApiError("Save board policy", e);
            return failExit();
        };
        common.printStr("✓ Updated local board policy.\n");
        return;
    }
    common.printFmt("max_body_bytes = {d}\nallow_all_topics = {}\n", .{
        pol.max_body_bytes, pol.allow_all_topics,
    });
}

test "board/admin: options and loopback resolution" {
    std.testing.refAllDecls(@This());
    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    try std.testing.expect(resolveEndpointIp(&client, false) != 0);
}
