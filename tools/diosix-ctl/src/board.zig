// Diosix Parent-Level Anti-Collusion Message Board CLI (`dsx board`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("api.zig");
const common = @import("common.zig");
const net_http = @import("net/http.zig");
const pkg = @import("pkg.zig");
const sysconfig = @import("sysconfig.zig");
const board_admin = @import("board/admin.zig");
const board_client = @import("board/client.zig");
const board_provenance = @import("board/provenance.zig");
const board_server = @import("board/server.zig");
const board_store = @import("board/store.zig");
const board_visibility = @import("board/visibility.zig");

pub const admin = board_admin;
pub const client_io = board_client;
pub const store = board_store;
pub const server = board_server;
pub const provenance = board_provenance;
pub const visibility = board_visibility;

const MAX_BOARD_HTTP_BYTES: usize = 4 * 1024 * 1024;

const BoardSubcmd = enum {
    post,
    list,
    trace,
    status,
    policy,
    serve,
    help,
    @"--help",
    @"-h",
};

const BoardOption = enum {
    @"--topic",
    @"-t",
    @"--to",
    @"--since",
    @"--inputs",
    @"--forward",
    @"--backward",
    @"--parent",
    @"--local",
    @"--port",
    @"-p",
    @"--daemon",
    @"-d",
    @"--json",
    @"-j",
    @"--timestamps",
    @"-T",
};

const BroadcastAlias = enum { all, board, parent, self, @"0" };

fn nextArgValue(
    args: []const [*:0]const u8,
    idx: *usize,
    flag: []const u8,
) ?[]const u8 {
    if (idx.* + 1 >= args.len) {
        common.printFmt("Error: Missing value for {s}.\n", .{flag});
        return null;
    }
    idx.* += 1;
    return std.mem.span(args[idx.*]);
}

fn printBoardUsage() void {
    const exe = common.getExeName();
    common.printFmt(
        \\Usage:
        \\  {s} board post <msg> [--topic T] [--to all|parent|vm|cid]
        \\      [--inputs h1,#seq,...] [--parent|--local]
        \\  {s} board list [--topic T] [--since seq] [--timestamps|-T]
        \\      [--parent|--local] [--json]
        \\  {s} board trace <seq|hash> [--forward|--backward] [--json]
        \\  {s} board status [--parent|--local] [--json]
        \\  {s} board policy [--allow-topics *|csv] [--mute vm]
        \\      [--unmute vm]
        \\  {s} board serve [--port P] [--daemon]
        \\
    , .{ exe, exe, exe, exe, exe, exe });
}

fn resolveBoardTargetCid(target: []const u8) ?usize {
    if (std.meta.stringToEnum(BroadcastAlias, target) != null) return 0;
    return pkg.resolveChildTargetCid(target);
}

const BoardJsonEntry = struct {
    seq: u64,
    ts: i64,
    author_cid: usize,
    target_cid: usize,
    topic: []const u8,
    hash: []const u8,
    body: []const u8,
};

fn cmdPostImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    var topic: []const u8 = "general";
    var to_str: ?[]const u8 = null;
    var inputs_csv: []const u8 = "";
    var parent_override: ?bool = null;
    var port: u16 = sysconfig.DEFAULT_BOARD_PORT;
    var json_flag = false;
    var msg_opt: ?[]const u8 = null;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.meta.stringToEnum(BoardOption, s)) |opt| {
            switch (opt) {
                .@"--topic", .@"-t" => {
                    topic = nextArgValue(args, &i, s) orelse
                        return error.InvalidArgument;
                },
                .@"--to" => {
                    to_str = nextArgValue(args, &i, s) orelse
                        return error.InvalidArgument;
                },
                .@"--inputs" => {
                    inputs_csv = nextArgValue(args, &i, s) orelse
                        return error.InvalidArgument;
                },
                .@"--parent" => parent_override = true,
                .@"--local" => parent_override = false,
                .@"--port", .@"-p" => {
                    const ps = nextArgValue(args, &i, s) orelse
                        return error.InvalidArgument;
                    port = std.fmt.parseInt(u16, ps, 10) catch {
                        common.printFmt("Error: Invalid port '{s}'.\n", .{ps});
                        return error.InvalidArgument;
                    };
                    if (port == 0) return error.InvalidArgument;
                },
                .@"--json", .@"-j" => json_flag = true,
                else => {
                    common.printFmt(
                        "Error: Option '{s}' invalid for post.\n",
                        .{s},
                    );
                    return error.InvalidArgument;
                },
            }
        } else if (std.mem.startsWith(u8, s, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            return error.InvalidArgument;
        } else if (msg_opt == null) {
            msg_opt = s;
        }
    }

    const body = msg_opt orelse {
        common.printStr("Usage: dsx board post <message> [options]\n");
        return error.InvalidArgument;
    };
    const target_cid: usize = if (to_str) |ts|
        resolveBoardTargetCid(ts) orelse {
            common.printFmt("Error: Unknown target VM '{s}'.\n", .{ts});
            return error.InvalidArgument;
        }
    else
        0;

    const use_parent: bool = if (parent_override) |p|
        p
    else if (to_str != null and target_cid >= common.CID_FIRST_CHILD)
        false
    else
        net_http.isHasParent(client);

    const inputs = board_provenance.parseInputCsvAlloc(
        allocator,
        inputs_csv,
    ) catch |err| {
        common.printApiError("Parse board --inputs", err);
        return err;
    };
    defer board_provenance.freeInputRefs(allocator, inputs);
    const req_json = try board_provenance.buildPostBodyAlloc(
        allocator,
        topic,
        target_cid,
        body,
        inputs,
    );
    defer allocator.free(req_json);

    const resp = board_client.request(
        allocator,
        client,
        use_parent,
        port,
        "POST",
        "/v1/messages",
        "application/json",
        req_json,
        MAX_BOARD_HTTP_BYTES,
    ) catch |err| {
        common.printApiError("Post message to board", err);
        return err;
    };
    defer resp.deinit(allocator);

    if (resp.status >= 400) {
        const sb = common.sanitizeForTtyAlloc(allocator, resp.body) catch null;
        defer if (sb) |s| allocator.free(s);
        const msg = sb orelse "";
        common.printFmt("Error: Board rejected post (HTTP {d}): {s}", .{
            resp.status, msg,
        });
        if (msg.len == 0 or msg[msg.len - 1] != '\n') {
            common.printStr("\n");
        }
        return error.BoardRejected;
    }
    if (json_flag) {
        common.printStr(resp.body);
        return;
    }
    common.printFmt("✓ Posted to board [{s}] (target CID {d}).\n", .{
        topic, target_cid,
    });
}

fn cmdPost(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) void {
    cmdPostImpl(allocator, client, args) catch common.failExit();
}

/// Formats Unix epoch seconds as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn formatUtcIso8601(ts: i64, buf: *[20]u8) []const u8 {
    const secs: u64 = if (ts > 0) @intCast(ts) else 0;
    const es = std.time.epoch.EpochSeconds{ .secs = secs };
    const yd = es.getEpochDay().calculateYearDay();
    const md = yd.calculateMonthDay();
    const ds = es.getDaySeconds();
    const iso_fmt = "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z";
    return std.fmt.bufPrint(buf, iso_fmt, .{
        yd.year,
        md.month.numeric(),
        @as(u32, md.day_index) + 1,
        ds.getHoursIntoDay(),
        ds.getMinutesIntoHour(),
        ds.getSecondsIntoMinute(),
    }) catch "1970-01-01T00:00:00Z";
}

fn cmdListImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    var topic_opt: ?[]const u8 = null;
    var since_seq: u64 = 0;
    var parent_override: ?bool = null;
    var port: u16 = sysconfig.DEFAULT_BOARD_PORT;
    var json_flag = false;
    var show_ts = false;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(BoardOption, s) orelse {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            return error.InvalidArgument;
        };
        switch (opt) {
            .@"--topic", .@"-t" => {
                topic_opt = nextArgValue(args, &i, s) orelse
                    return error.InvalidArgument;
            },
            .@"--since" => {
                const ss = nextArgValue(args, &i, s) orelse
                    return error.InvalidArgument;
                since_seq = std.fmt.parseInt(u64, ss, 10) catch {
                    common.printFmt("Error: Invalid --since '{s}'.\n", .{ss});
                    return error.InvalidArgument;
                };
            },
            .@"--parent" => parent_override = true,
            .@"--local" => parent_override = false,
            .@"--port", .@"-p" => {
                const ps = nextArgValue(args, &i, s) orelse
                    return error.InvalidArgument;
                port = std.fmt.parseInt(u16, ps, 10) catch {
                    common.printFmt("Error: Invalid port '{s}'.\n", .{ps});
                    return error.InvalidArgument;
                };
                if (port == 0) return error.InvalidArgument;
            },
            .@"--json", .@"-j" => json_flag = true,
            .@"--timestamps", .@"-T" => show_ts = true,
            else => {
                common.printFmt("Error: Option '{s}' invalid for list.\n", .{
                    s,
                });
                return error.InvalidArgument;
            },
        }
    }

    if (topic_opt) |t| {
        if (!board_store.isValidTopic(t)) {
            common.printFmt("Error: Invalid topic '{s}'.\n", .{t});
            return error.InvalidTopic;
        }
    }
    const use_parent = parent_override orelse net_http.isHasParent(client);
    const path = if (topic_opt) |t|
        try allocator.print("/v1/messages?topic={s}&since={d}", .{
            t, since_seq,
        })
    else
        try allocator.print("/v1/messages?since={d}", .{since_seq});
    defer allocator.free(path);

    const resp = board_client.request(
        allocator,
        client,
        use_parent,
        port,
        "GET",
        path,
        null,
        "",
        MAX_BOARD_HTTP_BYTES,
    ) catch |err| {
        common.printApiError("Query message board", err);
        return err;
    };
    defer resp.deinit(allocator);
    if (resp.status >= 400) {
        common.printFmt("Error: Board returned HTTP {d}.\n", .{resp.status});
        return error.BoardRejected;
    }
    if (json_flag) {
        common.printStr(resp.body);
        common.printStr("\n");
        return;
    }

    const parsed = std.json.parseFromSlice(
        []const BoardJsonEntry,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true },
    ) catch {
        const raw_s = try common.sanitizeForTtyAlloc(allocator, resp.body);
        defer allocator.free(raw_s);
        common.printStr(raw_s);
        common.printStr("\n");
        return;
    };
    defer parsed.deinit();

    if (parsed.value.len == 0) {
        common.printStr("No board messages visible.\n");
        return;
    }
    for (parsed.value) |m| {
        const st = common.sanitizeForTtyAlloc(allocator, m.topic) catch
            continue;
        defer allocator.free(st);
        const sb = common.sanitizeForTtyAlloc(allocator, m.body) catch
            continue;
        defer allocator.free(sb);
        var ts_buf: [20]u8 = undefined;
        const ts_s = if (show_ts) formatUtcIso8601(m.ts, &ts_buf) else "";
        const ts_sep: []const u8 = if (show_ts) " " else "";
        if (m.target_cid == 0) {
            common.printFmt("#{d}{s}{s} [{s}] cid {d} -> all: {s}\n", .{
                m.seq, ts_sep, ts_s, st, m.author_cid, sb,
            });
        } else {
            common.printFmt("#{d}{s}{s} [{s}] cid {d} -> cid {d}: {s}\n", .{
                m.seq, ts_sep, ts_s, st, m.author_cid, m.target_cid, sb,
            });
        }
    }
}

fn cmdList(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) void {
    cmdListImpl(allocator, client, args) catch common.failExit();
}

pub fn cmdBoard(client: *api.DiosixClient, args: []const [*:0]const u8) !void {
    if (args.len == 0) return printBoardUsage();
    const allocator = std.heap.page_allocator;
    const sub_s = std.mem.span(args[0]);
    const sub = std.meta.stringToEnum(BoardSubcmd, sub_s) orelse {
        common.printFmt("Error: Unknown board subcommand '{s}'.\n", .{sub_s});
        printBoardUsage();
        return common.failExit();
    };

    var port: u16 = sysconfig.DEFAULT_BOARD_PORT;
    var daemon = false;
    if (sub == .serve) {
        var i: usize = 1;
        while (i < args.len) : (i += 1) {
            const s = std.mem.span(args[i]);
            const opt = std.meta.stringToEnum(BoardOption, s) orelse {
                common.printFmt("Error: Unknown option '{s}'.\n", .{s});
                return common.failExit();
            };
            switch (opt) {
                .@"--daemon", .@"-d" => daemon = true,
                .@"--port", .@"-p" => {
                    const ps = nextArgValue(args, &i, s) orelse
                        return common.failExit();
                    port = std.fmt.parseInt(u16, ps, 10) catch {
                        common.printFmt("Error: Invalid port '{s}'.\n", .{ps});
                        return common.failExit();
                    };
                    if (port == 0) return common.failExit();
                },
                else => {
                    common.printFmt("Error: Option '{s}' invalid.\n", .{s});
                    return common.failExit();
                },
            }
        }
    }

    switch (sub) {
        .post => cmdPost(allocator, client, args),
        .list => cmdList(allocator, client, args),
        .trace => board_admin.cmdTraceSubcmd(allocator, client, args),
        .status => board_admin.cmdStatus(allocator, client, args),
        .policy => board_admin.cmdPolicy(allocator, args),
        .serve => board_server.runServer(port, daemon) catch |err| {
            common.printApiError("Start message board server", err);
            common.failExit();
        },
        .help, .@"--help", .@"-h" => printBoardUsage(),
    }
}

test "board: missing flag argument rejected and submodules compile" {
    std.testing.refAllDecls(@This());
    _ = admin;
    _ = client_io;
    _ = store;
    _ = server;
    _ = provenance;
    _ = visibility;
    const args = [_][*:0]const u8{ "post", "hi", "--inputs" };
    var idx: usize = 2;
    try std.testing.expectEqual(
        @as(?[]const u8, null),
        nextArgValue(&args, &idx, "--inputs"),
    );
    idx = 0;
    try std.testing.expectEqualStrings(
        "hi",
        nextArgValue(&args, &idx, "post").?,
    );
    var tb: [20]u8 = undefined;
    try std.testing.expectEqualStrings(
        "1970-01-01T00:00:00Z",
        formatUtcIso8601(0, &tb),
    );
    try std.testing.expectEqualStrings(
        "1970-01-01T00:00:00Z",
        formatUtcIso8601(-42, &tb),
    );
    try std.testing.expectEqualStrings(
        "2024-02-29T23:59:59Z",
        formatUtcIso8601(1709251199, &tb),
    );
    try std.testing.expectEqualStrings(
        "2026-12-14T22:47:10Z",
        formatUtcIso8601(1797288430, &tb),
    );
}
