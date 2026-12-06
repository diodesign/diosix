// Closed-Loop Node Telemetry, Completed Task Cursors, and Child Alert Poll.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const ledger = @import("../ledger.zig");
const net_http = @import("../../net/http.zig");
const registry = @import("../../registry.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const appliance_quota = @import("../../swarm/appliance/quota.zig");

const MAX_DONE_BYTES: usize = 64 * 1024;
const MAX_BOARD_LIST_BYTES: usize = 512 * 1024;
const MAX_OBS_BYTES: usize = 3072;

pub const BoardEntryJson = struct {
    seq: u64 = 0,
    author_cid: usize = 0,
    target_cid: usize = 0,
    topic: []const u8 = "",
    body: []const u8 = "",
};

pub fn hasCompletedSeq(seq: u64, custom_path: ?[]const u8) bool {
    const p = custom_path orelse sysconfig.AGENT_DONE_TASKS_PATH;
    const raw = common.readBinaryFile(p, MAX_DONE_BYTES) catch return false;
    defer common.unmapBinaryFile(raw);
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_l| {
        const line = common.trimWhitespace(raw_l);
        if (line.len == 0) continue;
        const parsed = std.fmt.parseInt(u64, line, 10) catch continue;
        if (parsed == seq) return true;
    }
    return false;
}

pub fn recordCompletedSeq(
    allocator: std.mem.Allocator,
    seq: u64,
    custom_path: ?[]const u8,
) void {
    const p = custom_path orelse sysconfig.AGENT_DONE_TASKS_PATH;
    const lp = if (custom_path) |cp|
        (allocator.print("{s}.lock", .{cp}) catch return)
    else
        (allocator.dupe(u8, sysconfig.AGENT_STATE_LOCK_PATH) catch return);
    defer allocator.free(lp);
    var lk = common.FileLock.acquireExclusive(lp) catch return;
    defer lk.release();

    if (hasCompletedSeq(seq, p)) return;
    common.ensureParentDir(p);
    const old = common.readBinaryFile(p, MAX_DONE_BYTES) catch null;
    defer if (old) |o| common.unmapBinaryFile(o);
    var prev: []const u8 = "";
    if (old) |o| {
        if (o.len > MAX_DONE_BYTES / 2) {
            const tail = o[o.len - MAX_DONE_BYTES / 2 ..];
            prev = if (std.mem.indexOfScalar(u8, tail, '\n')) |nl|
                tail[nl + 1 ..]
            else
                "";
        } else {
            prev = o;
        }
    }
    const next = allocator.print("{s}{d}\n", .{ prev, seq }) catch return;
    defer allocator.free(next);
    common.writePrivateFile(p, next) catch {};
}

pub fn readLastSeq(custom_path: ?[]const u8) u64 {
    const p = custom_path orelse sysconfig.AGENT_ALERT_SEQ_PATH;
    const raw = common.readBinaryFile(p, 128) catch return 0;
    defer common.unmapBinaryFile(raw);
    return std.fmt.parseInt(u64, common.trimWhitespace(raw), 10) catch 0;
}

pub fn writeLastSeq(
    allocator: std.mem.Allocator,
    seq: u64,
    custom_path: ?[]const u8,
) void {
    const p = custom_path orelse sysconfig.AGENT_ALERT_SEQ_PATH;
    const lp = if (custom_path) |cp|
        (allocator.print("{s}.lock", .{cp}) catch return)
    else
        (allocator.dupe(u8, sysconfig.AGENT_STATE_LOCK_PATH) catch return);
    defer allocator.free(lp);
    var lk = common.FileLock.acquireExclusive(lp) catch return;
    defer lk.release();

    const cur = readLastSeq(p);
    if (seq <= cur) return;
    common.ensureParentDir(p);
    const body = allocator.print("{d}\n", .{seq}) catch return;
    defer allocator.free(body);
    common.writePrivateFile(p, body) catch {};
}

fn readSelfHostname(buf: *[64]u8) []const u8 {
    if (common.readBinaryFile("/etc/hostname", 128)) |raw| {
        defer common.unmapBinaryFile(raw);
        const trimmed = common.trimWhitespace(raw);
        if (trimmed.len > 0) {
            const n = @min(trimmed.len, buf.len);
            @memcpy(buf[0..n], trimmed[0..n]);
            return buf[0..n];
        }
    } else |_| {}
    return "diosix-node";
}

/// Formats a bounded runtime observation summary (children and quota headroom)
/// to ground closed-loop LLM planning and repair requests.
pub fn collectNodeObservationAlloc(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "obs: children=[");

    if (common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |raw| {
        defer common.unmapBinaryFile(raw);
        var iter = registry.GuestRegistryIter.init(raw);
        var first = true;
        while (iter.next()) |e| {
            if (e.cid < common.CID_FIRST_CHILD) continue;
            const live = if (client.getInfo(e.cid)) |_| true else |_| false;
            const st: []const u8 = if (live) "live" else e.status;
            const item = try allocator.print(
                "{s}{s}(cid={d},ip={s},st={s})",
                .{ if (first) "" else ",", e.name, e.cid, e.ip, st },
            );
            defer allocator.free(item);
            if (out.items.len + item.len + 160 > MAX_OBS_BYTES) break;
            try out.appendSlice(allocator, item);
            first = false;
        }
    } else |_| {}

    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    const http_q: ?ledger.QuotaView = if (linux.geteuid() != 0)
        ledger.queryLocalQuotaHttp(allocator, cfg.proxy_port)
    else
        null;
    const q = http_q orelse (ledger.queryQuotaView(
        allocator,
        client,
        &cfg,
        has_p,
        common.CID_PARENT,
        null,
    ) catch ledger.QuotaView{});
    var host_buf: [64]u8 = undefined;
    const self_name = readSelfHostname(&host_buf);
    const role_s: []const u8 = if (has_p) "child" else "root";
    const tail = if (!has_p) blk: {
        const snap = appliance_quota.discoverHostResources(client);
        break :blk try allocator.print(
            "]; role={s},self={s},rem_tok={d},rem_uusd={d}," ++
                "host_pcpus={d},host_free_mb={d},child_avail_mb={d}",
            .{
                role_s,
                self_name,
                q.remaining_tokens,
                q.remaining_cost_micros,
                snap.host_pcpus,
                snap.host_free_ram_mb,
                snap.effective_child_pool_mb,
            },
        );
    } else try allocator.print(
        "]; role={s},self={s},rem_tok={d},rem_uusd={d}",
        .{ role_s, self_name, q.remaining_tokens, q.remaining_cost_micros },
    );
    defer allocator.free(tail);
    if (out.items.len + tail.len <= MAX_OBS_BYTES) {
        try out.appendSlice(allocator, tail);
    }
    return out.toOwnedSlice(allocator);
}

pub fn logStepErr(tag: []const u8, err: anyerror) void {
    logPlanSnippet(tag, err, "");
}

pub fn logPlanSnippet(
    tag: []const u8,
    err: anyerror,
    raw_snippet: []const u8,
) void {
    var p_buf: [256]u8 = undefined;
    const lp = common.toPathZ(sysconfig.AGENT_LOG_PATH, &p_buf) orelse return;
    const fl: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .CLOEXEC = true,
    };
    const fd_s: isize = @bitCast(linux.open(lp.ptr, fl, 0o600));
    if (fd_s < 0) return;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    var msg_buf: [320]u8 = undefined;
    var snip: [160]u8 = undefined;
    const n = @min(raw_snippet.len, snip.len);
    for (raw_snippet[0..n], 0..) |c, idx| {
        snip[idx] = if (c >= 0x20 and c < 0x7f) c else ' ';
    }
    const msg = std.fmt.bufPrint(
        &msg_buf,
        "[autonomy] {s} failed: {s} ({s})\n",
        .{ tag, @errorName(err), snip[0..n] },
    ) catch return;
    _ = linux.write(fd, msg.ptr, msg.len);
}

pub fn fetchUnreadChildAlertsAlloc(
    allocator: std.mem.Allocator,
    since_seq: u64,
) !std.json.Parsed([]const BoardEntryJson) {
    const lo = ssh.parseIpv4("127.0.0.1") orelse return error.InvalidAddress;
    const req_path = try allocator.print(
        "/v1/messages?topic=alert&since={d}",
        .{since_seq},
    );
    defer allocator.free(req_path);
    const resp = try net_http.httpClientRequest(
        allocator,
        lo,
        sysconfig.DEFAULT_BOARD_PORT,
        "GET",
        req_path,
        null,
        "",
        MAX_BOARD_LIST_BYTES,
    );
    defer resp.deinit(allocator);
    if (resp.status >= 400) return error.BoardRejected;
    return std.json.parseFromSlice(
        []const BoardEntryJson,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    );
}

pub fn postTaskReceipt(
    allocator: std.mem.Allocator,
    board_ip: u32,
    receipt_kind: []const u8,
    task_seq: u64,
    ok_cnt: usize,
    fail_cnt: usize,
    summary: []const u8,
    artifact_sha256: ?[]const u8,
) void {
    const status_s: []const u8 = if (fail_cnt == 0) "completed" else "failed";
    const s_esc = common.escapeJsonAlloc(allocator, summary) catch return;
    defer allocator.free(s_esc);
    const sha_s = artifact_sha256 orelse "";
    const body = allocator.print(
        "{{\"kind\":\"{s}\",\"task_seq\":{d},\"input_seq\":{d}," ++
            "\"status\":\"{s}\",\"actions_ok\":{d}," ++
            "\"artifact_sha256\":\"{s}\",\"summary\":\"{s}\"}}",
        .{ receipt_kind, task_seq, task_seq, status_s, ok_cnt, sha_s, s_esc },
    ) catch return;
    defer allocator.free(body);
    const b_esc = common.escapeJsonAlloc(allocator, body) catch return;
    defer allocator.free(b_esc);
    const req = allocator.print(
        "{{\"topic\":\"task_status\",\"target_cid\":0,\"body\":\"{s}\"}}",
        .{b_esc},
    ) catch return;
    defer allocator.free(req);
    const resp = net_http.httpClientRequest(
        allocator,
        board_ip,
        sysconfig.DEFAULT_BOARD_PORT,
        "POST",
        "/v1/messages",
        "application/json",
        req,
        64 * 1024,
    ) catch return;
    resp.deinit(allocator);
}

test "agent/autonomy/telemetry: seq cursor and observation formatting" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const seq_p = ".zig-cache/test-alert-seq.txt";
    const lock_p = ".zig-cache/test-alert-seq.txt.lock";
    var pz: [common.MAX_PATH_LEN]u8 = undefined;
    var lz: [common.MAX_PATH_LEN]u8 = undefined;
    const pzs = common.toPathZ(seq_p, &pz).?;
    const lzs = common.toPathZ(lock_p, &lz).?;
    _ = linux.unlink(pzs.ptr);
    _ = linux.unlink(lzs.ptr);
    defer {
        _ = linux.unlink(pzs.ptr);
        _ = linux.unlink(lzs.ptr);
    }

    try t.expectEqual(@as(u64, 0), readLastSeq(seq_p));
    writeLastSeq(t.allocator, 42, seq_p);
    try t.expectEqual(@as(u64, 42), readLastSeq(seq_p));
    writeLastSeq(t.allocator, 10, seq_p);
    try t.expectEqual(@as(u64, 42), readLastSeq(seq_p));

    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const obs = try collectNodeObservationAlloc(t.allocator, &client);
    defer t.allocator.free(obs);
    try t.expect(std.mem.startsWith(u8, obs, "obs: children=["));
}
