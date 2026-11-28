// Structured Chat History Store & Constraint-Pinned Rolling Compaction.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const backend = @import("../gateway/backend.zig");
const llm = @import("../llm.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");

pub const MAX_RECENT_TURNS: usize = 6;
pub const COMPACTION_TRIGGER_TURNS: usize = 8;
const MAX_SUMMARY_BYTES: usize = 3072;
const MAX_TURN_STORE_BYTES: usize = 4096;
const MAX_COMPACT_PROMPT_BYTES: usize = 12 * 1024;

pub const CompactPaths = struct {
    history_path: []const u8 = sysconfig.AGENT_CHAT_HISTORY_PATH,
    summary_path: []const u8 = sysconfig.AGENT_CHAT_SUMMARY_PATH,
};

pub const TurnRecord = struct {
    ts: i64 = 0,
    user: []u8,
    assistant: []u8,
};

const HistoryLineJson = struct {
    ts: i64 = 0,
    user: []const u8 = "",
    assistant: []const u8 = "",
};

pub fn freeMessages(
    allocator: std.mem.Allocator,
    msgs: []const llm.ChatTurnMsg,
) void {
    for (msgs) |m| allocator.free(m.content);
    if (msgs.len > 0) allocator.free(msgs);
}

fn freeTurns(allocator: std.mem.Allocator, turns: []TurnRecord) void {
    for (turns) |t| {
        allocator.free(t.user);
        allocator.free(t.assistant);
    }
    if (turns.len > 0) allocator.free(turns);
}

fn appendRawLine(path: []const u8, line: []const u8) !void {
    common.ensureParentDir(path);
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(path, &pbuf) orelse return error.PathTooLong;
    const fd_s: isize = @bitCast(linux.open(
        pz.ptr,
        .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true },
        0o600,
    ));
    if (fd_s < 0) return error.WriteFailed;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    var w: usize = 0;
    while (w < line.len) {
        const rc: isize = @bitCast(linux.write(fd, line.ptr + w, line.len - w));
        if (rc <= 0) return error.WriteFailed;
        w += @intCast(rc);
    }
}

pub fn appendTurn(
    allocator: std.mem.Allocator,
    history_path: []const u8,
    user_msg: []const u8,
    assistant_msg: []const u8,
    ts: i64,
) !void {
    const u_clip = user_msg[0..@min(user_msg.len, MAX_TURN_STORE_BYTES)];
    const a_clip = assistant_msg[0..@min(
        assistant_msg.len,
        MAX_TURN_STORE_BYTES,
    )];
    const u_e = try common.escapeJsonAlloc(allocator, u_clip);
    defer allocator.free(u_e);
    const a_e = try common.escapeJsonAlloc(allocator, a_clip);
    defer allocator.free(a_e);
    const line = try std.fmt.allocPrint(
        allocator,
        "{{\"ts\":{d},\"user\":\"{s}\",\"assistant\":\"{s}\"}}\n",
        .{ ts, u_e, a_e },
    );
    defer allocator.free(line);
    try appendRawLine(history_path, line);
}

fn readAllTurnsAlloc(
    allocator: std.mem.Allocator,
    history_path: []const u8,
) ![]TurnRecord {
    const raw = common.readBinaryFile(history_path, 256 * 1024) catch |err|
        switch (err) {
            error.FileNotFound => return try allocator.alloc(TurnRecord, 0),
            else => return err,
        };
    defer common.unmapBinaryFile(raw);

    var list: std.ArrayList(TurnRecord) = .empty;
    errdefer {
        for (list.items) |it| {
            allocator.free(it.user);
            allocator.free(it.assistant);
        }
        list.deinit(allocator);
    }
    var it = std.mem.splitScalar(u8, raw, '\n');
    while (it.next()) |line| {
        const trimmed = common.trimWhitespace(line);
        if (trimmed.len == 0) continue;
        const p = std.json.parseFromSlice(
            HistoryLineJson,
            allocator,
            trimmed,
            .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
        ) catch continue;
        defer p.deinit();
        if (p.value.user.len == 0 and p.value.assistant.len == 0) continue;
        const u = try allocator.dupe(u8, p.value.user);
        errdefer allocator.free(u);
        const a = try allocator.dupe(u8, p.value.assistant);
        errdefer allocator.free(a);
        try list.append(
            allocator,
            .{ .ts = p.value.ts, .user = u, .assistant = a },
        );
    }
    return list.toOwnedSlice(allocator);
}

pub fn loadRecentMessagesAlloc(
    allocator: std.mem.Allocator,
    history_path: []const u8,
    max_turns: usize,
) ![]llm.ChatTurnMsg {
    const turns = try readAllTurnsAlloc(allocator, history_path);
    defer freeTurns(allocator, turns);
    const keep = @min(turns.len, max_turns);
    const start = turns.len - keep;

    var out: std.ArrayList(llm.ChatTurnMsg) = .empty;
    errdefer {
        for (out.items) |m| allocator.free(m.content);
        out.deinit(allocator);
    }
    for (turns[start..]) |turn| {
        if (turn.user.len > 0) {
            try out.append(allocator, .{
                .role = "user",
                .content = try allocator.dupe(u8, turn.user),
            });
        }
        if (turn.assistant.len > 0) {
            try out.append(allocator, .{
                .role = "assistant",
                .content = try allocator.dupe(u8, turn.assistant),
            });
        }
    }
    return out.toOwnedSlice(allocator);
}

fn writeRemainingTurns(
    allocator: std.mem.Allocator,
    history_path: []const u8,
    kept: []const TurnRecord,
) !void {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(allocator);
    for (kept) |t| {
        const u_e = try common.escapeJsonAlloc(allocator, t.user);
        defer allocator.free(u_e);
        const a_e = try common.escapeJsonAlloc(allocator, t.assistant);
        defer allocator.free(a_e);
        try buf.print(
            allocator,
            "{{\"ts\":{d},\"user\":\"{s}\",\"assistant\":\"{s}\"}}\n",
            .{ t.ts, u_e, a_e },
        );
    }
    try common.writePrivateFile(history_path, buf.items);
}

fn clipLine(src: []const u8, max_len: usize) []const u8 {
    const t = common.trimWhitespace(src);
    const nl = std.mem.indexOfAny(u8, t, "\r\n") orelse t.len;
    return t[0..@min(nl, max_len)];
}

pub fn deterministicSummaryAlloc(
    allocator: std.mem.Allocator,
    prior_summary: []const u8,
    evicted: []const TurnRecord,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    const goal = if (evicted.len > 0)
        clipLine(evicted[evicted.len - 1].user, 160)
    else
        "Continue operator supervision session.";
    try out.print(allocator, "## Active Goal\n- {s}\n\n", .{goal});
    try out.appendSlice(allocator, "## Actions & VMs\n");
    var any_act = false;
    for (evicted) |t| {
        const has_kw = std.mem.indexOf(u8, t.assistant, "spawn") != null or
            std.mem.indexOf(u8, t.assistant, "dsx ") != null or
            std.mem.indexOf(u8, t.assistant, "VM") != null or
            std.mem.indexOf(u8, t.user, "vm") != null;
        if (has_kw) {
            any_act = true;
            try out.print(allocator, "- {s}\n", .{clipLine(t.user, 120)});
        }
    }
    if (!any_act) try out.appendSlice(allocator, "- None captured in turns.\n");
    try out.appendSlice(allocator, "\n## Key Findings\n");
    const keep_f = @min(evicted.len, 4);
    for (evicted[evicted.len - keep_f ..]) |t| {
        const ans_c = clipLine(t.assistant, 160);
        if (ans_c.len > 0) try out.print(allocator, "- {s}\n", .{ans_c});
    }
    if (prior_summary.len > 0) {
        const p_clip = prior_summary[0..@min(prior_summary.len, 512)];
        try out.print(
            allocator,
            "- Prior context preserved:\n{s}\n",
            .{p_clip},
        );
    }
    try out.appendSlice(allocator, "\n## Open Items\n");
    var any_open = false;
    for (evicted) |t| {
        if (std.mem.indexOf(u8, t.assistant, "error") != null or
            std.mem.indexOf(u8, t.assistant, "failed") != null or
            std.mem.indexOf(u8, t.user, "?") != null)
        {
            any_open = true;
            try out.print(
                allocator,
                "- Check: {s}\n",
                .{clipLine(t.user, 120)},
            );
        }
    }
    if (!any_open) try out.appendSlice(allocator, "- None.\n");
    const owned = try out.toOwnedSlice(allocator);
    if (owned.len <= MAX_SUMMARY_BYTES) return owned;
    defer allocator.free(owned);
    return allocator.dupe(u8, owned[0..MAX_SUMMARY_BYTES]);
}

fn summarizeWithMinimalLlmAlloc(
    allocator: std.mem.Allocator,
    client_opt: ?*api.DiosixClient,
    prior_summary: []const u8,
    evicted: []const TurnRecord,
) ?[]u8 {
    const client = client_opt orelse return null;
    var cfg = cfg_mod.loadAgentConfig(allocator, net_http.isHasParent(client));
    defer cfg.deinit();
    if (cfg.resolved_provider == .policy) return null;

    var prompt: std.ArrayList(u8) = .empty;
    defer prompt.deinit(allocator);
    if (prior_summary.len > 0) {
        prompt.print(allocator, "Prior summary:\n{s}\n\n", .{
            prior_summary[0..@min(prior_summary.len, 1024)],
        }) catch return null;
    }
    prompt.appendSlice(allocator, "Evicted turns to compact:\n") catch
        return null;
    for (evicted) |t| {
        if (prompt.items.len >= MAX_COMPACT_PROMPT_BYTES) break;
        prompt.print(allocator, "User: {s}\nAssistant: {s}\n---\n", .{
            t.user[0..@min(t.user.len, 512)],
            t.assistant[0..@min(t.assistant.len, 768)],
        }) catch return null;
    }
    const sys_p =
        "Compact this Diosix operator conversation into <=2000B Markdown " ++
        "with exact headings:\n## Active Goal\n## Actions & VMs\n" ++
        "## Key Findings\n## Open Items\n" ++
        "Omit Principal Rules, Charter, contracts, and raw telemetry.";
    const res = backend.queryLocalGatewayOrDirect(
        allocator,
        client,
        sys_p,
        prompt.items,
        .minimal,
        768,
        "text",
    ) catch return null;
    defer res.deinit(allocator);
    const trimmed = common.trimWhitespace(res.answer);
    if (trimmed.len == 0 or
        std.mem.indexOf(u8, trimmed, "## Active Goal") == null) return null;
    const cap = @min(trimmed.len, MAX_SUMMARY_BYTES);
    return allocator.dupe(u8, trimmed[0..cap]) catch null;
}

pub fn compactTurns(
    allocator: std.mem.Allocator,
    client_opt: ?*api.DiosixClient,
    paths: CompactPaths,
    keep_recent: usize,
    force_if_nonempty: bool,
) !usize {
    const turns = try readAllTurnsAlloc(allocator, paths.history_path);
    defer freeTurns(allocator, turns);
    if (turns.len == 0) return 0;
    if (!force_if_nonempty and turns.len <= COMPACTION_TRIGGER_TURNS) return 0;

    const keep = @min(turns.len, keep_recent);
    const evict_cnt = turns.len - keep;
    if (evict_cnt == 0) return 0;

    const prior_raw = common.readBinaryFile(
        paths.summary_path,
        MAX_SUMMARY_BYTES,
    ) catch "";
    const has_prior = prior_raw.len > 0;
    defer if (has_prior) common.unmapBinaryFile(prior_raw);

    const summary = summarizeWithMinimalLlmAlloc(
        allocator,
        client_opt,
        prior_raw,
        turns[0..evict_cnt],
    ) orelse try deterministicSummaryAlloc(
        allocator,
        prior_raw,
        turns[0..evict_cnt],
    );
    defer allocator.free(summary);

    try common.writePrivateFile(paths.summary_path, summary);
    try writeRemainingTurns(allocator, paths.history_path, turns[evict_cnt..]);
    return evict_cnt;
}

pub fn compactIfNeeded(
    allocator: std.mem.Allocator,
    client_opt: ?*api.DiosixClient,
    paths: CompactPaths,
) !usize {
    return compactTurns(allocator, client_opt, paths, MAX_RECENT_TURNS, false);
}

test "agent/chat/compact: appends loads and compacts older turns" {
    const t = std.testing;
    const dir = ".zig-cache/test-chat-compact";
    const h_p = dir ++ "/chat_history.jsonl";
    const s_p = dir ++ "/chat_summary.md";
    const paths = CompactPaths{ .history_path = h_p, .summary_path = s_p };
    var h_z: [common.MAX_PATH_LEN]u8 = undefined;
    var s_z: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(h_p, &h_z)) |z| _ = linux.unlink(z.ptr);
    if (common.toPathZ(s_p, &s_z)) |z| _ = linux.unlink(z.ptr);
    defer {
        if (common.toPathZ(h_p, &h_z)) |z| _ = linux.unlink(z.ptr);
        if (common.toPathZ(s_p, &s_z)) |z| _ = linux.unlink(z.ptr);
    }

    for (0..10) |idx| {
        const u = try std.fmt.allocPrint(t.allocator, "spawn vm-w{d}?", .{idx});
        defer t.allocator.free(u);
        const a = try std.fmt.allocPrint(
            t.allocator,
            "VM w{d} started.",
            .{idx},
        );
        defer t.allocator.free(a);
        try appendTurn(t.allocator, h_p, u, a, @intCast(1000 + idx));
    }

    const evicted = try compactIfNeeded(t.allocator, null, paths);
    try t.expectEqual(@as(usize, 4), evicted);

    const recent = try loadRecentMessagesAlloc(
        t.allocator,
        h_p,
        MAX_RECENT_TURNS,
    );
    defer freeMessages(t.allocator, recent);
    try t.expectEqual(@as(usize, 12), recent.len);
    try t.expectEqualStrings("spawn vm-w4?", recent[0].content);

    const sum = try common.readBinaryFile(s_p, 8192);
    defer common.unmapBinaryFile(sum);
    try t.expect(std.mem.indexOf(u8, sum, "## Active Goal") != null);
    try t.expect(std.mem.indexOf(u8, sum, "## Actions & VMs") != null);
    try t.expect(std.mem.indexOf(u8, sum, "## Key Findings") != null);
    try t.expect(std.mem.indexOf(u8, sum, "## Open Items") != null);
}
