// Server-Sent Events (SSE) Parser, Accumulator, & Wire Frame Forwarder.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../../common.zig");
const net_http = @import("../../../net/http.zig");
const upstream = @import("../upstream.zig");

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));
const MAX_SSE_LINE_BYTES: usize = 64 * 1024;
pub const SSE_HDR_PREFIX =
    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n" ++
    "Cache-Control: no-cache\r\nConnection: close\r\n\r\n";

pub const SseEvent = struct {
    is_done: bool = false,
    delta: []u8,
    model: []u8,
    in_tokens: ?u64 = null,
    out_tokens: ?u64 = null,
    actual_cost_micros: ?u64 = null,

    pub fn deinit(self: *const SseEvent, allocator: std.mem.Allocator) void {
        allocator.free(self.delta);
        allocator.free(self.model);
    }
};

pub const StreamAcc = struct {
    answer: std.ArrayList(u8) = .empty,
    model_used: []u8 = &.{},
    in_tokens: ?u64 = null,
    out_tokens: ?u64 = null,
    actual_cost_micros: ?u64 = null,
    saw_event: bool = false,

    pub fn deinit(self: *StreamAcc, allocator: std.mem.Allocator) void {
        self.answer.deinit(allocator);
        if (self.model_used.len > 0) allocator.free(self.model_used);
    }
};

pub fn appendStreamOptionsAlloc(
    allocator: std.mem.Allocator,
    base_json: []const u8,
    include_usage: bool,
) ![]u8 {
    if (base_json.len < 2 or base_json[base_json.len - 1] != '}') {
        return error.InvalidJson;
    }
    const stem = base_json[0 .. base_json.len - 1];
    if (include_usage) {
        return allocator.print(
            "{s},\"stream\":true," ++
                "\"stream_options\":{{\"include_usage\":true}}}}",
            .{stem},
        );
    }
    return allocator.print("{s},\"stream\":true}}", .{stem});
}

pub fn parseSseDataLineAlloc(
    allocator: std.mem.Allocator,
    raw_line: []const u8,
) !?SseEvent {
    const line = common.trimWhitespace(raw_line);
    if (!std.mem.startsWith(u8, line, "data:")) return null;
    const payload = common.trimWhitespace(line["data:".len..]);
    if (payload.len == 0) return null;
    if (std.mem.eql(u8, payload, "[DONE]")) {
        return .{
            .is_done = true,
            .delta = try allocator.dupe(u8, ""),
            .model = try allocator.dupe(u8, ""),
        };
    }
    if (payload[0] != '{') return null;

    const Delta = struct { content: ?[]const u8 = null };
    const Choice = struct { delta: Delta = .{} };
    const Usage = struct {
        prompt_tokens: u64 = 0,
        completion_tokens: u64 = 0,
        cost: ?f64 = null,
    };
    const Chunk = struct {
        model: ?[]const u8 = null,
        choices: []const Choice = &.{},
        usage: ?Usage = null,
    };
    const parsed = std.json.parseFromSlice(
        Chunk,
        allocator,
        payload,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    ) catch return null;
    defer parsed.deinit();

    const raw_d = if (parsed.value.choices.len > 0)
        (parsed.value.choices[0].delta.content orelse "")
    else
        "";
    const delta = try allocator.dupe(u8, raw_d);
    errdefer allocator.free(delta);
    const model = try allocator.dupe(u8, parsed.value.model orelse "");
    errdefer allocator.free(model);

    var in_t: ?u64 = null;
    var out_t: ?u64 = null;
    var cost_u: ?u64 = null;
    if (parsed.value.usage) |u| {
        if (u.prompt_tokens > 0) in_t = u.prompt_tokens;
        if (u.completion_tokens > 0) out_t = u.completion_tokens;
        cost_u = upstream.costUsdToMicros(u.cost);
    }
    return .{
        .delta = delta,
        .model = model,
        .in_tokens = in_t,
        .out_tokens = out_t,
        .actual_cost_micros = cost_u,
    };
}

pub fn sendSseDeltaFrame(
    allocator: std.mem.Allocator,
    cfd: i32,
    hdr_sent: *bool,
    delta: []const u8,
) !void {
    if (!hdr_sent.*) {
        try net_http.writeAllFd(cfd, SSE_HDR_PREFIX);
        hdr_sent.* = true;
    }
    if (delta.len == 0) return;
    const esc = try common.escapeJsonAlloc(allocator, delta);
    defer allocator.free(esc);
    const frame = try allocator.print(
        "data: {{\"delta\":\"{s}\"}}\n\n",
        .{esc},
    );
    defer allocator.free(frame);
    try net_http.writeAllFd(cfd, frame);
}

fn consumeSseLine(
    allocator: std.mem.Allocator,
    line: []const u8,
    cfd: i32,
    hdr_sent: *bool,
    acc: *StreamAcc,
) !bool {
    const ev = (try parseSseDataLineAlloc(allocator, line)) orelse return false;
    defer ev.deinit(allocator);
    acc.saw_event = true;
    if (!hdr_sent.*) {
        try net_http.writeAllFd(cfd, SSE_HDR_PREFIX);
        hdr_sent.* = true;
    }
    if (ev.model.len > 0 and acc.model_used.len == 0) {
        acc.model_used = try allocator.dupe(u8, ev.model);
    }
    if (ev.in_tokens) |v| acc.in_tokens = v;
    if (ev.out_tokens) |v| acc.out_tokens = v;
    if (ev.actual_cost_micros) |v| acc.actual_cost_micros = v;
    if (ev.delta.len > 0) {
        try acc.answer.appendSlice(allocator, ev.delta);
        try sendSseDeltaFrame(allocator, cfd, hdr_sent, ev.delta);
    }
    return ev.is_done;
}

/// Reads SSE lines from `in_fd` and forwards `:8081` delta frames to `cfd`.
pub fn consumeSseFd(
    allocator: std.mem.Allocator,
    in_fd: i32,
    initial: []const u8,
    is_socket: bool,
    cfd: i32,
    hdr_sent: *bool,
    acc: *StreamAcc,
) !void {
    var line_buf = std.ArrayList(u8).empty;
    defer line_buf.deinit(allocator);
    if (initial.len > 0) try line_buf.appendSlice(allocator, initial);

    var chunk: [2048]u8 = undefined;
    var done = false;
    while (!done) {
        while (std.mem.indexOfScalar(u8, line_buf.items, '\n')) |nl| {
            const line = line_buf.items[0..nl];
            if (try consumeSseLine(allocator, line, cfd, hdr_sent, acc)) {
                done = true;
                break;
            }
            const rest_len = line_buf.items.len - (nl + 1);
            std.mem.copyForwards(
                u8,
                line_buf.items[0..rest_len],
                line_buf.items[nl + 1 ..],
            );
            line_buf.items.len = rest_len;
        }
        if (done) break;
        if (line_buf.items.len > MAX_SSE_LINE_BYTES) {
            return error.ResponseTooLarge;
        }
        const rr: isize = @bitCast(if (is_socket)
            linux.recvfrom(in_fd, &chunk, chunk.len, 0, null, null)
        else
            linux.read(in_fd, &chunk, chunk.len));
        if (rr == E_INTR) continue;
        if (rr < 0) return error.UpstreamLlmFailed;
        if (rr == 0) break;
        try line_buf.appendSlice(allocator, chunk[0..@intCast(rr)]);
    }
    if (!done and line_buf.items.len > 0) {
        _ = try consumeSseLine(allocator, line_buf.items, cfd, hdr_sent, acc);
    }
}

test "agent/gateway/stream/sse: parses SSE deltas, usage, and DONE" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    const s1 =
        "data: {\"model\":\"google/gemini-4-hydrogen\"," ++
        "\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n";
    const ev1 = (try parseSseDataLineAlloc(t.allocator, s1)).?;
    defer ev1.deinit(t.allocator);
    try t.expect(!ev1.is_done);
    try t.expectEqualStrings("Hello ", ev1.delta);
    try t.expectEqualStrings("google/gemini-4-hydrogen", ev1.model);

    const s2 =
        "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100," ++
        "\"completion_tokens\":25,\"cost\":0.00042}}\n";
    const ev2 = (try parseSseDataLineAlloc(t.allocator, s2)).?;
    defer ev2.deinit(t.allocator);
    try t.expectEqual(@as(?u64, 100), ev2.in_tokens);
    try t.expectEqual(@as(?u64, 25), ev2.out_tokens);
    try t.expectEqual(@as(?u64, 420), ev2.actual_cost_micros);

    const ev3 = (try parseSseDataLineAlloc(t.allocator, "data: [DONE]\n")).?;
    defer ev3.deinit(t.allocator);
    try t.expect(ev3.is_done);
    try t.expect((try parseSseDataLineAlloc(
        t.allocator,
        ": OPENROUTER PROCESSING\n",
    )) == null);

    const st = try appendStreamOptionsAlloc(
        t.allocator,
        "{\"model\":\"x\",\"messages\":[]}",
        true,
    );
    defer t.allocator.free(st);
    try t.expect(std.mem.indexOf(u8, st, "\"stream\":true") != null);
    try t.expect(std.mem.indexOf(u8, st, "\"include_usage\":true") != null);
}
