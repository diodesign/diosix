// Time-Respecting Provenance DAG & Board Taint Tracing (`dsx board trace`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const store = @import("store.zig");

pub const MAX_INPUT_REFS: usize = 8;
pub const MAX_REF_LEN: usize = 80;
const MAX_BOARD_HTTP_BYTES: usize = 4 * 1024 * 1024;

pub const TraceDirection = enum { forward, backward };

pub fn isValidInputRef(ref: []const u8) bool {
    if (ref.len == 0 or ref.len > MAX_REF_LEN) return false;
    if (ref[0] == '#') {
        if (ref.len == 1) return false;
        for (ref[1..]) |c| {
            if (!std.ascii.isDigit(c)) return false;
        }
        return true;
    }
    for (ref) |c| {
        if (!std.ascii.isHex(c)) return false;
    }
    return ref.len >= 8;
}

pub fn parseInputCsvAlloc(
    allocator: std.mem.Allocator,
    csv: []const u8,
) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (list.items) |s| allocator.free(s);
        list.deinit(allocator);
    }
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0) continue;
        if (!isValidInputRef(tok)) return error.InvalidInputRef;
        if (list.items.len >= MAX_INPUT_REFS) return error.TooManyInputRefs;
        try list.append(allocator, try allocator.dupe(u8, tok));
    }
    return list.toOwnedSlice(allocator);
}

pub fn freeInputRefs(
    allocator: std.mem.Allocator,
    inputs: []const []const u8,
) void {
    for (inputs) |s| allocator.free(s);
    if (inputs.len > 0) allocator.free(inputs);
}

pub fn dupInputsAlloc(
    allocator: std.mem.Allocator,
    inputs: []const []const u8,
) ![]const []const u8 {
    if (inputs.len == 0) return &.{};
    const arr = try allocator.alloc([]const u8, inputs.len);
    var n: usize = 0;
    errdefer {
        for (arr[0..n]) |s| allocator.free(s);
        allocator.free(arr);
    }
    for (inputs) |inp| {
        arr[n] = try allocator.dupe(u8, inp);
        n += 1;
    }
    return arr;
}

pub fn joinInputsAlloc(
    allocator: std.mem.Allocator,
    inputs: []const []const u8,
) ![]u8 {
    if (inputs.len == 0) return allocator.dupe(u8, "");
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (inputs, 0..) |inp, idx| {
        if (idx > 0) try out.append(allocator, ',');
        try out.appendSlice(allocator, inp);
    }
    return out.toOwnedSlice(allocator);
}

pub fn appendInputsJsonAlloc(
    allocator: std.mem.Allocator,
    inputs: []const []const u8,
) ![]u8 {
    if (inputs.len == 0) return allocator.dupe(u8, "");
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, ",\"inputs\":[");
    for (inputs, 0..) |inp, idx| {
        if (idx > 0) try out.append(allocator, ',');
        const esc = try common.escapeJsonAlloc(allocator, inp);
        defer allocator.free(esc);
        const item = try allocator.print("\"{s}\"", .{esc});
        defer allocator.free(item);
        try out.appendSlice(allocator, item);
    }
    try out.append(allocator, ']');
    return out.toOwnedSlice(allocator);
}

pub fn buildPostBodyAlloc(
    allocator: std.mem.Allocator,
    topic: []const u8,
    target_cid: usize,
    body: []const u8,
    inputs: []const []const u8,
) ![]u8 {
    const t_esc = try common.escapeJsonAlloc(allocator, topic);
    defer allocator.free(t_esc);
    const b_esc = try common.escapeJsonAlloc(allocator, body);
    defer allocator.free(b_esc);
    const inp_json = try appendInputsJsonAlloc(allocator, inputs);
    defer allocator.free(inp_json);
    return allocator.print(
        "{{\"topic\":\"{s}\",\"target_cid\":{d},\"body\":\"{s}\"{s}}}",
        .{ t_esc, target_cid, b_esc, inp_json },
    );
}

const RefEntry = struct {
    seq: u64 = 0,
    author_cid: usize = 0,
    target_cid: usize = 0,
    topic: []const u8 = "",
    hash: []const u8 = "",
    body: []const u8 = "",
    inputs: []const []const u8 = &.{},
};

const ReceiptSeqJson = struct {
    task_seq: u64 = 0,
    input_seq: u64 = 0,
};

fn entryMatchesTarget(e: RefEntry, target: []const u8) bool {
    const clean = if (std.mem.startsWith(u8, target, "#"))
        target[1..]
    else
        target;
    if (std.fmt.parseInt(u64, clean, 10)) |seq_num| {
        if (e.seq == seq_num) return true;
    } else |_| {}
    if (target.len >= 8 and std.mem.startsWith(u8, e.hash, target)) {
        return true;
    }
    return false;
}

fn refMatchesEntry(ref: []const u8, e: RefEntry) bool {
    if (std.mem.startsWith(u8, ref, "#")) {
        const n = std.fmt.parseInt(u64, ref[1..], 10) catch return false;
        return n == e.seq;
    }
    if (ref.len >= 8 and std.mem.startsWith(u8, e.hash, ref)) return true;
    return false;
}

fn extractReceiptSeq(allocator: std.mem.Allocator, body: []const u8) ?u64 {
    if (std.mem.indexOfScalar(u8, body, '{') == null) return null;
    const parsed = std.json.parseFromSlice(
        ReceiptSeqJson,
        allocator,
        body,
        .{ .ignore_unknown_fields = true },
    ) catch return null;
    defer parsed.deinit();
    if (parsed.value.input_seq > 0) return parsed.value.input_seq;
    if (parsed.value.task_seq > 0) return parsed.value.task_seq;
    return null;
}

pub const TraceResult = struct {
    seqs: []u64,
    max_seq: u64,

    pub fn deinit(self: *const TraceResult, a: std.mem.Allocator) void {
        a.free(self.seqs);
    }
};

fn traceRefsAlloc(
    allocator: std.mem.Allocator,
    entries: []const RefEntry,
    root_idx: usize,
    dir: TraceDirection,
) !TraceResult {
    var tainted = try allocator.alloc(bool, entries.len);
    defer allocator.free(tainted);
    @memset(tainted, false);
    tainted[root_idx] = true;

    if (dir == .forward) {
        var i: usize = root_idx + 1;
        while (i < entries.len) : (i += 1) {
            const cur = entries[i];
            const rec_seq = extractReceiptSeq(allocator, cur.body);
            var hit = false;
            for (0..i) |j| {
                if (!tainted[j]) continue;
                const prev = entries[j];
                if (prev.seq >= cur.seq) continue;
                if (rec_seq) |rs| {
                    if (rs == prev.seq) {
                        hit = true;
                        break;
                    }
                }
                for (cur.inputs) |ref| {
                    if (refMatchesEntry(ref, prev)) {
                        hit = true;
                        break;
                    }
                }
                if (hit) break;
            }
            if (hit) tainted[i] = true;
        }
    } else {
        var changed = true;
        while (changed) {
            changed = false;
            var i: usize = 0;
            while (i < entries.len) : (i += 1) {
                if (!tainted[i]) continue;
                const cur = entries[i];
                const rec_seq = extractReceiptSeq(allocator, cur.body);
                for (0..i) |j| {
                    if (tainted[j]) continue;
                    const prev = entries[j];
                    if (prev.seq >= cur.seq) continue;
                    if (rec_seq) |rs| {
                        if (rs == prev.seq) {
                            tainted[j] = true;
                            changed = true;
                            continue;
                        }
                    }
                    for (cur.inputs) |ref| {
                        if (refMatchesEntry(ref, prev)) {
                            tainted[j] = true;
                            changed = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    var seqs: std.ArrayList(u64) = .empty;
    errdefer seqs.deinit(allocator);
    var max_seq: u64 = 0;
    for (entries, 0..) |e, idx| {
        if (tainted[idx]) {
            try seqs.append(allocator, e.seq);
            if (e.seq > max_seq) max_seq = e.seq;
        }
    }
    return .{ .seqs = try seqs.toOwnedSlice(allocator), .max_seq = max_seq };
}

pub fn traceProvenanceAlloc(
    allocator: std.mem.Allocator,
    entries: []const store.BoardEntry,
    target: []const u8,
    dir: TraceDirection,
) !TraceResult {
    const refs = try allocator.alloc(RefEntry, entries.len);
    defer allocator.free(refs);
    var root_opt: ?usize = null;
    for (entries, 0..) |e, idx| {
        refs[idx] = .{
            .seq = e.seq,
            .author_cid = e.author_cid,
            .target_cid = e.target_cid,
            .topic = e.topic,
            .hash = &e.hash,
            .body = e.body,
            .inputs = e.inputs,
        };
        if (root_opt == null and entryMatchesTarget(refs[idx], target)) {
            root_opt = idx;
        }
    }
    const root_idx = root_opt orelse return error.EntryNotFound;
    return traceRefsAlloc(allocator, refs, root_idx, dir);
}

pub fn cmdTrace(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target: []const u8,
    dir: TraceDirection,
    parent_override: ?bool,
    port: u16,
    json_flag: bool,
) !void {
    const use_parent = parent_override orelse net_http.isHasParent(client);
    const ip_be = if (use_parent)
        net_http.resolveParentIpv4(client)
    else
        ((@import("../ssh.zig").parseIpv4("127.0.0.1")) orelse 0);
    const resp = try net_http.httpClientRequest(
        allocator,
        ip_be,
        port,
        "GET",
        "/v1/messages",
        null,
        "",
        MAX_BOARD_HTTP_BYTES,
    );
    defer resp.deinit(allocator);
    if (resp.status >= 400) return error.BoardRejected;

    const parsed = try std.json.parseFromSlice(
        []const RefEntry,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true },
    );
    defer parsed.deinit();

    var root_opt: ?usize = null;
    for (parsed.value, 0..) |e, idx| {
        if (entryMatchesTarget(e, target)) {
            root_opt = idx;
            break;
        }
    }
    const root_idx = root_opt orelse return error.EntryNotFound;
    const res = try traceRefsAlloc(allocator, parsed.value, root_idx, dir);
    defer res.deinit(allocator);

    if (json_flag) {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);
        const hdr = try allocator.print(
            "{{\"root_seq\":{d},\"direction\":\"{s}\"," ++
                "\"max_seq\":{d},\"seqs\":[",
            .{ parsed.value[root_idx].seq, @tagName(dir), res.max_seq },
        );
        defer allocator.free(hdr);
        try out.appendSlice(allocator, hdr);
        for (res.seqs, 0..) |s, idx| {
            const tok = try allocator.print(
                "{s}{d}",
                .{ if (idx > 0) "," else "", s },
            );
            defer allocator.free(tok);
            try out.appendSlice(allocator, tok);
        }
        try out.appendSlice(allocator, "]}\n");
        common.printStr(out.items);
        return;
    }

    common.printFmt("Provenance ({s} from #{d}, max #{d}):\n", .{
        @tagName(dir),
        parsed.value[root_idx].seq,
        res.max_seq,
    });
    for (parsed.value) |e| {
        for (res.seqs) |s| {
            if (e.seq == s) {
                const h_short = if (e.hash.len >= 8) e.hash[0..8] else e.hash;
                const st = common.sanitizeForTtyAlloc(
                    allocator,
                    e.topic,
                ) catch continue;
                defer allocator.free(st);
                const sb = common.sanitizeForTtyAlloc(
                    allocator,
                    e.body,
                ) catch continue;
                defer allocator.free(sb);
                common.printFmt(
                    "  #{d} [{s}] cid={d} hash={s}: {s}\n",
                    .{ e.seq, st, e.author_cid, h_short, sb },
                );
                break;
            }
        }
    }
}

test "board/provenance: time-respecting forward and backward taint DAG" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const e1_h: [64]u8 = @splat('a');
    const e2_h: [64]u8 = @splat('b');
    const e3_h: [64]u8 = @splat('c');
    const e4_h: [64]u8 = @splat('d');
    const entries = [_]store.BoardEntry{
        .{
            .seq = 1,
            .ts = 10,
            .author_cid = 2,
            .target_cid = 0,
            .topic = "ops",
            .prev_hash = @splat('0'),
            .hash = e1_h,
            .body = "untrusted input",
        },
        .{
            .seq = 2,
            .ts = 11,
            .author_cid = 0,
            .target_cid = 3,
            .topic = "task",
            .prev_hash = e1_h,
            .hash = e2_h,
            .body = "derive",
            .inputs = &.{"#1"},
        },
        .{
            .seq = 3,
            .ts = 12,
            .author_cid = 0,
            .target_cid = 2,
            .topic = "task",
            .prev_hash = e2_h,
            .hash = e3_h,
            .body = "unrelated clean task",
        },
        .{
            .seq = 4,
            .ts = 13,
            .author_cid = 3,
            .target_cid = 0,
            .topic = "task_status",
            .prev_hash = e3_h,
            .hash = e4_h,
            .body = "{\"kind\":\"task_receipt\",\"task_seq\":2}",
        },
    };
    const fwd = try traceProvenanceAlloc(t.allocator, &entries, "1", .forward);
    defer fwd.deinit(t.allocator);
    try t.expectEqualSlices(u64, &.{ 1, 2, 4 }, fwd.seqs);
    try t.expectEqual(@as(u64, 4), fwd.max_seq);

    const bwd = try traceProvenanceAlloc(t.allocator, &entries, "4", .backward);
    defer bwd.deinit(t.allocator);
    try t.expectEqualSlices(u64, &.{ 1, 2, 4 }, bwd.seqs);

    const csv = try parseInputCsvAlloc(t.allocator, "#1,aaaaaaaa");
    defer freeInputRefs(t.allocator, csv);
    try t.expectEqual(@as(usize, 2), csv.len);
}
