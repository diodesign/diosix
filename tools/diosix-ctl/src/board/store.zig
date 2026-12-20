// Anti-Collusion Parent Message Board Store and SHA-256 Hash Chain.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
pub const policy = @import("store/policy.zig");
pub const provenance = @import("provenance.zig");
pub const visibility = @import("visibility.zig");

pub const SHA256_HEX_LEN = policy.SHA256_HEX_LEN;
pub const DEFAULT_MAX_BODY_BYTES = policy.DEFAULT_MAX_BODY_BYTES;
pub const BoardPolicy = policy.BoardPolicy;
pub const isValidTopic = policy.isValidTopic;
pub const loadPolicy = policy.loadPolicy;
pub const savePolicy = policy.savePolicy;

const MAX_STORE_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BOARD_ENTRIES: usize = 1024;
const COMPACT_KEEP_ENTRIES: usize = 768;
const GENESIS_HASH: [SHA256_HEX_LEN]u8 = @splat('0');

pub const BoardEntry = visibility.BoardEntry;
pub const formatVisibleJson = visibility.formatVisibleJson;

pub const PostReceipt = struct {
    seq: u64,
    caller_seq: u64,
    ts: i64,
    author_cid: usize,
    target_cid: usize,
    hash: [SHA256_HEX_LEN]u8,
};

pub const StoreResult = struct {
    entries: std.ArrayList(BoardEntry) = .empty,
    chain_valid: bool = true,
    head_hash: [SHA256_HEX_LEN]u8 = GENESIS_HASH,

    pub fn deinit(self: *StoreResult, allocator: std.mem.Allocator) void {
        for (self.entries.items) |e| {
            allocator.free(e.topic);
            allocator.free(e.body);
            provenance.freeInputRefs(allocator, e.inputs);
        }
        self.entries.deinit(allocator);
    }
};

fn computeEntryHash(
    allocator: std.mem.Allocator,
    seq: u64,
    ts: i64,
    author_cid: usize,
    target_cid: usize,
    topic: []const u8,
    prev_hash: *const [SHA256_HEX_LEN]u8,
    body: []const u8,
    inputs: []const []const u8,
    out_hash: *[SHA256_HEX_LEN]u8,
) !void {
    const joined = try provenance.joinInputsAlloc(allocator, inputs);
    defer allocator.free(joined);
    const canon = try allocator.print(
        "{d}:{d}:{d}:{d}:{d}:{s}:{s}:{d}:{s}:{d}:{s}",
        .{
            seq,       ts,         author_cid,  target_cid,
            topic.len, topic,      prev_hash.*, body.len,
            body,      inputs.len, joined,
        },
    );
    defer allocator.free(canon);
    _ = common.sha256Hex(canon, out_hash);
}

const JsonEntry = struct {
    seq: u64,
    ts: i64,
    author_cid: usize,
    target_cid: usize,
    topic: []const u8,
    prev_hash: []const u8,
    hash: []const u8,
    body: []const u8,
    inputs: []const []const u8 = &.{},
};

pub fn loadStore(
    allocator: std.mem.Allocator,
    store_path: []const u8,
) !StoreResult {
    var res = StoreResult{};
    errdefer res.deinit(allocator);
    const raw = common.readBinaryFile(store_path, MAX_STORE_FILE_BYTES) catch
        return res;
    defer common.unmapBinaryFile(raw);

    var expected_seq: u64 = 1;
    var expected_prev = GENESIS_HASH;
    var is_first = true;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (line.len == 0) continue;
        const parsed = std.json.parseFromSlice(
            JsonEntry,
            allocator,
            line,
            .{ .ignore_unknown_fields = true },
        ) catch {
            res.chain_valid = false;
            return res;
        };
        defer parsed.deinit();
        const rec = parsed.value;
        if (rec.prev_hash.len != SHA256_HEX_LEN or
            rec.hash.len != SHA256_HEX_LEN)
        {
            res.chain_valid = false;
            return res;
        }
        if (is_first and rec.seq > 1) {
            expected_seq = rec.seq;
            @memcpy(&expected_prev, rec.prev_hash[0..SHA256_HEX_LEN]);
        } else if (rec.seq != expected_seq or
            !std.mem.eql(u8, rec.prev_hash, &expected_prev))
        {
            res.chain_valid = false;
            return res;
        }
        is_first = false;
        var calc: [SHA256_HEX_LEN]u8 = undefined;
        try computeEntryHash(
            allocator,
            rec.seq,
            rec.ts,
            rec.author_cid,
            rec.target_cid,
            rec.topic,
            &expected_prev,
            rec.body,
            rec.inputs,
            &calc,
        );
        if (!std.mem.eql(u8, rec.hash, &calc)) {
            res.chain_valid = false;
            return res;
        }
        const dup_topic = try allocator.dupe(u8, rec.topic);
        errdefer allocator.free(dup_topic);
        const dup_body = try allocator.dupe(u8, rec.body);
        errdefer allocator.free(dup_body);
        const dup_inputs = try provenance.dupInputsAlloc(allocator, rec.inputs);
        errdefer provenance.freeInputRefs(allocator, dup_inputs);
        try res.entries.append(allocator, .{
            .seq = rec.seq,
            .ts = rec.ts,
            .author_cid = rec.author_cid,
            .target_cid = rec.target_cid,
            .topic = dup_topic,
            .prev_hash = expected_prev,
            .hash = calc,
            .body = dup_body,
            .inputs = dup_inputs,
        });
        expected_prev = calc;
        expected_seq += 1;
    }
    res.head_hash = expected_prev;
    return res;
}

fn writeCompactedStore(
    allocator: std.mem.Allocator,
    store_path: []const u8,
    keep_entries: []const BoardEntry,
    new_line: []const u8,
) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    for (keep_entries) |e| {
        const t_e = try common.escapeJsonAlloc(allocator, e.topic);
        defer allocator.free(t_e);
        const b_e = try common.escapeJsonAlloc(allocator, e.body);
        defer allocator.free(b_e);
        const inp_e = try provenance.appendInputsJsonAlloc(allocator, e.inputs);
        defer allocator.free(inp_e);
        const ln = try allocator.print(
            "{{\"seq\":{d},\"ts\":{d},\"author_cid\":{d}," ++
                "\"target_cid\":{d},\"topic\":\"{s}\"," ++
                "\"prev_hash\":\"{s}\",\"hash\":\"{s}\"," ++
                "\"body\":\"{s}\"{s}}}\n",
            .{
                e.seq,  e.ts, e.author_cid, e.target_cid, t_e, e.prev_hash,
                e.hash, b_e,  inp_e,
            },
        );
        defer allocator.free(ln);
        try out.appendSlice(allocator, ln);
    }
    try out.appendSlice(allocator, new_line);
    try out.append(allocator, '\n');
    try common.writePrivateFile(store_path, out.items);
}

fn checkPersistedChildWindow(
    entries: []const BoardEntry,
    cid: usize,
    now_ts: i64,
) bool {
    if (cid < common.CID_FIRST_CHILD) return true;
    var short_cnt: usize = 0;
    var long_cnt: usize = 0;
    const short_cutoff = now_ts -| policy.RATE_WINDOW_SEC;
    const long_cutoff = now_ts -| policy.CHILD_LONG_WINDOW_SEC;
    for (entries) |e| {
        if (e.author_cid != cid) continue;
        if (e.ts > short_cutoff) short_cnt += 1;
        if (e.ts > long_cutoff) long_cnt += 1;
    }
    if (short_cnt >= policy.RATE_MAX_POSTS_PER_MIN) return false;
    if (long_cnt >= policy.CHILD_MAX_POSTS_PER_LONG_WINDOW) return false;
    return true;
}

pub fn appendPostWithInputs(
    allocator: std.mem.Allocator,
    policy_path: []const u8,
    store_path: []const u8,
    author_cid: usize,
    target_cid: usize,
    raw_topic: []const u8,
    body: []const u8,
    inputs: []const []const u8,
) !PostReceipt {
    // Anti-collusion invariant: child VMs cannot address other children.
    if (author_cid >= common.CID_FIRST_CHILD and target_cid != 0) {
        return error.LateralMessagingDenied;
    }
    if (inputs.len > provenance.MAX_INPUT_REFS) return error.TooManyInputRefs;
    for (inputs) |inp| {
        if (!provenance.isValidInputRef(inp)) return error.InvalidInputRef;
    }
    const topic = if (raw_topic.len == 0) "general" else raw_topic;
    if (!isValidTopic(topic)) return error.InvalidTopic;
    if (author_cid != common.CID_PARENT and
        policy.isParentOnlyTopic(topic))
    {
        return error.ParentOnlyTopic;
    }
    if (body.len == 0) return error.EmptyBody;
    if (policy.hasUnsafeBodyControlChars(body)) {
        return error.InvalidBodyChars;
    }

    var pol = try loadPolicy(allocator, policy_path);
    defer pol.deinit(allocator);
    if (pol.isCidMuted(author_cid)) return error.SenderMuted;
    if (!pol.isTopicAllowed(topic)) return error.TopicNotAllowed;
    if (body.len > pol.max_body_bytes) return error.BodyTooLarge;

    const ts = common.nowUnixSec();
    const lp = if (std.mem.eql(u8, store_path, sysconfig.BOARD_STORE_PATH))
        try allocator.dupe(u8, sysconfig.BOARD_LOCK_PATH)
    else
        try std.fmt.allocPrint(allocator, "{s}.lock", .{store_path});
    defer allocator.free(lp);
    var lk = try common.FileLock.acquireExclusive(lp);
    defer lk.release();

    if (!policy.checkCidRateLimit(author_cid, ts)) return error.RateLimited;

    var st = try loadStore(allocator, store_path);
    defer st.deinit(allocator);
    if (!st.chain_valid) return error.ChainCorrupted;
    if (!checkPersistedChildWindow(st.entries.items, author_cid, ts)) {
        return error.RateLimited;
    }

    const next_seq: u64 = if (st.entries.items.len > 0)
        st.entries.items[st.entries.items.len - 1].seq + 1
    else
        1;
    try visibility.validateVisibleInputRefs(
        st.entries.items,
        author_cid,
        next_seq,
        inputs,
    );
    const caller_seq: u64 = if (author_cid >= common.CID_FIRST_CHILD)
        visibility.countVisibleEntries(st.entries.items, author_cid) + 1
    else
        next_seq;
    var new_hash: [SHA256_HEX_LEN]u8 = undefined;
    try computeEntryHash(
        allocator,
        next_seq,
        ts,
        author_cid,
        target_cid,
        topic,
        &st.head_hash,
        body,
        inputs,
        &new_hash,
    );

    const t_esc = try common.escapeJsonAlloc(allocator, topic);
    defer allocator.free(t_esc);
    const b_esc = try common.escapeJsonAlloc(allocator, body);
    defer allocator.free(b_esc);
    const inp_json = try provenance.appendInputsJsonAlloc(allocator, inputs);
    defer allocator.free(inp_json);
    const json_line = try allocator.print(
        "{{\"seq\":{d},\"ts\":{d},\"author_cid\":{d}," ++
            "\"target_cid\":{d},\"topic\":\"{s}\"," ++
            "\"prev_hash\":\"{s}\",\"hash\":\"{s}\",\"body\":\"{s}\"{s}}}",
        .{
            next_seq, ts,    author_cid, target_cid, t_esc, st.head_hash,
            new_hash, b_esc, inp_json,
        },
    );
    defer allocator.free(json_line);

    net_http.ensureParentDir(store_path);
    if (st.entries.items.len >= MAX_BOARD_ENTRIES) {
        const drop = st.entries.items.len - (COMPACT_KEEP_ENTRIES - 1);
        try writeCompactedStore(
            allocator,
            store_path,
            st.entries.items[drop..],
            json_line,
        );
    } else {
        var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
        const z_path = common.toPathZ(store_path, &z_buf) orelse
            return error.PathTooLong;
        try common.appendFileLine(z_path.ptr, json_line);
    }
    return .{
        .seq = next_seq,
        .caller_seq = caller_seq,
        .ts = ts,
        .author_cid = author_cid,
        .target_cid = target_cid,
        .hash = new_hash,
    };
}

test "board/store: hash chain, lateral denial, and visibility isolation" {
    _ = policy;
    _ = provenance;
    _ = visibility;
    std.testing.refAllDecls(@This());
    policy.resetRateLimiterForTest();
    const t = std.testing;
    const a = t.allocator;
    const pp = ".zig-cache/test-board-policy.toml";
    const sp = ".zig-cache/test-board-store.jsonl";
    const lp = ".zig-cache/test-board-store.jsonl.lock";
    var pz: [common.MAX_PATH_LEN]u8 = undefined;
    var sz: [common.MAX_PATH_LEN]u8 = undefined;
    var lz: [common.MAX_PATH_LEN]u8 = undefined;
    const pz_s = common.toPathZ(pp, &pz).?;
    const sz_s = common.toPathZ(sp, &sz).?;
    const lz_s = common.toPathZ(lp, &lz).?;
    _ = linux.unlink(pz_s.ptr);
    _ = linux.unlink(sz_s.ptr);
    defer {
        _ = linux.unlink(pz_s.ptr);
        _ = linux.unlink(sz_s.ptr);
        _ = linux.unlink(lz_s.ptr);
    }

    // Child-to-child DM is unconditionally blocked.
    try t.expectError(
        error.LateralMessagingDenied,
        appendPostWithInputs(a, pp, sp, 2, 3, "ops", "c", &.{}),
    );
    try t.expectError(
        error.LateralMessagingDenied,
        appendPostWithInputs(a, pp, sp, 2, 2, "ops", "l", &.{}),
    );
    try t.expectError(
        error.ParentOnlyTopic,
        appendPostWithInputs(a, pp, sp, 2, 0, "task", "s", &.{}),
    );
    try t.expectError(
        error.ParentOnlyTopic,
        appendPostWithInputs(a, pp, sp, 2, 0, "charter", "s", &.{}),
    );
    // DSX-044: UID 1000 local agent (CID_SELF) cannot post parent-only topics.
    try t.expectError(
        error.ParentOnlyTopic,
        appendPostWithInputs(a, pp, sp, common.CID_SELF, 0, "task", "s", &.{}),
    );
    try t.expectError(
        error.ParentOnlyTopic,
        appendPostWithInputs(
            a,
            pp,
            sp,
            common.CID_SELF,
            0,
            "contract",
            "s",
            &.{},
        ),
    );
    try t.expectError(
        error.InvalidBodyChars,
        appendPostWithInputs(a, pp, sp, 2, 0, "ops", "evil \x1b[2J", &.{}),
    );
    const pt = try appendPostWithInputs(a, pp, sp, 0, 2, "task", "ok", &.{});
    try t.expectEqual(@as(u64, 1), pt.seq);

    // DSX-056: hidden CID 3 post cannot be probed by CID 2 via inputs hash
    // prefix or #seq, and does not advance CID 2's per-child caller_seq.
    const c3 = try appendPostWithInputs(a, pp, sp, 3, 0, "ops", "hid3", &.{});
    try t.expectEqual(@as(u64, 1), c3.caller_seq);
    const probe_h = [_][]const u8{c3.hash[0..12]};
    try t.expectError(
        error.InvalidInputRef,
        appendPostWithInputs(a, pp, sp, 2, 0, "ops", "probe", &probe_h),
    );
    const probe_s = [_][]const u8{"#2"};
    try t.expectError(
        error.InvalidInputRef,
        appendPostWithInputs(a, pp, sp, 2, 0, "ops", "probe", &probe_s),
    );

    const r1 = try appendPostWithInputs(a, pp, sp, 2, 0, "ops", "ready", &.{});
    try t.expectEqual(@as(u64, 3), r1.seq);
    try t.expectEqual(@as(u64, 2), r1.caller_seq);
    const in2 = [_][]const u8{"#3"};
    const r2 = try appendPostWithInputs(a, pp, sp, 0, 2, "c", "secret-2", &in2);
    try t.expectEqual(@as(u64, 4), r2.seq);
    const r3 = try appendPostWithInputs(a, pp, sp, 0, 0, "ops", "pcast", &.{});
    try t.expectEqual(@as(u64, 5), r3.seq);

    var h_a: [SHA256_HEX_LEN]u8 = undefined;
    var h_b: [SHA256_HEX_LEN]u8 = undefined;
    const g = &GENESIS_HASH;
    try computeEntryHash(a, 9, 10, 0, 0, "o", g, "x,inputs=#3", &.{}, &h_a);
    try computeEntryHash(a, 9, 10, 0, 0, "o", g, "x", &in2, &h_b);
    try t.expect(!std.mem.eql(u8, &h_a, &h_b));

    var st = try loadStore(a, sp);
    defer st.deinit(a);
    try t.expect(st.chain_valid);
    try t.expectEqual(@as(usize, 5), st.entries.items.len);
    try t.expectEqualStrings(&r1.hash, &st.entries.items[3].prev_hash);

    const vis2 = try formatVisibleJson(a, st.entries.items, 2, null, 0);
    defer a.free(vis2);
    try t.expect(std.mem.indexOf(u8, vis2, "secret-2") != null);
    try t.expect(std.mem.indexOf(u8, vis2, "pcast") != null);

    // Sibling CID 3 sees parent broadcast ("pcast") but NOT CID 2's upward
    // post ("ready") or private command ("secret-2").
    const vis3 = try formatVisibleJson(a, st.entries.items, 3, null, 0);
    defer a.free(vis3);
    try t.expect(std.mem.indexOf(u8, vis3, "pcast") != null);
    try t.expect(std.mem.indexOf(u8, vis3, "ready") == null);
    try t.expect(std.mem.indexOf(u8, vis3, "secret-2") == null);

    var pol = BoardPolicy{};
    defer pol.deinit(a);
    pol.allow_all_topics = false;
    try pol.allowed_topics.append(a, try a.dupe(u8, "ops"));
    try pol.muteCid(a, 4);
    try savePolicy(a, pp, &pol);

    try t.expectError(
        error.SenderMuted,
        appendPostWithInputs(a, pp, sp, 4, 0, "ops", "hi", &.{}),
    );
    try t.expectError(
        error.TopicNotAllowed,
        appendPostWithInputs(a, pp, sp, 2, 0, "chat", "hi", &.{}),
    );
}
