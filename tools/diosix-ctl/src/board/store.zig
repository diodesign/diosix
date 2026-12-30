// Anti-Collusion Parent Message Board Store and MAC-Anchored Hash Chain.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../common.zig");
pub const archive = @import("store/archive.zig");
pub const policy = @import("store/policy.zig");
pub const provenance = @import("provenance.zig");
pub const visibility = @import("visibility.zig");

pub const SHA256_HEX_LEN = policy.SHA256_HEX_LEN;
pub const DEFAULT_MAX_BODY_BYTES = policy.DEFAULT_MAX_BODY_BYTES;
pub const BoardPolicy = policy.BoardPolicy;
pub const isValidTopic = policy.isValidTopic;
pub const loadPolicy = policy.loadPolicy;
pub const savePolicy = policy.savePolicy;
pub const writeCompactedStoreLocked = archive.writeCompactedStoreLocked;

const MAX_STORE_FILE_BYTES: usize = 16 * 1024 * 1024;
const COMPACT_STORE_BYTES: usize = 12 * 1024 * 1024;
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
    head_seq: u64 = 0,
    file_bytes: usize = 0,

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

fn loadStoreUnlocked(
    allocator: std.mem.Allocator,
    store_path: []const u8,
) !StoreResult {
    var res = StoreResult{};
    errdefer res.deinit(allocator);
    const raw = common.readBinaryFile(
        store_path,
        MAX_STORE_FILE_BYTES,
    ) catch |err| switch (err) {
        error.FileNotFound => return res,
        else => return err,
    };
    defer common.unmapBinaryFile(raw);
    res.file_bytes = raw.len;

    var expected_seq: u64 = 1;
    var expected_prev = GENESIS_HASH;
    var at_first = true;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (line.len == 0) continue;
        if (at_first) {
            at_first = false;
            if (line[0] == '#') {
                var a_seq: u64 = 0;
                var a_hash: [SHA256_HEX_LEN]u8 = undefined;
                if (!archive.parseAndVerifyBoardAnchor(
                    store_path,
                    line,
                    &a_seq,
                    &a_hash,
                )) {
                    res.chain_valid = false;
                    return res;
                }
                res.head_seq = a_seq;
                res.head_hash = a_hash;
                expected_prev = a_hash;
                expected_seq = a_seq + 1;
                continue;
            }
        }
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
        // DSX-095: never trust arbitrary seq > 1 without a MAC-verified anchor.
        if (rec.seq != expected_seq or rec.prev_hash.len != SHA256_HEX_LEN or
            rec.hash.len != SHA256_HEX_LEN or
            !std.mem.eql(u8, rec.prev_hash, &expected_prev))
        {
            res.chain_valid = false;
            return res;
        }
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
        res.head_seq = rec.seq;
        expected_prev = calc;
        expected_seq += 1;
    }
    res.head_hash = expected_prev;
    return res;
}

/// Acquires a shared file lock before reading/verifying the board chain so
/// readers never race concurrent rotations or appends (`DSX-095`).
pub fn loadStore(
    allocator: std.mem.Allocator,
    store_path: []const u8,
) !StoreResult {
    var lb: [common.MAX_PATH_LEN]u8 = undefined;
    const lp = archive.resolveLockPath(store_path, &lb) orelse
        return error.PathTooLong;
    var lk_opt = common.FileLock.acquireShared(lp) catch |err| blk: {
        if (err == error.FileNotFound) break :blk null;
        return err;
    };
    defer if (lk_opt) |*lk| lk.release();
    return loadStoreUnlocked(allocator, store_path);
}

pub fn checkPersistedChildWindow(
    entries: []const BoardEntry,
    cid: usize,
    now_ts: i64,
) bool {
    if (cid == common.CID_PARENT) return true;
    var short_cnt: usize = 0;
    var long_cnt: usize = 0;
    const short_cutoff = now_ts -| policy.RATE_WINDOW_SEC;
    const long_cutoff = now_ts -| policy.CHILD_LONG_WINDOW_SEC;
    for (entries) |e| {
        if (e.author_cid != cid) continue;
        if (e.ts > short_cutoff) short_cnt += 1;
        if (e.ts > long_cutoff) long_cnt += 1;
    }
    return short_cnt < policy.RATE_MAX_POSTS_PER_MIN and
        long_cnt < policy.CHILD_MAX_POSTS_PER_LONG_WINDOW;
}

pub fn computeCompactDropCount(
    entries: []const BoardEntry,
    file_bytes: usize,
    new_line_len: usize,
    max_entries: usize,
    compact_bytes: usize,
) usize {
    if (entries.len == 0) return 0;
    const by_cnt = entries.len >= max_entries;
    const by_bytes = file_bytes +| new_line_len +| 1 >= compact_bytes;
    if (!by_cnt and !by_bytes) return 0;
    var drop: usize = if (by_cnt)
        entries.len -| (COMPACT_KEEP_ENTRIES - 1)
    else
        0;
    if (by_bytes) {
        const target_keep = compact_bytes / 2;
        var kept_bytes: usize = new_line_len +| 256;
        var keep_n: usize = 0;
        var idx = entries.len;
        while (idx > 0) {
            idx -= 1;
            const e = entries[idx];
            const est = 256 +| e.topic.len +| (e.body.len *| 2);
            if (kept_bytes +| est > target_keep) break;
            kept_bytes +|= est;
            keep_n += 1;
        }
        const byte_drop = @max(@as(usize, 1), entries.len -| keep_n);
        if (byte_drop > drop) drop = byte_drop;
    }
    return @min(drop, entries.len);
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
    if (author_cid >= common.CID_FIRST_CHILD and target_cid != 0) {
        return error.LateralMessagingDenied;
    }
    if (inputs.len > provenance.MAX_INPUT_REFS) return error.TooManyInputRefs;
    for (inputs) |inp| {
        if (!provenance.isValidInputRef(inp)) return error.InvalidInputRef;
    }
    const topic = if (raw_topic.len == 0) "general" else raw_topic;
    if (!isValidTopic(topic)) return error.InvalidTopic;
    if (author_cid != common.CID_PARENT and policy.isParentOnlyTopic(topic)) {
        return error.ParentOnlyTopic;
    }
    if (body.len == 0) return error.EmptyBody;
    if (policy.hasUnsafeBodyControlChars(body)) return error.InvalidBodyChars;

    var pol = try loadPolicy(allocator, policy_path);
    defer pol.deinit(allocator);
    if (pol.isCidMuted(author_cid)) return error.SenderMuted;
    if (!pol.isTopicAllowed(topic)) return error.TopicNotAllowed;
    if (body.len > pol.max_body_bytes) return error.BodyTooLarge;

    const ts = common.nowUnixSec();
    var lb: [common.MAX_PATH_LEN]u8 = undefined;
    const lp = archive.resolveLockPath(store_path, &lb) orelse
        return error.PathTooLong;
    common.ensurePrivateParentDir(lp);
    var lk = try common.FileLock.acquireExclusive(lp);
    defer lk.release();

    if (!policy.checkCidRateLimit(author_cid, ts)) return error.RateLimited;
    var st = try loadStoreUnlocked(allocator, store_path);
    defer st.deinit(allocator);
    if (!st.chain_valid) return error.ChainCorrupted;
    if (!checkPersistedChildWindow(st.entries.items, author_cid, ts)) {
        return error.RateLimited;
    }

    const next_seq: u64 = if (st.entries.items.len > 0)
        st.entries.items[st.entries.items.len - 1].seq + 1
    else
        st.head_seq + 1;
    const canon_inputs = try visibility.canonicalizeVisibleInputRefsAlloc(
        allocator,
        st.entries.items,
        author_cid,
        next_seq,
        inputs,
    );
    defer provenance.freeInputRefs(allocator, canon_inputs);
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
        canon_inputs,
        &new_hash,
    );

    const t_esc = try common.escapeJsonAlloc(allocator, topic);
    defer allocator.free(t_esc);
    const b_esc = try common.escapeJsonAlloc(allocator, body);
    defer allocator.free(b_esc);
    const inp_json = try provenance.appendInputsJsonAlloc(
        allocator,
        canon_inputs,
    );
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

    common.ensurePrivateParentDir(store_path);
    const drop = computeCompactDropCount(
        st.entries.items,
        st.file_bytes,
        json_line.len,
        MAX_BOARD_ENTRIES,
        COMPACT_STORE_BYTES,
    );
    if (drop > 0) {
        try writeCompactedStoreLocked(
            allocator,
            store_path,
            st.entries.items[0..drop],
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

test "board/store: chain, lateral deny, visibility & MAC-anchored archives" {
    _ = archive;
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
    const kp = ".zig-cache/test-board-store.jsonl.key";
    const a1 = ".zig-cache/test-board-store.jsonl.1";
    const paths = [_][*:0]const u8{ pp, sp, lp, kp, a1 };
    for (paths) |p| _ = linux.unlink(p);
    defer for (paths) |p| {
        _ = linux.unlink(p);
    };

    try t.expectError(
        error.LateralMessagingDenied,
        appendPostWithInputs(a, pp, sp, 2, 3, "ops", "c", &.{}),
    );
    try t.expectError(
        error.ParentOnlyTopic,
        appendPostWithInputs(a, pp, sp, common.CID_SELF, 0, "task", "s", &.{}),
    );
    try t.expectError(
        error.InvalidBodyChars,
        appendPostWithInputs(a, pp, sp, 2, 0, "ops", "evil \x1b[2J", &.{}),
    );

    const pt = try appendPostWithInputs(a, pp, sp, 0, 2, "task", "ok", &.{});
    try t.expectEqual(@as(u64, 1), pt.seq);
    const c3 = try appendPostWithInputs(a, pp, sp, 3, 0, "ops", "hid3", &.{});
    try t.expectEqual(@as(u64, 1), c3.caller_seq);
    const probe_h = [_][]const u8{c3.hash[0..12]};
    try t.expectError(
        error.InvalidInputRef,
        appendPostWithInputs(a, pp, sp, 2, 0, "ops", "probe", &probe_h),
    );
    const r1 = try appendPostWithInputs(a, pp, sp, 2, 0, "ops", "ready", &.{});
    try t.expectEqual(@as(u64, 3), r1.seq);
    const r2 = try appendPostWithInputs(a, pp, sp, 0, 0, "ops", "pcast", &.{});
    try t.expectEqual(@as(u64, 4), r2.seq);

    var st = try loadStore(a, sp);
    defer st.deinit(a);
    try t.expect(st.chain_valid and st.entries.items.len == 4);

    // DSX-095: Compaction archives dropped prefix to .1 + MAC-anchors active.
    try writeCompactedStoreLocked(
        a,
        sp,
        st.entries.items[0..2],
        st.entries.items[2..],
        null,
    );
    try t.expect(common.fileExistsPath(a1));
    var st_rot = try loadStore(a, sp);
    defer st_rot.deinit(a);
    try t.expect(st_rot.chain_valid and st_rot.entries.items.len == 2);
    try t.expectEqual(@as(u64, 3), st_rot.entries.items[0].seq);

    // DSX-095: Appending after MAC-anchored rotation continues chain cleanly.
    const r5 = try appendPostWithInputs(a, pp, sp, 0, 0, "ops", "post5", &.{});
    try t.expectEqual(@as(u64, 5), r5.seq);
    var st5 = try loadStore(a, sp);
    defer st5.deinit(a);
    try t.expect(st5.chain_valid and st5.entries.items.len == 3);

    // DSX-095: Bare seq > 1 without MAC anchor & forged anchor both fail.
    const raw = try common.readBinaryFile(sp, MAX_STORE_FILE_BYTES);
    defer common.unmapBinaryFile(raw);
    const nl = std.mem.indexOfScalar(u8, raw, '\n').?;
    try common.writePrivateFile(sp, raw[nl + 1 ..]);
    var bare = try loadStore(a, sp);
    defer bare.deinit(a);
    try t.expect(!bare.chain_valid);

    const fake_h: [SHA256_HEX_LEN]u8 = @splat('a');
    const fake_m: [archive.ANCHOR_MAC_HEX_LEN]u8 = @splat('b');
    const bad_a = archive.BOARD_ANCHOR_PREFIX ++ "2 hash=" ++ &fake_h ++
        " mac=" ++ &fake_m ++ "\n";
    try common.writePrivateFile(sp, bad_a);
    var forged = try loadStore(a, sp);
    defer forged.deinit(a);
    try t.expect(!forged.chain_valid);

    // Byte-size compaction triggers before MAX_STORE_FILE_BYTES.
    try t.expect(computeCompactDropCount(
        st5.entries.items,
        COMPACT_STORE_BYTES,
        512,
        MAX_BOARD_ENTRIES,
        COMPACT_STORE_BYTES,
    ) >= 1);
}
