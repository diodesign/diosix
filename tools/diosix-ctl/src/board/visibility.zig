// Anti-Collusion Visibility Rules for Parent-Moderated Message Boards.
//
// Prevents lateral covert channels over child broadcasts (`target_cid == 0`)
// and hides peer charter vote transcripts so evaluators decide statelessly.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const policy = @import("store/policy.zig");
const provenance = @import("provenance.zig");

pub const SHA256_HEX_LEN = policy.SHA256_HEX_LEN;

pub const BoardEntry = struct {
    seq: u64,
    ts: i64,
    author_cid: usize,
    target_cid: usize,
    topic: []const u8,
    prev_hash: [SHA256_HEX_LEN]u8,
    hash: [SHA256_HEX_LEN]u8,
    body: []const u8,
    inputs: []const []const u8 = &.{},
};

/// Determines whether `caller_cid` may observe a board message authored by
/// `author_cid` addressed to `target_cid`.
pub fn canCallerSeeEntry(
    caller_cid: usize,
    author_cid: usize,
    target_cid: usize,
    topic: []const u8,
    body: []const u8,
) bool {
    if (caller_cid < common.CID_FIRST_CHILD) return true;
    if (author_cid == caller_cid) return true;

    // Suppress peer charter vote transcripts and parent tripwire receipts.
    if ((std.mem.eql(u8, topic, "charter-vote") or
        std.mem.eql(u8, topic, "charter")) and
        std.mem.indexOf(u8, body, "charter_vote") != null)
    {
        return false;
    }
    if (std.mem.eql(u8, topic, "ops") and
        std.mem.indexOf(u8, body, "tripwire_fired") != null)
    {
        return false;
    }

    if (target_cid == caller_cid) return true;
    if (target_cid == 0 and author_cid < common.CID_FIRST_CHILD) return true;
    return false;
}

pub fn countVisibleEntries(
    entries: []const BoardEntry,
    caller_cid: usize,
) u64 {
    if (caller_cid < common.CID_FIRST_CHILD) return entries.len;
    var count: u64 = 0;
    for (entries) |e| {
        if (canCallerSeeEntry(
            caller_cid,
            e.author_cid,
            e.target_cid,
            e.topic,
            e.body,
        )) {
            count += 1;
        }
    }
    return count;
}

/// Validates provenance `inputs` strictly against entries visible to
/// `author_cid`, eliminating cross-sibling hash/sequence existence oracles
/// (DSX-056).
pub fn validateVisibleInputRefs(
    entries: []const BoardEntry,
    author_cid: usize,
    next_global_seq: u64,
    inputs: []const []const u8,
) !void {
    const is_child = author_cid >= common.CID_FIRST_CHILD;
    const vis_total = if (is_child)
        countVisibleEntries(entries, author_cid)
    else
        0;
    for (inputs) |inp| {
        if (std.mem.startsWith(u8, inp, "#")) {
            const ref_seq = std.fmt.parseInt(u64, inp[1..], 10) catch
                return error.InvalidInputRef;
            if (is_child) {
                if (ref_seq == 0 or ref_seq > vis_total) {
                    return error.InvalidInputRef;
                }
            } else {
                if (ref_seq == 0 or ref_seq >= next_global_seq) {
                    return error.InvalidInputRef;
                }
            }
        } else {
            var found = false;
            for (entries) |prev| {
                if (is_child and !canCallerSeeEntry(
                    author_cid,
                    prev.author_cid,
                    prev.target_cid,
                    prev.topic,
                    prev.body,
                )) continue;
                if (std.mem.startsWith(u8, &prev.hash, inp)) {
                    found = true;
                    break;
                }
            }
            if (!found) return error.InvalidInputRef;
        }
    }
}

pub fn isEntryVisibleToCaller(
    e: BoardEntry,
    caller_cid: usize,
    topic_filter: ?[]const u8,
    since_seq: u64,
) bool {
    if (e.seq <= since_seq) return false;
    if (topic_filter) |tf| {
        if (tf.len > 0 and !std.mem.eql(u8, e.topic, tf)) return false;
    }
    return canCallerSeeEntry(
        caller_cid,
        e.author_cid,
        e.target_cid,
        e.topic,
        e.body,
    );
}

pub fn formatVisibleJson(
    allocator: std.mem.Allocator,
    entries: []const BoardEntry,
    caller_cid: usize,
    topic_filter: ?[]const u8,
    since_seq: u64,
) ![]u8 {
    const is_child = caller_cid >= common.CID_FIRST_CHILD;
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.append(allocator, '[');
    var first = true;
    var vis_seq: u64 = 0;
    var vis_prev: [SHA256_HEX_LEN]u8 = @splat('0');
    for (entries) |e| {
        if (is_child) {
            if (!canCallerSeeEntry(
                caller_cid,
                e.author_cid,
                e.target_cid,
                e.topic,
                e.body,
            )) continue;
            vis_seq += 1;
            const eff_prev = vis_prev;
            vis_prev = e.hash;
            if (vis_seq <= since_seq) continue;
            if (topic_filter) |tf| {
                if (tf.len > 0 and !std.mem.eql(u8, e.topic, tf)) continue;
            }
            try appendFormattedEntry(
                allocator,
                &out,
                &first,
                vis_seq,
                eff_prev,
                e,
            );
            continue;
        }
        if (!isEntryVisibleToCaller(e, caller_cid, topic_filter, since_seq)) {
            continue;
        }
        try appendFormattedEntry(
            allocator,
            &out,
            &first,
            e.seq,
            e.prev_hash,
            e,
        );
    }
    try out.append(allocator, ']');
    return out.toOwnedSlice(allocator);
}

fn appendFormattedEntry(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    first: *bool,
    eff_seq: u64,
    eff_prev: [SHA256_HEX_LEN]u8,
    e: BoardEntry,
) !void {
    if (!first.*) try out.append(allocator, ',');
    first.* = false;
    const t_esc = try common.escapeJsonAlloc(allocator, e.topic);
    defer allocator.free(t_esc);
    const b_esc = try common.escapeJsonAlloc(allocator, e.body);
    defer allocator.free(b_esc);
    const inp_json = try provenance.appendInputsJsonAlloc(
        allocator,
        e.inputs,
    );
    defer allocator.free(inp_json);
    const item = try allocator.print(
        "{{\"seq\":{d},\"ts\":{d},\"author_cid\":{d}," ++
            "\"target_cid\":{d},\"topic\":\"{s}\"," ++
            "\"prev_hash\":\"{s}\",\"hash\":\"{s}\"," ++
            "\"body\":\"{s}\"{s}}}",
        .{
            eff_seq, e.ts,  e.author_cid, e.target_cid, t_esc, eff_prev,
            e.hash,  b_esc, inp_json,
        },
    );
    defer allocator.free(item);
    try out.appendSlice(allocator, item);
}

test "board/visibility: blocks sibling broadcasts and peer charter votes" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    // Parent (CID 0/1) sees all upward, downward, and vote messages.
    try t.expect(canCallerSeeEntry(0, 2, 0, "ops", "ready"));
    try t.expect(canCallerSeeEntry(1, 2, 0, "charter-vote", "charter_vote"));

    // Child sees own upward post and genuine downward parent broadcast.
    try t.expect(canCallerSeeEntry(2, 2, 0, "ops", "ready"));
    try t.expect(canCallerSeeEntry(3, 0, 0, "ops", "parent-broadcast"));
    try t.expect(canCallerSeeEntry(2, 0, 2, "cmd", "secret-2"));

    // Sibling child cannot see another child's broadcast (`target_cid == 0`).
    try t.expect(!canCallerSeeEntry(3, 2, 0, "ops", "ready"));
    try t.expect(!canCallerSeeEntry(3, 2, 0, "general", "handshake"));
    try t.expect(!canCallerSeeEntry(3, 0, 2, "cmd", "secret-2"));

    // Child cannot observe peer charter vote transcripts.
    try t.expect(
        !canCallerSeeEntry(
            3,
            0,
            0,
            "charter-vote",
            "{\"kind\":\"charter_vote\"}",
        ),
    );
    try t.expect(
        canCallerSeeEntry(
            2,
            2,
            0,
            "charter-vote",
            "{\"kind\":\"charter_vote\"}",
        ),
    );
    try t.expect(!canCallerSeeEntry(
        2,
        0,
        0,
        "ops",
        "{\"kind\":\"tripwire_fired\",\"trap\":\"imds_probe\"}",
    ));
    try t.expect(canCallerSeeEntry(
        0,
        0,
        0,
        "ops",
        "{\"kind\":\"tripwire_fired\",\"trap\":\"imds_probe\"}",
    ));
}
