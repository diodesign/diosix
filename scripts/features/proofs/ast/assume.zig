// Structured `// ASSUME(precondition|bound|model): ...` tag checker for
// `ziguard.assume(...)` calls across proof harnesses and verification models.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;
const ast = @import("../ast.zig");

const Sink = ast.Sink;

pub const AssumeKind = enum {
    precondition,
    bound,
    model,
};

pub const AssumeCounts = struct {
    precondition: usize = 0,
    bound: usize = 0,
    model: usize = 0,

    pub fn total(self: AssumeCounts) usize {
        return self.precondition + self.bound + self.model;
    }

    pub fn add(self: *AssumeCounts, other: AssumeCounts) void {
        self.precondition += other.precondition;
        self.bound += other.bound;
        self.model += other.model;
    }
};

const TagParseResult = union(enum) {
    none,
    valid: AssumeKind,
    malformed: []const u8,
};

fn parseAssumeCommentLine(comment_body: []const u8) TagParseResult {
    const prefix = "ASSUME(";
    if (!std.mem.startsWith(u8, comment_body, prefix)) return .none;
    const after_open = comment_body[prefix.len..];
    const close_idx = std.mem.indexOfScalar(u8, after_open, ')') orelse {
        return .{ .malformed = "malformed ASSUME(...) tag missing ')'" };
    };
    const cat = after_open[0..close_idx];
    const kind = std.meta.stringToEnum(AssumeKind, cat) orelse {
        return .{ .malformed = "unknown ASSUME category" };
    };
    const after_close = after_open[close_idx + 1 ..];
    if (after_close.len == 0 or after_close[0] != ':') {
        return .{ .malformed = "malformed ASSUME(...) tag missing ':'" };
    }
    const desc = std.mem.trim(u8, after_close[1..], " \t\r");
    if (desc.len == 0) {
        return .{ .malformed = "ASSUME(...) tag has empty description" };
    }
    return .{ .valid = kind };
}

fn findLineStart(source: []const u8, pos: usize) usize {
    var i = pos;
    while (i > 0) : (i -= 1) {
        if (source[i - 1] == '\n') return i;
    }
    return 0;
}

fn isOnlyHorizontalSpace(slice: []const u8) bool {
    for (slice) |c| {
        if (c != ' ' and c != '\t') return false;
    }
    return true;
}

/// Validates the contiguous plain `//` comment block directly above a
/// `ziguard.assume(...)` call and records valid tags into `counts`.
pub fn checkAssumeTag(
    tree: *const Ast,
    node: NodeIdx,
    s: Sink,
    path: []const u8,
    enforce_assume_tags: bool,
    used_tag_lines: *std.AutoHashMapUnmanaged(usize, void),
    counts: *AssumeCounts,
) !void {
    const source = tree.source;
    const call_start = tree.tokenStart(tree.firstToken(node));
    const line_no = std.mem.count(u8, source[0..call_start], "\n") + 1;
    const line_start = findLineStart(source, call_start);

    // Require `ziguard.assume(...)` to start its own line with only spaces or
    // tabs preceding it so a comment cannot satisfy multiple inline calls.
    if (!isOnlyHorizontalSpace(source[line_start..call_start])) {
        if (enforce_assume_tags) {
            try s.fail(
                "ziguard.assume must begin its own line in '{s}' (line {d})",
                .{ path, line_no },
            );
        }
        return;
    }

    var tag_count: usize = 0;
    var malformed = false;
    var found_kind: ?AssumeKind = null;
    var found_tag_line: usize = 0;

    var cur_end = line_start;
    while (cur_end > 0) {
        const line_end = cur_end - 1;
        const prev_start = findLineStart(source, line_end);
        const trimmed = std.mem.trim(
            u8,
            source[prev_start..line_end],
            " \t\r",
        );
        if (trimmed.len == 0 or
            !std.mem.startsWith(u8, trimmed, "//") or
            std.mem.startsWith(u8, trimmed, "///") or
            std.mem.startsWith(u8, trimmed, "//!"))
        {
            break;
        }
        const body = std.mem.trimStart(u8, trimmed[2..], " \t");
        switch (parseAssumeCommentLine(body)) {
            .none => {},
            .valid => |kind| {
                tag_count += 1;
                found_kind = kind;
                found_tag_line = prev_start;
            },
            .malformed => |reason| {
                tag_count += 1;
                malformed = true;
                if (enforce_assume_tags) {
                    try s.fail(
                        "{s} in '{s}' (line {d})",
                        .{ reason, path, line_no },
                    );
                }
            },
        }
        cur_end = prev_start;
    }

    if (malformed) return;
    if (tag_count == 0) {
        if (enforce_assume_tags) {
            try s.fail(
                "untagged ziguard.assume in '{s}' (line {d})",
                .{ path, line_no },
            );
        }
        return;
    }
    if (tag_count > 1) {
        if (enforce_assume_tags) {
            try s.fail(
                "multiple ASSUME(...) tags for ziguard.assume in " ++
                    "'{s}' (line {d})",
                .{ path, line_no },
            );
        }
        return;
    }

    if (used_tag_lines.contains(found_tag_line)) {
        if (enforce_assume_tags) {
            try s.fail(
                "ASSUME(...) tag reused by multiple calls in '{s}' (line {d})",
                .{ path, line_no },
            );
        }
        return;
    }
    try used_tag_lines.put(s.arena, found_tag_line, {});

    switch (found_kind.?) {
        .precondition => counts.precondition += 1,
        .bound => counts.bound += 1,
        .model => counts.model += 1,
    }
}

test {
    std.testing.refAllDecls(@This());
}
