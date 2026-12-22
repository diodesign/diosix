// Interactive TTY Line Editor, History Ring & Slash Completion for Agent Chat.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const console = @import("../../console.zig");

pub const MAX_HISTORY: usize = 32;
pub const MAX_INPUT_BYTES: usize = 4096;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const SLASH_CMDS = [_][]const u8{
    "/help",
    "/status",
    "/models",
    "/skills",
    "/skill ",
    "/contract",
    "/board",
    "/sim",
    "/thinking ",
    "/set-key",
    "/clear-key",
    "/compact",
    "/clear",
    "/quit",
};

pub const THINKING_LEVELS = [_][]const u8{
    "minimal",
    "low",
    "medium",
    "high",
};

pub const ReadOutcome = union(enum) {
    line: []u8,
    interrupted,
    eof,
};

pub const EditBuf = struct {
    data: std.ArrayList(u8) = .empty,
    cursor: usize = 0,

    pub fn deinit(self: *EditBuf, allocator: std.mem.Allocator) void {
        self.data.deinit(allocator);
    }

    pub fn setSlice(
        self: *EditBuf,
        allocator: std.mem.Allocator,
        s: []const u8,
    ) !void {
        self.data.clearRetainingCapacity();
        try self.data.appendSlice(allocator, s);
        self.cursor = self.data.items.len;
    }

    pub fn clear(self: *EditBuf) void {
        self.data.clearRetainingCapacity();
        self.cursor = 0;
    }

    pub fn insertByte(
        self: *EditBuf,
        allocator: std.mem.Allocator,
        b: u8,
    ) !void {
        if (self.data.items.len >= MAX_INPUT_BYTES) return;
        try self.data.insert(allocator, self.cursor, b);
        self.cursor += 1;
    }

    pub fn backspace(self: *EditBuf) void {
        if (self.cursor == 0) return;
        _ = self.data.orderedRemove(self.cursor - 1);
        self.cursor -= 1;
    }

    pub fn deleteForward(self: *EditBuf) void {
        if (self.cursor >= self.data.items.len) return;
        _ = self.data.orderedRemove(self.cursor);
    }

    pub fn deletePrevWord(self: *EditBuf) void {
        while (self.cursor > 0 and self.data.items[self.cursor - 1] == ' ') {
            self.backspace();
        }
        while (self.cursor > 0 and self.data.items[self.cursor - 1] != ' ') {
            self.backspace();
        }
    }

    /// Completes `/command`, `/skill <name>`, or `/thinking <tier>` using the
    /// longest unambiguous prefix, or exact single match.
    pub fn applyTabCompletion(
        self: *EditBuf,
        allocator: std.mem.Allocator,
        skill_names: []const []const u8,
    ) !bool {
        const cur = self.data.items;
        if (cur.len == 0 or cur[0] != '/') return false;
        if (std.mem.startsWith(u8, cur, "/skill ")) {
            const pfx = cur["/skill ".len..];
            return completeFromList(
                self,
                allocator,
                "/skill ",
                pfx,
                skill_names,
            );
        }
        if (std.mem.startsWith(u8, cur, "/thinking ")) {
            const pfx = cur["/thinking ".len..];
            return completeFromList(
                self,
                allocator,
                "/thinking ",
                pfx,
                &THINKING_LEVELS,
            );
        }
        if (std.mem.indexOfScalar(u8, cur, ' ') == null) {
            return completeFromList(self, allocator, "", cur, &SLASH_CMDS);
        }
        return false;
    }
};

fn completeFromList(
    eb: *EditBuf,
    allocator: std.mem.Allocator,
    head: []const u8,
    pfx: []const u8,
    candidates: []const []const u8,
) !bool {
    var first: ?[]const u8 = null;
    var common_len: usize = 0;
    var matches: usize = 0;
    for (candidates) |cand| {
        if (!std.mem.startsWith(u8, cand, pfx)) continue;
        matches += 1;
        if (first == null) {
            first = cand;
            common_len = cand.len;
        } else {
            const f = first.?;
            const cap: usize = @min(common_len, cand.len);
            var k: usize = pfx.len;
            while (k < cap and f[k] == cand[k]) : (k += 1) {}
            common_len = k;
        }
    }
    if (matches == 0 or first == null) return false;
    const chosen = first.?[0..common_len];
    if (chosen.len <= pfx.len) return false;

    const full = try allocator.print("{s}{s}", .{ head, chosen });
    defer allocator.free(full);
    try eb.setSlice(allocator, full);
    return true;
}

const HistoryLineJson = struct {
    user: []const u8 = "",
};

pub const ChatEditor = struct {
    items: [MAX_HISTORY]?[]u8 = @splat(null),
    len: usize = 0,

    pub fn deinit(self: *ChatEditor, allocator: std.mem.Allocator) void {
        for (&self.items) |*slot| {
            if (slot.*) |buf| {
                allocator.free(buf);
                slot.* = null;
            }
        }
        self.len = 0;
    }

    pub fn pushHistory(
        self: *ChatEditor,
        allocator: std.mem.Allocator,
        line: []const u8,
    ) void {
        const trimmed = common.trimWhitespace(line);
        if (trimmed.len == 0) return;
        if (self.len > 0) {
            if (self.items[self.len - 1]) |prev| {
                if (std.mem.eql(u8, prev, trimmed)) return;
            }
        }
        const dup = allocator.dupe(u8, trimmed) catch return;
        if (self.len < MAX_HISTORY) {
            self.items[self.len] = dup;
            self.len += 1;
            return;
        }
        if (self.items[0]) |oldest| allocator.free(oldest);
        var idx: usize = 1;
        while (idx < MAX_HISTORY) : (idx += 1) {
            self.items[idx - 1] = self.items[idx];
        }
        self.items[MAX_HISTORY - 1] = dup;
    }

    pub fn seedFromHistoryFile(
        self: *ChatEditor,
        allocator: std.mem.Allocator,
        path: []const u8,
    ) void {
        const raw = common.readBinaryFile(path, 64 * 1024) catch return;
        defer common.unmapBinaryFile(raw);
        var it = std.mem.splitScalar(u8, raw, '\n');
        while (it.next()) |raw_l| {
            const l = common.trimWhitespace(raw_l);
            if (l.len == 0) continue;
            const parsed = std.json.parseFromSlice(
                HistoryLineJson,
                allocator,
                l,
                .{ .ignore_unknown_fields = true },
            ) catch continue;
            defer parsed.deinit();
            self.pushHistory(allocator, parsed.value.user);
        }
    }

    pub fn readLineAlloc(
        self: *ChatEditor,
        allocator: std.mem.Allocator,
        prompt: []const u8,
        skill_names: []const []const u8,
    ) !ReadOutcome {
        if (!console.isTty(linux.STDIN_FILENO)) {
            if (console.isTty(linux.STDOUT_FILENO)) {
                console.writeAll(linux.STDOUT_FILENO, prompt);
            }
            return readNonTtyLineAlloc(allocator);
        }
        return readTtyLineAlloc(self, allocator, prompt, skill_names);
    }
};

fn readByte(fd: i32) ?u8 {
    var ch: [1]u8 = undefined;
    while (true) {
        const rc: isize = @bitCast(linux.read(fd, &ch, 1));
        if (rc == E_INTR) continue;
        if (rc <= 0) return null;
        return ch[0];
    }
}

fn readNonTtyLineAlloc(allocator: std.mem.Allocator) !ReadOutcome {
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    while (out.items.len < MAX_INPUT_BYTES) {
        const ch = readByte(linux.STDIN_FILENO) orelse {
            if (out.items.len == 0) {
                out.deinit(allocator);
                return .eof;
            }
            return .{ .line = try out.toOwnedSlice(allocator) };
        };
        if (ch == '\n') return .{ .line = try out.toOwnedSlice(allocator) };
        if (ch != '\r') try out.append(allocator, ch);
    }
    return .{ .line = try out.toOwnedSlice(allocator) };
}

fn redrawTtyLine(prompt: []const u8, eb: *const EditBuf) void {
    console.writeAll(linux.STDOUT_FILENO, "\r\x1b[2K");
    console.writeAll(linux.STDOUT_FILENO, prompt);
    console.writeAll(linux.STDOUT_FILENO, eb.data.items);
    const tail = eb.data.items.len -| eb.cursor;
    if (tail > 0) {
        var seq: [32]u8 = undefined;
        if (std.fmt.bufPrint(&seq, "\x1b[{d}D", .{tail})) |s| {
            console.writeAll(linux.STDOUT_FILENO, s);
        } else |_| {}
    }
}

const EscAction = enum {
    none,
    up,
    down,
    right,
    left,
    home,
    end,
    del,
};

fn readEscapeAction() EscAction {
    const b1 = readByte(linux.STDIN_FILENO) orelse return .none;
    if (b1 == 'O') {
        const b2 = readByte(linux.STDIN_FILENO) orelse return .none;
        return switch (b2) {
            'H' => .home,
            'F' => .end,
            else => .none,
        };
    }
    if (b1 != '[') return .none;
    const b2 = readByte(linux.STDIN_FILENO) orelse return .none;
    switch (b2) {
        'A' => return .up,
        'B' => return .down,
        'C' => return .right,
        'D' => return .left,
        'H' => return .home,
        'F' => return .end,
        '0'...'9' => {
            var code: u8 = b2;
            while (true) {
                const bx = readByte(linux.STDIN_FILENO) orelse return .none;
                if (bx == '~') {
                    return switch (code) {
                        '1', '7' => .home,
                        '3' => .del,
                        '4', '8' => .end,
                        else => .none,
                    };
                }
                if (bx >= 'A' and bx <= 'Z') return .none;
                code = bx;
            }
        },
        else => return .none,
    }
}

fn readTtyLineAlloc(
    ed: *ChatEditor,
    allocator: std.mem.Allocator,
    prompt: []const u8,
    skill_names: []const []const u8,
) !ReadOutcome {
    var guard = console.RawTermiosGuard.enter();
    defer guard.restore();

    var eb = EditBuf{};
    defer eb.deinit(allocator);
    var saved_draft = std.ArrayList(u8).empty;
    defer saved_draft.deinit(allocator);
    var hist_pos: usize = ed.len;

    redrawTtyLine(prompt, &eb);
    while (true) {
        const ch = readByte(linux.STDIN_FILENO) orelse {
            console.writeAll(linux.STDOUT_FILENO, "\r\n");
            if (eb.data.items.len == 0) return .eof;
            return .{ .line = try eb.data.toOwnedSlice(allocator) };
        };
        switch (ch) {
            '\r', '\n' => {
                console.writeAll(linux.STDOUT_FILENO, "\r\n");
                return .{ .line = try eb.data.toOwnedSlice(allocator) };
            },
            0x03 => {
                console.writeAll(linux.STDOUT_FILENO, "^C\r\n");
                if (eb.data.items.len == 0) return .eof;
                return .interrupted;
            },
            0x04 => {
                if (eb.data.items.len == 0) {
                    console.writeAll(linux.STDOUT_FILENO, "\r\n");
                    return .eof;
                }
                eb.deleteForward();
            },
            0x01 => eb.cursor = 0,
            0x05 => eb.cursor = eb.data.items.len,
            0x0c => console.writeAll(linux.STDOUT_FILENO, "\x1b[2J\x1b[H"),
            0x15 => eb.clear(),
            0x17 => eb.deletePrevWord(),
            0x09 => _ = try eb.applyTabCompletion(allocator, skill_names),
            0x7f, 0x08 => eb.backspace(),
            0x1b => switch (readEscapeAction()) {
                .up => if (hist_pos > 0) {
                    if (hist_pos == ed.len) {
                        saved_draft.clearRetainingCapacity();
                        try saved_draft.appendSlice(allocator, eb.data.items);
                    }
                    hist_pos -= 1;
                    if (ed.items[hist_pos]) |h| try eb.setSlice(allocator, h);
                },
                .down => if (hist_pos < ed.len) {
                    hist_pos += 1;
                    if (hist_pos == ed.len) {
                        try eb.setSlice(allocator, saved_draft.items);
                    } else if (ed.items[hist_pos]) |h| {
                        try eb.setSlice(allocator, h);
                    }
                },
                .left => if (eb.cursor > 0) {
                    eb.cursor -= 1;
                },
                .right => if (eb.cursor < eb.data.items.len) {
                    eb.cursor += 1;
                },
                .home => eb.cursor = 0,
                .end => eb.cursor = eb.data.items.len,
                .del => eb.deleteForward(),
                .none => {},
            },
            else => if (ch >= 0x20) try eb.insertByte(allocator, ch),
        }
        redrawTtyLine(prompt, &eb);
    }
}

test "agent/chat/editor: cursor editing, history ring, and tab completion" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    var eb = EditBuf{};
    defer eb.deinit(alloc);
    try eb.setSlice(alloc, "hello world");
    eb.cursor = 5;
    try eb.insertByte(alloc, '!');
    try t.expectEqualStrings("hello! world", eb.data.items);
    eb.backspace();
    try t.expectEqualStrings("hello world", eb.data.items);
    eb.cursor = eb.data.items.len;
    eb.deletePrevWord();
    try t.expectEqualStrings("hello ", eb.data.items);
    eb.clear();
    try t.expectEqual(@as(usize, 0), eb.data.items.len);

    try eb.setSlice(alloc, "/sta");
    try t.expect(try eb.applyTabCompletion(alloc, &.{"diosix-board-protocol"}));
    try t.expectEqualStrings("/status", eb.data.items);

    try eb.setSlice(alloc, "/skill diosix-bo");
    try t.expect(
        try eb.applyTabCompletion(alloc, &.{"diosix-board-protocol"}),
    );
    try t.expectEqualStrings("/skill diosix-board-protocol", eb.data.items);

    try eb.setSlice(alloc, "/set-");
    try t.expect(try eb.applyTabCompletion(alloc, &.{}));
    try t.expectEqualStrings("/set-key", eb.data.items);
    try eb.setSlice(alloc, "/si");
    try t.expect(try eb.applyTabCompletion(alloc, &.{}));
    try t.expectEqualStrings("/sim", eb.data.items);
    try eb.setSlice(alloc, "/clear-");
    try t.expect(try eb.applyTabCompletion(alloc, &.{}));
    try t.expectEqualStrings("/clear-key", eb.data.items);

    var ed = ChatEditor{};
    defer ed.deinit(alloc);
    ed.pushHistory(alloc, "one");
    ed.pushHistory(alloc, "one");
    ed.pushHistory(alloc, "two");
    try t.expectEqual(@as(usize, 2), ed.len);
    try t.expectEqualStrings("two", ed.items[1].?);
}
