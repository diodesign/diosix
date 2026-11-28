// Interactive SSH Agent Chat & agentskills.io Inspection CLI Commands.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const console = @import("../console.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const admin = @import("admin.zig");
const cfg_mod = @import("config.zig");
const skills = @import("skills.zig");
pub const compact = @import("chat/compact.zig");
pub const context = @import("chat/context.zig");
pub const editor = @import("chat/editor.zig");
pub const chat_tools = @import("chat/tools.zig");
pub const tui = @import("chat/tui.zig");
pub const turn = @import("chat/turn.zig");

const SkillOption = enum {
    @"--ref",
    @"-r",
    @"--json",
    @"-j",
};

const ChatOption = enum {
    @"--once",
    @"-o",
    @"--yes",
    @"-y",
    @"--json",
    @"-j",
};

pub fn cmdSkills(allocator: std.mem.Allocator, json_f: bool) void {
    const items = skills.listSkills(allocator, null) catch |e| {
        common.printApiError("List agent skills", e);
        return admin.failExit();
    };
    defer skills.freeSkills(allocator, items);

    if (json_f) {
        common.printStr("{\"skills\":[");
        for (items, 0..) |s, idx| {
            if (idx > 0) common.printStr(",");
            const n_esc = common.escapeJsonAlloc(allocator, s.name) catch
                continue;
            defer allocator.free(n_esc);
            const d_esc = common.escapeJsonAlloc(allocator, s.description) catch
                continue;
            defer allocator.free(d_esc);
            common.printFmt(
                "{{\"name\":\"{s}\",\"source\":\"{s}\"," ++
                    "\"description\":\"{s}\"}}",
                .{ n_esc, @tagName(s.source), d_esc },
            );
        }
        common.printStr("]}\n");
    } else {
        if (items.len == 0) {
            common.printStr("No agent skills found.\n");
            return;
        }
        common.printFmt("Found {d} skill(s):\n", .{items.len});
        for (items) |s| {
            common.printFmt(
                "  {s:<32} [{s:<7}] {s}\n",
                .{ s.name, @tagName(s.source), s.description },
            );
        }
    }
}

pub fn cmdSkill(
    allocator: std.mem.Allocator,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var name_opt: ?[]const u8 = null;
    var ref_opt: ?[]const u8 = null;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.meta.stringToEnum(SkillOption, s)) |opt| {
            switch (opt) {
                .@"--ref", .@"-r" => {
                    if (i + 1 < args.len) {
                        i += 1;
                        ref_opt = std.mem.span(args[i]);
                    }
                },
                .@"--json", .@"-j" => {},
            }
        } else if (!std.mem.startsWith(u8, s, "-") and name_opt == null) {
            name_opt = s;
        }
    }
    const name = name_opt orelse {
        common.printStr(
            "Usage: dsx agent skill <name> [--ref <subpath>] [--json]\n",
        );
        return admin.failExit();
    };

    if (ref_opt) |sub| {
        const ref_data = skills.readSkillRefFromDirs(
            allocator,
            sysconfig.BUILTIN_SKILLS_DIR,
            sysconfig.MISSION_SKILLS_DIR,
            name,
            sub,
            null,
        ) catch |e| {
            common.printApiError("Read skill reference", e);
            return admin.failExit();
        };
        defer allocator.free(ref_data);
        if (json_f) {
            const r_esc = common.escapeJsonAlloc(allocator, ref_data) catch
                return;
            defer allocator.free(r_esc);
            common.printFmt(
                "{{\"name\":\"{s}\",\"ref\":\"{s}\",\"content\":\"{s}\"}}\n",
                .{ name, sub, r_esc },
            );
        } else {
            common.printFmt("{s}\n", .{ref_data});
        }
        return;
    }

    var entry = skills.readSkillFromDirs(
        allocator,
        sysconfig.BUILTIN_SKILLS_DIR,
        sysconfig.MISSION_SKILLS_DIR,
        name,
        null,
    ) catch |e| {
        common.printApiError("Read agent skill", e);
        return admin.failExit();
    };
    defer entry.deinit(allocator);
    if (json_f) {
        const d_esc = common.escapeJsonAlloc(allocator, entry.description) catch
            return;
        defer allocator.free(d_esc);
        const b_esc = common.escapeJsonAlloc(allocator, entry.body) catch
            return;
        defer allocator.free(b_esc);
        common.printFmt(
            "{{\"name\":\"{s}\",\"source\":\"{s}\"," ++
                "\"description\":\"{s}\",\"body\":\"{s}\"}}\n",
            .{ entry.name, @tagName(entry.source), d_esc, b_esc },
        );
    } else {
        common.printFmt("# {s} [{s}]\n{s}\n\n{s}\n", .{
            entry.name, @tagName(entry.source), entry.description, entry.body,
        });
    }
}

pub fn buildChatContextAlloc(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) ![]u8 {
    return context.buildChatContextAlloc(allocator, client, "", "");
}

pub fn cmdChat(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var once_msg: ?[]const u8 = null;
    var auto_yes = false;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.meta.stringToEnum(ChatOption, s)) |opt| {
            switch (opt) {
                .@"--once", .@"-o" => {
                    if (i + 1 < args.len) {
                        i += 1;
                        once_msg = std.mem.span(args[i]);
                    }
                },
                .@"--yes", .@"-y" => auto_yes = true,
                .@"--json", .@"-j" => {},
            }
        } else if (!std.mem.startsWith(u8, s, "-") and once_msg == null) {
            once_msg = s;
        }
    }

    if (once_msg) |msg| {
        turn.answerChatTurn(
            allocator,
            client,
            msg,
            null,
            auto_yes,
            true,
            json_f,
        );
        return;
    }

    const tty_in = console.isTty(linux.STDIN_FILENO);
    const tty_out = console.isTty(linux.STDOUT_FILENO) and !json_f;
    var session_thinking: ?cfg_mod.ThinkingLevel = null;
    if (!json_f) {
        tui.printWelcomeBanner(allocator, client, session_thinking);
    }

    const sk_items = skills.listSkills(allocator, null) catch null;
    defer if (sk_items) |items| skills.freeSkills(allocator, items);
    var sk_names = std.ArrayList([]const u8).empty;
    defer sk_names.deinit(allocator);
    if (sk_items) |items| {
        for (items) |s| sk_names.append(allocator, s.name) catch break;
    }

    var ed = editor.ChatEditor{};
    defer ed.deinit(allocator);
    ed.seedFromHistoryFile(allocator, sysconfig.AGENT_CHAT_HISTORY_PATH);

    const prompt: []const u8 = if (tty_in and tty_out)
        "\x1b[1;36m❯\x1b[0m "
    else
        "diosix> ";

    while (true) {
        const outcome = ed.readLineAlloc(
            allocator,
            prompt,
            sk_names.items,
        ) catch break;
        switch (outcome) {
            .eof => break,
            .interrupted => continue,
            .line => |raw| {
                defer allocator.free(raw);
                const trimmed = common.trimWhitespace(raw);
                if (trimmed.len == 0) continue;
                if (tui.isExitCommand(trimmed)) break;
                if (tui.tryHandleSlashCommand(
                    allocator,
                    client,
                    trimmed,
                    &session_thinking,
                )) {
                    continue;
                }
                ed.pushHistory(allocator, trimmed);
                turn.answerChatTurn(
                    allocator,
                    client,
                    trimmed,
                    session_thinking,
                    auto_yes,
                    false,
                    json_f,
                );
            },
        }
    }
}

test "agent/chat: builds supervisor context on mock client" {
    _ = compact;
    _ = context;
    _ = editor;
    _ = chat_tools;
    _ = tui;
    _ = turn;
    std.testing.refAllDecls(@This());
    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const ctx = try buildChatContextAlloc(std.testing.allocator, &client);
    defer std.testing.allocator.free(ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx, "Charter:") != null);
}
