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
const gateway = @import("gateway.zig");
const ledger = @import("ledger.zig");
const skills = @import("skills.zig");
pub const context = @import("chat/context.zig");
pub const editor = @import("chat/editor.zig");
pub const tui = @import("chat/tui.zig");

const SkillOption = enum {
    @"--ref",
    @"-r",
    @"--json",
    @"-j",
};

const ChatOption = enum {
    @"--once",
    @"-o",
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

fn appendChatHistory(
    allocator: std.mem.Allocator,
    question: []const u8,
    answer: []const u8,
) void {
    const q_esc = common.escapeJsonAlloc(allocator, question) catch return;
    defer allocator.free(q_esc);
    const a_esc = common.escapeJsonAlloc(allocator, answer) catch return;
    defer allocator.free(a_esc);
    const line = allocator.print(
        "{{\"ts\":{d},\"user\":\"{s}\",\"assistant\":\"{s}\"}}\n",
        .{ common.nowUnixSec(), q_esc, a_esc },
    ) catch return;
    defer allocator.free(line);

    net_http.ensureParentDir(sysconfig.AGENT_CHAT_HISTORY_PATH);
    const old = common.readBinaryFile(
        sysconfig.AGENT_CHAT_HISTORY_PATH,
        64 * 1024,
    ) catch null;
    defer if (old) |o| common.unmapBinaryFile(o);

    var kept = std.ArrayList([]const u8).empty;
    defer kept.deinit(allocator);
    if (old) |o| {
        var it = std.mem.splitScalar(u8, o, '\n');
        while (it.next()) |l| {
            if (common.trimWhitespace(l).len > 0) {
                kept.append(allocator, l) catch break;
            }
        }
    }
    const start: usize = if (kept.items.len > 19) kept.items.len - 19 else 0;
    var out = std.ArrayList(u8).empty;
    defer out.deinit(allocator);
    for (kept.items[start..]) |k| {
        out.appendSlice(allocator, k) catch return;
        out.append(allocator, '\n') catch return;
    }
    out.appendSlice(allocator, line) catch return;
    common.writePrivateFile(sysconfig.AGENT_CHAT_HISTORY_PATH, out.items) catch
        {};
}

fn printJsonChatTurn(
    allocator: std.mem.Allocator,
    prov: []const u8,
    ans: []const u8,
) void {
    const a_esc = common.escapeJsonAlloc(allocator, ans) catch return;
    defer allocator.free(a_esc);
    const p_esc = common.escapeJsonAlloc(allocator, prov) catch return;
    defer allocator.free(p_esc);
    common.printFmt(
        "{{\"provider\":\"{s}\",\"response\":\"{s}\"}}\n",
        .{ p_esc, a_esc },
    );
}

fn answerChatTurn(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    question: []const u8,
    thinking_override: ?cfg_mod.ThinkingLevel,
    json_f: bool,
) void {
    const tty = console.isTty(linux.STDOUT_FILENO) and !json_f;
    var cfg = cfg_mod.loadAgentConfig(allocator, net_http.isHasParent(client));
    defer cfg.deinit();

    if (cfg.resolved_provider == .policy) {
        const st = tui.formatSupervisorStatusAlloc(
            allocator,
            client,
            thinking_override,
        ) catch return;
        defer allocator.free(st);
        const offline_msg = allocator.print(
            "[Offline policy mode — no LLM configured; add " ++
                "OPENROUTER_API_KEY to .diosixrc or run " ++
                "'dsx agent set-key --stdin']\n{s}",
            .{st},
        ) catch return;
        defer allocator.free(offline_msg);
        if (json_f) {
            printJsonChatTurn(allocator, "policy", offline_msg);
        } else {
            const ren = tui.renderMarkdownAlloc(
                allocator,
                offline_msg,
                tty,
            ) catch offline_msg;
            defer if (ren.ptr != offline_msg.ptr) allocator.free(ren);
            common.printFmt("{s}\n", .{ren});
        }
        return;
    }

    const ctx_sys = context.buildChatContextAlloc(
        allocator,
        client,
        question,
        "",
    ) catch (allocator.dupe(u8, "") catch return);
    defer allocator.free(ctx_sys);

    const eff_tier = thinking_override orelse cfg.default_thinking;
    tui.showProgress(tty, "Thinking...");
    const res = gateway.queryLocalGatewayOrDirect(
        allocator,
        client,
        ctx_sys,
        question,
        eff_tier,
        512,
        "text",
    ) catch |e| {
        tui.clearProgress(tty);
        common.printApiError("Query agent chat", e);
        return;
    };
    tui.clearProgress(tty);
    defer res.deinit(allocator);

    var prov_owned: []u8 = undefined;
    var ans_owned: []u8 = undefined;
    var final_tier: cfg_mod.ThinkingLevel = res.thinking_used;
    var final_usage: ledger.UsageSummary = res.usage;

    var scratchpad = std.ArrayList(u8).empty;
    defer scratchpad.deinit(allocator);
    var loaded_labels = std.ArrayList(u8).empty;
    defer loaded_labels.deinit(allocator);

    if (context.parseSkillDirectivesAlloc(
        allocator,
        res.answer,
        &scratchpad,
        &loaded_labels,
    )) {
        if (!json_f) tui.printSkillTrace(tty, loaded_labels.items);
        const ctx2 = context.buildChatContextAlloc(
            allocator,
            client,
            question,
            scratchpad.items,
        ) catch (allocator.dupe(u8, ctx_sys) catch return);
        defer allocator.free(ctx2);

        tui.showProgress(tty, "Synthesizing answer...");
        const res2 = gateway.queryLocalGatewayOrDirect(
            allocator,
            client,
            ctx2,
            question,
            eff_tier,
            512,
            "text",
        ) catch |e| {
            tui.clearProgress(tty);
            common.printApiError("Query agent chat", e);
            return;
        };
        tui.clearProgress(tty);
        defer res2.deinit(allocator);
        prov_owned = allocator.dupe(u8, res2.provider) catch return;
        ans_owned = allocator.dupe(u8, res2.answer) catch {
            allocator.free(prov_owned);
            return;
        };
        final_tier = res2.thinking_used;
        final_usage = res2.usage;
    } else {
        prov_owned = allocator.dupe(u8, res.provider) catch return;
        ans_owned = allocator.dupe(u8, res.answer) catch {
            allocator.free(prov_owned);
            return;
        };
    }
    defer allocator.free(prov_owned);
    defer allocator.free(ans_owned);

    appendChatHistory(allocator, question, ans_owned);
    if (json_f) {
        printJsonChatTurn(allocator, prov_owned, ans_owned);
    } else {
        const ren = tui.renderMarkdownAlloc(allocator, ans_owned, tty) catch
            ans_owned;
        defer if (ren.ptr != ans_owned.ptr) allocator.free(ren);
        common.printFmt("{s}\n", .{ren});
        tui.printUsageFooter(tty, prov_owned, final_tier, final_usage);
    }
}

pub fn cmdChat(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    var once_msg: ?[]const u8 = null;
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
                .@"--json", .@"-j" => {},
            }
        } else if (!std.mem.startsWith(u8, s, "-") and once_msg == null) {
            once_msg = s;
        }
    }

    if (once_msg) |msg| {
        answerChatTurn(allocator, client, msg, null, json_f);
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
                answerChatTurn(
                    allocator,
                    client,
                    trimmed,
                    session_thinking,
                    json_f,
                );
            },
        }
    }
}

test "agent/chat: builds supervisor context on mock client" {
    _ = context;
    _ = editor;
    _ = tui;
    std.testing.refAllDecls(@This());
    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const ctx = try buildChatContextAlloc(std.testing.allocator, &client);
    defer std.testing.allocator.free(ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx, "Charter:") != null);
}
