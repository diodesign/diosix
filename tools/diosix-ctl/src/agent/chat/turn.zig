// Multi-Turn Agent Chat Execution with Live SSE Streaming & `messages[]`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const console = @import("../../console.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");
const cfg_mod = @import("../config.zig");
const gateway = @import("../gateway.zig");
const ledger = @import("../ledger.zig");
const llm = @import("../llm.zig");
const sim = @import("../sim.zig");
const capture = @import("../autonomy/capture.zig");
const compact = @import("compact.zig");
const context = @import("context.zig");
const chat_tools = @import("tools.zig");
const tui = @import("tui.zig");

const MAX_CHAT_TURNS: usize = 4;

const StreamMode = enum {
    buffering,
    prose,
    suppressed,
};

pub const StreamPrinter = struct {
    allocator: std.mem.Allocator,
    tty: bool,
    mode: StreamMode = .buffering,
    prefix: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *StreamPrinter) void {
        self.prefix.deinit(self.allocator);
    }

    pub fn couldBeDirectivePrefix(trimmed: []const u8) bool {
        if (trimmed.len == 0) return true;
        const cands = [_][]const u8{
            "READ_SKILL:",
            "READ_SKILL_REF:",
            "TOOL_CALL:",
        };
        for (cands) |p| {
            if (trimmed.len < p.len and std.mem.startsWith(u8, p, trimmed)) {
                return true;
            }
            if (trimmed.len >= p.len and std.mem.startsWith(u8, trimmed, p)) {
                return true;
            }
        }
        return false;
    }

    pub fn isDirectiveLine(trimmed: []const u8) bool {
        return std.mem.startsWith(u8, trimmed, "READ_SKILL:") or
            std.mem.startsWith(u8, trimmed, "READ_SKILL_REF:") or
            std.mem.startsWith(u8, trimmed, "TOOL_CALL:");
    }

    pub fn onDelta(self: *StreamPrinter, delta: []const u8) void {
        if (delta.len == 0 or self.mode == .suppressed) return;
        switch (self.mode) {
            .buffering => {
                self.prefix.appendSlice(self.allocator, delta) catch return;
                const trimmed = common.trimWhitespace(self.prefix.items);
                if (trimmed.len == 0) return;
                if (isDirectiveLine(trimmed)) {
                    self.mode = .suppressed;
                    return;
                }
                const has_nl = std.mem.indexOfScalar(
                    u8,
                    self.prefix.items,
                    '\n',
                ) != null;
                if (!couldBeDirectivePrefix(trimmed) and
                    (trimmed.len >= 18 or has_nl))
                {
                    self.mode = .prose;
                    tui.clearProgress(self.tty);
                    console.writeAll(linux.STDOUT_FILENO, self.prefix.items);
                    self.prefix.clearRetainingCapacity();
                }
            },
            .prose => {
                if (std.mem.indexOf(u8, delta, "TOOL_CALL:") != null or
                    std.mem.indexOf(u8, delta, "READ_SKILL") != null)
                {
                    self.mode = .suppressed;
                    return;
                }
                console.writeAll(linux.STDOUT_FILENO, delta);
            },
            .suppressed => {},
        }
    }

    pub fn streamedProse(self: *const StreamPrinter) bool {
        return self.mode == .prose;
    }
};

fn streamCallback(ctx: ?*anyopaque, delta: []const u8) void {
    const ptr: *StreamPrinter = @ptrCast(@alignCast(ctx orelse return));
    ptr.onDelta(delta);
}

pub fn printJsonChatTurn(
    allocator: std.mem.Allocator,
    prov: []const u8,
    model_used: []const u8,
    model_reason: []const u8,
    ans: []const u8,
) void {
    const a_esc = common.escapeJsonAlloc(allocator, ans) catch return;
    defer allocator.free(a_esc);
    const p_esc = common.escapeJsonAlloc(allocator, prov) catch return;
    defer allocator.free(p_esc);
    const m_esc = common.escapeJsonAlloc(allocator, model_used) catch return;
    defer allocator.free(m_esc);
    const r_esc = common.escapeJsonAlloc(allocator, model_reason) catch return;
    defer allocator.free(r_esc);
    common.printFmt(
        "{{\"provider\":\"{s}\",\"model\":\"{s}\"," ++
            "\"model_reason\":\"{s}\",\"response\":\"{s}\"}}\n",
        .{ p_esc, m_esc, r_esc, a_esc },
    );
}

fn buildFollowupMessageAlloc(
    allocator: std.mem.Allocator,
    obs_xml: []const u8,
    got_skill: bool,
) ![]u8 {
    if (obs_xml.len > 0 and got_skill) {
        return allocator.print(
            "{s}\nSkills were loaded into <loaded_skills> and tool results " ++
                "are in <observations>. Use them to answer the operator now " ++
                "without repeating executed directives.",
            .{obs_xml},
        );
    }
    if (obs_xml.len > 0) {
        return allocator.print(
            "{s}\nIf <observations> answers the prompt, reply now in plain " ++
                "prose with NO TOOL_CALL lines.",
            .{obs_xml},
        );
    }
    return allocator.dupe(
        u8,
        "Requested skills are now in <loaded_skills>. Answer the operator " ++
            "now without repeating READ_SKILL.",
    );
}

/// Executes one user turn (up to `MAX_CHAT_TURNS` skill/tool rounds) using
/// structured `messages[]` tool history and TTY SSE streaming.
pub fn answerChatTurn(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    question: []const u8,
    thinking_override: ?cfg_mod.ThinkingLevel,
    auto_yes: bool,
    is_once: bool,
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
                "'dsx agent set-key']\n{s}",
            .{st},
        ) catch return;
        defer allocator.free(offline_msg);
        if (json_f) {
            printJsonChatTurn(
                allocator,
                "policy",
                cfg.tierModel(.low),
                cfg_mod.ModelReason.offline_policy.label(),
                offline_msg,
            );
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

    const recent = compact.loadRecentMessagesAlloc(
        allocator,
        sysconfig.AGENT_CHAT_HISTORY_PATH,
        compact.MAX_RECENT_TURNS,
    ) catch &.{};
    defer compact.freeMessages(allocator, recent);

    var turn_msgs: std.ArrayList(llm.ChatTurnMsg) = .empty;
    defer turn_msgs.deinit(allocator);
    for (recent) |m| turn_msgs.append(allocator, m) catch return;

    var owned_turn_strs: std.ArrayList([]u8) = .empty;
    defer {
        for (owned_turn_strs.items) |s| allocator.free(s);
        owned_turn_strs.deinit(allocator);
    }

    var scratchpad = std.ArrayList(u8).empty;
    defer scratchpad.deinit(allocator);
    var loaded_labels = std.ArrayList(u8).empty;
    defer loaded_labels.deinit(allocator);
    var obs = capture.ObsLog{ .allocator = allocator };
    defer obs.deinit();

    const eff_tier = thinking_override orelse cfg.default_thinking;
    var prov_owned: []u8 = allocator.dupe(u8, "") catch return;
    defer allocator.free(prov_owned);
    var model_owned: []u8 = allocator.dupe(u8, "") catch return;
    defer allocator.free(model_owned);
    var reason_owned: []u8 = allocator.dupe(u8, "") catch return;
    defer allocator.free(reason_owned);
    var ans_owned: []u8 = allocator.dupe(u8, "") catch return;
    defer allocator.free(ans_owned);
    var cur_prompt: []u8 = allocator.dupe(u8, question) catch return;
    defer allocator.free(cur_prompt);
    var final_tier: cfg_mod.ThinkingLevel = eff_tier;
    var total_usage: ledger.UsageSummary = .{};
    var printed_stream = false;

    const adapt_xml = sim.loadActiveAdaptationsAlloc(allocator);
    defer if (adapt_xml.len > 0) allocator.free(adapt_xml);

    var turn: usize = 0;
    while (turn < MAX_CHAT_TURNS) : (turn += 1) {
        const ctx_sys = context.buildChatContextForTurnAlloc(
            allocator,
            client,
            question,
            scratchpad.items,
            adapt_xml,
            obs.entries.items.len > 0,
        ) catch (allocator.dupe(u8, "") catch return);
        defer allocator.free(ctx_sys);

        tui.showProgress(
            tty,
            if (turn == 0) "Thinking..." else "Synthesizing answer...",
        );
        var printer = StreamPrinter{ .allocator = allocator, .tty = tty };
        defer printer.deinit();
        const res = (if (tty)
            gateway.queryLocalGatewayStream(
                allocator,
                client,
                ctx_sys,
                turn_msgs.items,
                cur_prompt,
                eff_tier,
                cfg.max_tokens,
                "text",
                &printer,
                streamCallback,
            )
        else
            gateway.queryLocalGatewayWithHistory(
                allocator,
                client,
                ctx_sys,
                turn_msgs.items,
                cur_prompt,
                eff_tier,
                cfg.max_tokens,
                "text",
            )) catch |e| {
            tui.clearProgress(tty);
            common.printApiError("Query agent chat", e);
            return;
        };
        if (!printer.streamedProse()) {
            tui.clearProgress(tty);
        } else {
            console.writeAll(linux.STDOUT_FILENO, "\n");
            printed_stream = true;
        }
        defer res.deinit(allocator);

        const next_prov = allocator.dupe(u8, res.provider) catch return;
        const next_mdl = allocator.dupe(u8, res.model_used) catch {
            allocator.free(next_prov);
            return;
        };
        const next_rsn = allocator.dupe(u8, res.model_reason) catch {
            allocator.free(next_prov);
            allocator.free(next_mdl);
            return;
        };
        const next_ans = allocator.dupe(u8, res.answer) catch {
            allocator.free(next_prov);
            allocator.free(next_mdl);
            allocator.free(next_rsn);
            return;
        };
        allocator.free(prov_owned);
        allocator.free(model_owned);
        allocator.free(reason_owned);
        allocator.free(ans_owned);
        prov_owned = next_prov;
        model_owned = next_mdl;
        reason_owned = next_rsn;
        ans_owned = next_ans;
        final_tier = res.thinking_used;
        total_usage.input_tokens +|= res.usage.input_tokens;
        total_usage.output_tokens +|= res.usage.output_tokens;
        total_usage.total_tokens +|= res.usage.total_tokens;
        total_usage.cost_micros_usd +|= res.usage.cost_micros_usd;
        total_usage.remaining_tokens = res.usage.remaining_tokens;
        total_usage.remaining_cost_micros_usd =
            res.usage.remaining_cost_micros_usd;

        loaded_labels.clearRetainingCapacity();
        const got_skill = context.parseSkillDirectivesAlloc(
            allocator,
            res.answer,
            &scratchpad,
            &loaded_labels,
        );
        if (got_skill and !json_f) {
            tui.printSkillTrace(tty, loaded_labels.items);
        }
        const ran_tools = chat_tools.executeToolDirectives(
            allocator,
            client,
            res.answer,
            turn + 1,
            auto_yes,
            is_once,
            json_f,
            &obs,
        );
        if ((!got_skill and !ran_tools) or turn + 1 == MAX_CHAT_TURNS) break;

        printed_stream = false;
        const u_saved = allocator.dupe(u8, cur_prompt) catch return;
        owned_turn_strs.append(allocator, u_saved) catch {
            allocator.free(u_saved);
            return;
        };
        const a_saved = allocator.dupe(u8, ans_owned) catch return;
        owned_turn_strs.append(allocator, a_saved) catch {
            allocator.free(a_saved);
            return;
        };
        turn_msgs.append(
            allocator,
            .{ .role = "user", .content = u_saved },
        ) catch return;
        turn_msgs.append(allocator, .{
            .role = "assistant",
            .content = a_saved,
        }) catch return;

        const obs_xml = obs.formatContextAlloc() catch
            (allocator.dupe(u8, "") catch return);
        defer allocator.free(obs_xml);
        const next_p = buildFollowupMessageAlloc(
            allocator,
            obs_xml,
            got_skill,
        ) catch return;
        allocator.free(cur_prompt);
        cur_prompt = next_p;
    }

    compact.appendTurn(
        allocator,
        sysconfig.AGENT_CHAT_HISTORY_PATH,
        question,
        ans_owned,
        common.nowUnixSec(),
    ) catch {};
    _ = compact.compactIfNeeded(allocator, client, .{}) catch 0;
    if (json_f) {
        printJsonChatTurn(
            allocator,
            prov_owned,
            model_owned,
            reason_owned,
            ans_owned,
        );
    } else {
        if (!printed_stream) {
            const ren = tui.renderMarkdownAlloc(
                allocator,
                ans_owned,
                tty,
            ) catch ans_owned;
            defer if (ren.ptr != ans_owned.ptr) allocator.free(ren);
            common.printFmt("{s}\n", .{ren});
        }
        tui.printUsageFooter(
            tty,
            prov_owned,
            model_owned,
            reason_owned,
            final_tier,
            total_usage,
        );
    }
}

test "agent/chat/turn: detects directive prefixes vs streamed prose" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(StreamPrinter.couldBeDirectivePrefix("TOOL_"));
    try t.expect(
        StreamPrinter.isDirectiveLine("TOOL_CALL: {\"tool\":\"list\"}"),
    );
    try t.expect(!StreamPrinter.couldBeDirectivePrefix("Yes, canary-1 is"));

    var sp = StreamPrinter{ .allocator = t.allocator, .tty = false };
    defer sp.deinit();
    sp.onDelta("TOOL_CALL: ");
    sp.onDelta("{\"tool\":\"dsx_inspect\"}\n");
    try t.expectEqual(StreamMode.suppressed, sp.mode);

    const fu = try buildFollowupMessageAlloc(t.allocator, "<obs/>", false);
    defer t.allocator.free(fu);
    try t.expect(std.mem.indexOf(u8, fu, "<obs/>") != null);
}
