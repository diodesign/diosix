// Framed Banner, Clean Supervisor Status Card & Markdown Styler for Chat.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const charter_mod = @import("../../charter.zig");
const charter_ops = @import("../../charter/ops.zig");
const common = @import("../../common.zig");
const console = @import("../../console.zig");
const registry = @import("../../registry.zig");
const sysconfig = @import("../../sysconfig.zig");
const cfg_mod = @import("../config.zig");
const ledger = @import("../ledger.zig");
const skills = @import("../skills.zig");

const ANSI_RESET = "\x1b[0m";
const ANSI_BOLD = "\x1b[1m";
const ANSI_DIM = "\x1b[2m";
const ANSI_CYAN = "\x1b[36m";
const ANSI_GREEN = "\x1b[32m";
const ANSI_YELLOW = "\x1b[33m";
const ANSI_BOLD_CYAN = "\x1b[1;36m";

pub fn showProgress(tty: bool, msg: []const u8) void {
    if (!tty) return;
    common.printFmt("\r\x1b[2K{s}⟳ {s}{s}", .{ ANSI_DIM, msg, ANSI_RESET });
}

pub fn clearProgress(tty: bool) void {
    if (!tty) return;
    common.printStr("\r\x1b[2K");
}

pub fn printSkillTrace(tty: bool, loaded_label: []const u8) void {
    if (loaded_label.len == 0) return;
    if (tty) {
        common.printFmt(
            "  {s}↳ Loaded {s}{s}\n",
            .{ ANSI_DIM, loaded_label, ANSI_RESET },
        );
    } else {
        common.printFmt("[Loaded skills: {s}]\n", .{loaded_label});
    }
}

pub fn printUsageFooter(
    tty: bool,
    provider: []const u8,
    model_used: []const u8,
    model_reason: []const u8,
    tier: cfg_mod.ThinkingLevel,
    u: ledger.UsageSummary,
) void {
    const cost_c = u.cost_micros_usd / 100;
    const rem_c = u.remaining_cost_micros_usd / 10_000;
    const m_disp = if (model_used.len > 0) model_used else provider;
    const show_rsn = model_reason.len > 0 and
        !std.mem.eql(u8, model_reason, "default");
    const r_open: []const u8 = if (show_rsn) " (" else "";
    const r_mid: []const u8 = if (show_rsn) model_reason else "";
    const r_close: []const u8 = if (show_rsn) ")" else "";
    if (tty) {
        common.printFmt(
            "  {s}[{s}{s}{s}{s} · {s} · {d} tok · ${d}.{d:0>4} · " ++
                "rem ${d}.{d:0>2}]{s}\n",
            .{
                ANSI_DIM,
                m_disp,
                r_open,
                r_mid,
                r_close,
                @tagName(tier),
                u.total_tokens,
                cost_c / 10_000,
                cost_c % 10_000,
                rem_c / 100,
                rem_c % 100,
                ANSI_RESET,
            },
        );
    } else {
        common.printFmt(
            "[{s}{s}{s}{s} · {s} · {d} tok]\n",
            .{ m_disp, r_open, r_mid, r_close, @tagName(tier), u.total_tokens },
        );
    }
}

fn countChildVms() usize {
    const reg = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return 0;
    defer common.unmapBinaryFile(reg);
    var cnt: usize = 0;
    var it = registry.GuestRegistryIter.init(reg);
    while (it.next()) |e| {
        if (e.cid >= common.CID_FIRST_CHILD) cnt += 1;
    }
    return cnt;
}

fn writeBoxLine(box_inner: usize, line: []const u8) void {
    var cp_cnt: usize = 0;
    var vis_end: usize = line.len;
    var it = std.unicode.Utf8View.initUnchecked(line).iterator();
    while (it.nextCodepointSlice()) |cp| {
        if (cp_cnt >= box_inner) {
            vis_end = @intFromPtr(cp.ptr) - @intFromPtr(line.ptr);
            break;
        }
        cp_cnt += 1;
    }
    const pad: usize = if (cp_cnt < box_inner) box_inner - cp_cnt else 0;
    common.printFmt(
        "{s}│{s} {s}",
        .{ ANSI_CYAN, ANSI_RESET, line[0..vis_end] },
    );
    var k: usize = 0;
    while (k < pad) : (k += 1) common.printStr(" ");
    common.printFmt(" {s}│{s}\n", .{ ANSI_CYAN, ANSI_RESET });
}

fn printBannerBorder(box_inner: usize, top: bool, title: []const u8) void {
    const total = box_inner + 2;
    common.printStr(ANSI_CYAN);
    common.printStr(if (top) "╭" else "╰");
    if (top and title.len + 4 <= total) {
        common.printStr("─ ");
        common.printStr(ANSI_BOLD);
        common.printStr(title);
        common.printStr(ANSI_RESET);
        common.printStr(ANSI_CYAN);
        common.printStr(" ");
        var i: usize = title.len + 3;
        while (i < total) : (i += 1) common.printStr("─");
    } else {
        var i: usize = 0;
        while (i < total) : (i += 1) common.printStr("─");
    }
    common.printStr(if (top) "╮\n" else "╯\n");
    common.printStr(ANSI_RESET);
}

/// Renders startup header frame showing provider, quota, charter, and hints.
pub fn printWelcomeBanner(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    session_thinking: ?cfg_mod.ThinkingLevel,
) void {
    const tty = console.isTty(linux.STDOUT_FILENO);
    const has_p = @import("../../net/http.zig").isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();

    const eff_tier = session_thinking orelse cfg.default_thinking;
    const q = ledger.queryQuotaView(
        allocator,
        client,
        &cfg,
        has_p,
        common.CID_PARENT,
        null,
    ) catch ledger.QuotaView{};
    const sk_list = skills.listSkills(allocator, null) catch null;
    defer if (sk_list) |l| skills.freeSkills(allocator, l);
    const sk_cnt: usize = if (sk_list) |l| l.len else 0;
    const vm_cnt = countChildVms();

    const ch_badge: []const u8 = if (charter_ops.loadActiveCharterFile()) |act|
        if (charter_mod.contract.evaluatePrincipalContract(
            allocator,
            client,
            &act,
        ).fulfilled) "charter FULFILLED" else "charter BREACHED"
    else
        "charter none";

    const rem_c = q.remaining_cost_micros / 10_000;
    const l1 = if (cfg.resolved_provider == .policy)
        allocator.dupe(u8, "Mode: offline policy (deterministic status)") catch
            return
    else
        allocator.print(
            "Model: {s} · {s} ({s}) · tier {s}",
            .{
                @tagName(cfg.resolved_provider),
                cfg.tierModel(eff_tier),
                cfg.tierReason(eff_tier).label(),
                @tagName(eff_tier),
            },
        ) catch return;
    defer allocator.free(l1);
    const l2 = allocator.print(
        "Fleet: {d} child VM(s) · {s} · {d} skills",
        .{ vm_cnt, ch_badge, sk_cnt },
    ) catch return;
    defer allocator.free(l2);
    const l3 = allocator.print(
        "Quota: {d} tok remaining · ${d}.{d:0>2} remaining",
        .{ q.remaining_tokens, rem_c / 100, rem_c % 100 },
    ) catch return;
    defer allocator.free(l3);
    const l4 =
        "/help · /status · /models · /skills · /thinking · quit";

    if (!tty) {
        common.printFmt("Diosix Agent ({s} | {s})\n", .{ l1, l2 });
        return;
    }

    const cols: usize = @min(console.getTerminalCols(), 78);
    const inner = cols -| 4;
    printBannerBorder(inner, true, "Diosix Agent");
    writeBoxLine(inner, l1);
    writeBoxLine(inner, l2);
    writeBoxLine(inner, l3);
    writeBoxLine(inner, l4);
    printBannerBorder(inner, false, "");

    if (cfg.resolved_provider == .policy) {
        common.printFmt(
            "{s}Tip: Add OPENROUTER_API_KEY=... to host .diosixrc or run " ++
                "'dsx agent set-key' (or '/set-key').{s}\n",
            .{ ANSI_YELLOW, ANSI_RESET },
        );
    }
}

/// Builds a concise human-readable supervisor status card (never emits raw
/// `<available_skills>` XML or LLM system prompt directives).
pub fn formatSupervisorStatusAlloc(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    session_thinking: ?cfg_mod.ThinkingLevel,
) ![]u8 {
    const has_p = @import("../../net/http.zig").isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    const q = ledger.queryQuotaView(
        allocator,
        client,
        &cfg,
        has_p,
        common.CID_PARENT,
        null,
    ) catch ledger.QuotaView{};
    const eff_tier = session_thinking orelse cfg.default_thinking;

    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, "## Supervisor Status\n");

    const pl = if (cfg.resolved_provider == .policy)
        try allocator.dupe(
            u8,
            "- Provider: offline policy (no API key configured)\n",
        )
    else
        try allocator.print(
            "- Provider: {s} (`{s}`, thinking `{s}` — {s})\n",
            .{
                @tagName(cfg.resolved_provider),
                cfg.tierModel(eff_tier),
                @tagName(eff_tier),
                cfg.tierReason(eff_tier).label(),
            },
        );
    defer allocator.free(pl);
    try out.appendSlice(allocator, pl);

    const rem_c = q.remaining_cost_micros / 10_000;
    const ql = try allocator.print(
        "- Gateway quota: {d} / {d} tokens remaining (${d}.{d:0>2} rem)\n",
        .{ q.remaining_tokens, q.max_tokens, rem_c / 100, rem_c % 100 },
    );
    defer allocator.free(ql);
    try out.appendSlice(allocator, ql);

    if (charter_ops.loadActiveCharterFile()) |act| {
        const audit = charter_mod.contract.evaluatePrincipalContract(
            allocator,
            client,
            &act,
        );
        const cl = try allocator.print(
            "- Charter: `{s}` v{d} — contract **{s}** ({s})\n",
            .{
                act.id(),
                act.version,
                if (audit.fulfilled) "FULFILLED" else "BREACHED",
                audit.reasonCode(),
            },
        );
        defer allocator.free(cl);
        try out.appendSlice(allocator, cl);
    } else {
        try out.appendSlice(allocator, "- Charter: none deployed\n");
    }

    var child_buf = std.ArrayList(u8).empty;
    defer child_buf.deinit(allocator);
    var child_cnt: usize = 0;
    if (common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |reg| {
        defer common.unmapBinaryFile(reg);
        var it = registry.GuestRegistryIter.init(reg);
        while (it.next()) |e| {
            if (e.cid < common.CID_FIRST_CHILD) continue;
            child_cnt += 1;
            const item = try allocator.print(
                "{s}{s}(cid={d}, ip={s})",
                .{ if (child_cnt > 1) ", " else "", e.name, e.cid, e.ip },
            );
            defer allocator.free(item);
            if (child_buf.items.len + item.len < 240) {
                try child_buf.appendSlice(allocator, item);
            }
        }
    } else |_| {}

    const vl = if (child_cnt == 0)
        try allocator.dupe(u8, "- Child VMs: 0 running\n")
    else
        try allocator.print(
            "- Child VMs ({d}): {s}\n",
            .{ child_cnt, child_buf.items },
        );
    defer allocator.free(vl);
    try out.appendSlice(allocator, vl);

    var bi_cnt: usize = 0;
    var mi_cnt: usize = 0;
    if (skills.listSkills(allocator, null)) |sks| {
        defer skills.freeSkills(allocator, sks);
        for (sks) |s| {
            if (s.source == .builtin) bi_cnt += 1 else mi_cnt += 1;
        }
    } else |_| {}
    const sl = try allocator.print(
        "- Skills loaded: {d} built-in, {d} mission (`/skills` to inspect)",
        .{ bi_cnt, mi_cnt },
    );
    defer allocator.free(sl);
    try out.appendSlice(allocator, sl);
    return out.toOwnedSlice(allocator);
}

fn appendStyledInline(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    line: []const u8,
) !void {
    var i: usize = 0;
    while (i < line.len) {
        if (line[i] == '`') {
            if (std.mem.indexOfScalarPos(u8, line, i + 1, '`')) |end| {
                try out.appendSlice(allocator, ANSI_CYAN);
                try out.appendSlice(allocator, line[i + 1 .. end]);
                try out.appendSlice(allocator, ANSI_RESET);
                i = end + 1;
                continue;
            }
        }
        if (i + 1 < line.len and line[i] == '*' and line[i + 1] == '*') {
            if (std.mem.indexOfPos(u8, line, i + 2, "**")) |end| {
                try out.appendSlice(allocator, ANSI_BOLD);
                try out.appendSlice(allocator, line[i + 2 .. end]);
                try out.appendSlice(allocator, ANSI_RESET);
                i = end + 2;
                continue;
            }
        }
        try out.append(allocator, line[i]);
        i += 1;
    }
}

/// Applies clean ANSI formatting to Markdown responses when `color_tty` is set.
pub fn renderMarkdownAlloc(
    allocator: std.mem.Allocator,
    text: []const u8,
    color_tty: bool,
) ![]u8 {
    if (!color_tty) return allocator.dupe(u8, text);
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);
    var in_code = false;
    var it = std.mem.splitScalar(u8, text, '\n');
    var first = true;
    while (it.next()) |raw| {
        if (!first) try out.append(allocator, '\n');
        first = false;
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.startsWith(u8, line, "```")) {
            in_code = !in_code;
            continue;
        }
        if (in_code) {
            try out.appendSlice(allocator, "  ");
            try out.appendSlice(allocator, ANSI_DIM);
            try out.appendSlice(allocator, "│ ");
            try out.appendSlice(allocator, ANSI_RESET);
            try out.appendSlice(allocator, ANSI_GREEN);
            try out.appendSlice(allocator, line);
            try out.appendSlice(allocator, ANSI_RESET);
        } else if (std.mem.startsWith(u8, line, "### ") or
            std.mem.startsWith(u8, line, "## ") or
            std.mem.startsWith(u8, line, "# "))
        {
            const sp = std.mem.indexOfScalar(u8, line, ' ').?;
            try out.appendSlice(allocator, ANSI_BOLD_CYAN);
            try out.appendSlice(allocator, line[sp + 1 ..]);
            try out.appendSlice(allocator, ANSI_RESET);
        } else if (std.mem.startsWith(u8, line, "- ") or
            std.mem.startsWith(u8, line, "* "))
        {
            try out.appendSlice(allocator, "  • ");
            try appendStyledInline(allocator, &out, line[2..]);
        } else {
            try appendStyledInline(allocator, &out, line);
        }
    }
    return out.toOwnedSlice(allocator);
}

test "agent/chat/render: clean supervisor status and markdown styling" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const st = try formatSupervisorStatusAlloc(alloc, &client, .low);
    defer alloc.free(st);
    try t.expect(std.mem.indexOf(u8, st, "Supervisor Status") != null);
    try t.expect(std.mem.indexOf(u8, st, "<available_skills>") == null);
    try t.expect(std.mem.indexOf(u8, st, "READ_SKILL:") == null);

    const md = "## Heading\n- Run `dsx host info` **now**\n```\nok\n```";
    const ren = try renderMarkdownAlloc(alloc, md, true);
    defer alloc.free(ren);
    try t.expect(std.mem.indexOf(u8, ren, ANSI_BOLD_CYAN) != null);
    try t.expect(std.mem.indexOf(u8, ren, "• Run ") != null);
    try t.expect(std.mem.indexOf(u8, ren, ANSI_GREEN) != null);
}
