// Interactive SSH Agent Chat & agentskills.io Inspection CLI Commands.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const charter_mod = @import("../charter.zig");
const charter_ops = @import("../charter/ops.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const registry = @import("../registry.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");
const admin = @import("admin.zig");
const cfg_mod = @import("config.zig");
const gateway = @import("gateway.zig");
const skills = @import("skills.zig");

const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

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
    var out = std.ArrayList(u8).empty;
    errdefer out.deinit(allocator);

    if (charter_ops.loadActiveCharterFile()) |active| {
        const audit = charter_mod.contract.evaluatePrincipalContract(
            allocator,
            client,
            &active,
        );
        const ln = try allocator.print(
            "Charter: {s} v{d} (goal: {s})\n" ++
                "Contract: {s} ({s}) - {s}\n",
            .{
                active.id(),
                active.version,
                active.goal(),
                if (audit.fulfilled) "FULFILLED" else "BREACHED",
                audit.reasonCode(),
                audit.details(),
            },
        );
        defer allocator.free(ln);
        try out.appendSlice(allocator, ln);
    } else {
        try out.appendSlice(allocator, "Charter: none deployed\n");
    }

    if (common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |reg| {
        defer common.unmapBinaryFile(reg);
        var cnt: usize = 0;
        var it = registry.GuestRegistryIter.init(reg);
        while (it.next()) |_| cnt += 1;
        const gl = try allocator.print("Child VMs registered: {d}\n", .{cnt});
        defer allocator.free(gl);
        try out.appendSlice(allocator, gl);
    } else |_| {}

    const lo_ip = ssh.parseIpv4("127.0.0.1") orelse 0;
    if (lo_ip != 0) {
        if (net_http.httpClientRequest(
            allocator,
            lo_ip,
            sysconfig.DEFAULT_BOARD_PORT,
            "GET",
            "/v1/messages?topic=contract",
            null,
            "",
            16 * 1024,
        )) |resp| {
            defer resp.deinit(allocator);
            if (resp.status == 200 and resp.body.len > 2) {
                const clip = @min(resp.body.len, 1024);
                try out.appendSlice(allocator, "Contract board events: ");
                try out.appendSlice(allocator, resp.body[0..clip]);
                try out.append(allocator, '\n');
            }
        } else |_| {}
    }

    if (skills.listSkills(allocator, null)) |items| {
        defer skills.freeSkills(allocator, items);
        if (items.len > 0) {
            const xml = try skills.renderAvailableSkillsXml(allocator, items);
            defer allocator.free(xml);
            try out.appendSlice(allocator, xml);
            try out.append(allocator, '\n');
        }
    } else |_| {}

    return out.toOwnedSlice(allocator);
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

fn answerChatTurn(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    question: []const u8,
    json_f: bool,
) void {
    const ctx_sys = buildChatContextAlloc(allocator, client) catch
        (allocator.dupe(u8, "") catch return);
    defer allocator.free(ctx_sys);

    var cfg = cfg_mod.loadAgentConfig(allocator, net_http.isHasParent(client));
    defer cfg.deinit();

    var prov_used: []const u8 = @tagName(cfg.resolved_provider);
    var ans_owned: []u8 = undefined;
    if (cfg.resolved_provider == .policy) {
        ans_owned = allocator.print(
            "Diosix Supervisor Status:\n{s}",
            .{ctx_sys},
        ) catch return;
    } else {
        const res = gateway.queryLocalGatewayOrDirect(
            allocator,
            client,
            ctx_sys,
            question,
            cfg.default_thinking,
            512,
            "text",
        ) catch |e| {
            common.printApiError("Query agent chat", e);
            return;
        };
        defer res.deinit(allocator);
        prov_used = res.provider;
        ans_owned = allocator.dupe(u8, res.answer) catch return;
    }
    defer allocator.free(ans_owned);
    appendChatHistory(allocator, question, ans_owned);

    if (json_f) {
        const a_esc = common.escapeJsonAlloc(allocator, ans_owned) catch return;
        defer allocator.free(a_esc);
        const p_esc = common.escapeJsonAlloc(allocator, prov_used) catch return;
        defer allocator.free(p_esc);
        common.printFmt(
            "{{\"provider\":\"{s}\",\"response\":\"{s}\"}}\n",
            .{ p_esc, a_esc },
        );
    } else {
        common.printFmt("{s}\n", .{ans_owned});
    }
}

fn readStdinLine(buf: []u8) ?[]const u8 {
    var len: usize = 0;
    while (len < buf.len) {
        var ch: [1]u8 = undefined;
        const rc: isize = @bitCast(linux.read(0, &ch, 1));
        if (rc == E_INTR) continue;
        if (rc <= 0) return if (len == 0) null else buf[0..len];
        if (ch[0] == '\n') return buf[0..len];
        if (ch[0] != '\r') {
            buf[len] = ch[0];
            len += 1;
        }
    }
    return buf[0..len];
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
        answerChatTurn(allocator, client, msg, json_f);
        return;
    }

    common.printStr(
        "Diosix Agent Chat (type 'exit' or Ctrl-D to quit).\n",
    );
    var line_buf: [2048]u8 = undefined;
    while (true) {
        common.printStr("diosix> ");
        const raw = readStdinLine(&line_buf) orelse break;
        const trimmed = common.trimWhitespace(raw);
        if (trimmed.len == 0) continue;
        if (std.mem.eql(u8, trimmed, "exit") or
            std.mem.eql(u8, trimmed, "/quit"))
        {
            break;
        }
        answerChatTurn(allocator, client, trimmed, json_f);
    }
}

test "agent/chat: builds supervisor context on mock client" {
    std.testing.refAllDecls(@This());
    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const ctx = try buildChatContextAlloc(std.testing.allocator, &client);
    defer std.testing.allocator.free(ctx);
    try std.testing.expect(std.mem.indexOf(u8, ctx, "Charter:") != null);
}
