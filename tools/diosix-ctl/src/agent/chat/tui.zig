// Interactive Slash Command Dispatcher & Exit Recognition for Agent Chat.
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
const net_http = @import("../../net/http.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const admin = @import("../admin.zig");
const cfg_mod = @import("../config.zig");
const sim = @import("../sim.zig");
const skills = @import("../skills.zig");
const compact = @import("compact.zig");
pub const render = @import("render.zig");

pub const showProgress = render.showProgress;
pub const clearProgress = render.clearProgress;
pub const printSkillTrace = render.printSkillTrace;
pub const printUsageFooter = render.printUsageFooter;
pub const printWelcomeBanner = render.printWelcomeBanner;
pub const formatSupervisorStatusAlloc = render.formatSupervisorStatusAlloc;
pub const renderMarkdownAlloc = render.renderMarkdownAlloc;

const ExitToken = enum {
    exit,
    quit,
    @":q",
    @"/exit",
    @"/quit",
    @"/q",
};

const SlashCmd = enum {
    @"/help",
    @"/?",
    @"/status",
    @"/models",
    @"/skills",
    @"/skill",
    @"/contract",
    @"/board",
    @"/sim",
    @"/thinking",
    @"/compact",
    @"/clear",
    @"/set-key",
    @"/clear-key",
};

/// Returns `true` when `trimmed` is any supported exit/quit command.
pub fn isExitCommand(trimmed: []const u8) bool {
    if (trimmed.len == 0 or trimmed.len > 16) return false;
    var buf: [16]u8 = undefined;
    const low = std.ascii.lowerString(buf[0..trimmed.len], trimmed);
    return std.meta.stringToEnum(ExitToken, low) != null;
}

fn handleBoardSlash(allocator: std.mem.Allocator, arg: []const u8) void {
    const lo = ssh.parseIpv4("127.0.0.1") orelse return;
    if (arg.len > 0 and !common.isValidVmIdentifier(arg)) {
        common.printStr("Invalid board topic.\n");
        return;
    }
    const url = if (arg.len > 0)
        (allocator.print("/v1/messages?topic={s}", .{arg}) catch return)
    else
        (allocator.dupe(u8, "/v1/messages") catch return);
    defer allocator.free(url);
    const resp = net_http.httpClientRequest(
        allocator,
        lo,
        sysconfig.DEFAULT_BOARD_PORT,
        "GET",
        url,
        null,
        "",
        32 * 1024,
    ) catch {
        common.printStr("Message board (:8485) unavailable.\n");
        return;
    };
    defer resp.deinit(allocator);
    if (resp.status != 200 or resp.body.len <= 2) {
        common.printStr("No matching board messages.\n");
        return;
    }
    common.printFmt("{s}\n", .{resp.body});
}

/// Executes `/help`, `/status`, `/skills`, `/skill`, `/contract`, `/board`,
/// `/thinking`, or `/clear`. Returns `true` when input started with `/`.
pub fn tryHandleSlashCommand(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    trimmed: []const u8,
    session_thinking: *?cfg_mod.ThinkingLevel,
) bool {
    if (trimmed.len == 0 or trimmed[0] != '/') return false;
    const tty = console.isTty(linux.STDOUT_FILENO);
    const sp = std.mem.indexOfAny(u8, trimmed, " \t");
    const cmd_str = if (sp) |idx| trimmed[0..idx] else trimmed;
    const arg = if (sp) |idx|
        common.trimWhitespace(trimmed[idx + 1 ..])
    else
        "";

    const cmd = std.meta.stringToEnum(SlashCmd, cmd_str) orelse {
        common.printFmt(
            "Unknown command '{s}'. Type /help for commands.\n",
            .{cmd_str},
        );
        return true;
    };
    switch (cmd) {
        .@"/help", .@"/?" => common.printStr(
            \\Commands:
            \\  /status              Show node provider, quota, charter & VMs
            \\  /models              Show cached or probed BYOM tier models
            \\  /skills              List available agentskills.io skills
            \\  /skill <name> [ref]  Inspect a skill body or reference file
            \\  /contract            Audit active Charter & [contract.*]
            \\  /board [topic]       Inspect recent :8485 board events
            \\  /sim [show|evolve]   Inspect or evolve Self-Improvement Memory
            \\  /thinking [tier]     View or set minimal|low|medium|high
            \\  /set-key [key]       Set OpenRouter/BYOM key interactively
            \\  /clear-key           Remove stored root key & model cache
            \\  /compact             Summarize and fold older chat turns
            \\  /clear               Clear screen and chat history
            \\  quit | exit | :q     Leave Diosix Agent Chat
            \\
        ),
        .@"/status" => {
            const st = formatSupervisorStatusAlloc(
                allocator,
                client,
                session_thinking.*,
            ) catch return true;
            defer allocator.free(st);
            const ren = renderMarkdownAlloc(allocator, st, tty) catch
                return true;
            defer allocator.free(ren);
            common.printFmt("{s}\n", .{ren});
        },
        .@"/models" => admin.models.printTuiModelsSummary(allocator, client),
        .@"/skills" => {
            const items = skills.listSkills(allocator, null) catch return true;
            defer skills.freeSkills(allocator, items);
            if (items.len == 0) {
                common.printStr("No agent skills found.\n");
                return true;
            }
            for (items) |s| {
                common.printFmt(
                    "  {s:<32} [{s:<7}] {s}\n",
                    .{ s.name, @tagName(s.source), s.description },
                );
            }
        },
        .@"/skill" => {
            if (arg.len == 0) {
                common.printStr("Usage: /skill <name> [references/file.md]\n");
                return true;
            }
            const sub_sp = std.mem.indexOfAny(u8, arg, " \t");
            const sk_name = if (sub_sp) |i| arg[0..i] else arg;
            const ref_opt: ?[]const u8 = if (sub_sp) |i|
                common.trimWhitespace(arg[i + 1 ..])
            else
                null;
            if (ref_opt) |sub| {
                const ref_d = skills.readSkillRefFromDirs(
                    allocator,
                    sysconfig.BUILTIN_SKILLS_DIR,
                    sysconfig.MISSION_SKILLS_DIR,
                    sk_name,
                    sub,
                    null,
                ) catch |e| {
                    common.printApiError("Read skill reference", e);
                    return true;
                };
                defer allocator.free(ref_d);
                const r = renderMarkdownAlloc(allocator, ref_d, tty) catch
                    return true;
                defer allocator.free(r);
                common.printFmt("{s}\n", .{r});
            } else {
                var sk = skills.readSkillFromDirs(
                    allocator,
                    sysconfig.BUILTIN_SKILLS_DIR,
                    sysconfig.MISSION_SKILLS_DIR,
                    sk_name,
                    null,
                ) catch |e| {
                    common.printApiError("Read agent skill", e);
                    return true;
                };
                defer sk.deinit(allocator);
                const r = renderMarkdownAlloc(allocator, sk.body, tty) catch
                    return true;
                defer allocator.free(r);
                common.printFmt("{s}\n", .{r});
            }
        },
        .@"/contract" => {
            if (charter_ops.loadActiveCharterFile()) |act| {
                const audit = charter_mod.contract.evaluatePrincipalContract(
                    allocator,
                    client,
                    &act,
                );
                common.printFmt(
                    "Charter {s} v{d}: {s} ({s})\n{s}\n",
                    .{
                        act.id(),
                        act.version,
                        if (audit.fulfilled) "FULFILLED" else "BREACHED",
                        audit.reasonCode(),
                        audit.details(),
                    },
                );
            } else {
                common.printStr("No Charter currently deployed.\n");
            }
            handleBoardSlash(allocator, "contract");
        },
        .@"/board" => handleBoardSlash(allocator, arg),
        .@"/sim" => sim.handleTuiSimSlash(allocator, client, arg),
        .@"/thinking" => {
            if (arg.len == 0) {
                const cur = if (session_thinking.*) |t|
                    @tagName(t)
                else
                    "default";
                common.printFmt("Session thinking tier: {s}\n", .{cur});
                return true;
            }
            if (cfg_mod.parseThinkingLevel(arg)) |lvl| {
                session_thinking.* = lvl;
                common.printFmt(
                    "Thinking tier set to '{s}'.\n",
                    .{@tagName(lvl)},
                );
            } else {
                common.printStr(
                    "Invalid tier (expected minimal|low|medium|high).\n",
                );
            }
        },
        .@"/compact" => {
            const n = compact.compactTurns(
                allocator,
                client,
                .{},
                0,
                true,
            ) catch |e| {
                common.printApiError("Compact chat history", e);
                return true;
            };
            if (n == 0) {
                common.printStr("Nothing new to compact.\n");
            } else {
                common.printFmt(
                    "Compacted {d} turn(s) into {s}.\n",
                    .{ n, sysconfig.AGENT_CHAT_SUMMARY_PATH },
                );
            }
        },
        .@"/set-key" => {
            if (arg.len > 0) {
                const az = allocator.dupeSentinel(u8, arg, 0) catch return true;
                defer {
                    std.crypto.secureZero(u8, az);
                    allocator.free(az);
                }
                const cargs = [_][*:0]const u8{ "set-key", "--key", az.ptr };
                admin.cmdSetKey(allocator, client, &cargs, false);
            } else {
                const cargs = [_][*:0]const u8{"set-key"};
                admin.cmdSetKey(allocator, client, &cargs, false);
            }
        },
        .@"/clear-key" => admin.cmdClearKey(client, false),
        .@"/clear" => {
            var z_buf: [common.MAX_PATH_LEN]u8 = undefined;
            if (common.toPathZ(sysconfig.AGENT_CHAT_HISTORY_PATH, &z_buf)) |z| {
                _ = linux.unlink(z.ptr);
            }
            if (common.toPathZ(sysconfig.AGENT_CHAT_SUMMARY_PATH, &z_buf)) |z| {
                _ = linux.unlink(z.ptr);
            }
            if (tty) console.writeAll(linux.STDOUT_FILENO, "\x1b[2J\x1b[H");
            printWelcomeBanner(allocator, client, session_thinking.*);
        },
    }
    return true;
}

test "agent/chat/tui: exit matching and slash command routing" {
    _ = render;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isExitCommand("quit"));
    try t.expect(isExitCommand("EXIT"));
    try t.expect(isExitCommand(":q"));
    try t.expect(isExitCommand("/quit"));
    try t.expect(!isExitCommand("status"));

    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    var tier: ?cfg_mod.ThinkingLevel = null;
    try t.expect(!tryHandleSlashCommand(t.allocator, &client, "hello", &tier));
    try t.expect(
        tryHandleSlashCommand(t.allocator, &client, "/thinking high", &tier),
    );
    try t.expectEqual(cfg_mod.ThinkingLevel.high, tier.?);
    try t.expectEqual(
        SlashCmd.@"/sim",
        std.meta.stringToEnum(SlashCmd, "/sim").?,
    );
}
