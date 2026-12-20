// Interactive Chat Tool Execution (`dsx_inspect`, `read_file`, & Gated Ops).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const console = @import("../../console.zig");
const actions = @import("../autonomy/actions.zig");
const capture = @import("../autonomy/capture.zig");
pub const inspect = @import("tools/inspect.zig");

pub const isSafeInspectArgv = inspect.isSafeInspectArgv;
pub const runDsxInspect = inspect.runDsxInspect;

const MAX_TOOLS_PER_TURN: usize = 4;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const ChatToolKind = enum {
    dsx_inspect,
    read_file,
    write_file,
    install_pkg,
    spawn_vm,
    stop_vm,
    run_cmd,
    sync_http,
    report_board,
    delegate_task,
    child_ctrl,
    grant_quota,
};

pub const ChatToolCallJson = struct {
    tool: []const u8 = "",
    action: []const u8 = "",
    op: []const u8 = "",
    path: []const u8 = "",
    content: []const u8 = "",
    package: []const u8 = "",
    pkg: []const u8 = "",
    name: []const u8 = "",
    image: []const u8 = "",
    ram: []const u8 = "192M",
    mode: []const u8 = "",
    net: []const u8 = "",
    target: []const u8 = "",
    cmd: []const u8 = "",
    ctrl_op: []const u8 = "",
    unit: []const u8 = "",
    argv: []const []const u8 = &.{},
    from_vm: []const u8 = "",
    to_vm: []const u8 = "",
    port: u16 = 8088,
    key: []const u8 = "",
    tokens: []const u8 = "",
    budget_usd: []const u8 = "",
    max_thinking: []const u8 = "",
    topic: []const u8 = "",
    body: []const u8 = "",
    reason: []const u8 = "",
    target_cid: usize = 0,
    leaf: bool = true,
    delegate_stake: bool = false,
};

pub fn isReadOnlyTool(kind: ChatToolKind) bool {
    return switch (kind) {
        .dsx_inspect, .read_file => true,
        else => false,
    };
}

fn toTaskAction(op: []const u8, c: ChatToolCallJson) actions.TaskActionJson {
    return .{
        .action = op,
        .path = c.path,
        .content = c.content,
        .package = c.package,
        .pkg = c.pkg,
        .name = c.name,
        .image = c.image,
        .ram = c.ram,
        .mode = c.mode,
        .net = c.net,
        .target = c.target,
        .cmd = c.cmd,
        .ctrl_op = c.ctrl_op,
        .unit = c.unit,
        .argv = c.argv,
        .from_vm = c.from_vm,
        .to_vm = c.to_vm,
        .port = c.port,
        .key = c.key,
        .tokens = c.tokens,
        .budget_usd = c.budget_usd,
        .max_thinking = c.max_thinking,
        .topic = c.topic,
        .body = c.body,
        .reason = c.reason,
        .target_cid = c.target_cid,
        .leaf = c.leaf,
        .delegate_stake = c.delegate_stake,
    };
}

/// Formats the operator confirmation prompt showing the FULL TTY-sanitized
/// tool JSON payload so no mutating argument is hidden (DSX-093).
pub fn formatMutatingConfirmPromptAlloc(
    allocator: std.mem.Allocator,
    op: []const u8,
    raw_tool_json: []const u8,
) ![]u8 {
    const safe_js = try common.sanitizeForTtyAlloc(allocator, raw_tool_json);
    defer allocator.free(safe_js);
    const safe_op = try common.sanitizeForTtyAlloc(allocator, op);
    defer allocator.free(safe_op);
    return allocator.print(
        "\n[confirm mutating tool] {s}\n  args: {s}\n" ++
            "Execute '{s}' with the exact arguments above? [y/N]: ",
        .{ safe_op, safe_js, safe_op },
    );
}

fn readConfirmYes(fd: linux.fd_t) bool {
    var buf: [32]u8 = undefined;
    var n: usize = 0;
    while (n < buf.len) {
        var ch: [1]u8 = undefined;
        const r: isize = @bitCast(linux.read(fd, &ch, 1));
        if (r < 0) {
            if (r == E_INTR) continue;
            break;
        }
        if (r == 0 or ch[0] == '\n') break;
        buf[n] = ch[0];
        n += 1;
    }
    const ans = common.trimWhitespace(buf[0..n]);
    return std.ascii.eqlIgnoreCase(ans, "y") or
        std.ascii.eqlIgnoreCase(ans, "yes");
}

fn pickTarget(c: ChatToolCallJson) []const u8 {
    if (c.target.len > 0) return c.target;
    if (c.name.len > 0) return c.name;
    if (c.path.len > 0) return c.path;
    if (c.argv.len > 0) return c.argv[0];
    if (c.from_vm.len > 0) return c.from_vm;
    return "";
}

fn extractToolJsonSlice(raw_tail: []const u8) ?[]const u8 {
    const start = std.mem.indexOfScalar(u8, raw_tail, '{') orelse return null;
    const end = std.mem.lastIndexOfScalar(u8, raw_tail, '}') orelse return null;
    if (end <= start) return null;
    return raw_tail[start .. end + 1];
}

fn stripToolLine(line: []const u8) ?[]const u8 {
    var t = common.trimWhitespace(line);
    if (t.len >= 2 and t[0] == '`' and t[t.len - 1] == '`') {
        t = common.trimWhitespace(t[1 .. t.len - 1]);
    }
    if (std.mem.startsWith(u8, t, "- ")) {
        t = common.trimWhitespace(t[2..]);
    }
    if (!std.mem.startsWith(u8, t, "TOOL_CALL:")) return null;
    return common.trimWhitespace(t["TOOL_CALL:".len..]);
}

pub fn executeToolDirectives(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    reply: []const u8,
    turn: usize,
    auto_yes: bool,
    is_once: bool,
    json_f: bool,
    obs: *capture.ObsLog,
) bool {
    var ran: usize = 0;
    var lines = std.mem.splitScalar(u8, reply, '\n');
    while (lines.next()) |line| {
        if (ran >= MAX_TOOLS_PER_TURN) break;
        const tail = stripToolLine(line) orelse continue;
        const js = extractToolJsonSlice(tail) orelse {
            var bad = capture.makeResult(allocator, false, 1, "", "bad json");
            defer bad.deinit(allocator);
            obs.record(turn, "tool_call", "parse", &bad);
            ran += 1;
            continue;
        };
        const parsed = std.json.parseFromSlice(
            ChatToolCallJson,
            allocator,
            js,
            .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
        ) catch {
            var bad = capture.makeResult(
                allocator,
                false,
                1,
                "",
                "invalid json",
            );
            defer bad.deinit(allocator);
            obs.record(turn, "tool_call", "parse", &bad);
            ran += 1;
            continue;
        };
        defer parsed.deinit();
        const c = parsed.value;
        const op = if (c.tool.len > 0)
            c.tool
        else if (c.action.len > 0)
            c.action
        else
            c.op;
        const tgt = pickTarget(c);
        const kind = std.meta.stringToEnum(ChatToolKind, op) orelse {
            var unk = capture.makeResult(
                allocator,
                false,
                1,
                "",
                "unknown tool",
            );
            defer unk.deinit(allocator);
            obs.record(turn, op, tgt, &unk);
            ran += 1;
            continue;
        };
        var res = switch (kind) {
            .dsx_inspect => blk: {
                if (!json_f) {
                    common.printFmt("[tool] dsx_inspect {s}\n", .{tgt});
                }
                break :blk runDsxInspect(allocator, c.argv);
            },
            .read_file => blk: {
                if (!json_f) {
                    common.printFmt("[tool] read_file {s}\n", .{c.path});
                }
                break :blk capture.readConfinedFileResult(allocator, c.path);
            },
            else => blk: {
                if (!auto_yes and is_once) {
                    break :blk capture.makeResult(
                        allocator,
                        false,
                        1,
                        "",
                        "mutating tool declined: pass --yes with --once",
                    );
                }
                if (!auto_yes) {
                    const prompt_msg = formatMutatingConfirmPromptAlloc(
                        allocator,
                        op,
                        js,
                    ) catch null;
                    defer if (prompt_msg) |pm| allocator.free(pm);
                    console.writeAll(
                        linux.STDOUT_FILENO,
                        prompt_msg orelse "Execute mutating tool? [y/N]: ",
                    );
                    if (!readConfirmYes(linux.STDIN_FILENO)) {
                        break :blk capture.makeResult(
                            allocator,
                            false,
                            1,
                            "",
                            "operator declined tool execution",
                        );
                    }
                } else if (!json_f) {
                    common.printFmt(
                        "[tool:yes] {s} {s}\n",
                        .{ op, tgt },
                    );
                }
                break :blk actions.executeActionDetailed(
                    allocator,
                    client,
                    toTaskAction(op, c),
                );
            },
        };
        defer res.deinit(allocator);
        obs.record(turn, op, tgt, &res);
        ran += 1;
    }
    return ran > 0;
}

test "chat/tools: allowlists read-only dsx_inspect and parses TOOL_CALL" {
    _ = inspect;
    const t = std.testing;
    try t.expect(isSafeInspectArgv(&.{"list"}));
    try t.expect(isSafeInspectArgv(&.{ "agent", "status" }));
    try t.expect(isSafeInspectArgv(&.{ "agent", "sim", "show" }));
    try t.expect(isSafeInspectArgv(&.{ "board", "list" }));
    try t.expect(isSafeInspectArgv(&.{ "charter", "status" }));
    try t.expect(!isSafeInspectArgv(&.{}));
    try t.expect(!isSafeInspectArgv(&.{ "agent", "grant", "vm1" }));
    try t.expect(!isSafeInspectArgv(&.{ "agent", "sim", "evolve" }));
    try t.expect(!isSafeInspectArgv(&.{ "agent", "sim", "reset" }));
    try t.expect(!isSafeInspectArgv(&.{ "host", "poweroff" }));
    try t.expect(!isSafeInspectArgv(&.{ "stop", "vm1" }));
    // DSX-093: reject --file, --refresh, and unallowlisted trailing flags.
    try t.expect(!isSafeInspectArgv(
        &.{ "charter", "status", "--file", "/etc/shadow" },
    ));
    try t.expect(!isSafeInspectArgv(
        &.{ "charter", "verify", "--file", "/tmp/c" },
    ));
    try t.expect(!isSafeInspectArgv(&.{ "agent", "models", "--refresh" }));
    try t.expect(!isSafeInspectArgv(
        &.{ "agent", "skill", "demo", "--file", "/x" },
    ));
    try t.expect(!isSafeInspectArgv(&.{ "list", "--all" }));
    try t.expect(isSafeInspectArgv(&.{ "list", "--json" }));
    try t.expect(isSafeInspectArgv(
        &.{ "board", "list", "--topic", "ops", "--json" },
    ));
    try t.expect(isSafeInspectArgv(&.{ "agent", "quota", "kv-1", "--json" }));
    try t.expect(std.meta.stringToEnum(ChatToolKind, "ssh_child") == null);

    // DSX-093: confirm prompt shows full sanitized args & strips ANSI.
    const c_prompt = try formatMutatingConfirmPromptAlloc(
        t.allocator,
        "spawn_vm",
        "{\"tool\":\"spawn_vm\",\"name\":\"w1\",\"net\":\"wan\"," ++
            "\"mode\":\"sudoer\",\"content\":\"\x1b[31mhi\"}",
    );
    defer t.allocator.free(c_prompt);
    try t.expect(std.mem.indexOf(u8, c_prompt, "\"net\":\"wan\"") != null);
    try t.expect(std.mem.indexOf(u8, c_prompt, "\"mode\":\"sudoer\"") != null);
    try t.expect(std.mem.indexOfScalar(u8, c_prompt, 0x1b) == null);

    try t.expect(isReadOnlyTool(.dsx_inspect));
    try t.expect(isReadOnlyTool(.read_file));
    try t.expect(!isReadOnlyTool(.spawn_vm));

    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    var obs = capture.ObsLog{
        .allocator = t.allocator,
        .offload_enabled = false,
    };
    defer obs.deinit();
    const reply =
        "Let me check.\n" ++
        "TOOL_CALL: {\"tool\":\"spawn_vm\",\"name\":\"w1\"}\n";
    const ran = executeToolDirectives(
        t.allocator,
        &client,
        reply,
        1,
        false,
        true,
        true,
        &obs,
    );
    try t.expect(ran);
    const xml = try obs.formatContextAlloc();
    defer t.allocator.free(xml);
    try t.expect(std.mem.indexOf(u8, xml, "pass --yes with --once") != null);
}
