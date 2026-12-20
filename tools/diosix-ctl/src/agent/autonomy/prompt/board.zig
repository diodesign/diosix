// Autonomous Board Reporting, Task Delegation & Quota Grant Helpers.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../../api.zig");
const board_policy = @import("../../../board/store/policy.zig");
const cfg_mod = @import("../../config.zig");
const common = @import("../../../common.zig");
const net_http = @import("../../../net/http.zig");
const registry = @import("../../../registry.zig");
const sysconfig = @import("../../../sysconfig.zig");
const capture = @import("../capture.zig");

/// Strictly allowlists topics autonomous agents may post via `report_board`.
/// Unconditionally forbids `task`, `charter`, and `contract` (DSX-015).
pub fn isAllowedReportBoardTopic(topic: []const u8) bool {
    const Allowed = enum { ops, alert, task_status };
    return std.meta.stringToEnum(Allowed, topic) != null;
}

pub fn runReportBoard(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    topic_in: []const u8,
    target_in: []const u8,
    body_in: []const u8,
    target_cid: usize,
) bool {
    const raw_topic = if (topic_in.len > 0)
        topic_in
    else if (target_in.len > 0)
        target_in
    else
        "ops";
    if (!board_policy.isValidTopic(raw_topic) or
        !isAllowedReportBoardTopic(raw_topic)) return false;
    if (body_in.len == 0 or
        body_in.len > board_policy.DEFAULT_MAX_BODY_BYTES or
        board_policy.hasUnsafeBodyControlChars(body_in))
    {
        return false;
    }

    const t_esc = common.escapeJsonAlloc(allocator, raw_topic) catch
        return false;
    defer allocator.free(t_esc);
    const b_esc = common.escapeJsonAlloc(allocator, body_in) catch return false;
    defer allocator.free(b_esc);
    // DSX-015: autonomous report_board targets parent/local ops log (0) only.
    _ = target_cid;
    const req = allocator.print(
        "{{\"topic\":\"{s}\",\"target_cid\":0,\"body\":\"{s}\"}}",
        .{ t_esc, b_esc },
    ) catch return false;
    defer allocator.free(req);

    const resp = if (net_http.isHasParent(client))
        net_http.httpClientRequest(
            allocator,
            net_http.resolveParentIpv4(client),
            sysconfig.DEFAULT_BOARD_PORT,
            "POST",
            "/v1/messages",
            "application/json",
            req,
            16 * 1024,
        ) catch return false
    else
        net_http.peer.httpUnixClientRequestWithTimeout(
            allocator,
            sysconfig.BOARD_SOCK_PATH,
            "POST",
            "/v1/messages",
            "application/json",
            req,
            16 * 1024,
            15,
        ) catch return false;
    defer resp.deinit(allocator);
    return resp.status < 400;
}

pub fn resolveChildCidByName(target: []const u8) ?usize {
    if (common.parseCid(target)) |cid| {
        return if (cid >= common.CID_FIRST_CHILD) cid else null;
    } else |_| {}

    const reg = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return null;
    defer common.unmapBinaryFile(reg);
    var iter = registry.GuestRegistryIter.init(reg);
    while (iter.next()) |entry| {
        if (entry.cid >= common.CID_FIRST_CHILD and
            std.mem.eql(u8, entry.name, target))
        {
            return entry.cid;
        }
    }
    return null;
}

pub fn runDelegateTask(
    allocator: std.mem.Allocator,
    target_vm: []const u8,
    body_in: []const u8,
) bool {
    const cid = resolveChildCidByName(target_vm) orelse return false;
    if (body_in.len == 0 or
        body_in.len > board_policy.DEFAULT_MAX_BODY_BYTES or
        board_policy.hasUnsafeBodyControlChars(body_in))
    {
        return false;
    }
    const b_esc = common.escapeJsonAlloc(allocator, body_in) catch return false;
    defer allocator.free(b_esc);
    const req = allocator.print(
        "{{\"topic\":\"task\",\"target_cid\":{d},\"body\":\"{s}\"}}",
        .{ cid, b_esc },
    ) catch return false;
    defer allocator.free(req);

    const resp = net_http.peer.httpUnixClientRequestWithTimeout(
        allocator,
        sysconfig.BOARD_SOCK_PATH,
        "POST",
        "/v1/messages",
        "application/json",
        req,
        16 * 1024,
        15,
    ) catch return false;
    defer resp.deinit(allocator);
    return resp.status < 400;
}

pub fn isSafeChildName(name: []const u8) bool {
    return common.isSafeIdentifier(name) and name[0] != '-';
}

pub fn isSafeBudgetToken(s: []const u8) bool {
    if (s.len == 0 or s.len > 32) return false;
    var has_digit = false;
    for (s, 0..) |c, idx| {
        if (c == '+' and idx == 0) continue;
        if (c >= '0' and c <= '9') {
            has_digit = true;
            continue;
        }
        if (c == '.' and idx > 0) continue;
        return false;
    }
    return has_digit;
}

pub fn resolveDoasPrefix() ?[*:0]const u8 {
    if (linux.geteuid() == 0) return null;
    if (common.readBinaryFile(sysconfig.AGENT_MODE_PATH, 64)) |raw| {
        defer common.unmapBinaryFile(raw);
        if (!std.mem.eql(u8, common.trimWhitespace(raw), "sudoer")) {
            return null;
        }
    } else |_| return null;
    return if (common.fileExistsPath(sysconfig.DOAS_BIN_PATH))
        sysconfig.DOAS_BIN_PATH
    else
        null;
}

fn hasOnlyFlags(args: []const []const u8, allowed: []const []const u8) bool {
    for (args) |tok| {
        var ok = false;
        for (allowed) |a| {
            if (std.mem.eql(u8, tok, a)) ok = true;
        }
        if (!ok) return false;
    }
    return true;
}

/// Strictly allowlists read-only `dsx` audit subcommands eligible for `doas`
/// elevation in `.sudoer` mode (never mutators, `--init`, or `--file`).
pub fn isReadOnlyElevatedDsxArgv(argv: []const []const u8) bool {
    if (argv.len < 3) return false;
    const DsxPath = enum {
        @"/usr/sbin/dsx",
        @"/usr/bin/dsx",
        @"/usr/sbin/diosix-ctl",
    };
    if (std.meta.stringToEnum(DsxPath, argv[0]) == null) return false;
    const j_only = [_][]const u8{ "--json", "-j" };
    const fim_f = [_][]const u8{ "--check", "--json", "-j" };
    const ids_f = [_][]const u8{ "--status", "--json", "-j" };
    const Top = enum { tripwire, charter, swarm };
    const top = std.meta.stringToEnum(Top, argv[1]) orelse return false;
    return switch (top) {
        .tripwire => blk: {
            const Sub = enum { check, events, status, fim, ids };
            const s = std.meta.stringToEnum(Sub, argv[2]) orelse
                break :blk false;
            break :blk switch (s) {
                .check, .events, .status => hasOnlyFlags(argv[3..], &j_only),
                .fim => hasOnlyFlags(argv[3..], &fim_f),
                .ids => hasOnlyFlags(argv[3..], &ids_f),
            };
        },
        .charter => blk: {
            const Sub = enum { status, contract, audit };
            _ = std.meta.stringToEnum(Sub, argv[2]) orelse break :blk false;
            break :blk hasOnlyFlags(argv[3..], &j_only);
        },
        .swarm => blk: {
            const Sub = enum { resources, status };
            _ = std.meta.stringToEnum(Sub, argv[2]) orelse break :blk false;
            break :blk hasOnlyFlags(argv[3..], &j_only);
        },
    };
}

/// Applies token, USD, or thinking-tier budget grants to an authorized child
/// VM via `dsx agent grant`.
pub fn runGrantQuotaCaptured(
    allocator: std.mem.Allocator,
    tgt: []const u8,
    tokens: []const u8,
    budget_usd: []const u8,
    max_thinking: []const u8,
) capture.ActionResult {
    if (!isSafeChildName(tgt)) {
        return capture.makeResult(allocator, false, 1, "", "unsafe target");
    }
    const dsx_bin = sysconfig.resolveDsxBin();
    const tgt_z = allocator.printSentinel("{s}", .{tgt}, 0) catch
        return capture.makeResult(allocator, false, 1, "", "oom");
    defer allocator.free(tgt_z);
    const tok_z = if (isSafeBudgetToken(tokens))
        allocator.dupeSentinel(u8, tokens, 0) catch null
    else
        null;
    defer if (tok_z) |v| allocator.free(v);
    const usd_z = if (isSafeBudgetToken(budget_usd))
        allocator.dupeSentinel(u8, budget_usd, 0) catch null
    else
        null;
    defer if (usd_z) |v| allocator.free(v);
    const tier_z = if (cfg_mod.parseThinkingLevel(max_thinking)) |l|
        allocator.dupeSentinel(u8, @tagName(l), 0) catch null
    else
        null;
    defer if (tier_z) |v| allocator.free(v);
    if (tok_z == null and usd_z == null and tier_z == null) {
        return capture.makeResult(allocator, false, 1, "", "no valid grant");
    }

    var argv: [12:null]?[*:0]const u8 = @splat(null);
    var argc: usize = 0;
    if (resolveDoasPrefix()) |dp| {
        argv[0] = dp;
        argc = 1;
    }
    for ([_][*:0]const u8{ dsx_bin.ptr, "agent", "grant", tgt_z.ptr }) |a| {
        argv[argc] = a;
        argc += 1;
    }
    if (tok_z) |v| {
        argv[argc] = "--tokens";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (usd_z) |v| {
        argv[argc] = "--budget-usd";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    if (tier_z) |v| {
        argv[argc] = "--max-thinking";
        argv[argc + 1] = v.ptr;
        argc += 2;
    }
    return capture.spawnCapturedSubprocess(allocator, &argv, true);
}

test "agent/autonomy/prompt/board: enforces DSX-015 topic allowlist" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(isAllowedReportBoardTopic("ops"));
    try t.expect(isAllowedReportBoardTopic("alert"));
    try t.expect(isAllowedReportBoardTopic("task_status"));
    try t.expect(!isAllowedReportBoardTopic("task"));
    try t.expect(!isAllowedReportBoardTopic("charter"));
    try t.expect(!isAllowedReportBoardTopic("contract"));
    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    try t.expect(!runReportBoard(t.allocator, &cl, "task", "", "x", 0));
    try t.expect(!runReportBoard(t.allocator, &cl, "charter", "", "x", 0));
    try t.expect(!runReportBoard(t.allocator, &cl, "contract", "", "x", 0));
}
