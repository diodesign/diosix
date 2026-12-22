// Agent Gateway Quota Inspection and Child Budget Grant Commands.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const gateway = @import("../gateway.zig");
const ledger = @import("../ledger.zig");
const manifest = @import("../../manifest.zig");
const net_http = @import("../../net/http.zig");
const pkg = @import("../../pkg.zig");

const GrantOption = enum {
    @"--tokens",
    @"--budget-usd",
    @"--max-thinking",
    @"--rpm",
    @"--tpm",
    @"--json",
    @"-j",
};

pub fn failExit() void {
    if (!@import("builtin").is_test) std.process.exit(1);
}

pub fn takeArg(args: []const [*:0]const u8, idx: *usize) ?[]const u8 {
    if (idx.* + 1 >= args.len) return null;
    idx.* += 1;
    return std.mem.span(args[idx.*]);
}

fn cmdQuotaImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) !void {
    var target_opt: ?[]const u8 = null;
    for (args[1..]) |a| {
        const s = std.mem.span(a);
        if (std.mem.startsWith(u8, s, "-")) {
            if (!std.mem.eql(u8, s, "--json") and !std.mem.eql(u8, s, "-j")) {
                common.printFmt("Error: Unknown option '{s}'.\n", .{s});
                return error.InvalidArgument;
            }
        } else if (target_opt == null) {
            target_opt = s;
        }
    }
    var target_cid: usize = common.CID_PARENT;
    if (target_opt) |ts| {
        const parsed = common.parseCid(ts) catch null;
        if (parsed == common.CID_SELF or parsed == common.CID_PARENT) {
            target_cid = common.CID_PARENT;
        } else {
            target_cid = pkg.resolveChildTargetCid(ts) orelse {
                common.printFmt("Error: Unknown target VM '{s}'.\n", .{ts});
                return error.InvalidArgument;
            };
        }
    }

    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();

    const q = if (target_cid == common.CID_PARENT)
        (ledger.queryLocalQuotaHttp(allocator, cfg.proxy_port) orelse
            (ledger.queryQuotaView(
                allocator,
                client,
                &cfg,
                has_p,
                common.CID_PARENT,
                null,
            ) catch |e| {
                common.printApiError("Query gateway quota", e);
                return e;
            }))
    else
        (ledger.queryQuotaView(
            allocator,
            client,
            &cfg,
            has_p,
            target_cid,
            null,
        ) catch |e| {
            common.printApiError("Query gateway quota", e);
            return e;
        });

    if (json_f) {
        const js = try gateway.formatQuotaViewJsonAlloc(allocator, q);
        defer allocator.free(js);
        common.printStr(js);
        return;
    }

    common.printFmt(
        "Thinking Gateway Quota (CID {d}):\n" ++
            "  Tokens    : {d} used / {d} max ({d} delegated, {d} rem)\n" ++
            "  Cost uUSD : {d} used / {d} max ({d} delegated, {d} rem)\n" ++
            "  Max Tier  : {s} (rpm={d}, tpm={d})\n",
        .{
            q.cid,
            q.used_tokens,
            q.max_tokens,
            q.delegated_tokens,
            q.remaining_tokens,
            q.used_cost_micros,
            q.max_cost_micros,
            q.delegated_cost_micros,
            q.remaining_cost_micros,
            @tagName(q.max_thinking),
            q.rpm_limit,
            q.tpm_limit,
        },
    );
}

pub fn cmdQuota(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    cmdQuotaImpl(allocator, client, args, json_f) catch failExit();
}

pub fn updateManifestLlmDirectives(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target_cid: usize,
    entry: ledger.ChildQuotaEntry,
) !void {
    const tok_s = try allocator.print("{d}", .{entry.max_tokens});
    defer allocator.free(tok_s);
    const cost_s = try allocator.print("{d}", .{entry.max_cost_micros});
    defer allocator.free(cost_s);
    const rpm_s = try allocator.print("{d}", .{entry.rpm_limit});
    defer allocator.free(rpm_s);
    const tpm_s = try allocator.print("{d}", .{entry.tpm_limit});
    defer allocator.free(tpm_s);

    try manifest.upsertManifestHeaders(allocator, client, target_cid, &.{
        .{ .prefix = "# diosix-llm-max-tokens:", .value = tok_s },
        .{ .prefix = "# diosix-llm-max-cost-micros:", .value = cost_s },
        .{
            .prefix = "# diosix-llm-max-thinking:",
            .value = entry.max_thinking,
        },
        .{ .prefix = "# diosix-llm-rpm:", .value = rpm_s },
        .{ .prefix = "# diosix-llm-tpm:", .value = tpm_s },
    });
}

fn cmdGrantImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) !void {
    var target_opt: ?[]const u8 = null;
    var req = ledger.ChildGrantReq{};

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        if (std.meta.stringToEnum(GrantOption, s)) |opt| {
            switch (opt) {
                .@"--tokens" => {
                    const v = takeArg(args, &i) orelse
                        return error.InvalidArgument;
                    req.tokens = ledger.parseTokenAmount(v) catch {
                        common.printStr("Error: Invalid '--tokens' amount.\n");
                        return error.InvalidArgument;
                    };
                },
                .@"--budget-usd" => {
                    const v = takeArg(args, &i) orelse
                        return error.InvalidArgument;
                    req.cost_micros = ledger.parseUsdToMicros(v) catch {
                        common.printStr("Error: Invalid '--budget-usd'.\n");
                        return error.InvalidArgument;
                    };
                },
                .@"--max-thinking" => {
                    const v = takeArg(args, &i) orelse
                        return error.InvalidArgument;
                    req.max_thinking = cfg_mod.parseThinkingLevel(v) orelse {
                        common.printStr("Error: Invalid '--max-thinking'.\n");
                        return error.InvalidArgument;
                    };
                },
                .@"--rpm" => {
                    const v = takeArg(args, &i) orelse
                        return error.InvalidArgument;
                    const parsed = std.fmt.parseInt(u32, v, 10) catch
                        return error.InvalidArgument;
                    if (parsed == 0) {
                        common.printStr("Error: '--rpm' must be >= 1.\n");
                        return error.InvalidArgument;
                    }
                    req.rpm_limit = parsed;
                },
                .@"--tpm" => {
                    const v = takeArg(args, &i) orelse
                        return error.InvalidArgument;
                    const parsed = std.fmt.parseInt(u32, v, 10) catch
                        return error.InvalidArgument;
                    if (parsed == 0) {
                        common.printStr("Error: '--tpm' must be >= 1.\n");
                        return error.InvalidArgument;
                    }
                    req.tpm_limit = parsed;
                },
                .@"--json", .@"-j" => {},
            }
        } else if (std.mem.startsWith(u8, s, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            return error.InvalidArgument;
        } else if (target_opt == null) {
            target_opt = s;
        }
    }

    const ts = target_opt orelse {
        common.printStr(
            "Usage: dsx agent grant <vm|cid> [--tokens N|+N] " ++
                "[--budget-usd USD|+USD] [--max-thinking T] [--json]\n",
        );
        return error.InvalidArgument;
    };
    const cid = pkg.resolveChildTargetCid(ts) orelse {
        common.printFmt("Error: Unknown child VM '{s}'.\n", .{ts});
        return error.InvalidArgument;
    };

    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    const entry = ledger.grantChildQuota(
        allocator,
        client,
        &cfg,
        has_p,
        cid,
        req,
        null,
    ) catch |e| {
        common.printApiError("Grant child LLM quota", e);
        return e;
    };
    updateManifestLlmDirectives(allocator, client, cid, entry) catch |e| {
        if (e == error.PermissionDenied) {
            common.printFmt(
                "Note: CID {d} manifest is locked; quota enforced by proxy.\n",
                .{cid},
            );
        } else {
            common.printApiError("Update child LLM manifest headers", e);
            return e;
        }
    };

    if (json_f) {
        common.printFmt(
            "{{\"cid\":{d},\"max_tokens\":{d},\"max_cost_micros\":{d}," ++
                "\"max_thinking\":\"{s}\",\"rpm_limit\":{d}," ++
                "\"tpm_limit\":{d}}}\n",
            .{
                entry.cid,
                entry.max_tokens,
                entry.max_cost_micros,
                entry.max_thinking,
                entry.rpm_limit,
                entry.tpm_limit,
            },
        );
    } else {
        common.printFmt(
            "✓ Updated CID {d}: tokens={d}, cost_micros={d}, tier={s}.\n",
            .{
                entry.cid,
                entry.max_tokens,
                entry.max_cost_micros,
                entry.max_thinking,
            },
        );
    }
}

pub fn cmdGrant(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    cmdGrantImpl(allocator, client, args, json_f) catch failExit();
}

test "agent/admin/quota: option enums compile cleanly" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        GrantOption.@"--budget-usd",
        std.meta.stringToEnum(GrantOption, "--budget-usd").?,
    );
}
