// Agent API Key Persistence (`set-key`) & BYOM Catalog Inspection (`models`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const creds = @import("../config/creds.zig");
const gateway = @import("../gateway.zig");
const net_http = @import("../../net/http.zig");
const quota = @import("quota.zig");
const sysconfig = @import("../../sysconfig.zig");
pub const key_input = @import("key_input.zig");
pub const validate = @import("models/validate.zig");

pub const validateEndpointUrl = validate.validateEndpointUrl;

const KeyOption = enum {
    @"--provider",
    @"--key",
    @"-k",
    @"--key-file",
    @"-f",
    @"--stdin",
    @"--endpoint",
    @"-e",
    @"--allow-local-endpoint",
    @"--model",
    @"--thinking",
    @"--no-probe",
    @"--json",
    @"-j",
};

const ModelCmdOption = enum {
    @"--refresh",
    @"-r",
    @"--json",
    @"-j",
};

fn unlinkModelsCache() void {
    var p_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(sysconfig.AGENT_MODELS_CACHE_PATH, &p_buf)) |pz| {
        _ = linux.unlink(pz.ptr);
    }
}

fn probeLiveCatalogAlloc(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfg: *cfg_mod.AgentConfig,
) !cfg_mod.byom.ProbeSummary {
    const url = try gateway.upstream.deriveCatalogUrlForProviderAlloc(
        allocator,
        cfg.resolved_provider,
        cfg.endpoint(),
    );
    defer allocator.free(url);
    const raw = try gateway.upstream.fetchCatalogForProviderAlloc(
        allocator,
        client,
        cfg.resolved_provider,
        url,
        cfg.apiKey(),
    );
    defer allocator.free(raw);
    const sum = try cfg_mod.byom.applyProbeCatalogJson(
        allocator,
        cfg,
        raw,
        sysconfig.AGENT_MODELS_CACHE_PATH,
    );
    gateway.upstream.logByomSummary(allocator, &sum);
    return sum;
}

pub fn formatTiersJsonAlloc(
    allocator: std.mem.Allocator,
    sum: *const cfg_mod.byom.ProbeSummary,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.append(allocator, '{');
    for (cfg_mod.byom.TIER_KEYS, 0..) |tk, idx| {
        if (idx > 0) try out.append(allocator, ',');
        const m_e = try common.escapeJsonAlloc(allocator, sum.model(idx));
        defer allocator.free(m_e);
        const r_e = try common.escapeJsonAlloc(
            allocator,
            sum.tier_reasons[idx].label(),
        );
        defer allocator.free(r_e);
        const p_e = try common.escapeJsonAlloc(allocator, sum.replaced(idx));
        defer allocator.free(p_e);
        try out.print(
            allocator,
            "\"{s}\":{{\"model\":\"{s}\",\"reason\":\"{s}\"," ++
                "\"replaced\":\"{s}\"}}",
            .{ tk, m_e, r_e, p_e },
        );
    }
    try out.append(allocator, '}');
    return out.toOwnedSlice(allocator);
}

fn printTierResolutionLines(sum: *const cfg_mod.byom.ProbeSummary) void {
    for (cfg_mod.byom.TIER_KEYS, 0..) |tk, idx| {
        const rep = sum.replaced(idx);
        if (rep.len > 0) {
            common.printFmt(
                "  {s:<7} : {s} ({s}) [was {s}]\n",
                .{
                    tk,
                    sum.model(idx),
                    sum.tier_reasons[idx].label(),
                    rep,
                },
            );
        } else {
            common.printFmt(
                "  {s:<7} : {s} ({s})\n",
                .{ tk, sum.model(idx), sum.tier_reasons[idx].label() },
            );
        }
    }
}

/// Persists root upstream API credentials and discovers key-allowed models.
fn takeArgReq(args: []const [*:0]const u8, idx: *usize) ![]const u8 {
    return quota.takeArg(args, idx) orelse error.InvalidArgument;
}

pub fn cmdSetKeyImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) !void {
    if (net_http.isHasParent(client)) {
        common.printStr(
            "Error: Child VMs cannot store upstream LLM keys; query parent.\n",
        );
        return error.PermissionDenied;
    }
    var prov_opt: ?cfg_mod.AgentProvider = null;
    var key_file_opt: ?[]const u8 = null;
    var use_stdin = false;
    var no_probe = false;
    var allow_local_endpoint = false;
    var endpoint_opt: ?[]const u8 = null;
    var model_opt: ?[]const u8 = null;
    var thinking_opt: ?cfg_mod.ThinkingLevel = null;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const s = std.mem.span(args[i]);
        const opt = std.meta.stringToEnum(KeyOption, s) orelse {
            common.printFmt("Error: Unknown option '{s}'.\n", .{s});
            return error.InvalidArgument;
        };
        switch (opt) {
            .@"--provider" => {
                const v = try takeArgReq(args, &i);
                const p = std.meta.stringToEnum(cfg_mod.AgentProvider, v);
                prov_opt = p orelse {
                    common.printFmt("Error: Unknown provider '{s}'.\n", .{v});
                    return error.InvalidArgument;
                };
            },
            .@"--key", .@"-k" => {
                common.printStr(
                    "Error: Passing API keys via --key/-k is forbidden " ++
                        "(use --stdin, --key-file <0600>, or hidden TTY).\n",
                );
                return error.InvalidArgument;
            },
            .@"--key-file", .@"-f" => key_file_opt = try takeArgReq(args, &i),
            .@"--stdin" => use_stdin = true,
            .@"--no-probe" => no_probe = true,
            .@"--allow-local-endpoint" => allow_local_endpoint = true,
            .@"--endpoint", .@"-e" => endpoint_opt = try takeArgReq(args, &i),
            .@"--model" => model_opt = try takeArgReq(args, &i),
            .@"--thinking" => {
                const v = try takeArgReq(args, &i);
                thinking_opt = cfg_mod.parseThinkingLevel(v) orelse {
                    common.printStr("Error: Invalid thinking tier.\n");
                    return error.InvalidArgument;
                };
            },
            .@"--json", .@"-j" => {},
        }
    }

    var file_creds = cfg_mod.ParsedCredentials{};
    defer file_creds.deinit();
    var auto_source_opt: ?[]u8 = null;
    defer if (auto_source_opt) |s| allocator.free(s);

    if (use_stdin or key_file_opt != null) {
        const raw = key_input.readCredInputAlloc(
            allocator,
            use_stdin,
            key_file_opt,
        ) catch |e| {
            common.printApiError("Read credential input", e);
            return e;
        };
        defer {
            std.crypto.secureZero(u8, raw);
            allocator.free(raw);
        }
        file_creds = cfg_mod.parseCredentialsText(raw);
    } else if (prov_opt != .policy and prov_opt != .local) {
        var resolved = key_input.resolveAutoCredInputAlloc(allocator) catch |e|
            {
                common.printApiError("Resolve credential input", e);
                return e;
            };
        file_creds = cfg_mod.parseCredentialsText(resolved.raw);
        auto_source_opt = allocator.dupe(u8, resolved.source) catch null;
        resolved.deinit(allocator);
    }

    const eff_key = file_creds.apiKey();
    const eff_ep = endpoint_opt orelse
        if (file_creds.endpoint().len > 0) file_creds.endpoint() else null;
    const eff_mdl = model_opt orelse
        if (file_creds.model().len > 0) file_creds.model() else null;
    const eff_th = thinking_opt orelse file_creds.default_thinking;
    const tier_models = [4][]const u8{
        file_creds.tierModel(0),
        file_creds.tierModel(1),
        file_creds.tierModel(2),
        file_creds.tierModel(3),
    };
    const prov = prov_opt orelse file_creds.provider orelse
        (if (eff_key.len > 0) cfg_mod.AgentProvider.openrouter else {
            common.printStr(
                "Usage: dsx agent set-key [--provider <openrouter|" ++
                    "opencode|local|policy>] [--key-file <0600-path> | " ++
                    "--stdin] [--endpoint <url>] [--allow-local-endpoint] " ++
                    "[--model <id>] [--thinking <tier>] [--no-probe]\n",
            );
            return error.InvalidArgument;
        });

    if (prov == .parent or prov == .auto) {
        common.printStr("Error: Invalid upstream secret provider.\n");
        return error.InvalidArgument;
    }
    if (eff_ep) |ep| {
        validateEndpointUrl(prov, ep, allow_local_endpoint) catch |e| {
            common.printApiError("Validate upstream endpoint URL", e);
            return e;
        };
    }
    unlinkModelsCache();
    creds.writeSecretFullCredentialsToPath(
        allocator,
        sysconfig.LLM_SECRET_KEY_PATH,
        prov,
        eff_key,
        eff_ep,
        eff_mdl,
        eff_th,
        tier_models,
    ) catch |e| {
        common.printApiError("Store gateway API secret", e);
        return e;
    };

    var sum_opt: ?cfg_mod.byom.ProbeSummary = null;
    var probe_err_name: ?[]const u8 = null;
    const should_probe = !no_probe and
        ((prov == .openrouter and eff_key.len > 0) or prov == .local);
    if (should_probe) {
        var base = cfg_mod.loadBaseAgentConfig(allocator, false);
        defer base.deinit();
        if (probeLiveCatalogAlloc(allocator, client, &base)) |s| {
            sum_opt = s;
        } else |e| {
            probe_err_name = @errorName(e);
        }
    }

    if (json_f) {
        if (sum_opt) |*s| {
            const tj = formatTiersJsonAlloc(allocator, s) catch return;
            defer allocator.free(tj);
            common.printFmt(
                "{{\"status\":\"saved\",\"provider\":\"{s}\"," ++
                    "\"path\":\"{s}\",\"probed\":true," ++
                    "\"allowed_count\":{d}," ++
                    "\"remapped_count\":{d},\"tiers\":{s}}}\n",
                .{
                    @tagName(prov),
                    sysconfig.LLM_SECRET_KEY_PATH,
                    s.allowed_count,
                    s.remapped_count,
                    tj,
                },
            );
        } else {
            common.printFmt(
                "{{\"status\":\"saved\",\"provider\":\"{s}\"," ++
                    "\"path\":\"{s}\",\"probed\":false}}\n",
                .{ @tagName(prov), sysconfig.LLM_SECRET_KEY_PATH },
            );
        }
        return;
    }

    common.printFmt(
        "✓ Saved root gateway provider '{s}' credentials ({s}).\n",
        .{ @tagName(prov), sysconfig.LLM_SECRET_KEY_PATH },
    );
    if (auto_source_opt) |src| {
        if (!std.mem.eql(u8, src, "stdin") and
            !std.mem.eql(u8, src, "interactive tty"))
        {
            common.printFmt("  Source  : {s}\n", .{src});
        }
    }
    if (sum_opt) |*s| {
        common.printFmt(
            "  Catalog : discovered {d} allowed model(s) ({d} remapped)\n",
            .{ s.allowed_count, s.remapped_count },
        );
        printTierResolutionLines(s);
    } else if (probe_err_name) |en| {
        const lbl: []const u8 = if (prov == .local) "Local" else "OpenRouter";
        common.printFmt(
            "  Note    : {s} catalog probe skipped ({s}); " ++
                "run 'dsx agent models --refresh' once reachable.\n",
            .{ lbl, en },
        );
    }
}

pub fn cmdSetKey(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    cmdSetKeyImpl(allocator, client, args, json_f) catch quota.failExit();
}

/// Formats and prints the BYOM tier routing report (shared by CLI and TUI).
pub fn printModelsReport(
    allocator: std.mem.Allocator,
    cfg: *const cfg_mod.AgentConfig,
    sum: *const cfg_mod.byom.ProbeSummary,
    json_f: bool,
) void {
    if (json_f) {
        const tj = formatTiersJsonAlloc(allocator, sum) catch return;
        defer allocator.free(tj);
        const pv = common.escapeJsonAlloc(allocator, sum.preview()) catch
            return;
        defer allocator.free(pv);
        common.printFmt(
            "{{\"provider\":\"{s}\",\"allowed_count\":{d}," ++
                "\"remapped_count\":{d},\"allowed_preview\":\"{s}\"," ++
                "\"tiers\":{s}}}\n",
            .{
                @tagName(cfg.resolved_provider),
                sum.allowed_count,
                sum.remapped_count,
                pv,
                tj,
            },
        );
        return;
    }
    common.printFmt(
        "BYOM Tier Routing (provider: {s}):\n",
        .{@tagName(cfg.resolved_provider)},
    );
    if (sum.allowed_count > 0) {
        common.printFmt(
            "  Catalog : {d} allowed model(s) cached ({d} remapped)\n",
            .{ sum.allowed_count, sum.remapped_count },
        );
    } else if (cfg.resolved_provider == .openrouter or
        (cfg.resolved_provider == .local and cfg.model_len == 0))
    {
        common.printStr(
            "  Catalog : unprobed (run 'dsx agent models --refresh')\n",
        );
    }
    printTierResolutionLines(sum);
    if (sum.preview_len > 0) {
        common.printFmt("  Allowed : {s}\n", .{sum.preview()});
    }
}

fn cmdModelsImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) !void {
    var refresh = false;
    for (args[1..]) |a| {
        const arg = std.mem.span(a);
        const opt = std.meta.stringToEnum(ModelCmdOption, arg) orelse {
            common.printFmt("Error: Unknown option '{s}'.\n", .{arg});
            return error.InvalidArgument;
        };
        if (opt == .@"--refresh" or opt == .@"-r") refresh = true;
    }
    const has_p = net_http.isHasParent(client);
    if (refresh) {
        if (has_p) {
            common.printStr(
                "Error: Child VMs inherit parent gateway routing.\n",
            );
            return error.PermissionDenied;
        }
        unlinkModelsCache();
        var base = cfg_mod.loadBaseAgentConfig(allocator, false);
        defer base.deinit();
        const can_probe = (base.resolved_provider == .openrouter and
            base.apiKey().len > 0) or base.resolved_provider == .local;
        if (!can_probe) {
            common.printStr(
                "Error: --refresh requires an OpenRouter API key or " ++
                    "'local' provider.\n",
            );
            return error.InvalidArgument;
        }
        validateEndpointUrl(
            base.resolved_provider,
            base.endpoint(),
            base.resolved_provider == .local,
        ) catch |e| {
            common.printApiError("Validate upstream endpoint URL", e);
            return e;
        };
        const sum = probeLiveCatalogAlloc(allocator, client, &base) catch |e| {
            common.printApiError("Probe upstream BYOM catalog", e);
            return e;
        };
        printModelsReport(allocator, &base, &sum, json_f);
        return;
    }
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    const sum = cfg_mod.byom.readCachedCatalogSummary(
        sysconfig.AGENT_MODELS_CACHE_PATH,
        &cfg,
    );
    printModelsReport(allocator, &cfg, &sum, json_f);
}

/// Displays cached or freshly probed BYOM tier models (`dsx agent models`).
pub fn cmdModels(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    json_f: bool,
) void {
    cmdModelsImpl(allocator, client, args, json_f) catch quota.failExit();
}

/// Prints the cached BYOM model routing report inside interactive TUI chat.
pub fn printTuiModelsSummary(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) void {
    const has_p = net_http.isHasParent(client);
    var cfg = cfg_mod.loadAgentConfig(allocator, has_p);
    defer cfg.deinit();
    const sum = cfg_mod.byom.readCachedCatalogSummary(
        sysconfig.AGENT_MODELS_CACHE_PATH,
        &cfg,
    );
    printModelsReport(allocator, &cfg, &sum, false);
}

test "agent/admin/models: option enums compile cleanly" {
    _ = key_input;
    _ = validate;
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        KeyOption.@"--no-probe",
        std.meta.stringToEnum(KeyOption, "--no-probe").?,
    );
    try std.testing.expectEqual(
        ModelCmdOption.@"--refresh",
        std.meta.stringToEnum(ModelCmdOption, "--refresh").?,
    );
}
