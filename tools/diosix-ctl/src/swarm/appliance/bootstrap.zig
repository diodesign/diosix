// Root VM Swarm Appliance Bootstrap, Agent Sync, Steward Spawn & Task Seed.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const agent_cfg = @import("../../agent/config.zig");
const capture = @import("../../agent/autonomy/capture.zig");
const charter = @import("../../charter.zig");
const charter_ops = @import("../../charter/ops.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const registry = @import("../../registry.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const OwnedStrings = @import("../../vm/owned.zig").OwnedStrings;
const guest = @import("guest.zig");
const quota = @import("quota.zig");
const spec = @import("spec.zig");

const AgentKeyEnum = enum {
    enabled,
    user_mode,
    poll_interval_sec,
    provider,
    default_thinking,
    endpoint,
    model,
    root_token_budget,
    root_budget_usd,
};

fn writeAgentKeyVal(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    llm: *const spec.ApplianceLlmPolicy,
    k: AgentKeyEnum,
) !void {
    switch (k) {
        .enabled => try out.appendSlice(allocator, "enabled = true\n"),
        .user_mode => try out.print(
            allocator,
            "user_mode = \"{s}\"\n",
            .{@tagName(llm.user_mode)},
        ),
        .poll_interval_sec => try out.print(
            allocator,
            "poll_interval_sec = {d}\n",
            .{llm.poll_interval_sec},
        ),
        .provider => try out.print(
            allocator,
            "provider = \"{s}\"\n",
            .{@tagName(llm.provider)},
        ),
        .default_thinking => try out.print(
            allocator,
            "default_thinking = \"{s}\"\n",
            .{@tagName(llm.default_thinking)},
        ),
        .endpoint => if (llm.endpoint_len > 0) {
            try out.print(
                allocator,
                "endpoint = \"{s}\"\n",
                .{llm.endpoint()},
            );
        },
        .model => if (llm.model_len > 0) {
            try out.print(allocator, "model = \"{s}\"\n", .{llm.model()});
        },
        .root_token_budget => if (llm.daily_tokens > 0) {
            try out.print(
                allocator,
                "root_token_budget = {d}\n",
                .{llm.daily_tokens},
            );
        },
        .root_budget_usd => if (llm.daily_budget_micros > 0) {
            var b: [24]u8 = undefined;
            const c = @max(@as(u64, 10_000), llm.daily_budget_micros);
            const u = std.fmt.bufPrint(&b, "{d}.{d:0>2}", .{
                c / 1_000_000, (c % 1_000_000) / 10_000,
            }) catch return;
            try out.print(allocator, "root_budget_usd = \"{s}\"\n", .{u});
        },
    }
}

fn appendUnseenAgentKeys(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    llm: *const spec.ApplianceLlmPolicy,
    seen: *[9]bool,
) !void {
    inline for (@typeInfo(AgentKeyEnum).@"enum".field_values) |v| {
        if (!seen[v]) {
            const k: AgentKeyEnum = @fromBackingInt(@intCast(v));
            try writeAgentKeyVal(allocator, out, llm, k);
            seen[v] = true;
        }
    }
}

/// Merges `[llm]` settings from `swarm.toml` into `agent.toml` `[agent]`.
pub fn formatSyncedAgentTomlAlloc(
    allocator: std.mem.Allocator,
    existing: []const u8,
    llm: *const spec.ApplianceLlmPolicy,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var seen: [9]bool = @splat(false);
    var in_agent = false;
    var has_agent = false;
    var lines = std.mem.splitScalar(u8, existing, '\n');

    while (lines.next()) |raw_l| {
        const trim = common.trimWhitespace(raw_l);
        if (trim.len > 1 and trim[0] == '[' and trim[trim.len - 1] == ']') {
            if (in_agent) {
                try appendUnseenAgentKeys(allocator, &out, llm, &seen);
            }
            const hdr = common.trimWhitespace(trim[1 .. trim.len - 1]);
            in_agent = std.mem.eql(u8, hdr, "agent");
            if (in_agent) has_agent = true;
            try out.appendSlice(allocator, raw_l);
            try out.append(allocator, '\n');
            continue;
        }
        if (in_agent and trim.len > 0 and trim[0] != '#') {
            if (std.mem.indexOfScalar(u8, trim, '=')) |eq| {
                const key = common.trimWhitespace(trim[0..eq]);
                if (std.meta.stringToEnum(AgentKeyEnum, key)) |ek| {
                    const idx = @backingInt(ek);
                    seen[idx] = true;
                    const skip = (ek == .endpoint and llm.endpoint_len == 0) or
                        (ek == .model and llm.model_len == 0) or
                        (ek == .root_token_budget and llm.daily_tokens == 0) or
                        (ek == .root_budget_usd and
                            llm.daily_budget_micros == 0);
                    if (!skip) {
                        try writeAgentKeyVal(allocator, &out, llm, ek);
                        continue;
                    }
                }
            }
        }
        try out.appendSlice(allocator, raw_l);
        try out.append(allocator, '\n');
    }

    if (!has_agent) try out.appendSlice(allocator, "[agent]\n");
    if (in_agent or !has_agent) {
        try appendUnseenAgentKeys(allocator, &out, llm, &seen);
    }
    return out.toOwnedSlice(allocator);
}

fn syncAgentTomlOnDisk(
    allocator: std.mem.Allocator,
    llm: *const spec.ApplianceLlmPolicy,
) !void {
    const existing = common.readBinaryFile(
        sysconfig.DEFAULT_AGENT_CONFIG_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch null;
    defer if (existing) |e| common.unmapBinaryFile(e);
    const updated = try formatSyncedAgentTomlAlloc(
        allocator,
        existing orelse "",
        llm,
    );
    defer allocator.free(updated);
    common.ensureParentDir(sysconfig.DEFAULT_AGENT_CONFIG_PATH);
    try common.writeFileWithMode(
        sysconfig.DEFAULT_AGENT_CONFIG_PATH,
        updated,
        0o644,
    );
}

fn isVmRunningInRegistry(client: *api.DiosixClient, name: []const u8) bool {
    const content = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return false;
    defer common.unmapBinaryFile(content);
    var iter = registry.GuestRegistryIter.init(content);
    while (iter.next()) |e| {
        if (!std.mem.eql(u8, e.name, name)) continue;
        if (client.dev_fd != null) {
            if (client.getInfo(e.cid)) |_| return true else |_| {}
        } else if (std.mem.eql(u8, e.status, "running")) {
            return true;
        }
    }
    return false;
}

pub fn formatBudgetUsdAlloc(allocator: std.mem.Allocator, micros: u64) ![]u8 {
    const clamped: u64 = @max(@as(u64, 10_000), micros);
    const dollars = clamped / 1_000_000;
    const cents = (clamped % 1_000_000) / 10_000;
    return allocator.print("{d}.{d:0>2}", .{ dollars, cents });
}

fn spawnApplianceSteward(
    allocator: std.mem.Allocator,
    st: *const spec.StewardSpec,
    q: quota.StewardQuota,
    ram_quota_mb: u32,
    thinking: agent_cfg.ThinkingLevel,
) !void {
    const dsx_bin = sysconfig.resolveDsxBin();
    var strs = OwnedStrings.init(allocator);
    defer strs.deinit();
    const name_z = try strs.dupe(st.id());
    const mode_z = try strs.dupe(@tagName(st.agent_mode));
    const vc_z = try strs.print("{d}", .{q.vcpus});
    const ram_z = try strs.print("{d}M", .{q.ram_mb});
    const rq_z = try strs.print("{d}M", .{@max(q.ram_mb, ram_quota_mb)});
    const pcpu_z = try strs.print("{d}", .{q.pcpu_pct});
    const net_z: [:0]const u8 = if (st.allow_wan_egress) "wan" else "local";
    const tok_z = try strs.print("{d}", .{q.tokens});
    const usd_s = try formatBudgetUsdAlloc(allocator, q.cost_micros);
    defer allocator.free(usd_s);
    const usd_z = try strs.dupe(usd_s);
    const th_z = try strs.dupe(@tagName(thinking));
    const pkg_z = try strs.dupe(
        if (st.packages_len > 0) st.packages() else "none",
    );

    var argv: [28:null]?[*:0]const u8 = @splat(null);
    const base = [_][*:0]const u8{
        dsx_bin.ptr,                        "run",
        sysconfig.DEFAULT_GUEST_IMAGE_PATH, "--name",
        name_z.ptr,                         "--steward",
        "--agent-mode",                     mode_z.ptr,
        "--vcpus",                          vc_z.ptr,
        "--ram",                            ram_z.ptr,
        "--ram-quota",                      rq_z.ptr,
        "--pcpu",                           pcpu_z.ptr,
        "--net",                            net_z.ptr,
        "--packages",                       pkg_z.ptr,
        "--tokens",                         tok_z.ptr,
        "--budget-usd",                     usd_z.ptr,
        "--max-thinking",                   th_z.ptr,
    };
    for (base, 0..) |arg, idx| argv[idx] = arg;

    var res = capture.spawnCapturedSubprocess(allocator, &argv, true);
    defer res.deinit(allocator);
    if (!res.ok) {
        guest.appendStartupLog(
            sysconfig.STARTUP_LOG_PATH,
            "[bootstrap] steward spawn failed\n",
            res.stderr,
        );
        if (!@import("builtin").is_test) {
            common.printFmt(
                "Error: Spawn steward '{s}' failed (rc={d}).\n",
                .{ st.id(), res.exit_code },
            );
        }
        return error.StewardSpawnFailed;
    }
}

/// Posts the initial Root Swarm Mission kickoff task once credentials pass.
pub fn seedApplianceRootMissionIfReady(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    active: *const charter.ParsedCharter,
    sw_cfg: *const spec.SwarmApplianceConfig,
    snap: quota.HostResourceSnapshot,
) void {
    if (net_http.isHasParent(client)) return;
    if (common.fileExistsPath(sysconfig.SWARM_TASK_SEEDED_STAMP_PATH)) return;

    const audit = charter.contract.evaluatePrincipalContract(
        allocator,
        client,
        active,
    );
    if (!audit.fulfilled) return;

    var st_list: std.ArrayList(u8) = .empty;
    defer st_list.deinit(allocator);
    for (sw_cfg.stewards[0..sw_cfg.steward_count], 0..) |*st, idx| {
        if (idx > 0) st_list.appendSlice(allocator, ", ") catch return;
        st_list.appendSlice(allocator, st.id()) catch return;
    }

    const targets: []const u8 = if (st_list.items.len > 0)
        st_list.items
    else
        "spawned child VMs";
    const body = allocator.print(
        "Bootstrap Swarm Appliance '{s}' (charter={s} v{d}). Host has " ++
            "{d} pCPUs, {d} MB total RAM, {d} MB child pool. Adapt each " ++
            "baseline prompt in <steward_prompts> to current resources " ++
            "and dispatch `delegate_task` to live Stewards [{s}], ensure " ++
            "workload units satisfy [CONTRACT], and report readiness on " ++
            "topic=\"ops\".",
        .{
            sw_cfg.name(),
            active.id(),
            active.version,
            snap.host_pcpus,
            snap.host_total_ram_mb,
            snap.effective_child_pool_mb,
            targets,
        },
    ) catch return;
    defer allocator.free(body);

    const b_esc = common.escapeJsonAlloc(allocator, body) catch return;
    defer allocator.free(b_esc);
    const payload = allocator.print(
        "{{\"topic\":\"task\",\"target_cid\":0,\"body\":\"{s}\"}}",
        .{b_esc},
    ) catch return;
    defer allocator.free(payload);

    const lo_ip = ssh.parseIpv4("127.0.0.1") orelse return;
    const resp = net_http.httpClientRequest(
        allocator,
        lo_ip,
        sysconfig.DEFAULT_BOARD_PORT,
        "POST",
        "/v1/messages",
        "application/json",
        payload,
        16 * 1024,
    ) catch return;
    defer resp.deinit(allocator);
    if (resp.status < 400) {
        common.ensureParentDir(sysconfig.SWARM_TASK_SEEDED_STAMP_PATH);
        common.writeFile(
            sysconfig.SWARM_TASK_SEEDED_STAMP_PATH,
            "ok\n",
        ) catch {};
    }
}

pub fn runRootBootstrap(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    json_mode: bool,
) !void {
    if (net_http.isHasParent(client)) return error.RootOnly;
    if (common.fileExistsPath(sysconfig.SWARM_BOOTSTRAP_STAMP_PATH)) {
        if (json_mode) {
            common.printStr("{\"status\":\"already_bootstrapped\"}\n");
        }
        return;
    }

    var bundle = try charter.bundle.readBundleDirectoryOnce(
        allocator,
        sysconfig.MISSION_BUNDLE_DIR,
    );
    defer bundle.deinit(allocator);

    const parsed = try allocator.create(charter.ParsedCharter);
    defer allocator.destroy(parsed);
    try charter.bundle.verifyBundleInMemoryInto(&bundle, null, parsed);

    const sw_file = bundle.findFile("swarm.toml") orelse
        return error.MissingSwarmToml;
    const sw_cfg = try allocator.create(spec.SwarmApplianceConfig);
    defer allocator.destroy(sw_cfg);
    try spec.parseSwarmTomlInto(sw_file.bytes, sw_cfg);
    try spec.validateApplianceBundle(&bundle, parsed, sw_cfg);

    charter_ops.saveActiveCharterFile(bundle.charter_bytes);
    try syncAgentTomlOnDisk(allocator, &sw_cfg.llm);

    const root_start_rel: ?[]const u8 = if (sw_cfg.root_startup_len > 0)
        sw_cfg.rootStartup()
    else if (bundle.findFile("startup/root.sh") != null)
        "startup/root.sh"
    else
        null;
    if (root_start_rel) |rel| {
        const sf = bundle.findFile(rel) orelse return error.MissingRootStartup;
        try guest.executeVerifiedScript(allocator, sf.bytes, rel);
    }

    const snap = quota.discoverHostResources(client);
    var a_cfg = agent_cfg.loadAgentConfig(allocator, false);
    defer a_cfg.deinit();
    const eff_tok = if (sw_cfg.llm.daily_tokens > 0)
        sw_cfg.llm.daily_tokens
    else
        a_cfg.root_token_budget;
    const eff_usd = if (sw_cfg.llm.daily_budget_micros > 0)
        sw_cfg.llm.daily_budget_micros
    else
        a_cfg.root_cost_budget_micros;

    const quotas = try quota.computeApplianceQuotas(
        snap,
        sw_cfg.quotas,
        sw_cfg.stewards[0..sw_cfg.steward_count],
        eff_tok,
        eff_usd,
    );

    var spawned: usize = 0;
    const n_st = @max(@as(usize, 1), sw_cfg.steward_count);
    const n_st_u32: u32 = @intCast(n_st);
    const extra_ram: u32 = if (parsed.unit_count == 0)
        @intCast(@min(
            quotas.workload_ram_pool_mb / n_st,
            std.math.maxInt(u32),
        ))
    else
        0;
    for (sw_cfg.stewards[0..sw_cfg.steward_count], 0..) |*st, idx| {
        if (isVmRunningInRegistry(client, st.id())) continue;
        var sq = quotas.stewards[idx];
        if (parsed.unit_count == 0) {
            sq.pcpu_pct = @min(
                @as(u32, 70),
                @max(sq.pcpu_pct, quotas.avail_pcpu_pct / n_st_u32),
            );
        }
        try spawnApplianceSteward(
            allocator,
            st,
            sq,
            sq.ram_mb +| extra_ram,
            sw_cfg.llm.default_thinking,
        );
        spawned += 1;
    }

    const sealed_m = try allocator.create(api.MissionArgs);
    defer allocator.destroy(sealed_m);
    try charter_ops.sealSignedMissionWithQuorum(client, parsed, sealed_m);

    common.writeFile(sysconfig.SWARM_BOOTSTRAP_STAMP_PATH, "ok\n") catch {};
    seedApplianceRootMissionIfReady(allocator, client, parsed, sw_cfg, snap);

    if (json_mode) {
        const n_esc = try common.escapeJsonAlloc(allocator, sw_cfg.name());
        defer allocator.free(n_esc);
        common.printFmt(
            "{{\"status\":\"bootstrapped\",\"swarm\":\"{s}\"," ++
                "\"stewards_spawned\":{d},\"mission_version\":{d}}}\n",
            .{ n_esc, spawned, sealed_m.version },
        );
    } else {
        common.printFmt(
            "✓ Bootstrapped swarm '{s}' ({d} stewards spawned, sealed v{d}).\n",
            .{ sw_cfg.name(), spawned, sealed_m.version },
        );
    }
}

pub fn cmdBootstrap(client: *api.DiosixClient, json_mode: bool) void {
    runRootBootstrap(std.heap.page_allocator, client, json_mode) catch |e| {
        common.printApiError("Bootstrap Swarm Appliance", e);
        common.failExit();
    };
}

test "swarm/appliance/bootstrap: merges [llm] into agent.toml cleanly" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const base =
        \\[agent]
        \\enabled = false
        \\provider = "auto"
        \\endpoint = ""
        \\[tiers]
        \\low_model = "google/gemini-4-hydrogen"
    ;
    var llm = spec.ApplianceLlmPolicy{
        .provider = .local,
        .default_thinking = .medium,
        .poll_interval_sec = 7,
    };
    common.setFixedBuf(
        &llm.endpoint_buf,
        &llm.endpoint_len,
        "http://10.0.2.2:18080/v1/chat/completions",
    );
    const merged = try formatSyncedAgentTomlAlloc(t.allocator, base, &llm);
    defer t.allocator.free(merged);
    try t.expect(std.mem.indexOf(u8, merged, "enabled = true") != null);
    try t.expect(std.mem.indexOf(u8, merged, "provider = \"local\"") != null);
    try t.expect(
        std.mem.indexOf(u8, merged, "http://10.0.2.2:18080") != null,
    );
    try t.expect(std.mem.indexOf(u8, merged, "low_model") != null);
}
