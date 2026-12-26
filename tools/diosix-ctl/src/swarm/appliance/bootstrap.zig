// Root VM Swarm Appliance Bootstrap, Agent Sync, Steward Spawn & Task Seed.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const agent_cfg = @import("../../agent/config.zig");
const capture = @import("../../agent/autonomy/capture.zig");
const trusted_file = @import("../../agent/broker/trusted_file.zig");
const board_client = @import("../../board/client.zig");
const charter = @import("../../charter.zig");
const charter_ops = @import("../../charter/ops.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const registry = @import("../../registry.zig");
const sysconfig = @import("../../sysconfig.zig");
const OwnedStrings = @import("../../vm/owned.zig").OwnedStrings;
const guest = @import("guest.zig");
const quota = @import("quota.zig");
const spec = @import("spec.zig");
const agent_sync = @import("bootstrap/sync.zig");

pub const formatSyncedAgentTomlAlloc = agent_sync.formatSyncedAgentTomlAlloc;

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

    // DSX-044: post bootstrap kickoff task over authenticated BOARD_SOCK_PATH.
    const resp = board_client.requestLocal(
        allocator,
        "POST",
        "/v1/messages",
        "application/json",
        payload,
        16 * 1024,
    ) catch return;
    defer resp.deinit(allocator);
    if (resp.status < 400) {
        common.ensureParentDir(sysconfig.SWARM_TASK_SEEDED_STAMP_PATH);
        trusted_file.writeRootOwnedAtomic(
            sysconfig.SWARM_TASK_SEEDED_STAMP_PATH,
            "ok\n",
            0o644,
        ) catch {};
    }
}

/// Verifies a bootstrap bundle strictly against a pinned Principal ML-DSA-87
/// public key (either M-mode sealed or `/etc/diosix/principal.pub`). Never
/// accepts unpinned self-signed bundles (DSX-038).
pub fn verifyBootstrapBundlePinned(
    bundle: *const charter.bundle.LoadedBundle,
    pinned_pk_opt: ?*const [api.MISSION_PUBKEY_LEN]u8,
    parsed: *charter.ParsedCharter,
) !void {
    const pinned_pk = pinned_pk_opt orelse return error.MissingPinnedPrincipal;
    try charter.bundle.verifyBundleInMemoryInto(bundle, pinned_pk, parsed);
    if (!parsed.hasPrincipalPubkey()) return error.MissingPrincipalPubkey;
}

fn resolveBootstrapPrincipalKey(
    client: *api.DiosixClient,
) ![api.MISSION_PUBKEY_LEN]u8 {
    if (client.getMission(null)) |m| {
        if (m.is_sealed != 0 and m.has_pubkey != 0) {
            return m.principal_pubkey;
        }
    } else |err| {
        if (client.dev_fd != null and err != error.NotSupported) return err;
    }
    return charter_ops.loadPinnedPrincipalKey() orelse
        return error.MissingPinnedPrincipal;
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

    // DSX-038: require pinned Principal ML-DSA-87 pubkey verification before
    // staging config, spawning stewards, sealing M-mode, or running root.sh.
    const pinned_pk = try resolveBootstrapPrincipalKey(client);
    const parsed = try allocator.create(charter.ParsedCharter);
    defer allocator.destroy(parsed);
    try verifyBootstrapBundlePinned(&bundle, &pinned_pk, parsed);

    const sw_file = bundle.findFile("swarm.toml") orelse
        return error.MissingSwarmToml;
    const sw_cfg = try allocator.create(spec.SwarmApplianceConfig);
    defer allocator.destroy(sw_cfg);
    try spec.parseSwarmTomlInto(sw_file.bytes, sw_cfg);
    try spec.validateApplianceBundle(&bundle, parsed, sw_cfg);

    charter_ops.saveActiveCharterFile(bundle.charter_bytes);
    try agent_sync.syncAgentTomlOnDisk(allocator, &sw_cfg.llm);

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

    // DSX-038: seal M-mode BEFORE executing startup/root.sh as UID 0 so
    // startup code can never hijack M-mode Principal sealing.
    const sealed_m = try allocator.create(api.MissionArgs);
    defer allocator.destroy(sealed_m);
    try charter_ops.sealSignedMissionWithQuorum(client, parsed, sealed_m);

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

test "swarm/appliance/bootstrap: DSX-038 pinned principal & budget formatter" {
    _ = agent_sync;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const usd = try formatBudgetUsdAlloc(alloc, 1_250_000);
    defer alloc.free(usd);
    try t.expectEqualStrings("1.25", usd);

    const charter_crypto = @import("../../charter/crypto.zig");
    const raw =
        \\[charter]
        \\id = "boot-pin"
        \\version = 1
        \\principal_pubkey = ""
    ;
    const s1: [charter_crypto.PRIV_SEED_BYTES]u8 = @splat(0x31);
    var s1_hex: [charter_crypto.PRIV_SEED_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&s1, &s1_hex);
    const signed = try charter_crypto.signCharterContent(
        alloc,
        raw,
        &s1_hex,
        null,
    );
    defer alloc.free(signed);
    var bundle = charter.bundle.LoadedBundle{
        .charter_bytes = try alloc.dupe(u8, signed),
    };
    defer bundle.deinit(alloc);
    const parsed = try alloc.create(charter.ParsedCharter);
    defer alloc.destroy(parsed);
    // Missing pinned key MUST fail closed.
    try t.expectError(
        error.MissingPinnedPrincipal,
        verifyBootstrapBundlePinned(&bundle, null, parsed),
    );
    // Mismatched pinned key MUST fail closed.
    var wrong_pk: [api.MISSION_PUBKEY_LEN]u8 = @splat(0x55);
    try t.expectError(
        error.InvalidBundleSignature,
        verifyBootstrapBundlePinned(&bundle, &wrong_pk, parsed),
    );
    // Exact pinned Principal key succeeds.
    try charter.parseCharterTomlInto(signed, parsed);
    const right_pk = parsed.decodePrincipalPubkey().?;
    try verifyBootstrapBundlePinned(&bundle, &right_pk, parsed);
}
