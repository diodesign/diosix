// Post-Spawn VM Resource Flags, Agent Mode, and LLM Budget Policies.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const agent_admin = @import("../../agent/admin.zig");
const agent_cfg = @import("../../agent/config.zig");
const agent_fence = @import("../../agent/fence.zig");
const ledger = @import("../../agent/ledger.zig");
const common = @import("../../common.zig");
const fdt_guest = @import("../fdt_guest.zig");
const manifest = @import("../../manifest.zig");
const net = @import("../../net.zig");
const net_http = @import("../../net/http.zig");
const pkg_policy = @import("../../pkg/policy.zig");
const registry = @import("../../registry.zig");
const run_opts = @import("../run_opts.zig");
const sysconfig = @import("../../sysconfig.zig");
const tripwire_canary = @import("../../tripwire/canary.zig");
const tripwire_decoy_policy = @import("../../tripwire/decoy/policy.zig");
const tripwire_ids = @import("../../tripwire/ids.zig");
const vm_stage = @import("../stage.zig");

pub fn validateRunPolicyOpts(opts: run_opts.ParsedRunOptions) bool {
    if (opts.tokens_str) |ts| {
        _ = ledger.parseTokenAmount(ts) catch {
            common.printStr("Error: Invalid '--tokens' amount.\n");
            return false;
        };
    }
    if (opts.budget_usd_str) |bs| {
        _ = ledger.parseUsdToMicros(bs) catch {
            common.printStr("Error: Invalid '--budget-usd' amount.\n");
            return false;
        };
    }
    if (opts.max_thinking_str) |mt| {
        if (agent_cfg.parseThinkingLevel(mt) == null) {
            common.printStr(
                "Error: '--max-thinking' must be minimal|low|medium|high.\n",
            );
            return false;
        }
    }
    if (opts.agent_mode_str) |am| {
        if (std.meta.stringToEnum(agent_cfg.AgentUserMode, am) == null) {
            common.printStr(
                "Error: '--agent-mode' must be off|root|sudoer|non-sudoer.\n",
            );
            return false;
        }
    }
    return true;
}

pub fn buildRunFlags(
    opts: run_opts.ParsedRunOptions,
    eff_net_mode: net.NetMode,
    upstream_cid: usize,
) usize {
    var run_flags: usize = if (opts.trusted) api.RunFlags.TRUSTED else 0;
    if (opts.is_steward) run_flags |= api.RunFlags.STEWARD;
    if (opts.is_standby_root) run_flags |= api.RunFlags.STANDBY_ROOT;
    if (opts.is_confidential) run_flags |= api.RunFlags.CONFIDENTIAL;
    if (opts.is_leaf) run_flags |= api.RunFlags.LEAF_NO_CHILDREN;
    if (opts.dma_trusted) run_flags |= api.RunFlags.DMA_TRUSTED;
    if (opts.delegate_stake or opts.is_steward) {
        run_flags |= api.RunFlags.DELEGATE_STAKE;
    }
    if (eff_net_mode == .none) run_flags |= api.RunFlags.NET_ISOLATED;
    if (upstream_cid > 0) {
        run_flags |= (upstream_cid & api.RunFlags.NET_UPSTREAM_MASK) <<
            api.RunFlags.NET_UPSTREAM_SHIFT;
    }
    return run_flags;
}

pub fn computeDepthQuota(opts: run_opts.ParsedRunOptions) u64 {
    if (opts.is_leaf) return api.QUOTA_ZERO_SENTINEL;
    if (opts.max_depth) |d| {
        return if (d == 0) api.QUOTA_ZERO_SENTINEL else @intCast(d);
    }
    return 0;
}

pub fn computeDescendantQuota(opts: run_opts.ParsedRunOptions) u64 {
    if (opts.is_leaf) return api.QUOTA_ZERO_SENTINEL;
    if (opts.max_children) |c| {
        return if (c == 0) api.QUOTA_ZERO_SENTINEL else @intCast(c);
    }
    return 0;
}

fn isConfidentialLockSkip(
    opts: run_opts.ParsedRunOptions,
    err: anyerror,
) bool {
    return err == error.PermissionDenied and
        (opts.is_confidential or opts.is_steward or opts.is_standby_root);
}

pub fn applyChildPoliciesAndQuotas(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    child_cid: usize,
    opts: run_opts.ParsedRunOptions,
    final_ip: []const u8,
    eff_net_mode: net.NetMode,
    upstream_cid: usize,
) !void {
    const inject_key = !opts.is_confidential and !opts.is_steward and
        !opts.is_standby_root;
    vm_stage.stageChildVmManifest(
        allocator,
        client,
        child_cid,
        opts.vm_name.?,
        opts.domain_name,
        opts.manifest_path,
        inject_key,
    ) catch |err| {
        if (!isConfidentialLockSkip(opts, err)) return err;
    };
    if (inject_key and !opts.trusted) {
        tripwire_canary.stageChildCanaries(
            allocator,
            client,
            child_cid,
        ) catch |e| common.printApiError("Warning: Stage child canaries", e);
        if (eff_net_mode != .none and shouldSeedIdsHeartbeatOnSpawn(opts)) {
            tripwire_ids.recordChildSpawnForIds(allocator, child_cid);
        }
    }
    net.applyVmNetConfig(
        allocator,
        client,
        child_cid,
        final_ip,
        eff_net_mode,
        upstream_cid,
    ) catch |err| {
        if (!isConfidentialLockSkip(opts, err)) return err;
    };
    pkg_policy.applyRunPackagesPolicy(
        allocator,
        client,
        child_cid,
        opts.packages_str,
    ) catch |err| {
        if (!isConfidentialLockSkip(opts, err)) return err;
    };

    ledger.resetChildQuota(allocator, child_cid, null);
    if (opts.tokens_str != null or
        opts.budget_usd_str != null or
        opts.max_thinking_str != null)
    {
        var req = ledger.ChildGrantReq{};
        if (opts.tokens_str) |ts| req.tokens = try ledger.parseTokenAmount(ts);
        if (opts.budget_usd_str) |bs| {
            req.cost_micros = try ledger.parseUsdToMicros(bs);
        }
        if (opts.max_thinking_str) |mt| {
            req.max_thinking = agent_cfg.parseThinkingLevel(mt);
        }
        if (req.tokens != null and req.cost_micros == null) {
            req.cost_micros = .{
                .value = @max(@as(u64, 50_000), req.tokens.?.value *| 10),
            };
        } else if (req.cost_micros != null and req.tokens == null) {
            req.tokens = .{ .value = 1_000_000 };
        }
        const has_p = net_http.isHasParent(client);
        var cfg = agent_cfg.loadAgentConfig(allocator, has_p);
        defer cfg.deinit();
        const entry = try ledger.grantChildQuota(
            allocator,
            client,
            &cfg,
            has_p,
            child_cid,
            req,
            null,
        );
        agent_admin.updateManifestLlmDirectives(
            allocator,
            client,
            child_cid,
            entry,
        ) catch |err| {
            if (!isConfidentialLockSkip(opts, err)) return err;
        };
    }

    if (opts.agent_mode_str) |am| {
        manifest.upsertManifestHeaders(allocator, client, child_cid, &.{
            .{ .prefix = "# diosix-agent-mode:", .value = am },
        }) catch |err| {
            if (!isConfidentialLockSkip(opts, err)) return err;
        };
    }
    if (opts.is_leaf) {
        manifest.upsertManifestHeaders(allocator, client, child_cid, &.{
            .{ .prefix = pkg_policy.LEAF_POLICY_PREFIX, .value = "true" },
        }) catch |err| {
            if (!isConfidentialLockSkip(opts, err)) return err;
        };
    }
}

pub fn buildIpAutoconfig(
    allocator: std.mem.Allocator,
    is_shim_boot: bool,
    eff_net_mode: net.NetMode,
    final_ip: []const u8,
    upstream_cid: usize,
    sys_cfg: sysconfig.SystemConfig,
    vm_name: []const u8,
) ?[]u8 {
    if (!is_shim_boot or eff_net_mode == .none or final_ip.len == 0) {
        return null;
    }
    const gw_host: usize = if (upstream_cid >= common.CID_FIRST_CHILD)
        upstream_cid
    else
        1;
    const synth_resolv = allocator.print(
        "nameserver {s}{d}\n",
        .{ sys_cfg.subnetPrefix(), gw_host },
    ) catch "";
    defer if (synth_resolv.len > 0) allocator.free(synth_resolv);
    const dns_sfx = fdt_guest.formatDnsSuffixFromResolv(
        allocator,
        synth_resolv,
    ) catch null;
    defer if (dns_sfx) |d| allocator.free(d);
    return allocator.print(
        "{s}::{s}{d}:255.255.255.0:{s}:eth0:off{s}",
        .{
            final_ip,
            sys_cfg.subnetPrefix(),
            gw_host,
            vm_name,
            dns_sfx orelse "",
        },
    ) catch null;
}

fn hasCmdlineToken(cmdline_opt: ?[]const u8, exact: []const u8) bool {
    const cmdline = cmdline_opt orelse return false;
    var tok = std.mem.tokenizeAny(u8, cmdline, " \t\n\r");
    while (tok.next()) |t| {
        if (std.mem.eql(u8, t, exact)) return true;
    }
    return false;
}

fn shouldSeedIdsHeartbeatOnSpawn(opts: run_opts.ParsedRunOptions) bool {
    if (opts.agent_mode_str) |am| {
        return !std.mem.eql(u8, am, "off");
    }
    if (hasCmdlineToken(opts.cmdline_str, "diosix.agent=1")) return true;
    return hasCmdlineToken(opts.cmdline_str, "diosix.agent_mode=root") or
        hasCmdlineToken(opts.cmdline_str, "diosix.agent_mode=sudoer") or
        hasCmdlineToken(opts.cmdline_str, "diosix.agent_mode=non-sudoer");
}

/// Removes volatile per-CID security/containment state on stop, reap, or run.
pub fn purgeChildLifecycleState(allocator: std.mem.Allocator, cid: usize) void {
    if (cid < common.CID_FIRST_CHILD) return;
    tripwire_canary.purgeChildCanaryNonce(cid);
    agent_fence.purgeHold(allocator, cid);
    tripwire_ids.purgeCidIdsState(allocator, cid);
    tripwire_decoy_policy.unregisterDecoyCid(allocator, cid);
}

pub fn securityFlagsFromOpts(
    opts: run_opts.ParsedRunOptions,
    eff_net_mode: net.NetMode,
    upstream_cid: usize,
) registry.GuestSecurityFlags {
    return .{
        .confidential = opts.is_confidential,
        .steward = opts.is_steward,
        .standby_root = opts.is_standby_root,
        .leaf = opts.is_leaf,
        .net_mode = eff_net_mode.asStr(),
        .upstream_cid = upstream_cid,
    };
}

test "vm/run/policy: leaf flags and zero sentinel computation" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const o = run_opts.ParsedRunOptions{ .is_leaf = true, .max_children = 0 };
    const fl = buildRunFlags(o, .local, 0);
    try t.expect((fl & api.RunFlags.LEAF_NO_CHILDREN) != 0);
    try t.expect((fl & api.RunFlags.DELEGATE_STAKE) == 0);
    try t.expectEqual(api.QUOTA_ZERO_SENTINEL, computeDepthQuota(o));
    try t.expectEqual(api.QUOTA_ZERO_SENTINEL, computeDescendantQuota(o));
    try t.expect(validateRunPolicyOpts(o));
}
