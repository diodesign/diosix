// Unblocked UID 0 Broker Handlers: Grant Quota & Child Control RPC.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const api = @import("../../../api.zig");
const capture = @import("../../autonomy/capture.zig");
const cfg_mod = @import("../../config.zig");
const common = @import("../../../common.zig");
const ledger_grant = @import("../../ledger/grant.zig");
const appliance_spec = @import("../../../swarm/appliance/spec.zig");
const vsock_ctrl = @import("../../vsock_ctrl.zig");
const policy = @import("../policy.zig");
const target_mod = @import("../target.zig");
const types = @import("../types.zig");

const errResp = types.makeErrorResp;

/// Handles `POST /v1/lifecycle/grant-quota` (UNBLOCKED, never reads secrets).
pub fn handleGrantQuota(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    req: types.GrantQuotaReq,
    role: types.BrokerRole,
) !types.BrokerResponse {
    if (role == .leaf) {
        return errResp(allocator, 403, "leaf_vm_denied", "leaf cannot grant");
    }
    const tgt = target_mod.resolveDirectChildTarget(
        allocator,
        client,
        req.target,
        true,
        true,
    ) catch |err| return errResp(
        allocator,
        if (err == error.TargetNotFound or err == error.TargetNotRunning)
            404
        else
            403,
        "grant_target_denied",
        @errorName(err),
    );
    const jailed = if (client.queryContainment(tgt.cid)) |c|
        c.effectiveMode() == .jail
    else |_|
        true;

    var cfg = cfg_mod.loadAgentConfigNoSecrets(role != .root);
    defer cfg.deinit();
    const sw_cfg = try allocator.create(appliance_spec.SwarmApplianceConfig);
    defer allocator.destroy(sw_cfg);
    const has_sw = target_mod.loadRootSwarmConfigInto(
        allocator,
        sw_cfg,
        !builtin.is_test,
    );

    const cur_alloc = ledger_grant.readChildAllocation(
        allocator,
        tgt.cid,
        null,
    ) catch return errResp(
        allocator,
        500,
        "ledger_read_failed",
        "cannot read child allocation",
    );

    const grant_req = policy.validateBrokerGrantPolicy(
        req,
        jailed,
        tgt.is_steward,
        if (has_sw) sw_cfg else null,
        cfg.root_token_budget,
        cfg.root_cost_budget_micros,
        cur_alloc.max_tokens,
        cur_alloc.max_cost_micros,
    ) catch |err| return errResp(
        allocator,
        403,
        switch (err) {
            error.TargetJailed => "target_jailed",
            error.ThinkingTierDenied => "thinking_tier_denied",
            error.WorkloadQuotaDisabled => "workload_quota_disabled",
            error.ShareCapExceeded => "share_cap_exceeded",
            else => "grant_policy_denied",
        },
        @errorName(err),
    );

    const share_pct: ?u64 = if (has_sw)
        (if (tgt.is_steward)
            sw_cfg.quotas.steward_token_share_pct
        else
            sw_cfg.quotas.workload_token_share_pct)
    else
        null;
    const tok_cap: ?u64 = if (share_pct) |pct|
        (if (pct == 0 or cfg.root_token_budget > 0)
            (cfg.root_token_budget *| pct) / 100
        else
            null)
    else
        null;
    const cost_cap: ?u64 = if (share_pct) |pct|
        (if (pct == 0 or cfg.root_cost_budget_micros > 0)
            (cfg.root_cost_budget_micros *| pct) / 100
        else
            null)
    else
        null;

    const entry = ledger_grant.grantChildQuotaWithCaps(
        allocator,
        client,
        &cfg,
        role != .root,
        tgt.cid,
        grant_req,
        tok_cap,
        cost_cap,
        null,
    ) catch |err| return errResp(
        allocator,
        403,
        if (err == error.ShareCapExceeded)
            "share_cap_exceeded"
        else
            "grant_failed",
        @errorName(err),
    );
    ledger_grant.updateManifestQuotaHeaders(
        allocator,
        client,
        tgt.cid,
        entry,
    ) catch {};

    const body = try allocator.print(
        "{{\"ok\":true,\"cid\":{d},\"max_tokens\":{d}," ++
            "\"max_cost_micros\":{d},\"max_thinking\":\"{s}\"}}\n",
        .{
            entry.cid,
            entry.max_tokens,
            entry.max_cost_micros,
            entry.max_thinking,
        },
    );
    return .{ .status = 200, .code = "ok", .body = body };
}

/// Handles `POST /v1/lifecycle/child-ctrl` (UNBLOCKED).
pub fn handleChildCtrl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    req: types.ChildCtrlReq,
    role: types.BrokerRole,
) !types.BrokerResponse {
    if (role == .leaf) {
        return errResp(allocator, 403, "leaf_vm_denied", "leaf cannot ctrl");
    }
    const op = std.meta.stringToEnum(vsock_ctrl.CtrlOp, req.ctrl_op) orelse
        return errResp(allocator, 400, "invalid_ctrl_op", "unknown ctrl_op");
    if (op == .route_sync) {
        return errResp(allocator, 403, "route_sync_denied", "denied");
    }
    if (op == .reload_unit and !common.isValidVmIdentifier(req.unit)) {
        return errResp(allocator, 400, "invalid_unit", "bad reload_unit");
    }
    const tgt = target_mod.resolveDirectChildTarget(
        allocator,
        client,
        req.target,
        true,
        false,
    ) catch |err| return errResp(
        allocator,
        if (err == error.TargetNotFound or err == error.TargetNotRunning)
            404
        else
            403,
        "ctrl_target_denied",
        @errorName(err),
    );
    if (tgt.is_airgapped) {
        return errResp(allocator, 403, "ctrl_target_denied", "airgapped VM");
    }
    const c_info = client.queryContainment(tgt.cid) catch
        return errResp(allocator, 403, "containment_check_failed", "failed");
    if (c_info.effectiveMode() == .jail) {
        return errResp(allocator, 403, "target_jailed", "child is jailed");
    }

    const resp = vsock_ctrl.sendChildCtrlRpcToCid(allocator, client, tgt.cid, .{
        .op = op,
        .unit = if (op == .reload_unit) req.unit else "",
    }) catch |e| return errResp(
        allocator,
        504,
        "ctrl_rpc_failed",
        @errorName(e),
    );
    defer allocator.free(resp);
    const ok = std.mem.indexOf(u8, resp, "\"ok\":true") != null;
    var act = capture.makeResult(allocator, ok, if (ok) 0 else 1, resp, "");
    defer act.deinit(allocator);
    return types.makeActionResp(allocator, &act, "");
}

test "agent/broker/vm/control: blocks route_sync and leaf role" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const r = try handleChildCtrl(
        t.allocator,
        &cl,
        .{ .target = "kv-1", .ctrl_op = "route_sync" },
        .root,
    );
    defer r.deinit(t.allocator);
    try t.expectEqual(@as(u16, 403), r.status);
    const r2 = try handleGrantQuota(
        t.allocator,
        &cl,
        .{ .target = "x", .tokens = "100" },
        .leaf,
    );
    defer r2.deinit(t.allocator);
    try t.expectEqual(@as(u16, 403), r2.status);
}
