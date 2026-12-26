// UID 0 Broker VM Lifecycle Handlers (Reconcile, Stop, Hold & Submodules).
//
// `handleSpawn`, `handleReconcile`, and `handleStop` run under `vm_mu`.
// `handleHold`, `handleGrantQuota`, and `handleChildCtrl` run UNBLOCKED
// (never taking `vm_mu`) so emergency holds never wait behind slow spawns.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const api = @import("../../api.zig");
const capture = @import("../autonomy/capture.zig");
const common = @import("../../common.zig");
const fence_store = @import("../fence/store.zig");
const firewall = @import("../../net/firewall.zig");
const appliance_units = @import("../../swarm/appliance/units.zig");
const sysconfig = @import("../../sysconfig.zig");
const limits = @import("limits.zig");
const policy = @import("policy.zig");
const target_mod = @import("target.zig");
const trusted_file = @import("trusted_file.zig");
const types = @import("types.zig");
pub const spawn_mod = @import("vm/spawn.zig");
pub const control_mod = @import("vm/control.zig");

pub const handleSpawn = spawn_mod.handleSpawn;
pub const handleGrantQuota = control_mod.handleGrantQuota;
pub const handleChildCtrl = control_mod.handleChildCtrl;

const errResp = types.makeErrorResp;

/// Handles `POST /v1/lifecycle/reconcile` (Root only, called under `vm_mu`).
pub fn handleReconcile(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    role: types.BrokerRole,
) !types.BrokerResponse {
    if (role != .root) {
        return errResp(allocator, 403, "root_only", "Root VM only");
    }
    var rep = appliance_units.ReconcileReport{};
    appliance_units.reconcileDeterministicUnits(allocator, client, &rep);
    const sha_s: []const u8 = if (rep.has_active_sha384)
        &rep.active_sha384
    else
        "";
    const body = try allocator.print(
        "{{\"ok\":true,\"contract_fulfilled\":{},\"task_seeded\":{}," ++
            "\"replicas_spawned\":{d},\"active_sha384\":\"{s}\"}}\n",
        .{
            rep.contract_fulfilled,
            rep.task_seeded,
            rep.replicas_spawned,
            sha_s,
        },
    );
    return .{ .status = 200, .code = "ok", .body = body };
}

/// Handles `POST /v1/lifecycle/stop` (called under `vm_mu`).
pub fn handleStop(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    req: types.StopReq,
    role: types.BrokerRole,
    term_win: *limits.UnitTermWindow,
) !types.BrokerResponse {
    if (role == .leaf) {
        return errResp(allocator, 403, "leaf_vm_denied", "leaf cannot stop");
    }
    const tgt = target_mod.resolveDirectChildTarget(
        allocator,
        client,
        req.target,
        false,
        false,
    ) catch |err| switch (err) {
        error.TargetNotFound => return .{
            .status = 200,
            .code = "ok",
            .body = try allocator.dupe(
                u8,
                "{\"ok\":true,\"exit_code\":0,\"already_stopped\":true," ++
                    "\"stdout\":\"\",\"stderr\":\"\",\"truncated\":false}\n",
            ),
        },
        error.ProtectedVmDenied => return errResp(
            allocator,
            403,
            "protected_vm_denied",
            "protected or Steward VM denied",
        ),
        else => return errResp(
            allocator,
            403,
            "stop_target_denied",
            @errorName(err),
        ),
    };
    if (tgt.is_stopped and !tgt.live_in_mmode) {
        return .{
            .status = 200,
            .code = "ok",
            .body = try allocator.dupe(
                u8,
                "{\"ok\":true,\"exit_code\":0,\"already_stopped\":true," ++
                    "\"stdout\":\"\",\"stderr\":\"\",\"truncated\":false}\n",
            ),
        };
    }

    const req_root = !builtin.is_test;
    const dual = target_mod.queryDualContainmentModes(
        allocator,
        client,
        tgt.cid,
    );
    const active_opt = spawn_mod.loadVerifiedActiveCharterAlloc(
        allocator,
        client,
        req_root,
    );
    defer if (active_opt) |a| allocator.destroy(a);

    const now_sec = common.nowMonotonicSec();
    var matched_unit: ?[]const u8 = null;
    var live_unit: u32 = 0;
    var recent_terms: usize = 0;
    if (active_opt) |act| {
        if (target_mod.matchCharterUnitPrefix(act, tgt.name())) |u| {
            matched_unit = u.id();
            live_unit = @intCast(
                appliance_units.countRunningUnitInstances(client, u.id()),
            );
            recent_terms = term_win.recentCount(u.id(), now_sec);
        }
    }
    const reg_raw = trusted_file.readRootOwnedAlloc(
        allocator,
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
        req_root,
    ) catch "";
    defer if (reg_raw.len > 0) allocator.free(reg_raw);
    const live_unprot = target_mod.countLiveUnprotectedWorkloads(
        client,
        reg_raw,
        null,
    );

    if (tgt.live_in_mmode) {
        target_mod.evaluateStopCharterPolicy(
            active_opt,
            tgt.name(),
            tgt.is_protected,
            dual.mmode,
            dual.ledger,
            live_unit,
            live_unprot,
            recent_terms,
        ) catch |e| return errResp(
            allocator,
            403,
            if (e == error.ProtectedVmDenied)
                "protected_vm_denied"
            else if (e == error.CharterForbidZeroReplicas)
                "charter_forbid_zero_replicas"
            else
                "charter_invariant_denied",
            @errorName(e),
        );
    }

    const cid_z = try allocator.printSentinel("{d}", .{tgt.cid}, 0);
    defer allocator.free(cid_z);
    const argv = [_:null]?[*:0]const u8{
        sysconfig.resolveDsxBin().ptr, "stop", cid_z.ptr, null,
    };
    var res = capture.spawnCapturedSubprocessWithTimeout(
        allocator,
        &argv,
        false,
        limits.limitsFor(.@"/v1/lifecycle/stop").exec_timeout_ms,
    );
    defer res.deinit(allocator);
    if (res.ok and !(dual.mmode == .jail and dual.ledger == .jail)) {
        if (matched_unit) |uid| term_win.record(uid, now_sec);
    }
    return types.makeActionResp(allocator, &res, "\"already_stopped\":false");
}

/// Handles `POST /v1/lifecycle/hold` (UNBLOCKED — NEVER acquires `vm_mu`).
pub fn handleHold(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    req: types.HoldReq,
    role: types.BrokerRole,
) !types.BrokerResponse {
    if (role == .leaf) {
        return errResp(allocator, 403, "leaf_vm_denied", "leaf cannot hold");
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
        if (err == error.ProtectedVmDenied)
            "protected_vm_denied"
        else
            "hold_target_denied",
        @errorName(err),
    );
    const dual = target_mod.queryDualContainmentModes(
        allocator,
        client,
        tgt.cid,
    );
    const mode = policy.validateBrokerHoldPolicy(
        dual.mmode,
        dual.ledger,
        req.mode,
    ) catch |err| return errResp(
        allocator,
        403,
        switch (err) {
            error.ReleaseDenied => "release_denied",
            error.HoldDowngradeDenied => "hold_downgrade_denied",
            else => "invalid_hold_mode",
        },
        @errorName(err),
    );

    const k_res = client.setContainmentMode(tgt.cid, mode) catch |e|
        return errResp(allocator, 500, "containment_failed", @errorName(e));
    const rec = fence_store.recordHoldAtPath(
        allocator,
        sysconfig.CONTAINMENT_HOLDS_PATH,
        sysconfig.CONTAINMENT_LOCK_PATH,
        tgt.cid,
        mode,
    ) catch |e| return errResp(
        allocator,
        500,
        "hold_persist_failed",
        @errorName(e),
    );
    if (mode == .jail) {
        firewall.applyHostFirewall(tgt.cid, "", .none, 0) catch {};
    }
    const body = try allocator.print(
        "{{\"ok\":true,\"cid\":{d},\"mode\":\"{s}\"," ++
            "\"effective_mode\":\"{s}\",\"fence_seq\":{d}," ++
            "\"containment_epoch\":{d}}}\n",
        .{
            rec.cid,
            fence_store.modeName(rec.mode),
            fence_store.modeName(k_res.effectiveMode()),
            rec.fence_seq,
            k_res.containment_epoch,
        },
    );
    return .{ .status = 200, .code = "ok", .body = body };
}

test "agent/broker/vm: role gates and submodules compile cleanly" {
    std.testing.refAllDecls(@This());
    _ = spawn_mod;
    _ = control_mod;
    const t = std.testing;
    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const r_rec = try handleReconcile(t.allocator, &cl, .steward);
    defer r_rec.deinit(t.allocator);
    try t.expectEqual(@as(u16, 403), r_rec.status);
    const r_h = try handleHold(
        t.allocator,
        &cl,
        .{ .target = "x", .mode = "jail" },
        .leaf,
    );
    defer r_h.deinit(t.allocator);
    try t.expectEqual(@as(u16, 403), r_h.status);
}
