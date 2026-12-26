// Split-Domain Route Dispatcher for the UID 0 Lifecycle Broker.
//
// Enforces disjoint domain locking (`vm_mu`, `pkg_mu`, `charter_mu`) while
// keeping `hold`, `grant-quota`, `delegate-task`, `child-ctrl`, `inspect`,
// and `healthz` completely unblocked.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../../api.zig");
const common = @import("../../../common.zig");
const fence_store = @import("../../fence/store.zig");
const pkg_policy = @import("../../../pkg/policy.zig");
const sysconfig = @import("../../../sysconfig.zig");
const ops = @import("../ops.zig");
const server = @import("../server.zig");
const types = @import("../types.zig");
const vm = @import("../vm.zig");

const errResp = types.makeErrorResp;

/// Fails closed on any `getInfo`, `getManifest`, or allocation error instead
/// of assuming `.root` or `.steward`.
pub fn queryNodeRole(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) !types.BrokerRole {
    if (client.dev_fd == null) {
        return if (builtin.is_test) .leaf else error.RoleQueryFailed;
    }
    const info = client.getInfo(common.CID_SELF) catch
        return error.RoleQueryFailed;
    if (info.has_parent == 0) return .root;
    const mbuf = allocator.alloc(u8, common.MAX_MANIFEST_SIZE) catch
        return error.RoleQueryFailed;
    defer allocator.free(mbuf);
    const mlen = client.getManifest(common.CID_SELF, mbuf) catch
        return error.RoleQueryFailed;
    return if (pkg_policy.isLeafManifest(mbuf[0..mlen])) .leaf else .steward;
}

fn checkSelfContainmentForMutator(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) !?types.BrokerResponse {
    const k_mode: ?api.ContainmentMode = if (client.dev_fd != null)
        if (client.queryContainment(common.CID_SELF)) |c|
            c.effectiveMode()
        else |_|
            .jail
    else
        null;
    const eff = fence_store.resolveSelfModeWithState(
        allocator,
        sysconfig.CONTAINMENT_HOLDS_PATH,
        sysconfig.CONTAINMENT_LOCK_PATH,
        k_mode,
    );
    return switch (eff) {
        .jail => try errResp(allocator, 403, "containment_jailed", "jailed"),
        .restricted => try errResp(
            allocator,
            403,
            "containment_restricted",
            "restricted containment mode",
        ),
        .normal => null,
    };
}

fn badSchema(allocator: std.mem.Allocator) !types.BrokerResponse {
    return errResp(allocator, 400, "invalid_json_schema", "bad JSON schema");
}

pub fn dispatchRoute(
    allocator: std.mem.Allocator,
    state: *server.BrokerServerState,
    route: types.BrokerRoute,
    body: []const u8,
) !types.BrokerResponse {
    if (state.test_hook) |hook| {
        if (hook(state.test_hook_ctx.?, route, body)) |resp| return resp;
    }

    var client = api.DiosixClient.init();
    defer client.deinit();
    const role = queryNodeRole(allocator, &client) catch
        return errResp(
            allocator,
            500,
            "role_query_failed",
            "cannot determine node role",
        );

    if (route == .@"/v1/healthz") {
        const h = try allocator.print(
            "{{\"ok\":true,\"proto\":{d},\"role\":\"{s}\",\"pid\":{d}}}\n",
            .{ types.BROKER_PROTO_VERSION, role.label(), linux.getpid() },
        );
        return .{ .status = 200, .code = "ok", .body = h };
    }

    if (route != .@"/v1/lifecycle/inspect") {
        if (try checkSelfContainmentForMutator(allocator, &client)) |deny| {
            return deny;
        }
    }

    const is_jail_esc = route == .@"/v1/lifecycle/hold" and
        std.mem.indexOf(u8, body, "\"restricted\"") == null;
    if (!state.rate_limiter.allowAt(
        route,
        common.nowMonotonicSec(),
        is_jail_esc,
    )) {
        return errResp(allocator, 429, "rate_limited", "rate limit exceeded");
    }

    const parse = types.parseStrictJson;
    return switch (route) {
        .@"/v1/healthz" => unreachable,
        .@"/v1/lifecycle/spawn" => blk: {
            const p = parse(types.SpawnReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            state.vm_mu.lock();
            defer state.vm_mu.unlock();
            break :blk vm.handleSpawn(allocator, &client, p.value, role);
        },
        .@"/v1/lifecycle/reconcile" => blk: {
            const p = parse(types.EmptyReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            state.vm_mu.lock();
            defer state.vm_mu.unlock();
            break :blk vm.handleReconcile(allocator, &client, role);
        },
        .@"/v1/lifecycle/stop" => blk: {
            const p = parse(types.StopReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            state.vm_mu.lock();
            defer state.vm_mu.unlock();
            break :blk vm.handleStop(
                allocator,
                &client,
                p.value,
                role,
                &state.term_win,
            );
        },
        .@"/v1/lifecycle/hold" => blk: {
            const p = parse(types.HoldReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            break :blk vm.handleHold(allocator, &client, p.value, role);
        },
        .@"/v1/lifecycle/grant-quota" => blk: {
            const p = parse(types.GrantQuotaReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            break :blk vm.handleGrantQuota(allocator, &client, p.value, role);
        },
        .@"/v1/lifecycle/charter/deploy" => blk: {
            const p = parse(types.EmptyReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            state.charter_mu.lock();
            defer state.charter_mu.unlock();
            break :blk ops.handleCharterDeploy(allocator, &client, role);
        },
        .@"/v1/lifecycle/charter/vote" => blk: {
            const p = parse(types.CharterVoteReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            state.charter_mu.lock();
            defer state.charter_mu.unlock();
            break :blk ops.handleCharterVote(allocator, &client, p.value, role);
        },
        .@"/v1/lifecycle/install-pkg" => blk: {
            const p = parse(types.InstallPkgReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            state.pkg_mu.lock();
            defer state.pkg_mu.unlock();
            break :blk ops.handleInstallPkg(allocator, &client, p.value);
        },
        .@"/v1/lifecycle/delegate-task" => blk: {
            const p = parse(types.DelegateTaskReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            break :blk ops.handleDelegateTask(
                allocator,
                &client,
                p.value,
                role,
            );
        },
        .@"/v1/lifecycle/child-ctrl" => blk: {
            const p = parse(types.ChildCtrlReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            break :blk vm.handleChildCtrl(allocator, &client, p.value, role);
        },
        .@"/v1/lifecycle/inspect" => blk: {
            const p = parse(types.InspectReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            break :blk ops.handleInspect(allocator, p.value, &state.pool);
        },
        .@"/v1/lifecycle/self-sync" => blk: {
            const p = parse(types.EmptyReq, allocator, body) catch
                return badSchema(allocator);
            defer p.deinit();
            state.charter_mu.lock();
            defer state.charter_mu.unlock();
            break :blk ops.handleSelfSync(allocator, &client, role);
        },
    };
}
