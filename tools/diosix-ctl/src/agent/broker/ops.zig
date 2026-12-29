// UID 0 Broker Governance, Package, Delegation, Inspect & Self-Sync Handlers.
//
// `handleCharterDeploy`, `handleCharterVote`, and `handleSelfSync` run under
// `charter_mu`. `handleInstallPkg` runs under `pkg_mu`. `handleDelegateTask`
// and `handleInspect` run UNBLOCKED.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const board_client = @import("../../board/client.zig");
const board_policy = @import("../../board/store/policy.zig");
const capture = @import("../autonomy/capture.zig");
const charter = @import("../../charter.zig");
const charter_crypto = @import("../../charter/crypto.zig");
const charter_ops = @import("../../charter/ops.zig");
const charter_pending = @import("../../charter/pending.zig");
const common = @import("../../common.zig");
const fence_wipe = @import("../fence/wipe.zig");
const pkg_install = @import("../../pkg/install.zig");
const pkg_mission = @import("../../pkg/mission.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");
const tripwire_fim = @import("../../tripwire/fim.zig");
const http_trap = @import("../../tripwire/http_trap.zig");
const http_trap_secrets = @import("../../tripwire/http_trap/secrets.zig");
const broker_inspect = @import("inspect.zig");
const limits = @import("limits.zig");
pub const policy = @import("ops/policy.zig");
const target_mod = @import("target.zig");
const trusted_file = @import("trusted_file.zig");
const types = @import("types.zig");

const errResp = types.makeErrorResp;

/// Handles `POST /v1/lifecycle/charter/deploy` (Root only, strictly `{}`).
pub fn handleCharterDeploy(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    role: types.BrokerRole,
) !types.BrokerResponse {
    if (!policy.checkCharterDeployRole(role)) {
        return errResp(allocator, 403, "root_only", "Root VM only");
    }
    const res = charter_pending.sealPendingAmendment(
        allocator,
        client,
    ) catch |e|
        return errResp(
            allocator,
            if (e == error.ConstitutionalViolation or
                e == error.UnsignedCharter) 403 else 500,
            "charter_deploy_failed",
            @errorName(e),
        );
    const body = try allocator.print(
        "{{\"ok\":true,\"status\":\"{s}\",\"sealed_version\":{d}," ++
            "\"sha384\":\"{s}\"}}\n",
        .{ @tagName(res.status), res.sealed_version, &res.sha384_hex },
    );
    return .{ .status = 200, .code = "ok", .body = body };
}

/// Handles `POST /v1/lifecycle/charter/vote` (Child/Steward inline TOML).
pub fn handleCharterVote(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    req: types.CharterVoteReq,
    role: types.BrokerRole,
) !types.BrokerResponse {
    const pinned = trusted_file.readRootPinnedPrincipalKey(
        allocator,
        !builtin.is_test,
    );
    const pk_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pinned) |*pk| pk else null;
    return handleCharterVoteWithPinnedKey(allocator, client, req, role, pk_ptr);
}

/// Verifies ML-DSA-87 signature unconditionally against M-mode or root-owned
/// pinned Principal key for ALL vote modes BEFORE persisting or broadcasting.
pub fn handleCharterVoteWithPinnedKey(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    req: types.CharterVoteReq,
    role: types.BrokerRole,
    pinned_pk_opt: ?*const [api.MISSION_PUBKEY_LEN]u8,
) !types.BrokerResponse {
    if (role == .root) {
        return errResp(allocator, 403, "child_only", "child/Steward VMs only");
    }
    const mode = std.meta.stringToEnum(
        charter_ops.VoteMode,
        req.decision,
    ) orelse
        return errResp(allocator, 400, "invalid_decision", "bad vote decision");
    if (req.toml.len == 0) {
        return errResp(allocator, 400, "empty_toml", "toml is required");
    }

    const parsed = try allocator.create(charter.ParsedCharter);
    defer allocator.destroy(parsed);
    charter.parseCharterTomlInto(req.toml, parsed) catch
        return errResp(allocator, 400, "invalid_charter_toml", "parse failed");
    if (!parsed.hasPrincipalPubkey()) {
        return errResp(allocator, 403, "unsigned_charter", "missing pubkey");
    }

    const self_info = client.getInfo(common.CID_SELF) catch
        std.mem.zeroes(api.GuestInfo);
    const mmode = client.getMission(null) catch |err| blk: {
        if (client.dev_fd != null and err != error.NotSupported) {
            return errResp(
                allocator,
                403,
                "invalid_signature",
                "mission state query failed",
            );
        }
        break :blk std.mem.zeroes(api.MissionArgs);
    };
    const auth_pk: *const [api.MISSION_PUBKEY_LEN]u8 =
        if (mmode.is_sealed != 0 and mmode.has_pubkey != 0)
            &mmode.principal_pubkey
        else if (pinned_pk_opt) |pk|
            pk
        else
            return errResp(
                allocator,
                403,
                "invalid_signature",
                "missing authoritative principal key",
            );
    if (!charter_crypto.verifyCharterSignature(parsed, auth_pk)) {
        return errResp(
            allocator,
            403,
            "invalid_signature",
            "ML-DSA-87 signature verification failed",
        );
    }

    const lo = ssh.parseIpv4("127.0.0.1") orelse 0;
    if (mmode.is_sealed != 0 and
        std.mem.eql(u8, &parsed.sha384_bytes, &mmode.charter_hash))
    {
        charter_ops.saveActiveCharterFile(req.toml);
        if (self_info.child_count > 0) {
            charter_ops.postProposalToBoard(
                allocator,
                lo,
                sysconfig.DEFAULT_BOARD_PORT,
                req.toml,
                parsed,
            ) catch {};
        }
        const body = try allocator.print(
            "{{\"ok\":true,\"decision\":\"already_sealed\",\"version\":{d}," ++
                "\"sha384\":\"{s}\",\"caller_stake_pages\":0}}\n",
            .{ parsed.version, &parsed.sha384_hex },
        );
        return .{ .status = 200, .code = "ok", .body = body };
    }

    const active = try allocator.create(charter.ParsedCharter);
    defer allocator.destroy(active);
    const has_active = charter_ops.loadActiveCharterFileInto(active);
    const chk = charter_ops.evaluateProposalWithPinnedKey(
        client,
        parsed,
        pinned_pk_opt,
    );
    const dec = policy.decideCharterVote(.{
        .role = role,
        .mode = mode,
        .toml_len = req.toml.len,
        .has_principal_pubkey = parsed.hasPrincipalPubkey(),
        .has_auth_pubkey = true,
        .sig_valid = true,
        .mmode_is_sealed = mmode.is_sealed != 0,
        .hash_matches_mmode = std.mem.eql(
            u8,
            &parsed.sha384_bytes,
            &mmode.charter_hash,
        ),
        .mmode_version = mmode.version,
        .has_active = has_active,
        .active_version = if (has_active) active.version else 0,
        .parsed_version = parsed.version,
        .proposal_allowed = chk.allowed,
    });
    switch (dec) {
        .already_sealed => unreachable,
        .cast_vote => {},
        .deny_version_replay => return errResp(
            allocator,
            403,
            "version_replay",
            "version <= active",
        ),
        .deny_auto_vote_non_bootstrap => return errResp(
            allocator,
            403,
            "auto_vote_bootstrap_only",
            "auto restricted to initial v1 bootstrap",
        ),
        .deny_constitutional_violation => return errResp(
            allocator,
            403,
            "constitutional_violation",
            chk.reason,
        ),
        else => return errResp(allocator, 403, "charter_vote_denied", "denied"),
    }

    charter_ops.savePendingCharterFile(req.toml);
    if (self_info.child_count > 0) {
        charter_ops.postProposalToBoard(
            allocator,
            lo,
            sysconfig.DEFAULT_BOARD_PORT,
            req.toml,
            parsed,
        ) catch {};
    }

    const out = charter_ops.castMissionVote(
        allocator,
        client,
        req.toml,
        mode,
        sysconfig.DEFAULT_BOARD_PORT,
    ) catch |e| return errResp(
        allocator,
        if (e == error.ConstitutionalViolation) 403 else 500,
        "charter_vote_failed",
        @errorName(e),
    );
    const dec_s = if (out.decision == .approve) "approve" else "reject";
    const body = try allocator.print(
        "{{\"ok\":true,\"decision\":\"{s}\",\"version\":{d}," ++
            "\"sha384\":\"{s}\",\"caller_stake_pages\":{d}}}\n",
        .{
            dec_s,
            out.version,
            &out.sha384_hex,
            out.vote_args.caller_stake_pages,
        },
    );
    return .{ .status = 200, .code = "ok", .body = body };
}

/// Handles `POST /v1/lifecycle/install-pkg` (called under `pkg_mu`).
pub fn handleInstallPkg(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    req: types.InstallPkgReq,
) !types.BrokerResponse {
    pkg_install.isInstallPermitted(allocator, client, req.package) catch |e|
        return errResp(
            allocator,
            403,
            switch (e) {
                error.PkgDeniedByManifest => "pkg_denied_by_manifest",
                error.PkgDeniedByCharter => "pkg_denied_by_charter",
                else => "invalid_package",
            },
            @errorName(e),
        );
    const pz = try allocator.dupeSentinel(u8, req.package, 0);
    defer allocator.free(pz);
    const argv = pkg_install.buildApkAddArgv(pz.ptr);
    var res = capture.spawnCapturedSubprocessWithTimeout(
        allocator,
        &argv,
        false,
        limits.limitsFor(.@"/v1/lifecycle/install-pkg").exec_timeout_ms,
    );
    defer res.deinit(allocator);
    return types.makeActionResp(allocator, &res, "");
}

/// Direct UID 0 DLP check for `delegate-task` (never uses `inspectBoardFields`
/// which short-circuits when `caller_cid < 2`).
pub fn hasDlpSecretOrCanary(
    allocator: std.mem.Allocator,
    body: []const u8,
) bool {
    const slices = [_][]const u8{ "task", body };
    if (http_trap.scanSlicesForCanary(allocator, &slices).matched) return true;
    return http_trap_secrets.scanSlicesForHostSecrets(&slices);
}

/// Handles `POST /v1/lifecycle/delegate-task` (UNBLOCKED).
pub fn handleDelegateTask(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    req: types.DelegateTaskReq,
    role: types.BrokerRole,
) !types.BrokerResponse {
    if (role == .leaf) {
        return errResp(allocator, 403, "leaf_vm_denied", "leaf denied");
    }
    if (req.body.len == 0 or
        req.body.len > board_policy.DEFAULT_MAX_BODY_BYTES or
        board_policy.hasUnsafeBodyControlChars(req.body))
    {
        return errResp(allocator, 400, "invalid_task_body", "bad task body");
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
        "delegate_target_denied",
        @errorName(err),
    );
    const dlp = hasDlpSecretOrCanary(allocator, req.body);
    if (policy.delegateDenyInfo(
        policy.decideDelegateTask(role, req.body, tgt.cid, dlp),
    )) |d| {
        return errResp(allocator, d.status, d.code, d.detail);
    }

    const b_esc = try common.escapeJsonAlloc(allocator, req.body);
    defer allocator.free(b_esc);
    const payload = try allocator.print(
        "{{\"topic\":\"task\",\"target_cid\":{d},\"body\":\"{s}\"}}",
        .{ tgt.cid, b_esc },
    );
    defer allocator.free(payload);

    const resp = board_client.requestLocal(
        allocator,
        "POST",
        "/v1/messages",
        "application/json",
        payload,
        16 * 1024,
    ) catch return errResp(allocator, 500, "board_post_failed", "board err");
    defer resp.deinit(allocator);
    if (resp.status >= 400) {
        return errResp(allocator, 500, "board_rejected", "board rejected task");
    }
    const BoardAck = struct { seq: u64 = 0 };
    var seq: u64 = 0;
    if (std.json.parseFromSlice(
        BoardAck,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true },
    )) |p| {
        defer p.deinit();
        seq = p.value.seq;
    } else |_| {}
    const out = try allocator.print(
        "{{\"ok\":true,\"target_cid\":{d},\"seq\":{d}}}\n",
        .{ tgt.cid, seq },
    );
    return .{ .status = 200, .code = "ok", .body = out };
}

/// Handles `POST /v1/lifecycle/inspect` (UNBLOCKED, max 4 concurrent).
pub fn handleInspect(
    allocator: std.mem.Allocator,
    req: types.InspectReq,
    pool: *limits.ConnPool,
) !types.BrokerResponse {
    if (policy.inspectDenyInfo(policy.decideInspectGate(req.argv))) |d| {
        return errResp(allocator, d.status, d.code, d.detail);
    }
    if (!pool.tryAcquireInspect()) {
        return errResp(allocator, 429, "too_many_inspect", "inspect pool full");
    }
    defer pool.releaseInspect();

    var owned: [broker_inspect.MAX_INSPECT_ARGS]?[:0]u8 = @splat(null);
    defer for (owned) |o| if (o) |z| allocator.free(z);
    var c_argv: [broker_inspect.MAX_INSPECT_ARGS + 2:null]?[*:0]const u8 =
        @splat(null);
    c_argv[0] = sysconfig.resolveDsxBin().ptr;
    for (req.argv, 0..) |tok, idx| {
        const z = try allocator.dupeSentinel(u8, tok, 0);
        owned[idx] = z;
        c_argv[idx + 1] = z.ptr;
    }
    var res = capture.spawnCapturedSubprocessWithTimeout(
        allocator,
        &c_argv,
        false,
        limits.limitsFor(.@"/v1/lifecycle/inspect").exec_timeout_ms,
    );
    defer res.deinit(allocator);
    return types.makeActionResp(allocator, &res, "");
}

/// Handles `POST /v1/lifecycle/self-sync` (called under `charter_mu`).
pub fn handleSelfSync(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    role: types.BrokerRole,
) !types.BrokerResponse {
    const wiped = fence_wipe.consumeSelfWipeDirective(allocator, client);
    var synced = false;
    var fim_checked = false;
    if (policy.shouldSelfSyncChild(role)) {
        pkg_mission.syncFromParentMission(allocator, client);
        synced = true;
        tripwire_fim.runPeriodicSelfDefense(allocator, client);
        fim_checked = true;
    }
    const body = try allocator.print(
        "{{\"ok\":true,\"wiped\":{},\"synced\":{},\"fim_checked\":{}}}\n",
        .{ wiped, synced, fim_checked },
    );
    return .{ .status = 200, .code = "ok", .body = body };
}

/// Appends one tamper-resistant audit line to `/var/log/diosix-lifecycle.log`
/// (`0600 root:root`, `O_NOFOLLOW | O_CLOEXEC`).
pub fn appendAuditLog(
    peer_uid: u32,
    peer_pid: i32,
    route: []const u8,
    status: u16,
    code: []const u8,
) void {
    if (builtin.is_test) return;
    common.ensurePrivateParentDir(sysconfig.LIFECYCLE_LOG_PATH);
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = common.toPathZ(sysconfig.LIFECYCLE_LOG_PATH, &pbuf) orelse
        return;
    const fl: linux.O = .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .APPEND = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    };
    const fd_s: isize = @bitCast(linux.open(pz.ptr, fl, 0o600));
    if (fd_s < 0) return;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);
    var line_buf: [256]u8 = undefined;
    const line = std.fmt.bufPrint(
        &line_buf,
        "ts={d} uid={d} pid={d} route={s} status={d} code={s}\n",
        .{ common.nowUnixSec(), peer_uid, peer_pid, route, status, code },
    ) catch return;
    _ = linux.write(fd, line.ptr, line.len);
}

test "agent/broker/ops: compiles all handlers (tested in server/tests.zig)" {
    _ = policy;
    std.testing.refAllDecls(@This());
}
