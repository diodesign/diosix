// UID 0 Broker VM Spawn Handler & Root-Verified REPLICA_DOWN Alert Gate.
//
// Executed while holding `vm_mu` in `broker/server/dispatch.zig`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const api = @import("../../../api.zig");
const board_client = @import("../../../board/client.zig");
const capture = @import("../../autonomy/capture.zig");
const charter = @import("../../../charter.zig");
const common = @import("../../../common.zig");
const pkg_policy = @import("../../../pkg/policy.zig");
const registry = @import("../../../registry.zig");
const appliance_quota = @import("../../../swarm/appliance/quota.zig");
const appliance_spec = @import("../../../swarm/appliance/spec.zig");
const appliance_units = @import("../../../swarm/appliance/units.zig");
const sysconfig = @import("../../../sysconfig.zig");
const OwnedStrings = @import("../../../vm/owned.zig").OwnedStrings;
const limits = @import("../limits.zig");
const policy = @import("../policy.zig");
const target_mod = @import("../target.zig");
const trusted_file = @import("../trusted_file.zig");
const types = @import("../types.zig");

const errResp = types.makeErrorResp;

const AlertBoardEntry = struct {
    seq: u64 = 0,
    author_cid: usize = 0,
    topic: []const u8 = "",
    body: []const u8 = "",
};

pub fn loadVerifiedActiveCharterAlloc(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    require_root: bool,
) ?*charter.ParsedCharter {
    const raw = trusted_file.readRootOwnedAlloc(
        allocator,
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        common.MAX_MANIFEST_SIZE,
        require_root,
    ) catch return null;
    defer allocator.free(raw);
    const ch = allocator.create(charter.ParsedCharter) catch return null;
    charter.parseCharterTomlInto(raw, ch) catch {
        allocator.destroy(ch);
        return null;
    };
    if (!appliance_units.isCharterVerifiedForReconcile(client, ch)) {
        allocator.destroy(ch);
        return null;
    }
    return ch;
}

fn readLastAlertSeq(allocator: std.mem.Allocator, require_root: bool) u64 {
    const raw = trusted_file.readRootOwnedAlloc(
        allocator,
        sysconfig.LIFECYCLE_ALERT_SEQ_PATH,
        64,
        require_root,
    ) catch return 0;
    defer allocator.free(raw);
    return std.fmt.parseInt(u64, common.trimWhitespace(raw), 10) catch 0;
}

fn verifyReplicaDownAlertOnBoard(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    alert_seq: u64,
    want_target: []const u8,
    require_root: bool,
) ![]u8 {
    const last_seq = readLastAlertSeq(allocator, require_root);
    if (alert_seq <= last_seq) return error.AlertSeqAlreadyConsumed;

    const path = try allocator.print(
        "/v1/messages?topic=alert&since={d}",
        .{alert_seq -| 1},
    );
    defer allocator.free(path);
    const resp = board_client.requestLocal(
        allocator,
        "GET",
        path,
        null,
        "",
        256 * 1024,
    ) catch return error.AlertVerificationFailed;
    defer resp.deinit(allocator);
    if (resp.status >= 400) return error.AlertVerificationFailed;

    const entries = std.json.parseFromSlice(
        []const AlertBoardEntry,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    ) catch return error.AlertVerificationFailed;
    defer entries.deinit();

    const self_info = client.getInfo(common.CID_SELF) catch
        return error.AlertVerificationFailed;
    for (entries.value) |m| {
        if (m.seq != alert_seq) continue;
        if (m.author_cid < common.CID_FIRST_CHILD) {
            return error.AlertAuthorDenied;
        }
        const auth_info = client.getInfo(m.author_cid) catch
            return error.AlertAuthorNotLive;
        target_mod.checkDirectChildInfo(self_info, auth_info) catch
            return error.AlertAuthorDenied;
        const tgt = policy.extractReplicaDownTarget(allocator, m.body) orelse
            return error.AlertTargetMismatch;
        errdefer allocator.free(tgt);
        if (!std.mem.eql(u8, tgt, want_target)) {
            return error.AlertTargetMismatch;
        }
        return tgt;
    }
    return error.AlertNotFound;
}

fn findPinnedImageHex(
    active: *const charter.ParsedCharter,
    img_base: []const u8,
) ?[]const u8 {
    var kbuf: [160]u8 = undefined;
    const key = std.fmt.bufPrint(&kbuf, "images/{s}", .{img_base}) catch
        return null;
    for (active.bundle_files[0..active.bundle_file_count]) |*bf| {
        if (std.mem.eql(u8, bf.path(), key)) return bf.hex();
    }
    return null;
}

fn countLiveChildrenAndStem(
    client: *api.DiosixClient,
    reg_raw: []const u8,
    req_name: []const u8,
) struct { total: usize, stem: usize } {
    const dash = std.mem.lastIndexOfScalar(u8, req_name, '-');
    const stem_pfx = if (dash) |d| req_name[0..d] else req_name;
    var total: usize = 0;
    var stem: usize = 0;
    var iter = registry.GuestRegistryIter.init(reg_raw);
    while (iter.next()) |e| {
        if (e.cid < common.CID_FIRST_CHILD) continue;
        if (std.mem.eql(u8, e.status, "stopped")) continue;
        if (client.dev_fd != null) {
            if (client.getInfo(e.cid)) |_| {} else |_| continue;
        }
        total += 1;
        if (std.mem.eql(u8, e.name, stem_pfx) or
            (e.name.len > stem_pfx.len and
                std.mem.startsWith(u8, e.name, stem_pfx) and
                e.name[stem_pfx.len] == '-'))
        {
            stem += 1;
        }
    }
    return .{ .total = total, .stem = stem };
}

fn mapPolicyErr(
    allocator: std.mem.Allocator,
    err: anyerror,
) !types.BrokerResponse {
    const status: u16 = switch (err) {
        error.AlertSeqAlreadyConsumed, error.VmAlreadyRunning => 409,
        else => 403,
    };
    const code: []const u8 = switch (err) {
        error.UnitSlotSquatting => "unit_slot_squatting",
        error.AlertSeqAlreadyConsumed => "alert_seq_already_consumed",
        error.VmAlreadyRunning => "vm_already_running",
        error.ProtectedVmDenied => "protected_vm_denied",
        error.SpawnNameNotInCharter => "spawn_name_not_in_charter",
        error.SpawnNameNotInBundle => "spawn_name_not_in_bundle",
        error.WorkloadQuotaDisabled => "workload_quota_disabled",
        error.ThinkingTierDenied => "thinking_tier_denied",
        else => "spawn_policy_denied",
    };
    return errResp(allocator, status, code, @errorName(err));
}

/// Handles `POST /v1/lifecycle/spawn` (called while holding `vm_mu`).
pub fn handleSpawn(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    req: types.SpawnReq,
    role: types.BrokerRole,
) !types.BrokerResponse {
    if (role == .leaf) {
        return errResp(allocator, 403, "leaf_vm_denied", "leaf cannot spawn");
    }
    const req_root = !builtin.is_test;
    const reg_raw = trusted_file.readRootOwnedAlloc(
        allocator,
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
        req_root,
    ) catch |err| switch (err) {
        error.FileNotFound => try allocator.dupe(u8, ""),
        else => return errResp(
            allocator,
            500,
            "registry_read_failed",
            @errorName(err),
        ),
    };
    defer allocator.free(reg_raw);

    const active_opt = loadVerifiedActiveCharterAlloc(
        allocator,
        client,
        req_root,
    );
    defer if (active_opt) |a| allocator.destroy(a);

    const sw_cfg = try allocator.create(appliance_spec.SwarmApplianceConfig);
    defer allocator.destroy(sw_cfg);
    const has_sw = target_mod.loadRootSwarmConfigInto(
        allocator,
        sw_cfg,
        req_root,
    );

    var verified_alert_tgt: ?[]u8 = null;
    defer if (verified_alert_tgt) |at| allocator.free(at);
    if (req.repair_alert_seq > 0) {
        verified_alert_tgt = verifyReplicaDownAlertOnBoard(
            allocator,
            client,
            req.repair_alert_seq,
            req.name,
            req_root,
        ) catch |e| return mapPolicyErr(allocator, e);
    }

    const snap = appliance_quota.discoverHostResources(client);
    const live = countLiveChildrenAndStem(client, reg_raw, req.name);
    const eff_ret = @max(
        snap.retained_pcpu_pct,
        if (has_sw) @as(u32, sw_cfg.quotas.retained_root_pcpu_pct) else 0,
    );
    const max_del = snap.pcpu_quota_pct -|
        @min(snap.pcpu_quota_pct -| 1, eff_ret);
    const avail_pcpu = max_del -| @min(snap.delegated_pcpu_pct, max_del);

    const spec = policy.validateBrokerSpawnPolicy(req, .{
        .host_pcpus = snap.host_pcpus,
        .effective_child_pool_mb = snap.effective_child_pool_mb,
        .avail_pcpu_pct = avail_pcpu,
        .live_children_total = live.total,
        .live_matching_stem = live.stem,
        .active_charter = active_opt,
        .swarm_cfg = if (has_sw) sw_cfg else null,
        .registry_raw = reg_raw,
        .verified_alert_target = verified_alert_tgt,
    }) catch |e| return mapPolicyErr(allocator, e);

    const pin_hex: ?[]const u8 = if (active_opt) |act|
        findPinnedImageHex(act, spec.imageBase())
    else
        null;
    if (pin_hex == null and
        !std.mem.eql(u8, spec.imageBase(), trusted_file.DEFAULT_IMAGE_BASENAME))
    {
        return errResp(allocator, 403, "unpinned_image_denied", "missing pin");
    }
    trusted_file.verifyCatalogImageFile(
        sysconfig.DEFAULT_IMAGES_DIR,
        spec.imageBase(),
        pin_hex,
        req_root,
    ) catch |e| return errResp(
        allocator,
        403,
        "image_verify_failed",
        @errorName(e),
    );

    if (spec.packages().len > 0) {
        pkg_policy.checkRunPackagesCeiling(
            allocator,
            client,
            spec.packages(),
        ) catch return errResp(allocator, 403, "pkg_ceiling_exceeded", "pkgs");
    }

    var strs = OwnedStrings.init(allocator);
    defer strs.deinit();
    const dsx_bin = sysconfig.resolveDsxBin();
    const img_z = try strs.print(
        "{s}/{s}",
        .{ sysconfig.DEFAULT_IMAGES_DIR, spec.imageBase() },
    );
    const name_z = try strs.dupe(spec.name());
    const ram_z = try strs.print("{d}M", .{spec.ram_mb});
    const pcpu_z = try strs.print("{d}", .{spec.pcpu_pct});
    const net_z: [:0]const u8 = if (spec.net == .none) "none" else "local";
    const vc_z = try strs.print("{d}", .{spec.vcpus});

    var argv: [36:null]?[*:0]const u8 = @splat(null);
    const base = [_][*:0]const u8{
        dsx_bin.ptr,  "run",     img_z.ptr, "--name",       name_z.ptr,
        "--ram",      ram_z.ptr, "--leaf",  "--pcpu",       pcpu_z.ptr,
        "--no-stake", "--net",   net_z.ptr, "--agent-mode", "non-sudoer",
        "--vcpus",    vc_z.ptr,
    };
    var argc: usize = 0;
    for (base) |a| {
        argv[argc] = a;
        argc += 1;
    }
    if (spec.ram_quota_mb) |rq| {
        const rq_z = try strs.print("{d}M", .{rq});
        argv[argc] = "--ram-quota";
        argv[argc + 1] = rq_z.ptr;
        argc += 2;
    }
    if (spec.packages().len > 0) {
        const pkg_z = try strs.dupe(spec.packages());
        argv[argc] = "--packages";
        argv[argc + 1] = pkg_z.ptr;
        argc += 2;
    }
    if (spec.tokens) |tok| {
        const tok_z = try strs.print("{d}", .{tok});
        argv[argc] = "--tokens";
        argv[argc + 1] = tok_z.ptr;
        argc += 2;
    }
    if (spec.budget_micros) |bm| {
        const usd_s = try policy.formatBudgetUsdCanonicalAlloc(allocator, bm);
        defer allocator.free(usd_s);
        const usd_z = try strs.dupe(usd_s);
        argv[argc] = "--budget-usd";
        argv[argc + 1] = usd_z.ptr;
        argc += 2;
    }
    if (spec.max_thinking) |mt| {
        const mt_z = try strs.dupe(@tagName(mt));
        argv[argc] = "--max-thinking";
        argv[argc + 1] = mt_z.ptr;
        argc += 2;
    }

    var res = capture.spawnCapturedSubprocessWithTimeout(
        allocator,
        &argv,
        false,
        limits.limitsFor(.@"/v1/lifecycle/spawn").exec_timeout_ms,
    );
    defer res.deinit(allocator);
    if (res.ok and req.repair_alert_seq > 0) {
        const seq_s = try allocator.print("{d}\n", .{req.repair_alert_seq});
        defer allocator.free(seq_s);
        trusted_file.writeRootOwnedAtomic(
            sysconfig.LIFECYCLE_ALERT_SEQ_PATH,
            seq_s,
            0o600,
        ) catch {};
    }
    const n_esc = try common.escapeJsonAlloc(allocator, spec.name());
    defer allocator.free(n_esc);
    const extra = try allocator.print("\"name\":\"{s}\"", .{n_esc});
    defer allocator.free(extra);
    return types.makeActionResp(allocator, &res, extra);
}

test "agent/broker/vm/spawn: denies leaf role" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const r = try handleSpawn(t.allocator, &cl, .{ .name = "x" }, .leaf);
    defer r.deinit(t.allocator);
    try t.expectEqual(@as(u16, 403), r.status);
}
