// VM Checkpoint Restore with M-Mode Containment & Invariant I1 Re-Attenuation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const fence = @import("../agent/fence.zig");
const net = @import("../net.zig");
const pkg_policy = @import("../pkg/policy.zig");
const registry = @import("../registry.zig");
const sysconfig = @import("../sysconfig.zig");
const snap_auth = @import("auth.zig");
const snap_io = @import("io.zig");
const snap_mem = @import("memory.zig");

pub const validateRestoreRoute = snap_io.validateRestoreRoute;
pub const isRunningRouterVmAtPath = snap_io.isRunningRouterVmAtPath;

/// Intersects a restored child's network mode against the active parent ceiling
/// so checkpoint restore cannot resurrect revoked external network access (I1).
pub fn reattenuateNetMode(
    parent_mode: net.NetMode,
    child_mode: net.NetMode,
) net.NetMode {
    return switch (parent_mode) {
        .none => .none,
        .local => if (child_mode == .none) .none else .local,
        .wan, .router => child_mode,
    };
}

fn isChildAirGappedAtPath(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target_cid: usize,
    reg_path: []const u8,
) bool {
    if (!builtin.is_test and client.dev_fd != null) {
        if (allocator.alloc(u8, common.MAX_MANIFEST_SIZE)) |mbuf| {
            defer allocator.free(mbuf);
            if (client.getManifest(target_cid, mbuf)) |mlen| {
                const raw = mbuf[0..mlen];
                if (std.mem.indexOf(u8, raw, "# diosix-net-mode:") != null and
                    net.extractManifestNetPolicy(raw).mode == .none)
                {
                    return true;
                }
            } else |_| {}
        } else |_| {}
    }
    const reg = common.readBinaryFile(reg_path, common.MAX_MANIFEST_SIZE) catch
        return false;
    defer common.unmapBinaryFile(reg);
    var iter = common.GuestRegistryIter.init(reg);
    while (iter.next()) |e| {
        if (e.cid == target_cid and std.mem.eql(u8, e.net_mode, "none")) {
            return true;
        }
    }
    return false;
}

fn queryLiveModeOrJail(
    client: *api.DiosixClient,
    cid: usize,
) ?api.ContainmentMode {
    if (builtin.is_test or client.dev_fd == null) return null;
    return if (client.queryContainment(cid)) |ct|
        ct.effectiveMode()
    else |_|
        .jail;
}

/// Enforces `containment-holds.txt`, M-mode containment, and air-gapped
/// `--net none` refusal for both `dsx snapshot save` and `restore`.
pub fn enforceSnapshotPolicyAtPaths(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target_cid: usize,
    holds_path: []const u8,
    lock_path: []const u8,
    reg_path: []const u8,
) !void {
    if (target_cid < common.CID_FIRST_CHILD) return error.InvalidTargetCid;
    const self_k = queryLiveModeOrJail(client, common.CID_SELF);
    if (fence.resolveSelfModeWithState(
        allocator,
        holds_path,
        lock_path,
        self_k,
    ) != .normal) return error.PermissionDenied;

    const child_k = queryLiveModeOrJail(client, target_cid);
    const child_mode = fence.resolveCallerModeWithState(
        allocator,
        holds_path,
        lock_path,
        target_cid,
        child_k,
    );
    if (child_mode != .normal) {
        common.printFmt(
            "Error: CID {d} is contained ({s}); release hold first.\n",
            .{ target_cid, fence.modeName(child_mode) },
        );
        return if (child_mode == .jail)
            error.GuestJailed
        else
            error.GuestContained;
    }
    if (isChildAirGappedAtPath(allocator, client, target_cid, reg_path)) {
        common.printFmt(
            "Error: Snapshots disabled for air-gapped (--net none) CID {d}.\n",
            .{target_cid},
        );
        return error.AirGappedVmDenied;
    }
}

pub fn enforceSnapshotPolicy(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target_cid: usize,
) !void {
    return enforceSnapshotPolicyAtPaths(
        allocator,
        client,
        target_cid,
        sysconfig.CONTAINMENT_HOLDS_PATH,
        sysconfig.CONTAINMENT_LOCK_PATH,
        common.GUEST_REGISTRY_PATH,
    );
}

/// Computes the attenuated `allow` CSV when restoring a child snapshot under
/// active `self_pol`, dropping any package denied or excluded by parent.
pub fn intersectAllowCsvAlloc(
    allocator: std.mem.Allocator,
    self_pol: *const pkg_policy.PkgPolicy,
    child_pol: *const pkg_policy.PkgPolicy,
) !?[]u8 {
    if (self_pol.allow_all and child_pol.allow_all) return null;
    if (child_pol.allow_all and !self_pol.allow_all) {
        return try pkg_policy.formatPolicyAllowValue(allocator, self_pol);
    }
    var kept: std.ArrayList([]const u8) = .empty;
    defer kept.deinit(allocator);
    for (child_pol.allow.items) |p| {
        if (pkg_policy.containsPkg(self_pol.deny.items, p)) continue;
        if (!self_pol.allow_all and
            !pkg_policy.containsPkg(self_pol.allow.items, p))
        {
            continue;
        }
        try kept.append(allocator, p);
    }
    return try pkg_policy.formatCsv(allocator, kept.items, "none");
}

/// Enforces Agent libOS Invariant I1 on `child_cid` after checkpoint restore:
/// re-attenuates network policy, verifies router upstreams, updates
/// `guests.toml`, and merges current parent package denylists.
pub fn reattenuateChildCapabilities(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    child_cid: usize,
    ip_override: ?[]const u8,
) !void {
    if (child_cid < common.CID_FIRST_CHILD or client.dev_fd == null) return;

    const has_p = if (client.getInfo(common.CID_SELF)) |si|
        si.has_parent != 0
    else |_|
        true;

    const p_buf = try allocator.alloc(u8, common.MAX_MANIFEST_SIZE);
    defer allocator.free(p_buf);
    var p_net = net.NetPolicyState{
        .mode = if (has_p) .none else .router,
        .upstream_cid = 0,
    };
    if (client.getManifest(common.CID_SELF, p_buf)) |p_len| {
        const self_raw = p_buf[0..p_len];
        p_net = net.extractManifestNetPolicy(self_raw);
        if (!has_p and
            std.mem.indexOf(u8, self_raw, "# diosix-net-mode:") == null)
        {
            p_net.mode = .router;
        }
    } else |_| {}

    const c_buf = try allocator.alloc(u8, common.MAX_MANIFEST_SIZE);
    defer allocator.free(c_buf);
    var c_net = net.NetPolicyState{};
    var child_manifest_locked = false;
    if (client.getManifest(child_cid, c_buf)) |c_len| {
        c_net = net.extractManifestNetPolicy(c_buf[0..c_len]);
    } else |err| {
        if (err == error.PermissionDenied) {
            child_manifest_locked = true;
            c_net.mode = .local;
        } else {
            return err;
        }
    }

    const clamped = reattenuateNetMode(p_net.mode, c_net.mode);
    const router_ok = isRunningRouterVmAtPath(
        client,
        c_net.upstream_cid,
        common.GUEST_REGISTRY_PATH,
    );
    const route = validateRestoreRoute(clamped, c_net.upstream_cid, router_ok);

    const ip_opt = if (ip_override == null)
        registry.findGuestIpAlloc(allocator, null, child_cid, null)
    else
        null;
    defer if (ip_opt) |ip| allocator.free(ip);
    const eff_ip = ip_override orelse ip_opt orelse "";
    net.applyVmNetConfig(
        allocator,
        client,
        child_cid,
        eff_ip,
        route.mode,
        route.upstream_cid,
    ) catch |err| {
        if (!(err == error.PermissionDenied and child_manifest_locked)) {
            return err;
        }
    };
    common.updateGuestNetModeInRegistry(
        allocator,
        child_cid,
        route.mode.asStr(),
        route.upstream_cid,
    );
    if (child_manifest_locked) return;

    var self_pkg = pkg_policy.loadGuestManifestPolicy(
        allocator,
        client,
        common.CID_SELF,
    ) catch pkg_policy.PkgPolicy{ .allow_all = !has_p };
    defer self_pkg.deinit(allocator);
    var child_pkg = pkg_policy.loadGuestManifestPolicy(
        allocator,
        client,
        child_cid,
    ) catch |err| {
        if (err == error.PermissionDenied) return;
        return err;
    };
    defer child_pkg.deinit(allocator);

    const eff_allow = try intersectAllowCsvAlloc(
        allocator,
        &self_pkg,
        &child_pkg,
    );
    defer if (eff_allow) |ea| allocator.free(ea);
    const eff_deny = try pkg_policy.mergeDenyCsv(
        allocator,
        self_pkg.deny.items,
        child_pkg.deny.items,
    );
    defer allocator.free(eff_deny);
    const deny_opt: ?[]const u8 = if (self_pkg.deny.items.len > 0 or
        child_pkg.deny.items.len > 0) eff_deny else null;

    if (eff_allow != null or deny_opt != null) {
        pkg_policy.updateChildPkgHeaders(
            allocator,
            client,
            child_cid,
            eff_allow,
            deny_opt,
        ) catch |err| {
            if (err != error.PermissionDenied) return err;
        };
    }
}

pub fn restoreSnapshotAtPath(
    client: *api.DiosixClient,
    snap_id: []const u8,
    snap_z: []const u8,
) !void {
    const allocator = std.heap.page_allocator;
    const content = try snap_auth.readRegularFileNoFollowMapped(
        snap_z,
        common.MAX_MANIFEST_SIZE,
    );
    defer common.zeroAndUnmapBinaryFile(content);
    const meta = snap_mem.parseSnapMetadata(content);

    // DSX-048: authenticate signature and load `.mem`/`.arch` ONCE via
    // O_NOFOLLOW + S_ISREG before pausing or touching child RAM.
    var payloads = try snap_auth.verifyAndLoadSnapshotAtPath(
        allocator,
        snap_z,
        content,
        &meta,
        null,
    );
    defer payloads.deinit();

    if (payloads.mem_data) |mem_bytes| {
        _ = try snap_mem.validateSnapshotMemBytes(
            mem_bytes,
            meta.base_gpa,
            meta.ram_mb,
        );
    }
    if (payloads.arch_data) |arch_bytes| {
        if (arch_bytes.len != @sizeOf(api.SnapshotArchState)) {
            return error.InvalidSnapshot;
        }
    }

    var restored_pages: usize = 0;
    if (meta.cid >= common.CID_FIRST_CHILD and client.dev_fd != null) {
        try enforceSnapshotPolicy(allocator, client, meta.cid);
        const ram_kb = std.math.mul(usize, meta.ram_mb, common.KB_PER_MB) catch
            return error.InvalidRamSize;

        var guest_paused = false;
        var ram_mutated = false;
        errdefer if (guest_paused) {
            if (ram_mutated) {
                client.terminate(meta.cid, 1) catch {};
            } else {
                client.snapshotOp(meta.cid, .resume_guest, null) catch {};
            }
        };

        try client.snapshotOp(meta.cid, .pause, null);
        guest_paused = true;
        try client.setQuotaWithPcpu(
            meta.cid,
            ram_kb / common.PAGE_SIZE_KB,
            meta.vcpus,
            0,
            0,
            meta.pcpu_quota_pct,
            0,
        );
        if (payloads.mem_data) |mem_bytes| {
            ram_mutated = true;
            restored_pages = try snap_mem.restoreChildRamPagesFromBytes(
                client,
                meta.cid,
                mem_bytes,
                meta.base_gpa,
                meta.ram_mb,
            );
        }
        try reattenuateChildCapabilities(allocator, client, meta.cid, null);

        if (payloads.arch_data) |raw| {
            const arch_st = try allocator.create(api.SnapshotArchState);
            defer {
                std.crypto.secureZero(u8, std.mem.asBytes(arch_st));
                allocator.destroy(arch_st);
            }
            @memcpy(std.mem.asBytes(arch_st), raw);
            try client.snapshotOp(
                meta.cid,
                .restore_arch,
                std.mem.asBytes(arch_st),
            );
        } else {
            try client.snapshotOp(meta.cid, .resume_guest, null);
        }
        guest_paused = false;
    }

    common.printFmt(
        "✓ VM state restored from snapshot '{s}' ({d} RAM pages).\n",
        .{ snap_id, restored_pages },
    );
}

test "snapshot/restore: I1 clamp, router verify, holds & air-gap refusal" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(net.NetMode.none, reattenuateNetMode(.none, .wan));
    try t.expectEqual(net.NetMode.local, reattenuateNetMode(.local, .wan));
    try t.expectEqual(net.NetMode.wan, reattenuateNetMode(.wan, .wan));

    // Dead upstream router MUST fail closed to .none, never direct parent 0.
    const r_dead = validateRestoreRoute(.wan, 5, false);
    try t.expectEqual(net.NetMode.none, r_dead.mode);
    try t.expectEqual(@as(usize, 0), r_dead.upstream_cid);
    const r_ok = validateRestoreRoute(.wan, 5, true);
    try t.expectEqual(net.NetMode.wan, r_ok.mode);
    try t.expectEqual(@as(usize, 5), r_ok.upstream_cid);

    const reg_p = "/tmp/diosix-test-snap-restore-reg.toml";
    const holds_p = "/tmp/diosix-test-snap-restore-holds.txt";
    const lock_p = "/tmp/diosix-test-snap-restore-holds.lock";
    for ([_][*:0]const u8{ reg_p, holds_p, lock_p }) |p| _ = linux.unlink(p);
    defer for ([_][*:0]const u8{ reg_p, holds_p, lock_p }) |p| {
        _ = linux.unlink(p);
    };
    const sample_reg =
        "[[guest]]\ncid = 2\nname = \"airgap\"\nstatus = \"running\"\n" ++
        "net_mode = \"none\"\n[[guest]]\ncid = 3\nname = \"gw\"\n" ++
        "status = \"running\"\nnet_mode = \"router\"\n[[guest]]\n" ++
        "cid = 4\nname = \"app\"\nstatus = \"running\"\nnet_mode = \"local\"\n";
    try common.writePrivateFile(reg_p, sample_reg);
    var cl = api.DiosixClient{ .dev_fd = null, .open_err = null };
    try t.expect(isRunningRouterVmAtPath(&cl, 3, reg_p));
    try t.expect(!isRunningRouterVmAtPath(&cl, 4, reg_p));
    try t.expectError(
        error.AirGappedVmDenied,
        enforceSnapshotPolicyAtPaths(
            t.allocator,
            &cl,
            2,
            holds_p,
            lock_p,
            reg_p,
        ),
    );
    try enforceSnapshotPolicyAtPaths(
        t.allocator,
        &cl,
        4,
        holds_p,
        lock_p,
        reg_p,
    );
    _ = try fence.recordHoldAtPath(t.allocator, holds_p, lock_p, 4, .jail);
    try t.expectError(
        error.GuestJailed,
        enforceSnapshotPolicyAtPaths(
            t.allocator,
            &cl,
            4,
            holds_p,
            lock_p,
            reg_p,
        ),
    );

    var self_pol = try pkg_policy.parsePolicy(
        t.allocator,
        "# diosix-pkg-allow: curl,jq\n# diosix-pkg-deny: nmap\n",
    );
    defer self_pol.deinit(t.allocator);
    var child_pol = try pkg_policy.parsePolicy(
        t.allocator,
        "# diosix-pkg-allow: curl,nmap,wget\n",
    );
    defer child_pol.deinit(t.allocator);
    const csv = (try intersectAllowCsvAlloc(
        t.allocator,
        &self_pol,
        &child_pol,
    )).?;
    defer t.allocator.free(csv);
    try t.expectEqualStrings("curl", csv);
}
