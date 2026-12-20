// VM Checkpoint Restore with M-Mode Containment & Invariant I1 Re-Attenuation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const api = @import("../api.zig");
const common = @import("../common.zig");
const fence = @import("../agent/fence.zig");
const net = @import("../net.zig");
const pkg_policy = @import("../pkg/policy.zig");
const registry = @import("../registry.zig");
const snap_auth = @import("auth.zig");
const snap_mem = @import("memory.zig");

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
    const csv = try pkg_policy.formatCsv(allocator, kept.items, "none");
    return csv;
}

/// Enforces Agent libOS Invariant I1 on `child_cid` after checkpoint restore:
/// re-attenuates network policy and merges current parent package denylists.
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

    const eff_net = reattenuateNetMode(p_net.mode, c_net.mode);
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
        eff_net,
        c_net.upstream_cid,
    ) catch |err| {
        if (!(err == error.PermissionDenied and child_manifest_locked)) {
            return err;
        }
    };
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
    if (!builtin.is_test and client.dev_fd != null and
        !fence.checkCallerPermitted(allocator, client, common.CID_SELF))
    {
        return error.PermissionDenied;
    }

    const content = try common.readBinaryFile(snap_z, common.MAX_MANIFEST_SIZE);
    defer common.unmapBinaryFile(content);
    const meta = snap_mem.parseSnapMetadata(content);

    // DSX-048: authenticate ML-DSA-87 manifest signature and SHA-384 digests
    // of `.mem` and `.arch` BEFORE pausing or restoring the child VM.
    try snap_auth.verifySnapshotAtPath(allocator, snap_z, content, &meta, null);

    var restored_pages: usize = 0;
    if (meta.cid >= common.CID_FIRST_CHILD and client.dev_fd != null) {
        const ct = try client.queryContainment(meta.cid);
        if (ct.effectiveMode() == .jail) {
            common.printFmt(
                "Error: CID {d} is jailed; release hold before restore.\n",
                .{meta.cid},
            );
            return error.GuestJailed;
        }
        try client.snapshotOp(meta.cid, .pause, null);
        const ram_kb = std.math.mul(usize, meta.ram_mb, common.KB_PER_MB) catch
            return error.InvalidRamSize;
        try client.setQuotaWithPcpu(
            meta.cid,
            ram_kb / common.PAGE_SIZE_KB,
            meta.vcpus,
            0,
            0,
            meta.pcpu_quota_pct,
            0,
        );
        var mem_buf: [common.MAX_PATH_LEN]u8 = undefined;
        const mem_path = std.fmt.bufPrint(&mem_buf, "{s}.mem", .{snap_z}) catch
            return error.PathTooLong;
        restored_pages = try snap_mem.restoreChildRamPages(
            client,
            meta.cid,
            mem_path,
            meta.base_gpa,
            meta.ram_mb,
        );
        try reattenuateChildCapabilities(allocator, client, meta.cid, null);

        var arch_buf: [common.MAX_PATH_LEN]u8 = undefined;
        const arch_path =
            std.fmt.bufPrint(&arch_buf, "{s}.arch", .{snap_z}) catch
                return error.PathTooLong;
        if (common.readBinaryFile(arch_path, common.MAX_MANIFEST_SIZE)) |raw| {
            defer common.unmapBinaryFile(raw);
            if (raw.len != @sizeOf(api.SnapshotArchState)) {
                return error.InvalidSnapshot;
            }
            const arch_st = try allocator.create(api.SnapshotArchState);
            defer allocator.destroy(arch_st);
            @memcpy(std.mem.asBytes(arch_st), raw);
            try client.snapshotOp(
                meta.cid,
                .restore_arch,
                std.mem.asBytes(arch_st),
            );
        } else |err| switch (err) {
            error.FileNotFound => {
                try client.snapshotOp(meta.cid, .resume_guest, null);
            },
            else => return err,
        }
    }

    common.printFmt(
        "✓ VM state restored from snapshot '{s}' ({d} RAM pages).\n",
        .{ snap_id, restored_pages },
    );
}

test "snapshot/restore: I1 net clamp and package intersection" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(net.NetMode.none, reattenuateNetMode(.none, .wan));
    try t.expectEqual(net.NetMode.local, reattenuateNetMode(.local, .wan));
    try t.expectEqual(net.NetMode.wan, reattenuateNetMode(.wan, .wan));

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
