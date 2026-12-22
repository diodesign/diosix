// Diosix Hypervisor Guest Management CLI — Guest VM Restart (dsx restart).
//
// Captures live hypervisor quotas, manifest policies, LLM ceilings, and DNS
// rules (failing closed prior to stopping the guest) and re-applies every
// constraint atomically BEFORE starting vCPUs (`DSX-050`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const agent_admin = @import("../agent/admin.zig");
const agent_cfg = @import("../agent/config.zig");
const agent_fence = @import("../agent/fence.zig");
const ledger = @import("../agent/ledger.zig");
const api = @import("../api.zig");
const common = @import("../common.zig");
const dns_policy = @import("../dns/policy.zig");
const loader = @import("../loader.zig");
const manifest = @import("../manifest.zig");
const net = @import("../net.zig");
const net_http = @import("../net/http.zig");
const pkg_policy = @import("../pkg/policy.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");
const tw_canary = @import("../tripwire/canary.zig");
const tw_ids = @import("../tripwire/ids.zig");
const vm = @import("../vm.zig");
const owned = @import("owned.zig");
const vm_passthrough = @import("passthrough.zig");
pub const media_mod = @import("restart/media.zig");
pub const state = @import("restart/state.zig");
const run_policy = @import("run/policy.zig");
const vm_stage = @import("stage.zig");

pub const SavedGuest = state.SavedGuest;
pub const ValidatedRestartMedia = media_mod.ValidatedRestartMedia;
pub const prevalidateRestartMedia = media_mod.prevalidateRestartMedia;
pub const captureGuest = state.captureGuest;
pub const buildExactChildGrantReq = state.buildExactChildGrantReq;

const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const GUEST_REGISTRY_PATH = common.GUEST_REGISTRY_PATH;
const TargetAlias = common.TargetAlias;
const OwnedStrings = owned.OwnedStrings;

fn isSealedStewardLock(saved: *const SavedGuest, err: anyerror) bool {
    return err == error.PermissionDenied and
        (saved.steward or saved.standby_root);
}

/// Applies EVERY quota, firewall, DNS, package allow/deny, LLM ceiling, and
/// manifest header atomically BEFORE `start_vcpus = true`. Never swallows errs.
fn applyPreBootPolicies(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    new_cid: usize,
    saved: *const SavedGuest,
    final_ip: []const u8,
    eff_net_mode: net.NetMode,
) !void {
    const inject_key = !saved.confidential and !saved.steward and
        !saved.standby_root;
    vm_stage.stageChildVmManifest(
        allocator,
        client,
        new_cid,
        saved.name,
        null,
        null,
        inject_key,
    ) catch |err| {
        if (!isSealedStewardLock(saved, err)) return err;
    };
    if (inject_key and !saved.trusted) {
        try tw_canary.stageChildCanaries(allocator, client, new_cid);
        const opts = state.buildRestartRunOpts(saved);
        if (eff_net_mode != .none and
            run_policy.shouldSeedIdsHeartbeatOnSpawn(opts))
        {
            tw_ids.recordChildSpawnForIds(allocator, new_cid);
        }
    }
    net.applyVmNetConfig(
        allocator,
        client,
        new_cid,
        final_ip,
        eff_net_mode,
        saved.upstream_cid,
    ) catch |err| {
        if (!isSealedStewardLock(saved, err)) return err;
    };
    if (saved.dns_allow.len > 0) {
        var cbuf: [24]u8 = undefined;
        const cid_s = try std.fmt.bufPrint(&cbuf, "{d}", .{new_cid});
        try dns_policy.setChildAllowlistAtPath(
            allocator,
            sysconfig.DNS_POLICY_PATH,
            sysconfig.DNS_LOCK_PATH,
            cid_s,
            saved.dns_allow,
        );
    }

    const allow_opt: ?[]const u8 =
        if (saved.pkg_allow.len > 0) saved.pkg_allow else null;
    pkg_policy.applyRunPackagesPolicy(
        allocator,
        client,
        new_cid,
        allow_opt,
    ) catch |err| {
        if (!isSealedStewardLock(saved, err)) return err;
    };
    if (saved.pkg_deny.len > 0) {
        pkg_policy.updateChildPkgHeaders(
            allocator,
            client,
            new_cid,
            null,
            saved.pkg_deny,
        ) catch |err| {
            if (!isSealedStewardLock(saved, err)) return err;
        };
    }

    if (saved.cid >= common.CID_FIRST_CHILD and saved.cid != new_cid) {
        ledger.resetChildQuota(allocator, saved.cid, null);
    }
    ledger.resetChildQuota(allocator, new_cid, null);
    if (try buildExactChildGrantReq(saved)) |req| {
        const has_p = net_http.isHasParent(client);
        var cfg = agent_cfg.loadAgentConfig(allocator, has_p);
        defer cfg.deinit();
        const ent = try ledger.grantChildQuota(
            allocator,
            client,
            &cfg,
            has_p,
            new_cid,
            req,
            null,
        );
        agent_admin.updateManifestLlmDirectives(
            allocator,
            client,
            new_cid,
            ent,
        ) catch |err| {
            if (!isSealedStewardLock(saved, err)) return err;
        };
    }

    var hdrs: [3]manifest.HeaderUpdate = undefined;
    var hcnt: usize = 0;
    if (saved.agent_mode.len > 0) {
        hdrs[hcnt] = .{
            .prefix = "# diosix-agent-mode:",
            .value = saved.agent_mode,
        };
        hcnt += 1;
    }
    if (saved.leaf) {
        hdrs[hcnt] = .{
            .prefix = pkg_policy.LEAF_POLICY_PREFIX,
            .value = "true",
        };
        hcnt += 1;
    }
    if (saved.wipe_ts.len > 0) {
        hdrs[hcnt] = .{
            .prefix = agent_fence.AGENT_WIPE_TS_PREFIX,
            .value = saved.wipe_ts,
        };
        hcnt += 1;
    }
    if (hcnt > 0) {
        manifest.upsertManifestHeaders(
            allocator,
            client,
            new_cid,
            hdrs[0..hcnt],
        ) catch |err| {
            if (!isSealedStewardLock(saved, err)) return err;
        };
    }
}

fn launchRestartedGuest(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    saved: *const SavedGuest,
    media: *const ValidatedRestartMedia,
    sys_cfg: sysconfig.SystemConfig,
) !void {
    const kernel_data = media.swapped_shim orelse media.elf_data;
    const shim_payload = if (media.extra_payload.len > 0)
        media.extra_payload
    else
        media.media_data;

    const eff_pcpu = vm_stage.checkChildResourceQuota(
        client,
        saved.name,
        saved.vcpus,
        media.ram_mb,
        @as(usize, saved.pcpu_quota_pct orelse 0),
        media.quota_mb,
    ) orelse return error.QuotaExceeded;

    const eff_net = net.parseNetMode(saved.net_mode) orelse .local;
    const opts = state.buildRestartRunOpts(saved);
    const run_flags = run_policy.buildRunFlags(
        opts,
        eff_net,
        saved.upstream_cid,
    );
    try pkg_policy.checkRunPackagesCeiling(
        allocator,
        client,
        opts.packages_str,
    );

    const new_cid = try client.run(
        0,
        &.{},
        &.{},
        @backingInt(media.arch),
        run_flags,
    );
    errdefer {
        _ = client.terminate(new_cid, 1) catch {};
        run_policy.purgeChildLifecycleState(allocator, new_cid);
    }
    run_policy.purgeChildLifecycleState(allocator, new_cid);

    try client.setQuotaWithPcpu(
        new_cid,
        media.quota_pages,
        saved.vcpus,
        run_policy.computeDepthQuota(opts),
        run_policy.computeDescendantQuota(opts),
        eff_pcpu,
        media.ram_pages,
    );

    const def_ip: ?[]u8 = if (saved.ip.len > 0)
        null
    else
        try allocator.print("{s}{d}", .{ sys_cfg.subnetPrefix(), new_cid });
    defer if (def_ip) |ip| allocator.free(ip);
    const final_ip = def_ip orelse saved.ip;
    ssh.pruneKnownHost(final_ip);

    try applyPreBootPolicies(
        allocator,
        client,
        new_cid,
        saved,
        final_ip,
        eff_net,
    );

    var old_sp: [common.MAX_PATH_LEN]u8 = undefined;
    var new_sp: [common.MAX_PATH_LEN]u8 = undefined;
    if (state.sidecarPath(new_cid, &new_sp)) |nsp| {
        state.saveSidecarAtPath(allocator, nsp, saved) catch {};
    }
    if (saved.cid != new_cid) {
        if (state.sidecarPath(saved.cid, &old_sp)) |osp| {
            var oz: [common.MAX_PATH_LEN]u8 = undefined;
            if (common.toPathZ(osp, &oz)) |z| _ = linux.unlink(z.ptr);
        }
    }

    const ip_auto = run_policy.buildIpAutoconfig(
        allocator,
        media.is_shim,
        eff_net,
        final_ip,
        saved.upstream_cid,
        sys_cfg,
        saved.name,
    );
    defer if (ip_auto) |ipa| allocator.free(ipa);

    const default_base_gpa: usize = switch (media.arch) {
        .x86_64 => 0,
        .aarch64 => 0x40000000,
        .riscv64, .riscv32 => 0xe0000000,
    };
    const base_gpa = try vm_passthrough.configureChildPassthrough(
        client,
        new_cid,
        saved.dma_trusted,
        media.mmios[0..media.mmio_count],
        media.irqs[0..media.irq_count],
        default_base_gpa,
    );
    _ = try loader.loadGuestImageViaForeignMapping(
        client,
        new_cid,
        kernel_data,
        media.dtb_data,
        shim_payload,
        .{
            .initrd_data = media.initrd_data,
            .cmdline = saved.cmdline,
            .is_shim_boot = media.is_shim,
            .ip_autoconfig = ip_auto,
            .keep_fdt_prefixes = media.keep_fdt[0..media.keep_fdt_count],
            .kernel_sha384 = media.kernel_sha384,
            .initrd_sha384 = media.initrd_sha384,
            .start_vcpus = true,
            .propagate_dev_mode = saved.propagate_dev_mode,
        },
        base_gpa,
        media.ram_bytes,
        saved.vcpus,
    );

    const ram_lbl = try allocator.print("{d} MB", .{media.ram_mb});
    defer allocator.free(ram_lbl);
    common.saveGuestRegistry(
        new_cid,
        saved.name,
        media.img_ref,
        saved.vcpus,
        ram_lbl,
        saved.disk,
        saved.cdrom,
        final_ip,
        if (saved.trusted) "trusted" else "untrusted",
        "running",
        run_policy.securityFlagsFromOpts(opts, eff_net, saved.upstream_cid),
    );
    vm_stage.printRunSuccess(
        saved.name,
        new_cid,
        saved.vcpus,
        ram_lbl,
        saved.disk,
        saved.cdrom,
        final_ip,
    );
}

pub fn cmdRestart(
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
) !void {
    const exe_name = common.getExeName();
    const sys_cfg = common.loadRuntimeSystemConfig();
    if (args.len == 0) {
        common.printFmt("Usage: {s} restart <name|cid>\n", .{exe_name});
        return;
    }
    const target_str = std.mem.span(args[0]);
    if (std.meta.stringToEnum(TargetAlias, target_str)) |alias| {
        if (alias == .parent or alias == .@"0") {
            common.printStr("Error: Cannot restart parent VM (CID 0).\n");
            return common.failExit();
        }
    }

    const target_cid = common.parseCid(target_str) catch 0;
    const alloc = std.heap.page_allocator;
    var strings = OwnedStrings.init(alloc);
    defer strings.deinit();
    var saved_opt: ?SavedGuest = null;

    if (common.readBinaryFile(GUEST_REGISTRY_PATH, MAX_MANIFEST_SIZE)) |raw| {
        defer common.unmapBinaryFile(raw);
        var iter = common.GuestRegistryIter.init(raw);
        while (iter.next()) |entry| {
            if (!common.matchTarget(
                target_str,
                target_cid,
                entry.cid,
                entry.name,
            )) continue;
            // DSX-050: fail closed on info/manifest read error BEFORE stop.
            saved_opt = captureGuest(&strings, client, entry) catch |err| {
                common.printApiError("Capture live VM policy", err);
                return common.failExit();
            };
            break;
        }
    } else |_| {}

    const saved = saved_opt orelse {
        common.printFmt(
            "Error: Child VM '{s}' is not registered; refusing restart.\n",
            .{target_str},
        );
        return common.failExit();
    };

    // GAP-051: validate image, media, DTB, digests & passthrough BEFORE stop.
    var media = prevalidateRestartMedia(&saved, sys_cfg) catch |err| {
        common.printApiError("Validate guest boot media before restart", err);
        return common.failExit();
    };
    defer media.deinit();

    if (!(try vm.cmdStop(client, args))) return common.failExit();
    common.printStr("Restarting guest VM with preserved policies...\n");
    launchRestartedGuest(alloc, client, &saved, &media, sys_cfg) catch |err| {
        common.printApiError("Restart guest VM", err);
        return common.failExit();
    };
}

test "vm/restart: TargetAlias and long registry capture" {
    _ = media_mod;
    _ = state;
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        TargetAlias.parent,
        std.meta.stringToEnum(TargetAlias, "parent").?,
    );
    var strings = OwnedStrings.init(std.testing.allocator);
    defer strings.deinit();
    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    const long_disk: [common.MAX_PATH_LEN + 1]u8 = @splat('d');
    const saved = try captureGuest(&strings, &client, .{
        .cid = 2,
        .name = "a-guest-name-longer-than-64-bytes-xxxx",
        .disk = &long_disk,
        .trust = "trusted",
        .confidential = true,
        .leaf = true,
        .net_mode = "none",
        .upstream_cid = 3,
    });
    try std.testing.expectEqualStrings(&long_disk, saved.disk);
    try std.testing.expect(saved.trusted and saved.confidential and saved.leaf);
    try std.testing.expectEqual(@as(usize, 3), saved.upstream_cid);

    // DSX-050: sealed Steward / Standby Root restarts tolerate PermissionDenied
    // on applyRunPackagesPolicy & manifest writes; normal VMs fail closed.
    const a = std.testing.allocator;
    const eperm: isize = -@as(isize, @backingInt(linux.E.PERM));
    var locked_cli = api.DiosixClient{ .dev_fd = null, .open_err = eperm };
    const stew = SavedGuest{
        .cid = 2,
        .name = "steward-1",
        .vcpus = 2,
        .ram = "256 MB",
        .steward = true,
        .pkg_allow = "curl,jq",
        .pkg_deny = "nmap",
        .agent_mode = "non-sudoer",
        .wipe_ts = "1796472000",
        .leaf = true,
    };
    var standby = stew;
    standby.steward = false;
    standby.standby_root = true;
    for ([2]*const SavedGuest{ &stew, &standby }, 3..) |g, cid| {
        try applyPreBootPolicies(a, &locked_cli, cid, g, "10.0.3.3", .local);
    }
    var normal = stew;
    normal.steward = false;
    try std.testing.expectError(
        error.PermissionDenied,
        applyPreBootPolicies(a, &locked_cli, 5, &normal, "10.0.3.5", .local),
    );
    try std.testing.expectError(
        error.DeviceNotFound,
        applyPreBootPolicies(a, &client, 6, &stew, "10.0.3.6", .local),
    );
    // GAP-051: prevalidateRestartMedia fails closed on missing image.
    var missing = stew;
    missing.image = "/nonexistent/diosix-missing-image.elf";
    try std.testing.expectError(
        error.ImageNotFound,
        prevalidateRestartMedia(
            &missing,
            sysconfig.SystemConfig.initDefaults(),
        ),
    );
}
