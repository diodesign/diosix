// Root VM Deterministic Charter Unit Reconciler (Shared by Loop & Broker).
//
// Runs strictly in UID 0 without ever loading `llm.secret`, verifying active
// Charter against M-mode / pinned Principal key, evaluating `[contract]`,
// seeding the root-owned kickoff stamp, and spawning missing non-skill units.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const capture = @import("../../agent/autonomy/capture.zig");
const cfg_mod = @import("../../agent/config.zig");
const trusted_file = @import("../../agent/broker/trusted_file.zig");
const charter = @import("../../charter.zig");
const charter_ops = @import("../../charter/ops.zig");
const common = @import("../../common.zig");
const registry = @import("../../registry.zig");
const swarm_proto = @import("../protocol.zig");
const sysconfig = @import("../../sysconfig.zig");
const appliance_bootstrap = @import("bootstrap.zig");
const appliance_quota = @import("quota.zig");
const appliance_spec = @import("spec.zig");

const PAGE_BYTES: u64 = 4096;
pub const MAX_RECONCILE_SPAWNS_PER_CALL: usize = 4;

pub const ReconcileReport = struct {
    contract_fulfilled: bool = false,
    task_seeded: bool = false,
    replicas_spawned: usize = 0,
    active_sha384: [api.CHARTER_HASH_LEN * 2]u8 = @splat(0),
    has_active_sha384: bool = false,
};

pub fn countRunningUnitInstances(
    client: *api.DiosixClient,
    unit_id: []const u8,
) usize {
    const content = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return 0;
    defer common.unmapBinaryFile(content);

    var count: usize = 0;
    var iter = registry.GuestRegistryIter.init(content);
    while (iter.next()) |entry| {
        if (!std.mem.eql(u8, entry.status, "running")) continue;
        if (!std.mem.startsWith(u8, entry.name, unit_id)) continue;
        if (entry.name.len <= unit_id.len or
            entry.name[unit_id.len] != '-') continue;
        if (client.dev_fd != null) {
            if (client.getInfo(entry.cid)) |_| {
                count += 1;
            } else |_| {}
        } else {
            count += 1;
        }
    }
    return count;
}

pub fn isCharterVerifiedForReconcileWithPinnedKey(
    client: *api.DiosixClient,
    active: *const charter.ParsedCharter,
    pinned_pk_opt: ?*const [api.MISSION_PUBKEY_LEN]u8,
) bool {
    if (client.dev_fd == null) {
        // DSX-038: non-root reconciler MUST verify strictly against the pinned
        // Principal key (never trust self-embedded `principal_pubkey`).
        const pinned = pinned_pk_opt orelse return false;
        return charter.verifyCharterSignature(active, pinned);
    }
    const m_info = client.getMission(null) catch
        std.mem.zeroes(api.MissionArgs);
    const c_info = client.getCharter() catch std.mem.zeroes(api.CharterArgs);
    const hv_info = client.getHypervisorInfo() catch
        std.mem.zeroes(api.HypervisorInfo);
    const hv_sealed =
        (hv_info.features & api.HypervisorFeature.CHARTER_SEALED) != 0;
    if (m_info.is_sealed == 0 and c_info.is_sealed == 0 and !hv_sealed) {
        return false;
    }
    const c_match = c_info.is_sealed != 0 and
        std.mem.eql(u8, &active.sha384_bytes, &c_info.charter_hash);
    const m_match = m_info.is_sealed != 0 and
        std.mem.eql(u8, &active.sha384_bytes, &m_info.charter_hash);
    if (m_info.is_sealed != 0 and !m_match) return false;
    if ((c_info.is_sealed != 0 or hv_sealed) and !c_match and !m_match) {
        return false;
    }
    return true;
}

pub fn isCharterVerifiedForReconcile(
    client: *api.DiosixClient,
    active: *const charter.ParsedCharter,
) bool {
    const pinned = charter_ops.loadPinnedPrincipalKey();
    const pinned_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pinned) |*pk| pk else null;
    return isCharterVerifiedForReconcileWithPinnedKey(
        client,
        active,
        pinned_ptr,
    );
}

fn availableRamMb(client: *api.DiosixClient) u64 {
    if (client.dev_fd != null) {
        if (client.getInfo(common.CID_SELF)) |self_info| {
            const avail = self_info.max_ram_pages -| self_info.used_ram_pages;
            return (avail * PAGE_BYTES) / (1024 * 1024);
        } else |_| {}
    }
    if (common.readBinaryFile("/proc/meminfo", 8192)) |mi| {
        defer common.unmapBinaryFile(mi);
        var lines = std.mem.splitScalar(u8, mi, '\n');
        while (lines.next()) |raw_l| {
            if (!std.mem.startsWith(u8, raw_l, "MemAvailable:") and
                !std.mem.startsWith(u8, raw_l, "MemFree:")) continue;
            var tok = std.mem.tokenizeAny(u8, raw_l, " \t:");
            _ = tok.next() orelse continue;
            const kb_s = tok.next() orelse continue;
            const kb = std.fmt.parseInt(u64, kb_s, 10) catch continue;
            return kb / 1024;
        }
    } else |_| {}
    return 512;
}

fn nameExistsInRegistry(
    allocator: std.mem.Allocator,
    vm_name: []const u8,
    require_root: bool,
) bool {
    const content = trusted_file.readRootOwnedAlloc(
        allocator,
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
        require_root,
    ) catch return false;
    defer allocator.free(content);
    var iter = registry.GuestRegistryIter.init(content);
    while (iter.next()) |entry| {
        if (std.mem.eql(u8, entry.name, vm_name)) return true;
    }
    return false;
}

fn resolveNodePubkeyHex() [api.MISSION_PUBKEY_LEN * 2]u8 {
    if (common.readBinaryFile(sysconfig.NODE_PUBKEY_PATH, 16 * 1024)) |raw| {
        defer common.unmapBinaryFile(raw);
        const trimmed = common.trimWhitespace(raw);
        if (trimmed.len == api.MISSION_PUBKEY_LEN * 2) {
            var hex: [api.MISSION_PUBKEY_LEN * 2]u8 = undefined;
            @memcpy(&hex, trimmed);
            return hex;
        }
    } else |_| {}
    if (linux.geteuid() == 0) {
        if (swarm_proto.ensureNodeIdentity()) |id| {
            return id.pubkey_hex;
        } else |_| {}
    }
    return @splat('0');
}

fn hasUnitPromptDoc(unit_id: []const u8) bool {
    var pbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const pz = std.fmt.bufPrintSentinel(
        &pbuf,
        "{s}/units/{s}.md",
        .{ sysconfig.MISSION_PROMPTS_DIR, unit_id },
        0,
    ) catch return false;
    return common.fileExistsPath(pz.ptr);
}

fn findPinnedImageDigest(
    active: *const charter.ParsedCharter,
    basename: []const u8,
) ?[]const u8 {
    var kbuf: [160]u8 = undefined;
    const key = std.fmt.bufPrint(&kbuf, "images/{s}", .{basename}) catch
        return null;
    for (active.bundle_files[0..active.bundle_file_count]) |*entry| {
        if (std.mem.eql(u8, entry.path(), key)) return entry.hex();
    }
    return null;
}

/// Runs Root-side deterministic Charter reconciliation (contract check,
/// kickoff task seeding, and non-skill `[[units]]` spawning).
pub fn reconcileDeterministicUnits(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    out: *ReconcileReport,
) void {
    const req_root = !builtin.is_test;
    const active = allocator.create(charter.ParsedCharter) catch return;
    defer allocator.destroy(active);
    const raw_ch = trusted_file.readRootOwnedAlloc(
        allocator,
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        common.MAX_MANIFEST_SIZE,
        req_root,
    ) catch return;
    defer allocator.free(raw_ch);
    charter.parseCharterTomlInto(raw_ch, active) catch return;
    if (!isCharterVerifiedForReconcile(client, active)) return;
    out.active_sha384 = active.sha384_hex;
    out.has_active_sha384 = true;

    const contract_audit = charter.contract.evaluatePrincipalContract(
        allocator,
        client,
        active,
    );
    _ = charter.contract.reconcileContractOnBoard(
        allocator,
        active,
        &contract_audit,
        sysconfig.DEFAULT_BOARD_PORT,
    );
    out.contract_fulfilled = contract_audit.fulfilled;
    if (!contract_audit.fulfilled) return;

    const sw_cfg = allocator.create(appliance_spec.SwarmApplianceConfig) catch
        return;
    defer allocator.destroy(sw_cfg);
    const has_sw = blk: {
        const sw_raw = trusted_file.readRootOwnedAlloc(
            allocator,
            sysconfig.MISSION_SWARM_TOML_PATH,
            common.MAX_MANIFEST_SIZE,
            req_root,
        ) catch break :blk false;
        defer allocator.free(sw_raw);
        appliance_spec.parseSwarmTomlInto(sw_raw, sw_cfg) catch
            break :blk false;
        break :blk true;
    };
    const snap = appliance_quota.discoverHostResources(client);
    if (has_sw) {
        appliance_bootstrap.seedApplianceRootMissionIfReady(
            allocator,
            client,
            active,
            sw_cfg,
            snap,
        );
    }
    out.task_seeded = common.fileExistsPath(
        sysconfig.SWARM_TASK_SEEDED_STAMP_PATH,
    );

    // GAP-102: never load llm.secret inside reconciler / broker.
    var a_cfg = cfg_mod.loadAgentConfigNoSecrets(false);
    defer a_cfg.deinit();
    const q_opt: ?appliance_quota.ComputedApplianceQuotas = if (has_sw)
        appliance_quota.computeApplianceQuotas(
            snap,
            sw_cfg.quotas,
            sw_cfg.stewards[0..sw_cfg.steward_count],
            a_cfg.root_token_budget,
            a_cfg.root_cost_budget_micros,
        ) catch null
    else
        null;

    const delegate_stake = (active.min_stewards == 0) and
        (!has_sw or sw_cfg.steward_count == 0);
    const unit_tokens: u64 = if (q_opt) |q| q.per_unit_tokens else 100_000;
    const unit_cost: u64 = if (q_opt) |q|
        q.per_unit_cost_micros
    else
        1_000_000;
    const unit_pcpu: u32 = if (q_opt) |q| q.per_unit_pcpu_pct else 0;
    var avail_pcpu: u32 = if (q_opt) |q| q.avail_pcpu_pct else 0;
    var avail_mb = if (has_sw and snap.effective_child_pool_mb > 0)
        snap.effective_child_pool_mb
    else
        availableRamMb(client);

    const pubkey_hex = resolveNodePubkeyHex();
    const now = swarm_proto.nowUnixSec();
    const dsx_bin = sysconfig.resolveDsxBin();

    for (active.units[0..active.unit_count]) |*u| {
        if (out.replicas_spawned >= MAX_RECONCILE_SPAWNS_PER_CALL) break;
        if (u.skills().len > 0) continue;
        const want_host = swarm_proto.computeLocalUnitTarget(
            allocator,
            &pubkey_hex,
            u.target_instances,
            now,
        );
        const live = countRunningUnitInstances(client, u.id());
        if (live >= want_host) continue;

        const img_base = trusted_file.extractAllowedCatalogImageBasename(
            u.artifact(),
        ) catch continue;
        const pin_hex = findPinnedImageDigest(active, img_base);
        trusted_file.verifyCatalogImageFile(
            sysconfig.DEFAULT_IMAGES_DIR,
            img_base,
            pin_hex,
            req_root,
        ) catch continue;

        var needed = want_host - live;
        var slot: usize = 1;
        while (needed > 0 and slot <= 32 and
            out.replicas_spawned < MAX_RECONCILE_SPAWNS_PER_CALL) : (slot += 1)
        {
            if (avail_mb < u.ram_mb + 64) break;
            if (q_opt != null and avail_pcpu < 5) break;
            const grant_pcpu: u32 = if (q_opt != null)
                @min(unit_pcpu, avail_pcpu)
            else
                unit_pcpu;
            const vm_name = allocator.print("{s}-{d}", .{
                u.id(),
                slot,
            }) catch break;
            defer allocator.free(vm_name);
            if (nameExistsInRegistry(allocator, vm_name, req_root)) continue;

            const art_z = allocator.printSentinel(
                "{s}/{s}",
                .{ sysconfig.DEFAULT_IMAGES_DIR, img_base },
                0,
            ) catch break;
            defer allocator.free(art_z);
            const name_z = allocator.printSentinel("{s}", .{vm_name}, 0) catch
                break;
            defer allocator.free(name_z);
            const vc_z = allocator.printSentinel("{d}", .{u.vcpus}, 0) catch
                break;
            defer allocator.free(vc_z);
            const ram_z = allocator.printSentinel("{d}M", .{u.ram_mb}, 0) catch
                break;
            defer allocator.free(ram_z);
            const pkg_z = allocator.printSentinel(
                "{s}",
                .{u.packages()},
                0,
            ) catch break;
            defer allocator.free(pkg_z);
            const tok_z = allocator.printSentinel(
                "{d}",
                .{unit_tokens},
                0,
            ) catch break;
            defer allocator.free(tok_z);
            const usd_s = appliance_bootstrap.formatBudgetUsdAlloc(
                allocator,
                unit_cost,
            ) catch break;
            defer allocator.free(usd_s);
            const usd_z = allocator.printSentinel("{s}", .{usd_s}, 0) catch
                break;
            defer allocator.free(usd_z);
            const pcpu_z: ?[:0]u8 = if (grant_pcpu > 0)
                allocator.printSentinel("{d}", .{grant_pcpu}, 0) catch null
            else
                null;
            defer if (pcpu_z) |pz| allocator.free(pz);
            const net_z: [:0]const u8 = if (u.allow_wan_egress)
                "wan"
            else
                "local";

            var argv: [30:null]?[*:0]const u8 = @splat(null);
            var argc: usize = 0;
            const base = [_][*:0]const u8{
                dsx_bin.ptr,    "run",      art_z.ptr,
                "--name",       name_z.ptr, "--vcpus",
                vc_z.ptr,       "--ram",    ram_z.ptr,
                "--packages",   pkg_z.ptr,  "--net",
                net_z.ptr,      "--tokens", tok_z.ptr,
                "--budget-usd", usd_z.ptr,  "--max-thinking",
                "low",
            };
            for (base) |a| {
                argv[argc] = a;
                argc += 1;
            }
            if (delegate_stake) {
                argv[argc] = "--delegate-stake";
                argc += 1;
            }
            if (pcpu_z) |pz| {
                argv[argc] = "--pcpu";
                argv[argc + 1] = pz.ptr;
                argc += 2;
            }
            if (hasUnitPromptDoc(u.id())) {
                argv[argc] = "--agent-mode";
                argv[argc + 1] = "non-sudoer";
                argc += 2;
            } else {
                argv[argc] = "--leaf";
                argc += 1;
            }
            if (u.confidential_memory) {
                argv[argc] = "--confidential";
                argc += 1;
            }
            var res = capture.spawnCapturedSubprocessWithTimeout(
                allocator,
                &argv,
                false,
                90_000,
            );
            defer res.deinit(allocator);
            if (res.ok) {
                out.replicas_spawned += 1;
                avail_mb -|= u.ram_mb;
                avail_pcpu -|= grant_pcpu;
                needed -= 1;
            }
        }
    }
}

test "swarm/appliance/units: DSX-038 rejects unpinned charters" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const crypto = @import("../../charter/crypto.zig");

    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    try t.expectEqual(
        @as(usize, 0),
        countRunningUnitInstances(&client, "nonexistent"),
    );

    const seed: [crypto.PRIV_SEED_BYTES]u8 = @splat(0x42);
    var seed_hex: [crypto.PRIV_SEED_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&seed, &seed_hex);
    const signed_toml = try crypto.signCharterContent(
        alloc,
        "[charter]\nid = \"rec-pin\"\nversion = 1\nprincipal_pubkey = \"\"\n",
        &seed_hex,
        null,
    );
    defer alloc.free(signed_toml);
    const signed = try alloc.create(charter.ParsedCharter);
    defer alloc.destroy(signed);
    try charter.parseCharterTomlInto(signed_toml, signed);

    try t.expect(!isCharterVerifiedForReconcileWithPinnedKey(
        &client,
        signed,
        null,
    ));
    var wrong_pk: [api.MISSION_PUBKEY_LEN]u8 = @splat(0xbb);
    try t.expect(!isCharterVerifiedForReconcileWithPinnedKey(
        &client,
        signed,
        &wrong_pk,
    ));
    const right_pk = signed.decodePrincipalPubkey().?;
    try t.expect(isCharterVerifiedForReconcileWithPinnedKey(
        &client,
        signed,
        &right_pk,
    ));
}
