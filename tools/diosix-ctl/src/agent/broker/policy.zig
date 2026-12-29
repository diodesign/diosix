// Pure UID 0 Policy Validators & Canonical Argv Re-Serializers (GAP-102/120).
//
// Enforces autonomous spawn invariants, `unit_slot_squatting` prevention,
// Cases A/B/C Charter/bundle authorization, `REPLICA_DOWN` alert validation,
// monotonic hold anti-downgrade, and grant-quota ceilings inside UID 0.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const cfg_mod = @import("../config.zig");
const charter = @import("../../charter.zig");
const common = @import("../../common.zig");
const ledger_parse = @import("../ledger/parse.zig");
const pkg_policy = @import("../../pkg/policy.zig");
const registry = @import("../../registry.zig");
const appliance_spec = @import("../../swarm/appliance/spec.zig");
const target_mod = @import("target.zig");
const trusted_file = @import("trusted_file.zig");
const types = @import("types.zig");
pub const controls = @import("policy/controls.zig");

pub const LOCAL_AGENT_MAX_THINKING = controls.LOCAL_AGENT_MAX_THINKING;
pub const validateBrokerHoldPolicy = controls.validateBrokerHoldPolicy;
pub const validateBrokerGrantPolicy = controls.validateBrokerGrantPolicy;
pub const formatBudgetUsdCanonicalAlloc =
    controls.formatBudgetUsdCanonicalAlloc;
pub const extractReplicaDownTarget = controls.extractReplicaDownTarget;
pub const MAX_BUNDLE_UNIT_INSTANCES: usize = 4;
pub const MAX_AUTONOMOUS_CHILDREN: usize = 8;

pub const SpawnContext = struct {
    host_pcpus: u32 = 4,
    effective_child_pool_mb: u64 = 1024,
    avail_pcpu_pct: u32 = 80,
    live_children_total: usize = 0,
    live_matching_stem: usize = 0,
    active_charter: ?*const charter.ParsedCharter = null,
    swarm_cfg: ?*const appliance_spec.SwarmApplianceConfig = null,
    registry_raw: []const u8 = "",
    verified_alert_target: ?[]const u8 = null,
};

pub const CanonicalSpawnSpec = struct {
    name_buf: [64]u8 = @splat(0),
    name_len: usize = 0,
    image_base_buf: [128]u8 = @splat(0),
    image_base_len: usize = 0,
    vcpus: u16 = 1,
    ram_mb: u64 = 192,
    ram_quota_mb: ?u64 = null,
    pcpu_pct: u32 = 10,
    net: enum { local, none } = .local,
    packages_buf: [256]u8 = @splat(0),
    packages_len: usize = 0,
    tokens: ?u64 = null,
    budget_micros: ?u64 = null,
    max_thinking: ?cfg_mod.ThinkingLevel = null,

    pub fn name(self: *const CanonicalSpawnSpec) []const u8 {
        return self.name_buf[0..self.name_len];
    }

    pub fn imageBase(self: *const CanonicalSpawnSpec) []const u8 {
        return self.image_base_buf[0..self.image_base_len];
    }

    pub fn packages(self: *const CanonicalSpawnSpec) []const u8 {
        return self.packages_buf[0..self.packages_len];
    }
};

fn parsePositiveSlot(suffix: []const u8) ?u32 {
    if (suffix.len == 0 or suffix.len > 4) return null;
    for (suffix) |c| if (!std.ascii.isDigit(c)) return null;
    const n = std.fmt.parseInt(u32, suffix, 10) catch return null;
    return if (n >= 1) n else null;
}

pub fn extractBundleUnitStem(rel_path: []const u8) ?[]const u8 {
    const start_pfx = "startup/units/";
    const prm_pfx = "prompts/units/";
    const stem = if (std.mem.startsWith(u8, rel_path, start_pfx) and
        std.mem.endsWith(u8, rel_path, ".sh"))
        rel_path[start_pfx.len .. rel_path.len - 3]
    else if (std.mem.startsWith(u8, rel_path, prm_pfx) and
        std.mem.endsWith(u8, rel_path, ".md"))
        rel_path[prm_pfx.len .. rel_path.len - 3]
    else
        return null;
    if (stem.len == 0 or std.mem.indexOfScalar(u8, stem, '/') != null) {
        return null;
    }
    return stem;
}

pub fn hasBundleUnitFiles(active: *const charter.ParsedCharter) bool {
    for (active.bundle_files[0..active.bundle_file_count]) |*bf| {
        if (extractBundleUnitStem(bf.path()) != null) return true;
    }
    return false;
}

pub fn matchesBundleUnitStem(
    active: *const charter.ParsedCharter,
    vm_name: []const u8,
) bool {
    for (active.bundle_files[0..active.bundle_file_count]) |*bf| {
        const stem = extractBundleUnitStem(bf.path()) orelse continue;
        if (std.mem.eql(u8, vm_name, stem)) return true;
        if (vm_name.len > stem.len + 1 and
            std.mem.startsWith(u8, vm_name, stem) and
            vm_name[stem.len] == '-' and
            parsePositiveSlot(vm_name[stem.len + 1 ..]) != null)
        {
            return true;
        }
    }
    return false;
}

fn findDeclaredUnitByNameOrPrefix(
    active: *const charter.ParsedCharter,
    vm_name: []const u8,
) ?*const charter.WorkloadUnit {
    for (active.units[0..active.unit_count]) |*u| {
        const uid = u.id();
        if (std.mem.eql(u8, vm_name, uid)) return u;
        if (vm_name.len > uid.len and std.mem.startsWith(u8, vm_name, uid) and
            vm_name[uid.len] == '-') return u;
    }
    return null;
}

pub fn isStoppedInRegistry(reg_raw: []const u8, name: []const u8) bool {
    var iter = registry.GuestRegistryIter.init(reg_raw);
    while (iter.next()) |e| {
        if (std.mem.eql(u8, e.name, name)) {
            return std.mem.eql(u8, e.status, "stopped") and
                !registry.isProtectedGuestEntry(e);
        }
    }
    return false;
}

fn packagesSubsetOfUnit(req_csv: []const u8, unit_csv: []const u8) bool {
    if (req_csv.len == 0 or std.mem.eql(u8, req_csv, "none")) return true;
    var it = std.mem.splitScalar(u8, req_csv, ',');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0 or std.mem.eql(u8, tok, "none")) continue;
        var found = false;
        var uit = std.mem.splitScalar(u8, unit_csv, ',');
        while (uit.next()) |uraw| {
            const utok = common.trimWhitespace(uraw);
            if (utok.len == 0 or std.mem.eql(u8, utok, "*") or
                std.mem.eql(u8, utok, "none")) continue;
            if (std.mem.eql(u8, utok, tok)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

fn checkReplicaDownCeilings(req: types.SpawnReq, ram_mb: u64) !void {
    if (req.vcpus > 2 or ram_mb > 256) return error.ReplicaDownCeilingExceeded;
    if (req.packages.len > 0 or req.tokens.len > 0 or
        req.budget_usd.len > 0 or req.ram_quota.len > 0 or
        req.max_thinking.len > 0) return error.ReplicaDownCeilingExceeded;
    const img_b = try trusted_file.extractAllowedCatalogImageBasename(
        req.image,
    );
    if (!std.mem.eql(u8, img_b, trusted_file.DEFAULT_IMAGE_BASENAME)) {
        return error.ReplicaDownCeilingExceeded;
    }
}

fn copyFixedBuf(buf: []u8, len_out: *usize, src: []const u8) void {
    const n: usize = @min(src.len, buf.len);
    @memmove(buf[0..n], src[0..n]);
    len_out.* = n;
}

fn canonicalizePackagesCsv(csv: []const u8, out_buf: []u8) !usize {
    const trimmed = common.trimWhitespace(csv);
    if (trimmed.len == 0) return 0;
    if (!pkg_policy.isValidPkgListCsv(trimmed, false)) {
        return error.InvalidPackages;
    }
    if (std.mem.eql(u8, trimmed, "none")) {
        @memcpy(out_buf[0..4], "none");
        return 4;
    }
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, trimmed, ',');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0) continue;
        if (n > 0) {
            if (n >= out_buf.len) return error.InvalidPackages;
            out_buf[n] = ',';
            n += 1;
        }
        if (n + tok.len > out_buf.len) return error.InvalidPackages;
        @memcpy(out_buf[n .. n + tok.len], tok);
        n += tok.len;
    }
    return n;
}

fn checkCharterAuthorization(
    req: types.SpawnReq,
    ctx: SpawnContext,
    img_base: []const u8,
    req_ram_mb: u64,
    has_valid_alert: bool,
    max_vcpus: *u16,
    max_ram_mb: *u64,
) !void {
    const active = ctx.active_charter orelse {
        if (ctx.live_children_total >= MAX_AUTONOMOUS_CHILDREN)
            return error.MaxAutonomousChildrenExceeded;
        if (has_valid_alert) try checkReplicaDownCeilings(req, req_ram_mb);
        return;
    };
    const alert_stopped = has_valid_alert and
        isStoppedInRegistry(ctx.registry_raw, req.name);
    if (active.unit_count > 0) {
        if (findDeclaredUnitByNameOrPrefix(active, req.name)) |u| {
            if (u.confidential_memory) {
                return error.ConfidentialUnitReconcileOnly;
            }
            const uid = u.id();
            const slot_ok = req.name.len > uid.len + 1 and
                req.name[uid.len] == '-' and blk: {
                const tail = req.name[uid.len + 1 ..];
                const sn = parsePositiveSlot(tail) orelse break :blk false;
                break :blk sn <= u.max_instances;
            };
            if (u.skills().len == 0) {
                if (!has_valid_alert or !slot_ok)
                    return error.UnitSlotSquatting;
                if (ctx.live_matching_stem >= u.max_instances)
                    return error.MaxInstancesExceeded;
                try checkReplicaDownCeilings(req, req_ram_mb);
            } else {
                if (!slot_ok) return error.UnitSlotSquatting;
                if (ctx.live_matching_stem >= u.max_instances)
                    return error.MaxInstancesExceeded;
                const u_art =
                    try trusted_file.extractAllowedCatalogImageBasename(
                        u.artifact(),
                    );
                if (!std.mem.eql(u8, img_base, u_art))
                    return error.UnitArtifactMismatch;
                if (!packagesSubsetOfUnit(req.packages, u.packages()))
                    return error.UnitPackagesExceeded;
            }
            max_vcpus.* = @min(@as(u16, 4), @max(u.vcpus, 1));
            max_ram_mb.* = @max(@as(u64, u.ram_mb), 64);
            return;
        }
        if (matchesBundleUnitStem(active, req.name)) {
            if (ctx.live_matching_stem >= MAX_BUNDLE_UNIT_INSTANCES)
                return error.MaxInstancesExceeded;
            return;
        }
        if (alert_stopped) {
            try checkReplicaDownCeilings(req, req_ram_mb);
            return;
        }
        return error.SpawnNameNotInCharter;
    }
    if (hasBundleUnitFiles(active)) {
        if (matchesBundleUnitStem(active, req.name)) {
            if (ctx.live_matching_stem >= MAX_BUNDLE_UNIT_INSTANCES)
                return error.MaxInstancesExceeded;
            return;
        }
        if (alert_stopped) {
            try checkReplicaDownCeilings(req, req_ram_mb);
            return;
        }
        return error.SpawnNameNotInBundle;
    }
    if (ctx.live_children_total >= MAX_AUTONOMOUS_CHILDREN)
        return error.MaxAutonomousChildrenExceeded;
    if (has_valid_alert) try checkReplicaDownCeilings(req, req_ram_mb);
}

/// Validates every autonomous `spawn_vm` security invariant inside UID 0 and
/// produces a canonically re-serialized `CanonicalSpawnSpec`.
pub fn validateBrokerSpawnPolicy(
    req: types.SpawnReq,
    ctx: SpawnContext,
) !CanonicalSpawnSpec {
    if (!target_mod.isSafeVmTargetName(req.name)) return error.InvalidVmName;
    if (!req.leaf) return error.NonLeafSpawnDenied;
    if (req.delegate_stake) return error.DelegateStakeDenied;
    if (req.mode.len > 0 and !std.mem.eql(u8, req.mode, "non-sudoer")) {
        return error.PrivilegedModeDenied;
    }
    const net_val: @TypeOf((CanonicalSpawnSpec{}).net) = if (req.net.len == 0 or
        std.mem.eql(u8, req.net, "local"))
        .local
    else if (std.mem.eql(u8, req.net, "none"))
        .none
    else
        return error.UnsafeNetModeDenied;

    const img_base = try trusted_file.extractAllowedCatalogImageBasename(
        req.image,
    );
    if (ctx.swarm_cfg) |sw| {
        if (sw.findSteward(req.name) != null) return error.ProtectedVmDenied;
    }
    var r_it = registry.GuestRegistryIter.init(ctx.registry_raw);
    while (r_it.next()) |e| {
        if (!std.mem.eql(u8, e.name, req.name)) continue;
        if (registry.isProtectedGuestEntry(e)) return error.ProtectedVmDenied;
        if (!std.mem.eql(u8, e.status, "stopped"))
            return error.VmAlreadyRunning;
    }

    const req_ram_mb: u64 = if (req.ram.len == 0)
        192
    else
        common.parseMemorySizeMbStrict(req.ram) orelse return error.InvalidRam;
    if (req_ram_mb < 64) return error.InvalidRam;

    const req_vcpus: u16 = if (req.vcpus == 0) 1 else req.vcpus;
    var max_vcpus: u16 = @intCast(@min(@as(u32, 2), @max(ctx.host_pcpus, 1)));
    var max_ram_mb: u64 = 512;
    const has_valid_alert = if (ctx.verified_alert_target) |at|
        req.repair_alert_seq > 0 and std.mem.eql(u8, at, req.name)
    else
        false;

    try checkCharterAuthorization(
        req,
        ctx,
        img_base,
        req_ram_mb,
        has_valid_alert,
        &max_vcpus,
        &max_ram_mb,
    );

    if (req_vcpus == 0 or req_vcpus > max_vcpus) return error.VcpuCapExceeded;
    if (req_ram_mb > max_ram_mb) return error.RamCapExceeded;
    const need_pool = std.math.add(u64, req_ram_mb, 64) catch
        return error.InsufficientChildRamPool;
    if (need_pool > ctx.effective_child_pool_mb) {
        return error.InsufficientChildRamPool;
    }
    if (ctx.avail_pcpu_pct < 5) return error.InsufficientPcpuQuota;

    var out = CanonicalSpawnSpec{
        .vcpus = req_vcpus,
        .ram_mb = req_ram_mb,
        .pcpu_pct = @min(@as(u32, 10), ctx.avail_pcpu_pct),
        .net = net_val,
    };
    copyFixedBuf(&out.name_buf, &out.name_len, req.name);
    copyFixedBuf(&out.image_base_buf, &out.image_base_len, img_base);

    if (req.ram_quota.len > 0) {
        const rq = common.parseMemorySizeMbStrict(req.ram_quota) orelse
            return error.InvalidRamQuota;
        if (rq != req_ram_mb) return error.RamQuotaMustMatchLeafRam;
        out.ram_quota_mb = rq;
    }
    out.packages_len = try canonicalizePackagesCsv(
        req.packages,
        &out.packages_buf,
    );

    const work_zero = if (ctx.swarm_cfg) |sw|
        sw.quotas.workload_token_share_pct == 0
    else
        false;
    if (req.tokens.len > 0) {
        const pt = ledger_parse.parseTokenAmount(req.tokens) catch
            return error.InvalidTokens;
        if (pt.is_delta) return error.RelativeBudgetDeniedOnSpawn;
        if (work_zero and pt.value > 0) return error.WorkloadQuotaDisabled;
        out.tokens = pt.value;
    }
    if (req.budget_usd.len > 0) {
        const pu = ledger_parse.parseUsdToMicros(req.budget_usd) catch
            return error.InvalidBudgetUsd;
        if (pu.is_delta) return error.RelativeBudgetDeniedOnSpawn;
        if (work_zero and pu.value > 0) return error.WorkloadQuotaDisabled;
        out.budget_micros = pu.value;
    }
    if (req.max_thinking.len > 0) {
        const lvl = cfg_mod.parseThinkingLevel(req.max_thinking) orelse
            return error.InvalidThinkingLevel;
        if (@backingInt(lvl) > @backingInt(LOCAL_AGENT_MAX_THINKING)) {
            return error.ThinkingTierDenied;
        }
        out.max_thinking = lvl;
    }
    return out;
}

test "agent/broker/policy: wires policy unit test suite" {
    std.testing.refAllDecls(@This());
    _ = controls;
    _ = @import("policy/tests.zig");
}
