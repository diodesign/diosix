// Single-Read Target Resolution, Direct-Child Verification & Stop Policy.
//
// Prevents name/CID confusion (rejecting all-digit names), enforces M-mode
// direct-child parent_id cross-checks, protects confidential/Steward/trusted
// VMs, and implements the incident-response `.jail` stop exception.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const api = @import("../../api.zig");
const charter = @import("../../charter.zig");
const common = @import("../../common.zig");
const fence_store = @import("../fence/store.zig");
const registry = @import("../../registry.zig");
const appliance_spec = @import("../../swarm/appliance/spec.zig");
const sysconfig = @import("../../sysconfig.zig");
const whisper = @import("../../whisper.zig");
const limits = @import("limits.zig");
const trusted_file = @import("trusted_file.zig");

const MAX_VM_NAME_LEN: usize = 63;

const ReservedTarget = enum { root, parent, self, current };

/// Validates a VM target name strictly: safe identifier, `<= 63` bytes,
/// never leading `-`, never reserved alias, and NEVER all-digit (preventing
/// name-vs-CID confusion in downstream `dsx` commands).
pub fn isSafeVmTargetName(name: []const u8) bool {
    if (name.len == 0 or name.len > MAX_VM_NAME_LEN) return false;
    if (name[0] == '-' or !common.isSafeIdentifier(name)) return false;
    if (std.meta.stringToEnum(ReservedTarget, name) != null) return false;
    var all_digits = true;
    for (name) |c| {
        if (!std.ascii.isDigit(c)) {
            all_digits = false;
            break;
        }
    }
    if (all_digits) return false;
    return true;
}

pub const ResolvedTarget = struct {
    cid: usize,
    name_buf: [MAX_VM_NAME_LEN + 1]u8 = @splat(0),
    name_len: usize = 0,
    is_protected: bool = false,
    is_steward: bool = false,
    is_stopped: bool = false,
    is_airgapped: bool = false,
    live_in_mmode: bool = false,

    pub fn name(self: *const ResolvedTarget) []const u8 {
        return self.name_buf[0..self.name_len];
    }
};

pub fn checkDirectChildInfo(
    self_info: api.GuestInfo,
    tgt_info: api.GuestInfo,
) !void {
    if (tgt_info.has_parent == 0 or tgt_info.parent_id != self_info.guest_id) {
        return error.NotDirectChild;
    }
    if (tgt_info.is_trusted != 0) return error.ProtectedVmDenied;
}

pub fn loadRootSwarmConfigInto(
    allocator: std.mem.Allocator,
    out: *appliance_spec.SwarmApplianceConfig,
    require_root: bool,
) bool {
    const raw = trusted_file.readRootOwnedAlloc(
        allocator,
        sysconfig.MISSION_SWARM_TOML_PATH,
        common.MAX_MANIFEST_SIZE,
        require_root,
    ) catch return false;
    defer allocator.free(raw);
    appliance_spec.parseSwarmTomlInto(raw, out) catch return false;
    return true;
}

/// Resolves `target_name` via a single root-owned read of `guests.toml` and
/// cross-checks M-mode `getInfo` (`parent_id == self.guest_id`, `!trusted`).
pub fn resolveDirectChildTarget(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target_name: []const u8,
    require_live: bool,
    allow_steward: bool,
) !ResolvedTarget {
    if (!isSafeVmTargetName(target_name)) return error.InvalidTargetName;
    if (client.dev_fd == null) return error.DeviceUnavailable;
    const req_root = !builtin.is_test;

    const reg_raw = trusted_file.readRootOwnedAlloc(
        allocator,
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
        req_root,
    ) catch |err| switch (err) {
        error.FileNotFound => return error.TargetNotFound,
        else => return err,
    };
    defer allocator.free(reg_raw);

    var found: ?registry.GuestRegistryEntry = null;
    var iter = registry.GuestRegistryIter.init(reg_raw);
    while (iter.next()) |e| {
        if (std.mem.eql(u8, e.name, target_name)) {
            found = e;
            break;
        }
    }
    const e = found orelse return error.TargetNotFound;
    if (e.cid < common.CID_FIRST_CHILD) return error.InvalidTargetCid;

    const sw_cfg = try allocator.create(appliance_spec.SwarmApplianceConfig);
    defer allocator.destroy(sw_cfg);
    const has_sw = loadRootSwarmConfigInto(allocator, sw_cfg, req_root);
    const is_st = e.steward or (has_sw and sw_cfg.findSteward(e.name) != null);
    const hard_prot = e.confidential or e.standby_root or
        std.mem.eql(u8, e.trust, "trusted");
    if (hard_prot or (!allow_steward and is_st)) {
        return error.ProtectedVmDenied;
    }

    var out = ResolvedTarget{
        .cid = e.cid,
        .is_protected = hard_prot or is_st,
        .is_steward = is_st,
        .is_stopped = std.mem.eql(u8, e.status, "stopped"),
        .is_airgapped = std.mem.eql(u8, e.net_mode, "none"),
    };
    common.setFixedBuf(&out.name_buf, &out.name_len, e.name);

    const self_info = try client.getInfo(common.CID_SELF);
    if (client.getInfo(e.cid)) |tgt_info| {
        try checkDirectChildInfo(self_info, tgt_info);
        out.live_in_mmode = true;
    } else |_| {
        if (require_live) return error.TargetNotRunning;
    }
    return out;
}

pub fn matchCharterUnitPrefix(
    active: *const charter.ParsedCharter,
    vm_name: []const u8,
) ?*const charter.WorkloadUnit {
    for (active.units[0..active.unit_count]) |*u| {
        const uid = u.id();
        if (vm_name.len > uid.len and
            std.mem.startsWith(u8, vm_name, uid) and
            vm_name[uid.len] == '-')
        {
            return u;
        }
    }
    return null;
}

/// Evaluates Charter replica-floor & step-down limits for `stop_vm`,
/// honoring the incident-response `.jail` stop exception ONLY when BOTH
/// M-mode AND `CONTAINMENT_HOLDS_PATH` confirm `.jail` (never `.restricted`,
/// and protected/Steward VMs remain unconditionally denied).
pub fn evaluateStopCharterPolicy(
    active_opt: ?*const charter.ParsedCharter,
    vm_name: []const u8,
    is_protected: bool,
    mmode_containment: api.ContainmentMode,
    ledger_hold_mode: api.ContainmentMode,
    live_unit_count: u32,
    live_unprotected_count: u32,
    recent_unit_terms_10m: usize,
) !void {
    if (is_protected) return error.ProtectedVmDenied;
    // Incident-response exception: ONLY dual-confirmed `.jail` bypasses floor.
    if (mmode_containment == .jail and ledger_hold_mode == .jail) return;

    const active = active_opt orelse return;
    if (matchCharterUnitPrefix(active, vm_name)) |u| {
        const chk = whisper.verifyProposalAgainstInvariants(
            active,
            .terminate_units,
            u.id(),
            1,
            live_unit_count,
            false,
        );
        if (!chk.allowed) return error.CharterInvariantDenied;
        const pct: u64 = active.max_simultaneous_unit_termination_pct;
        const base: u64 = @max(@as(u64, u.target_instances), 1);
        const max_win: u64 = ((base * pct) + 99) / 100;
        if (@as(u64, recent_unit_terms_10m) + 1 > max_win) {
            return error.CharterStepdownExceeded;
        }
        return;
    }
    if (active.forbid_zero_replicas and active.unit_count == 0 and
        live_unprotected_count <= 1)
    {
        return error.CharterForbidZeroReplicas;
    }
}

/// Checks whether BOTH M-mode and root-owned `CONTAINMENT_HOLDS_PATH` confirm
/// `.jail` for `cid` (called under `vm_mu`, obeying `vm_mu -> fence lock`).
pub fn queryDualContainmentModes(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cid: usize,
) struct { mmode: api.ContainmentMode, ledger: api.ContainmentMode } {
    const k_mode: api.ContainmentMode = if (client.queryContainment(cid)) |c|
        c.effectiveMode()
    else |_|
        .normal;
    const h_mode: api.ContainmentMode = blk: {
        // Open root-owned holds file via trusted_file first to prevent symlink
        // swaps, then parse with fence_store.
        const fd = trusted_file.openRootOwned(
            sysconfig.CONTAINMENT_HOLDS_PATH,
            !builtin.is_test,
        ) catch break :blk .normal;
        _ = std.os.linux.close(fd);
        const rec_opt = fence_store.queryHoldStatusAtPath(
            allocator,
            sysconfig.CONTAINMENT_HOLDS_PATH,
            sysconfig.CONTAINMENT_LOCK_PATH,
            cid,
        ) catch break :blk .normal;
        break :blk if (rec_opt) |r| r.mode else .normal;
    };
    return .{ .mmode = k_mode, .ledger = h_mode };
}

pub fn countLiveUnprotectedWorkloads(
    client: *api.DiosixClient,
    reg_raw: []const u8,
    sw_opt: ?*const appliance_spec.SwarmApplianceConfig,
) u32 {
    var cnt: u32 = 0;
    var iter = registry.GuestRegistryIter.init(reg_raw);
    while (iter.next()) |e| {
        if (e.cid < common.CID_FIRST_CHILD) continue;
        if (std.mem.eql(u8, e.status, "stopped")) continue;
        if (registry.isProtectedGuestEntry(e)) continue;
        if (sw_opt) |sw| if (sw.findSteward(e.name) != null) continue;
        if (client.dev_fd != null) {
            if (client.getInfo(e.cid)) |_| cnt += 1 else |_| {}
        } else {
            cnt += 1;
        }
    }
    return cnt;
}

test "agent/broker/target: name/CID safety, direct child & .jail stop bypass" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expect(isSafeVmTargetName("edge-http-1"));
    try t.expect(isSafeVmTargetName("ops-steward"));
    // Reject all-digit names, reserved aliases, leading '-', and traversal.
    for ([_][]const u8{
        "",        "0",      "1",    "2",       "123",
        "root",    "parent", "self", "current", "-flag",
        "../evil", "a/b",
    }) |bad| {
        try t.expect(!isSafeVmTargetName(bad));
    }

    // Direct-child M-mode check rejects grandchildren and trusted VMs.
    var self_i = std.mem.zeroes(api.GuestInfo);
    self_i.guest_id = 10;
    var child_i = std.mem.zeroes(api.GuestInfo);
    child_i.has_parent = 1;
    child_i.parent_id = 10;
    try checkDirectChildInfo(self_i, child_i);

    var grand_i = child_i;
    grand_i.parent_id = 99;
    try t.expectError(
        error.NotDirectChild,
        checkDirectChildInfo(self_i, grand_i),
    );

    var trust_i = child_i;
    trust_i.is_trusted = 1;
    try t.expectError(
        error.ProtectedVmDenied,
        checkDirectChildInfo(self_i, trust_i),
    );

    // Charter floor & .jail stop exception.
    const ch = try t.allocator.create(charter.ParsedCharter);
    defer t.allocator.destroy(ch);
    try charter.parseCharterTomlInto(
        \\[charter]
        \\id = "stop-test"
        \\version = 1
        \\[invariants]
        \\forbid_zero_replicas = true
        \\max_simultaneous_unit_termination_pct = 34
        \\[[units]]
        \\id = "edge-http"
        \\instances = { min = 1, target = 3, max = 4 }
    ,
        ch,
    );
    // Sole healthy edge-http-1 -> denied.
    const evalStop = evaluateStopCharterPolicy;
    try t.expectError(
        error.CharterInvariantDenied,
        evalStop(ch, "edge-http-1", false, .normal, .normal, 1, 1, 0),
    );
    // Sole .restricted edge-http-1 -> still denied!
    try t.expectError(
        error.CharterInvariantDenied,
        evalStop(ch, "edge-http-1", false, .restricted, .restricted, 1, 1, 0),
    );
    // Single-sided .jail (only M-mode or only ledger) -> still denied!
    try t.expectError(
        error.CharterInvariantDenied,
        evalStop(ch, "edge-http-1", false, .jail, .normal, 1, 1, 0),
    );
    // Dual-confirmed .jail on unprotected edge-http-1 -> ALLOWED!
    try evalStop(ch, "edge-http-1", false, .jail, .jail, 1, 1, 0);
    // Jailed protected Steward -> STILL DENIED!
    try t.expectError(
        error.ProtectedVmDenied,
        evalStop(ch, "ops-steward", true, .jail, .jail, 3, 3, 0),
    );
    // Un-jailed rapid stops exceeding 10-min window (ceil(3 * 34 / 100) = 2).
    try evalStop(ch, "edge-http-1", false, .normal, .normal, 3, 3, 0);
    try evalStop(ch, "edge-http-2", false, .normal, .normal, 3, 3, 1);
    try t.expectError(
        error.CharterStepdownExceeded,
        evalStop(ch, "edge-http-3", false, .normal, .normal, 3, 3, 2),
    );
    _ = limits;
}
