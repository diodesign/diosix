// Root VM Charter Unit Reconciler Wrapper (Broker + Skill-Unit Drift).
//
// Delegates deterministic `[[units]]`, contract audit, and kickoff seeding
// to `swarm/appliance/units.zig` (root) or `broker.client.reconcileRoot`
// (UID 1000), while keeping skill-driven unit drift reconciliation local.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const autonomy = @import("../autonomy.zig");
const broker = @import("../broker.zig");
const charter = @import("../../charter.zig");
const charter_ops = @import("../../charter/ops.zig");
const common = @import("../../common.zig");
const appliance_units = @import("../../swarm/appliance/units.zig");
const swarm_proto = @import("../../swarm/protocol.zig");
const sysconfig = @import("../../sysconfig.zig");
const vote = @import("vote.zig");

pub const countRunningUnitInstances = appliance_units.countRunningUnitInstances;
pub const isCharterVerifiedForReconcileWithPinnedKey =
    appliance_units.isCharterVerifiedForReconcileWithPinnedKey;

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
    return @splat('0');
}

pub fn isBrokerAttestedActiveCharter(
    active: *const charter.ParsedCharter,
    res: broker.client.ReconcileClientResp,
) bool {
    return res.has_active_sha384 and
        std.mem.eql(u8, &active.sha384_hex, &res.active_sha384);
}

pub fn reconcileCharterUnitsOnRoot(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    report: *vote.StepReport,
) void {
    var broker_res: ?broker.client.ReconcileClientResp = null;
    if (!builtin.is_test and linux.geteuid() != 0) {
        const res = broker.client.reconcileRoot(allocator) orelse return;
        report.replicas_spawned += res.replicas_spawned;
        if (!res.contract_fulfilled) return;
        broker_res = res;
    } else {
        var rep = appliance_units.ReconcileReport{};
        appliance_units.reconcileDeterministicUnits(allocator, client, &rep);
        report.replicas_spawned += rep.replicas_spawned;
        if (!rep.contract_fulfilled) return;
    }

    // Skill-driven units (u.skills().len > 0) run in the agent process.
    const active = allocator.create(charter.ParsedCharter) catch return;
    defer allocator.destroy(active);
    if (!charter_ops.loadActiveCharterFileInto(active)) return;
    const verified = if (broker_res) |res|
        isBrokerAttestedActiveCharter(active, res)
    else
        appliance_units.isCharterVerifiedForReconcile(client, active);
    if (!verified) return;

    const pubkey_hex = resolveNodePubkeyHex();
    const now = swarm_proto.nowUnixSec();
    for (active.units[0..active.unit_count]) |*u| {
        if (u.skills().len == 0) continue;
        const want_host = swarm_proto.computeLocalUnitTarget(
            allocator,
            &pubkey_hex,
            u.target_instances,
            now,
        );
        autonomy.drift.reconcileSkillUnitDrift(
            allocator,
            client,
            active,
            u,
            want_host,
            report,
        );
    }
}

test "agent/loop/reconcile: delegates to swarm/appliance/units cleanly" {
    std.testing.refAllDecls(@This());
    _ = appliance_units;
    var client = api.DiosixClient{ .dev_fd = null, .open_err = null };
    try std.testing.expectEqual(
        @as(usize, 0),
        countRunningUnitInstances(&client, "nonexistent"),
    );
    const active = try std.testing.allocator.create(charter.ParsedCharter);
    defer std.testing.allocator.destroy(active);
    active.* = .{};
    @memset(&active.sha384_hex, 'a');
    var ok_res = broker.client.ReconcileClientResp{
        .ok = true,
        .contract_fulfilled = true,
        .has_active_sha384 = true,
    };
    @memset(&ok_res.active_sha384, 'a');
    try std.testing.expect(isBrokerAttestedActiveCharter(active, ok_res));
    ok_res.active_sha384[0] = 'b';
    try std.testing.expect(!isBrokerAttestedActiveCharter(active, ok_res));
    ok_res.has_active_sha384 = false;
    try std.testing.expect(!isBrokerAttestedActiveCharter(active, ok_res));
}
