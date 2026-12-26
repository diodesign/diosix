// Autonomous Node Agent Reconciliation Loop & Board Consensus Handler.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const autonomy = @import("autonomy.zig");
const broker = @import("broker.zig");
const charter_pending = @import("../charter/pending.zig");
const common = @import("../common.zig");
const fence = @import("fence.zig");
const net_http = @import("../net/http.zig");
const pkg_mission = @import("../pkg/mission.zig");
const sim = @import("sim.zig");
const swarm_client = @import("../swarm/client.zig");
const swarm_proto = @import("../swarm/protocol.zig");
const sysconfig = @import("../sysconfig.zig");
const tripwire_andon = @import("../tripwire/andon.zig");
const tripwire_fim = @import("../tripwire/fim.zig");
const tripwire_ids = @import("../tripwire/ids.zig");
pub const reconcile = @import("loop/reconcile.zig");
pub const vote = @import("loop/vote.zig");

pub const StepReport = vote.StepReport;
pub const spawnLoggedSubprocess = vote.spawnLoggedSubprocess;
pub const countRunningUnitInstances = reconcile.countRunningUnitInstances;
pub const consumeSelfWipeDirective = fence.consumeSelfWipeDirective;

fn trySealPendingAmendmentOnRoot(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    report: *StepReport,
) void {
    if (!builtin.is_test and linux.geteuid() != 0) {
        if (broker.client.deployPendingCharter(allocator)) |ver| {
            report.sealed_version = ver;
        }
        return;
    }
    const res = charter_pending.sealPendingAmendment(allocator, client) catch
        return;
    if (res.status == .sealed) {
        report.sealed_version = res.sealed_version;
    }
}

pub fn runAgentStep(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) StepReport {
    var report = StepReport{};
    const is_unpriv = !builtin.is_test and linux.geteuid() != 0;
    if (is_unpriv) {
        _ = broker.client.selfSync(allocator);
    } else {
        _ = fence.consumeSelfWipeDirective(allocator, client);
    }

    if (net_http.isHasParent(client)) {
        if (!is_unpriv) {
            pkg_mission.syncFromParentMission(allocator, client);
            tripwire_fim.runPeriodicSelfDefense(allocator, client);
        }
        tripwire_ids.sendChildAgentHeartbeat(allocator, client);
        _ = tripwire_andon.pollAndActOnMmodeTraps(allocator, client);
        _ = tripwire_ids.pollFlowAndHeartbeats(allocator, client);
        vote.processParentBoardProposals(allocator, client, &report);
        autonomy.processBoardTasks(allocator, client, &report);
        sim.evolveIfAutoEnabled(allocator, client, report.tasks_completed);
        return report;
    }

    // Refresh swarm peers silently if a pending Charter awaits ratification.
    var pend_chk_buf: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(sysconfig.CHARTER_PENDING_PATH, &pend_chk_buf)) |pcz| {
        if (common.fileExistsPath(pcz.ptr)) {
            const peers = swarm_proto.loadPeersAlloc(allocator) catch null;
            if (peers) |pl| {
                defer pl.deinit();
                for (pl.value) |peer| {
                    const ep = peer.endpoint;
                    const pk: ?[]const u8 = if (peer.node_pubkey.len > 0)
                        peer.node_pubkey
                    else
                        null;
                    if (swarm_client.joinPeerEndpointPinned(
                        allocator,
                        client,
                        ep,
                        pk,
                        null,
                    )) |r| {
                        swarm_client.freeJoinResponse(allocator, r);
                    } else |_| {}
                }
            }
        }
    }

    _ = tripwire_andon.pollAndActOnMmodeTraps(allocator, client);
    _ = tripwire_ids.pollFlowAndHeartbeats(allocator, client);
    trySealPendingAmendmentOnRoot(allocator, client, &report);
    reconcile.reconcileCharterUnitsOnRoot(allocator, client, &report);
    autonomy.processBoardTasks(allocator, client, &report);
    sim.evolveIfAutoEnabled(allocator, client, report.tasks_completed);
    return report;
}

pub fn runAgentLoop(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    interval_sec: u32,
) noreturn {
    const sec: isize = @intCast(@max(@as(u32, 1), interval_sec));
    while (true) {
        _ = runAgentStep(allocator, client);
        var ts = linux.timespec{ .sec = sec, .nsec = 0 };
        _ = linux.nanosleep(&ts, null);
    }
}

test "agent/loop: StepReport defaults and submodules wired" {
    std.testing.refAllDecls(@This());
    _ = reconcile;
    _ = vote;
    _ = charter_pending;
    const r = StepReport{};
    try std.testing.expectEqual(@as(usize, 0), r.replicas_spawned);
    try std.testing.expect(
        fence.wipe.isPathAbsent(".zig-cache/diosix-nonexistent-wipe-check"),
    );
}
