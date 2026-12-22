// Autonomous Node Agent Reconciliation Loop & Board Consensus Handler.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const autonomy = @import("autonomy.zig");
const capture = @import("autonomy/capture.zig");
const charter = @import("../charter.zig");
const charter_ops = @import("../charter/ops.zig");
const common = @import("../common.zig");
const fence = @import("fence.zig");
const net_http = @import("../net/http.zig");
const pkg_mission = @import("../pkg/mission.zig");
const sim = @import("sim.zig");
const ssh = @import("../ssh.zig");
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

const resolveDsxBin = sysconfig.resolveDsxBin;

fn trySealPendingAmendmentOnRoot(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    report: *StepReport,
) void {
    const raw = common.readBinaryFile(
        sysconfig.CHARTER_PENDING_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return;
    defer common.unmapBinaryFile(raw);

    const parsed = allocator.create(charter.ParsedCharter) catch return;
    defer allocator.destroy(parsed);
    charter.parseCharterTomlInto(raw, parsed) catch return;

    if (client.dev_fd == null) {
        const dp = autonomy.prompt_mod.resolveDoasPrefix() orelse return;
        const act = allocator.create(charter.ParsedCharter) catch return;
        defer allocator.destroy(act);
        if (charter_ops.loadActiveCharterFileInto(act)) {
            if (act.version >= parsed.version) return;
        }
        const chk = charter_ops.evaluateProposalAgainstState(client, parsed);
        if (!chk.allowed) return;
        const dsx_bin = resolveDsxBin();
        const pend_z = allocator.printSentinel(
            "{s}",
            .{sysconfig.CHARTER_PENDING_PATH},
            0,
        ) catch return;
        defer allocator.free(pend_z);
        const argv = [_:null]?[*:0]const u8{
            dp, dsx_bin.ptr, "charter", "deploy", "--file", pend_z.ptr, null,
        };
        if (spawnLoggedSubprocess(&argv) != 0) return;
        if (!charter_ops.loadActiveCharterFileInto(act)) return;
        if (act.version < parsed.version) return;
        var pzb: [common.MAX_PATH_LEN]u8 = undefined;
        if (common.toPathZ(sysconfig.CHARTER_PENDING_PATH, &pzb)) |pz| {
            _ = linux.unlink(pz.ptr);
        }
        const lo = ssh.parseIpv4("127.0.0.1") orelse 0;
        charter_ops.postProposalToBoard(
            allocator,
            lo,
            sysconfig.DEFAULT_BOARD_PORT,
            raw,
            parsed,
        ) catch {};
        report.sealed_version = act.version;
        return;
    }

    const prop_hash = parsed.proposalHash() catch return;
    const mmode = allocator.create(api.MissionArgs) catch return;
    defer allocator.destroy(mmode);
    mmode.* = client.getMission(prop_hash) catch
        std.mem.zeroes(api.MissionArgs);
    if (mmode.is_sealed != 0 and mmode.version >= parsed.version) return;

    const chk = charter_ops.evaluateProposalAgainstState(client, parsed);
    if (!chk.allowed) return;

    if (mmode.is_sealed != 0) {
        if (mmode.eligible_stake_pages == 0) return;
        const lhs = mmode.approved_stake_pages *| 100;
        const rhs = mmode.eligible_stake_pages *|
            @as(u64, mmode.stake_quorum_pct);
        if (lhs < rhs) return;
    }

    const m_args = allocator.create(api.MissionArgs) catch return;
    defer allocator.destroy(m_args);
    m_args.* = parsed.toMissionArgs(true) catch return;
    const sealed = allocator.create(api.MissionArgs) catch return;
    defer allocator.destroy(sealed);
    client.sealMissionInto(m_args, sealed) catch return;
    charter_ops.saveActiveCharterFile(raw);

    var pend_z: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(sysconfig.CHARTER_PENDING_PATH, &pend_z)) |pz| {
        _ = linux.unlink(pz.ptr);
    }
    const lo = ssh.parseIpv4("127.0.0.1") orelse 0;
    charter_ops.postProposalToBoard(
        allocator,
        lo,
        sysconfig.DEFAULT_BOARD_PORT,
        raw,
        parsed,
    ) catch {};
    report.sealed_version = sealed.version;
}

fn extractWipeTs(text: []const u8) i64 {
    var wipe_ts: i64 = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw| {
        const line = common.trimWhitespace(raw);
        if (std.mem.startsWith(u8, line, fence.AGENT_WIPE_TS_PREFIX)) {
            const val = common.trimWhitespace(
                line[fence.AGENT_WIPE_TS_PREFIX.len..],
            );
            wipe_ts = std.fmt.parseInt(i64, val, 10) catch 0;
        }
    }
    return wipe_ts;
}

fn isPathAbsent(path: []const u8) bool {
    var zbuf: [common.MAX_PATH_LEN]u8 = undefined;
    const z = common.toPathZ(path, &zbuf) orelse return false;
    var st: linux.Statx = undefined;
    const rc = linux.statx(
        linux.AT.FDCWD,
        z.ptr,
        linux.AT.SYMLINK_NOFOLLOW,
        .{ .TYPE = true },
        &st,
    );
    return @as(isize, @bitCast(rc)) < 0 and linux.errno(rc) == .NOENT;
}

pub fn consumeSelfWipeDirective(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) void {
    var wipe_ts: i64 = 0;
    const mbuf = allocator.alloc(u8, common.MAX_MANIFEST_SIZE) catch return;
    defer allocator.free(mbuf);
    if (client.getManifest(common.CID_SELF, mbuf)) |mlen| {
        wipe_ts = extractWipeTs(mbuf[0..mlen]);
    } else |_| if (!builtin.is_test and
        common.fileExistsPath(sysconfig.DOAS_BIN_PATH) and
        common.fileExistsPath(sysconfig.DOAS_AGENT_CONF_PATH))
    {
        const argv = [_:null]?[*:0]const u8{
            sysconfig.DOAS_BIN_PATH,
            resolveDsxBin().ptr,
            "manifest",
            "show",
            "--hv",
            null,
        };
        var cap = capture.spawnCapturedSubprocess(allocator, &argv, false);
        defer cap.deinit(allocator);
        if (cap.ok) wipe_ts = extractWipeTs(cap.stdout);
    }
    if (wipe_ts <= 0) return;
    const prev_ts: i64 = blk: {
        const raw = common.readBinaryFile(fence.LAST_WIPE_TS_PATH, 64) catch
            break :blk 0;
        defer common.unmapBinaryFile(raw);
        break :blk std.fmt.parseInt(i64, common.trimWhitespace(raw), 10) catch
            0;
    };
    if (wipe_ts <= prev_ts) return;

    fence.wipeStatePaths(&.{
        sysconfig.AGENT_VOTED_PATH,
        sysconfig.AGENT_DONE_TASKS_PATH,
        sysconfig.AGENT_ALERT_SEQ_PATH,
        sysconfig.AGENT_SIM_PATH,
        sysconfig.AGENT_HARNESS_PATH,
        sysconfig.AGENT_EVOLVE_TRACE_PATH,
    });
    // Only advance LAST_WIPE_TS_PATH once root-owned harness_overlay.json is
    // actually absent so a UID 1000 EACCES cannot mask a pending root wipe.
    if (!isPathAbsent(sysconfig.AGENT_HARNESS_PATH)) return;
    common.ensureParentDir(fence.LAST_WIPE_TS_PATH);
    const out = allocator.print("{d}\n", .{wipe_ts}) catch return;
    defer allocator.free(out);
    common.writePrivateFile(fence.LAST_WIPE_TS_PATH, out) catch {};
}

pub fn runAgentStep(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) StepReport {
    var report = StepReport{};
    consumeSelfWipeDirective(allocator, client);
    if (net_http.isHasParent(client)) {
        pkg_mission.syncFromParentMission(allocator, client);
        tripwire_fim.runPeriodicSelfDefense(allocator, client);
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
    const r = StepReport{};
    try std.testing.expectEqual(@as(usize, 0), r.replicas_spawned);
    try std.testing.expect(isPathAbsent("/tmp/diosix-nonexistent-wipe-check"));
}
