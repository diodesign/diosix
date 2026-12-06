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
const registry = @import("../registry.zig");
const sim = @import("sim.zig");
const ssh = @import("../ssh.zig");
const swarm_proto = @import("../swarm/protocol.zig");
const swarm_srv = @import("../swarm/server.zig");
const sysconfig = @import("../sysconfig.zig");
const tripwire_andon = @import("../tripwire/andon.zig");
const tripwire_fim = @import("../tripwire/fim.zig");
const tripwire_ids = @import("../tripwire/ids.zig");
pub const vote = @import("loop/vote.zig");

const PAGE_BYTES: u64 = 4096;

pub const StepReport = vote.StepReport;
pub const spawnLoggedSubprocess = vote.spawnLoggedSubprocess;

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

fn isCharterVerifiedForReconcile(
    client: *api.DiosixClient,
    active: *const charter.ParsedCharter,
) bool {
    if (client.dev_fd == null) {
        const pk = active.decodePrincipalPubkey() orelse return false;
        return charter.verifyCharterSignature(active, &pk);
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

fn nameExistsInRegistry(vm_name: []const u8) bool {
    const content = common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return false;
    defer common.unmapBinaryFile(content);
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

fn reconcileCharterUnitsOnRoot(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    report: *StepReport,
) void {
    const active = allocator.create(charter.ParsedCharter) catch return;
    defer allocator.destroy(active);
    if (!charter_ops.loadActiveCharterFileInto(active)) return;
    if (!isCharterVerifiedForReconcile(client, active)) return;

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
    if (!contract_audit.fulfilled) return;

    const pubkey_hex = resolveNodePubkeyHex();
    const now = swarm_proto.nowUnixSec();
    var avail_mb = availableRamMb(client);
    const dsx_bin = resolveDsxBin();

    for (active.units[0..active.unit_count]) |*u| {
        const want_host = swarm_proto.computeLocalUnitTarget(
            allocator,
            &pubkey_hex,
            u.target_instances,
            now,
        );
        if (u.skills().len > 0) {
            autonomy.drift.reconcileSkillUnitDrift(
                allocator,
                client,
                active,
                u,
                want_host,
                report,
            );
            continue;
        }
        const live = countRunningUnitInstances(client, u.id());
        if (live >= want_host) continue;

        var needed = want_host - live;
        var slot: usize = 1;
        while (needed > 0 and slot <= 32) : (slot += 1) {
            if (avail_mb < u.ram_mb + 64) break;
            const vm_name = allocator.print("{s}-{d}", .{
                u.id(),
                slot,
            }) catch break;
            defer allocator.free(vm_name);
            if (nameExistsInRegistry(vm_name)) continue;

            const raw_art = if (u.artifact().len > 0)
                u.artifact()
            else
                sysconfig.DEFAULT_GUEST_IMAGE_PATH;
            const art_z = if (std.mem.indexOfScalar(u8, raw_art, '/') == null)
                allocator.printSentinel(
                    "{s}/{s}",
                    .{ sysconfig.DEFAULT_IMAGES_DIR, raw_art },
                    0,
                ) catch break
            else
                allocator.printSentinel("{s}", .{raw_art}, 0) catch break;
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
            const net_z: [:0]const u8 = if (u.allow_wan_egress)
                "wan"
            else
                "local";

            var argv: [23:null]?[*:0]const u8 = @splat(null);
            var argc: usize = 0;
            if (autonomy.prompt_mod.resolveDoasPrefix()) |dp| {
                argv[argc] = dp;
                argc += 1;
            }
            const base = [_][*:0]const u8{
                dsx_bin.ptr,      "run",              art_z.ptr,
                "--name",         name_z.ptr,         "--vcpus",
                vc_z.ptr,         "--ram",            ram_z.ptr,
                "--packages",     pkg_z.ptr,          "--net",
                net_z.ptr,        "--delegate-stake", "--tokens",
                "100000",         "--budget-usd",     "1.00",
                "--max-thinking", "low",
            };
            for (base) |a| {
                argv[argc] = a;
                argc += 1;
            }
            if (u.confidential_memory) {
                argv[argc] = "--confidential";
                argc += 1;
            }
            if (spawnLoggedSubprocess(&argv) == 0) {
                report.replicas_spawned += 1;
                avail_mb -|= u.ram_mb;
                needed -= 1;
            }
        }
    }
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
                    if (swarm_srv.joinPeerEndpoint(allocator, client, ep)) |r| {
                        swarm_srv.freeJoinResponse(allocator, r);
                    } else |_| {}
                }
            }
        }
    }

    _ = tripwire_andon.pollAndActOnMmodeTraps(allocator, client);
    _ = tripwire_ids.pollFlowAndHeartbeats(allocator, client);
    trySealPendingAmendmentOnRoot(allocator, client, &report);
    reconcileCharterUnitsOnRoot(allocator, client, &report);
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

test "agent/loop: StepReport defaults and vote submodule wired" {
    std.testing.refAllDecls(@This());
    _ = vote;
    const r = StepReport{};
    try std.testing.expectEqual(@as(usize, 0), r.replicas_spawned);
}
