// Flow Telemetry, Missing-Heartbeat & Decoy Dispatch (`dsx tripwire ids`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const api = @import("../api.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const registry = @import("../registry.zig");
const sysconfig = @import("../sysconfig.zig");
const dns_report = @import("../dns/report.zig");
const andon = @import("andon.zig");
const decoy = @import("decoy.zig");
pub const store = @import("ids/store.zig");

const IDS_LOCK_PATH = "/run/diosix/tripwire-ids.lock";
const HB_SENT_PATH = sysconfig.AGENT_STATE_DIR ++ "/tripwire-hb-sent";
const SPAWN_HB_GRACE_SEC: i64 = 30;

pub const IdsConfig = store.IdsConfig;
pub const loadIdsConfigFromPath = store.loadIdsConfigFromPath;

pub fn shouldAutoJailLateralScan() bool {
    return store.loadIdsConfigFromPath(
        sysconfig.TRIPWIRE_CONFIG_PATH,
    ).auto_jail_lateral_scan;
}

pub fn shouldAutoJailDecoy() bool {
    return store.loadIdsConfigFromPath(
        sysconfig.TRIPWIRE_CONFIG_PATH,
    ).auto_jail_decoy;
}

pub fn recordChildSpawnForIds(allocator: std.mem.Allocator, cid: usize) void {
    if (builtin.is_test or cid < common.CID_FIRST_CHILD) return;
    common.ensureParentDir(IDS_LOCK_PATH);
    var lk = common.FileLock.acquireExclusive(IDS_LOCK_PATH) catch null;
    defer if (lk) |*l| l.release();
    store.recordChildSpawnAtPath(
        allocator,
        sysconfig.TRIPWIRE_HEARTBEATS_PATH,
        cid,
        common.nowMonotonicSec() + SPAWN_HB_GRACE_SEC,
    ) catch {};
}

pub fn purgeCidIdsState(allocator: std.mem.Allocator, cid: usize) void {
    if (builtin.is_test or cid < common.CID_FIRST_CHILD) return;
    common.ensureParentDir(IDS_LOCK_PATH);
    var lk = common.FileLock.acquireExclusive(IDS_LOCK_PATH) catch null;
    defer if (lk) |*l| l.release();
    store.purgeCidIdsStateAtPaths(
        allocator,
        sysconfig.TRIPWIRE_HEARTBEATS_PATH,
        sysconfig.TRIPWIRE_FLOW_STATE_PATH,
        cid,
    ) catch {};
}

pub fn sendChildAgentHeartbeat(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) void {
    if (!net_http.isHasParent(client)) return;
    const cfg = store.loadIdsConfigFromPath(sysconfig.TRIPWIRE_CONFIG_PATH);
    if (cfg.heartbeat_interval_sec <= 0) return;

    const now = common.nowMonotonicSec();
    if (common.readBinaryFile(HB_SENT_PATH, 64)) |prev_raw| {
        defer common.unmapBinaryFile(prev_raw);
        const prev = std.fmt.parseInt(
            i64,
            common.trimWhitespace(prev_raw),
            10,
        ) catch 0;
        if (prev > 0 and now >= prev and
            now - prev < cfg.heartbeat_interval_sec)
        {
            return;
        }
    } else |_| {}

    const parent_ip = net_http.resolveParentIpv4(client);
    const resp = net_http.httpClientRequestWithTimeout(
        allocator,
        parent_ip,
        sysconfig.DEFAULT_PKG_PORT,
        "POST",
        "/v1/heartbeat",
        "application/json",
        "{\"status\":\"alive\"}",
        4096,
        5,
    ) catch return;
    defer resp.deinit(allocator);
    if (resp.status < 300) {
        var b: [32]u8 = undefined;
        const ts_s = std.fmt.bufPrint(&b, "{d}\n", .{now}) catch return;
        common.ensureParentDir(HB_SENT_PATH);
        common.writePrivateFile(HB_SENT_PATH, ts_s) catch {};
    }
}

pub fn handlePkgAuxEndpoint(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    caller_cid: usize,
    req: *const net_http.HttpRequest,
) bool {
    if (!std.mem.eql(u8, req.method, "POST")) return false;
    if (std.mem.eql(u8, req.path, "/v1/heartbeat")) {
        if (caller_cid < common.CID_FIRST_CHILD) {
            net_http.writeHttpResponse(
                cfd,
                403,
                "Forbidden",
                "application/json",
                "{\"error\":\"invalid_caller_cid\"}\n",
            ) catch {};
            return true;
        }
        if (store.isCidCurrentlyJailed(
            allocator,
            client,
            sysconfig.CONTAINMENT_HOLDS_PATH,
            sysconfig.CONTAINMENT_LOCK_PATH,
            caller_cid,
        )) {
            net_http.writeHttpResponse(
                cfd,
                403,
                "Forbidden",
                "application/json",
                "{\"error\":\"caller_jailed\"}\n",
            ) catch {};
            return true;
        }
        common.ensureParentDir(IDS_LOCK_PATH);
        var lk = common.FileLock.acquireExclusive(IDS_LOCK_PATH) catch null;
        store.recordChildHeartbeatAtPath(
            allocator,
            sysconfig.TRIPWIRE_HEARTBEATS_PATH,
            caller_cid,
            common.nowMonotonicSec(),
        ) catch {};
        if (lk) |*l| l.release();
        net_http.writeHttpResponse(
            cfd,
            200,
            "OK",
            "application/json",
            "{\"ok\":true}\n",
        ) catch {};
        return true;
    }
    if (std.mem.eql(u8, req.path, "/v1/tripwire/decoy-report")) {
        decoy.policy.handleParentDecoyReport(
            allocator,
            client,
            cfd,
            caller_cid,
            req.body,
        );
        return true;
    }
    if (std.mem.eql(u8, req.path, "/v1/tripwire/dns-report")) {
        dns_report.handleParentDnsReport(
            allocator,
            client,
            cfd,
            caller_cid,
            req.body,
        );
        return true;
    }
    return false;
}

pub fn pollFlowAndHeartbeats(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) usize {
    if (builtin.is_test or client.dev_fd == null) return 0;
    const cfg = store.loadIdsConfigFromPath(sysconfig.TRIPWIRE_CONFIG_PATH);
    const now = common.nowMonotonicSec();

    var spikes: std.ArrayListUnmanaged(store.SpikeFinding) = .empty;
    defer spikes.deinit(allocator);
    var missed: std.ArrayListUnmanaged(store.MissedHbFinding) = .empty;
    defer missed.deinit(allocator);

    {
        common.ensureParentDir(IDS_LOCK_PATH);
        var lk = common.FileLock.acquireExclusive(IDS_LOCK_PATH) catch null;
        defer if (lk) |*l| l.release();

        if (common.readBinaryFile(
            sysconfig.GUEST_REGISTRY_PATH,
            common.MAX_MANIFEST_SIZE,
        )) |reg| {
            defer common.unmapBinaryFile(reg);
            var samples: std.ArrayListUnmanaged(store.FlowSample) = .empty;
            defer samples.deinit(allocator);

            var it = registry.GuestRegistryIter.init(reg);
            while (it.next()) |e| {
                if (e.cid < common.CID_FIRST_CHILD) continue;
                if (!std.mem.eql(u8, e.status, "running")) continue;
                const prot = e.confidential or e.steward or e.standby_root or
                    std.mem.eql(u8, e.trust, "trusted");
                if (store.isCidCurrentlyJailed(
                    allocator,
                    client,
                    sysconfig.CONTAINMENT_HOLDS_PATH,
                    sysconfig.CONTAINMENT_LOCK_PATH,
                    e.cid,
                )) continue;
                const fs = client.queryFlowStats(e.cid) catch continue;
                samples.append(allocator, .{
                    .cid = e.cid,
                    .tx_bytes = fs.tx_bytes,
                    .is_protected = prot,
                }) catch {};
            }
            store.updateFlowAndDetectSpikes(
                allocator,
                sysconfig.TRIPWIRE_FLOW_STATE_PATH,
                samples.items,
                now,
                cfg.egress_spike_kb,
                &spikes,
            ) catch {};
        } else |_| {}

        store.scanMissedHeartbeatsAtPaths(
            allocator,
            client,
            sysconfig.TRIPWIRE_HEARTBEATS_PATH,
            sysconfig.GUEST_REGISTRY_PATH,
            sysconfig.CONTAINMENT_HOLDS_PATH,
            sysconfig.CONTAINMENT_LOCK_PATH,
            now,
            cfg.heartbeat_timeout_sec,
            &missed,
        ) catch {};
    }

    var fired: usize = 0;
    for (spikes.items) |sf| {
        const det_owned: ?[]u8 = allocator.print(
            "egress_delta_bytes={d} threshold_kb={d}",
            .{ sf.delta_bytes, cfg.egress_spike_kb },
        ) catch null;
        defer if (det_owned) |d| allocator.free(d);
        // DSX-090: protected/Steward VMs trigger alert-only IDS.
        andon.triggerAndonCord(
            allocator,
            client,
            .parent_bridge,
            .egress_volume_spike,
            sf.cid,
            det_owned orelse "egress_volume_spike",
            if (sf.is_protected) false else cfg.auto_jail_egress_spike,
        );
        fired += 1;
    }
    for (missed.items) |mf| {
        const det_owned: ?[]u8 = allocator.print(
            "heartbeat_age_sec={d} timeout_sec={d}",
            .{ mf.age_sec, cfg.heartbeat_timeout_sec },
        ) catch null;
        defer if (det_owned) |d| allocator.free(d);
        andon.triggerAndonCord(
            allocator,
            client,
            .parent_bridge,
            .missing_agent_heartbeat,
            mf.cid,
            det_owned orelse "missing_agent_heartbeat",
            if (mf.is_protected) false else cfg.auto_jail_missing_heartbeat,
        );
        fired += 1;
    }
    return fired;
}

const IdsFlag = enum {
    @"--scan",
    @"--status",
    @"--json",
    @"-j",
    @"--help",
    @"-h",
};

pub fn cmdIds(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    args: []const [*:0]const u8,
    base_json: bool,
) void {
    var json_out = base_json;
    var do_scan = false;
    for (args) |a| {
        const s = std.mem.span(a);
        const fl = std.meta.stringToEnum(IdsFlag, s) orelse {
            common.printFmt("tripwire ids: unknown flag '{s}'\n", .{s});
            return common.failExit();
        };
        switch (fl) {
            .@"--help", .@"-h" => {
                common.printStr(
                    "Usage: dsx tripwire ids [--scan] [--status] [--json]\n",
                );
                return;
            },
            .@"--json", .@"-j" => json_out = true,
            .@"--scan" => do_scan = true,
            .@"--status" => {},
        }
    }

    const alerts = if (do_scan) pollFlowAndHeartbeats(allocator, client) else 0;
    const hbs = store.readHbRows(
        allocator,
        sysconfig.TRIPWIRE_HEARTBEATS_PATH,
    ) catch &.{};
    defer if (hbs.len > 0) allocator.free(hbs);
    const now = common.nowMonotonicSec();

    var out: std.ArrayListUnmanaged(u8) = .empty;
    defer out.deinit(allocator);
    if (json_out) {
        const h = allocator.print(
            "{{\"alerts_triggered\":{d},\"children\":[",
            .{alerts},
        ) catch return;
        defer allocator.free(h);
        out.appendSlice(allocator, h) catch return;
    } else {
        common.printFmt("Flow & Heartbeat IDS (alerts_triggered={d})\n", .{
            alerts,
        });
    }

    var first = true;
    if (common.readBinaryFile(
        sysconfig.GUEST_REGISTRY_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |reg| {
        defer common.unmapBinaryFile(reg);
        var it = registry.GuestRegistryIter.init(reg);
        while (it.next()) |e| {
            if (e.cid < common.CID_FIRST_CHILD) continue;
            if (std.mem.eql(u8, e.status, "stopped")) continue;
            const fs = if (client.dev_fd != null)
                client.queryFlowStats(e.cid) catch api.FlowStatsArgs{
                    .target_cid = e.cid,
                }
            else
                api.FlowStatsArgs{ .target_cid = e.cid };
            var hb_age: i64 = -1;
            for (hbs) |hr| {
                if (hr.cid == e.cid and hr.last_ts > 0) {
                    hb_age = @max(0, now - hr.last_ts);
                    break;
                }
            }
            if (json_out) {
                if (!first) out.append(allocator, ',') catch return;
                first = false;
                const nm = common.escapeJsonAlloc(allocator, e.name) catch
                    return;
                defer allocator.free(nm);
                const row = allocator.print(
                    "{{\"cid\":{d},\"name\":\"{s}\",\"tx_packets\":{d}," ++
                        "\"tx_bytes\":{d},\"rx_packets\":{d}," ++
                        "\"rx_bytes\":{d},\"lateral_probes\":{d}," ++
                        "\"distinct_peers\":{d},\"spoof_drops\":{d}," ++
                        "\"upward_syn_probes\":{d},\"heartbeat_age_sec\":{d}}}",
                    .{
                        e.cid,
                        nm,
                        fs.tx_packets,
                        fs.tx_bytes,
                        fs.rx_packets,
                        fs.rx_bytes,
                        fs.lateral_probes,
                        fs.distinct_peers,
                        fs.spoof_drops,
                        fs.upward_syn_probes,
                        hb_age,
                    },
                ) catch return;
                defer allocator.free(row);
                out.appendSlice(allocator, row) catch return;
            } else {
                common.printFmt(
                    "  CID {d} ({s}): tx={d}B rx={d}B peers={d} " ++
                        "lateral={d} spoofs={d} hb_age={d}s\n",
                    .{
                        e.cid,
                        e.name,
                        fs.tx_bytes,
                        fs.rx_bytes,
                        fs.distinct_peers,
                        fs.lateral_probes,
                        fs.spoof_drops,
                        hb_age,
                    },
                );
            }
        }
    } else |_| {}

    if (json_out) {
        out.appendSlice(allocator, "]}\n") catch return;
        common.printStr(out.items);
    }
}

test "tripwire/ids: decls compile" {
    std.testing.refAllDecls(@This());
    try std.testing.expect(shouldAutoJailLateralScan());
}
