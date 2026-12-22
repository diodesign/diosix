// Swarm Fleet Status & Peer Sync CLI Handlers (`dsx swarm status|sync`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const charter = @import("../charter.zig");
const charter_ops = @import("../charter/ops.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const sysconfig = @import("../sysconfig.zig");
const client_mod = @import("client.zig");
const envelope = @import("envelope.zig");
const protocol = @import("protocol.zig");

fn resolveActiveCharterSha384(
    client: *api.DiosixClient,
    out_hex: *[charter.SHA384_HEX_LEN]u8,
) bool {
    if (client.getMission(null)) |hv_m| {
        if (hv_m.is_sealed != 0) {
            _ = common.bytesToHex(&hv_m.charter_hash, out_hex);
            return true;
        }
    } else |_| {}
    if (client.getCharter()) |hv_c| {
        if (hv_c.is_sealed != 0) {
            _ = common.bytesToHex(&hv_c.charter_hash, out_hex);
            return true;
        }
    } else |_| {}
    const active = std.heap.page_allocator.create(charter.ParsedCharter) catch
        return false;
    defer std.heap.page_allocator.destroy(active);
    if (charter_ops.loadActiveCharterFileInto(active)) {
        out_hex.* = active.sha384_hex;
        return true;
    }
    return false;
}

fn statusImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    json_f: bool,
) !void {
    const id = protocol.ensureNodeIdentity() catch |e| {
        common.printApiError("Initialize node ML-DSA-87 identity", e);
        return e;
    };
    const kem = envelope.ensureKemIdentity() catch |e| {
        common.printApiError("Initialize node ML-KEM-1024 identity", e);
        return e;
    };
    const peers_parsed = protocol.loadPeersAlloc(allocator) catch |e| {
        common.printApiError("Load swarm peer store", e);
        return e;
    };
    defer peers_parsed.deinit();
    const tally = protocol.aggregateFleetTally(
        allocator,
        client,
        &id.pubkey_hex,
        null,
    );
    const pid = net_http.isPidFileRunning(sysconfig.SWARM_PID_PATH);
    var ip_buf: [16]u8 = undefined;
    const adv_ip = protocol.detectLocalAdvertiseIp(null, &ip_buf);
    var ch_hex: [charter.SHA384_HEX_LEN]u8 = @splat('0');
    const has_ch = resolveActiveCharterSha384(client, &ch_hex);
    const ch_slice: []const u8 = if (has_ch) &ch_hex else "";

    if (json_f) {
        const ep_e = try common.escapeJsonAlloc(allocator, adv_ip);
        defer allocator.free(ep_e);
        var peers_json: std.ArrayList(u8) = .empty;
        defer peers_json.deinit(allocator);
        try peers_json.append(allocator, '[');
        for (peers_parsed.value, 0..) |p, idx| {
            if (idx > 0) try peers_json.append(allocator, ',');
            const pep = try common.escapeJsonAlloc(allocator, p.endpoint);
            defer allocator.free(pep);
            const ppk = try common.escapeJsonAlloc(allocator, p.node_pubkey);
            defer allocator.free(ppk);
            const psh = try common.escapeJsonAlloc(allocator, p.charter_sha384);
            defer allocator.free(psh);
            const row = try allocator.print(
                "{{\"endpoint\":\"{s}\",\"node_pubkey\":\"{s}\"," ++
                    "\"charter_version\":{d},\"charter_sha384\":\"{s}\"," ++
                    "\"eligible_stake_pages\":{d}," ++
                    "\"approved_stake_pages\":{d}," ++
                    "\"rejected_stake_pages\":{d}}}",
                .{
                    pep,
                    ppk,
                    p.charter_version,
                    psh,
                    p.eligible_stake_pages,
                    p.approved_stake_pages,
                    p.rejected_stake_pages,
                },
            );
            defer allocator.free(row);
            try peers_json.appendSlice(allocator, row);
        }
        try peers_json.append(allocator, ']');

        common.printFmt(
            "{{\"node_pubkey\":\"{s}\",\"kem_pubkey\":\"{s}\"," ++
                "\"endpoint\":\"{s}:{d}\",\"charter_sha384\":\"{s}\"," ++
                "\"daemon_running\":{},\"live_hosts\":{d}," ++
                "\"eligible_stake_pages\":{d}," ++
                "\"approved_stake_pages\":{d}," ++
                "\"rejected_stake_pages\":{d}," ++
                "\"peer_count\":{d},\"peers\":{s}}}\n",
            .{
                &id.pubkey_hex,
                &kem.pubkey_hex,
                ep_e,
                sysconfig.DEFAULT_SWARM_PORT,
                ch_slice,
                pid != null,
                tally.live_hosts,
                tally.eligible_stake_pages,
                tally.approved_stake_pages,
                tally.rejected_stake_pages,
                peers_parsed.value.len,
                peers_json.items,
            },
        );
        return;
    }

    common.printFmt(
        \\=== Diosix Swarm Fleet Status ===
        \\  ML-DSA-87 pubkey    : {s}... ({d}B)
        \\  ML-KEM-1024 pubkey  : {s}... ({d}B)
        \\  Advertise endpoint  : {s}:{d}
        \\  Active Charter      : {s}
        \\  Swarm daemon        : {s}
        \\  Live fleet hosts    : {d} (peers tracked: {d})
        \\  Fleet quota stake   : {d}/{d} approved ({d} rejected)
        \\
    , .{
        id.pubkey_hex[0..32],
        api.MISSION_PUBKEY_LEN,
        kem.pubkey_hex[0..32],
        envelope.KEM_PUBKEY_LEN,
        adv_ip,
        sysconfig.DEFAULT_SWARM_PORT,
        if (has_ch) ch_slice else "(unsealed)",
        if (pid != null) "running" else "stopped",
        tally.live_hosts,
        peers_parsed.value.len,
        tally.approved_stake_pages,
        tally.eligible_stake_pages,
        tally.rejected_stake_pages,
    });
    for (peers_parsed.value) |p| {
        // DSX-121: sanitize peer-controlled strings before TTY output.
        const ep_s = common.sanitizeForTtyAlloc(allocator, p.endpoint) catch
            continue;
        defer allocator.free(ep_s);
        const pk_raw = p.node_pubkey[0..@min(p.node_pubkey.len, 12)];
        const pk_s = common.sanitizeForTtyAlloc(allocator, pk_raw) catch
            continue;
        defer allocator.free(pk_s);
        common.printFmt(
            "  peer {s} ({s}) charter v{d} stake {d}/{d}\n",
            .{
                ep_s,
                pk_s,
                p.charter_version,
                p.approved_stake_pages,
                p.eligible_stake_pages,
            },
        );
    }
}

pub fn cmdStatus(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    json_f: bool,
) void {
    statusImpl(allocator, client, json_f) catch common.failExit();
}

fn syncImpl(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    json_f: bool,
) !void {
    const peers_parsed = protocol.loadPeersAlloc(allocator) catch |e| {
        common.printApiError("Load swarm peer store", e);
        return e;
    };
    defer peers_parsed.deinit();
    var synced: usize = 0;
    for (peers_parsed.value) |p| {
        // DSX-013: pin each existing peer's expected ML-DSA-87 public key.
        if (client_mod.joinPeerEndpointPinned(
            allocator,
            client,
            p.endpoint,
            p.node_pubkey,
            null,
        )) |r| {
            client_mod.freeJoinResponse(allocator, r);
            synced += 1;
        } else |_| {}
    }
    if (json_f) {
        common.printFmt("{{\"synced_peers\":{d}}}\n", .{synced});
    } else {
        common.printFmt("✓ Synced state with {d} swarm peer(s).\n", .{synced});
    }
}

pub fn cmdSync(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    json_f: bool,
) void {
    syncImpl(allocator, client, json_f) catch common.failExit();
}

test "swarm/status: declarations compile" {
    std.testing.refAllDecls(@This());
}
