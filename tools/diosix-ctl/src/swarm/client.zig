// Swarm Peer Join Client & Trusted-Principal Mission Charter Adoption.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const charter = @import("../charter.zig");
const charter_crypto = @import("../charter/crypto.zig");
const charter_ops = @import("../charter/ops.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const passkey = @import("../passkey.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");
const enroll = @import("enroll.zig");
const fencing = @import("fencing.zig");
const protocol = @import("protocol.zig");

const MAX_SWARM_REQ_BYTES: usize = 256 * 1024;
const MAX_PRINCIPAL_PUB_BYTES: usize = 32 * 1024;

pub const JoinResponse = struct {
    peer: protocol.SwarmPeerRecord,
    active_toml: []const u8 = "",
    adopted_charter: bool = false,
};

pub fn freeJoinResponse(alloc: std.mem.Allocator, r: JoinResponse) void {
    alloc.free(r.peer.node_pubkey);
    alloc.free(r.peer.kem_pubkey);
    alloc.free(r.peer.endpoint);
    alloc.free(r.peer.principal_pubkey);
    alloc.free(r.peer.charter_sha384);
    alloc.free(r.peer.enroll_sig);
    alloc.free(r.peer.signature);
    alloc.free(r.active_toml);
}

pub fn checkPrincipalMatches(
    client: *api.DiosixClient,
    peer: *const protocol.SwarmPeerRecord,
) !bool {
    const m = client.getMission(null) catch |err| {
        if (client.dev_fd != null and err != error.NotSupported) {
            return err;
        }
        return true;
    };
    if (m.is_sealed == 0 or m.has_pubkey == 0) return true;
    if (peer.principal_pubkey.len == 0) {
        return peer.charter_version == 0 and
            peer.eligible_stake_pages == 0 and
            peer.approved_stake_pages == 0 and
            peer.rejected_stake_pages == 0;
    }
    var pk_hex: [api.MISSION_PUBKEY_LEN * 2]u8 = undefined;
    _ = common.bytesToHex(&m.principal_pubkey, &pk_hex);
    return std.ascii.eqlIgnoreCase(&pk_hex, peer.principal_pubkey);
}

fn decodeTrustedPrincipalBytes(
    hex_raw: []const u8,
) ![api.MISSION_PUBKEY_LEN]u8 {
    const trimmed = common.trimWhitespace(hex_raw);
    if (!enroll.isValidHexOfLen(trimmed, api.MISSION_PUBKEY_LEN * 2)) {
        return error.InvalidTrustedPrincipal;
    }
    var out: [api.MISSION_PUBKEY_LEN]u8 = undefined;
    const dec = passkey.hexToBytes(trimmed, &out) orelse
        return error.InvalidTrustedPrincipal;
    if (dec.len != api.MISSION_PUBKEY_LEN) return error.InvalidTrustedPrincipal;
    return out;
}

fn resolveTrustedPrincipalKey(
    explicit_hex: ?[]const u8,
) !?[api.MISSION_PUBKEY_LEN]u8 {
    if (explicit_hex) |eh| {
        return try decodeTrustedPrincipalBytes(eh);
    }
    const raw = common.readBinaryFile(
        sysconfig.SWARM_TRUSTED_PRINCIPAL_PUB_PATH,
        MAX_PRINCIPAL_PUB_BYTES,
    ) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer common.unmapBinaryFile(raw);
    return try decodeTrustedPrincipalBytes(raw);
}

pub fn joinPeerEndpointWithTrust(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target: []const u8,
    trusted_principal_hex: ?[]const u8,
) !JoinResponse {
    var host_part = target;
    var port: u16 = sysconfig.DEFAULT_SWARM_PORT;
    if (std.mem.lastIndexOfScalar(u8, target, ':')) |colon| {
        host_part = target[0..colon];
        port = std.fmt.parseInt(u16, target[colon + 1 ..], 10) catch
            return error.InvalidPeerPort;
    }
    if (port == 0) return error.InvalidPeerPort;
    const peer_ip = ssh.parseIpv4(host_part) orelse return error.InvalidPeerIp;
    const self_json = try protocol.buildSignedSelfRecordJson(
        allocator,
        client,
        sysconfig.DEFAULT_SWARM_PORT,
        peer_ip,
    );
    defer allocator.free(self_json);

    const resp = try net_http.httpClientRequest(
        allocator,
        peer_ip,
        port,
        "POST",
        "/v1/swarm/join",
        "application/json",
        self_json,
        MAX_SWARM_REQ_BYTES,
    );
    defer resp.deinit(allocator);
    if (resp.status >= 400) return error.JoinRejected;

    const parsed = try std.json.parseFromSlice(
        JoinResponse,
        allocator,
        resp.body,
        .{ .ignore_unknown_fields = true },
    );
    defer parsed.deinit();

    const p_rec = parsed.value.peer;
    if (!protocol.verifyPeerSignature(allocator, &p_rec)) {
        return error.InvalidPeerSignature;
    }
    if (!enroll.validatePeerRecordFields(&p_rec, peer_ip)) {
        return error.InvalidPeerRecord;
    }
    const now = protocol.nowUnixSec();
    if (!enroll.isPeerTimestampFresh(p_rec.last_seen_ts, now)) {
        return error.StalePeerTimestamp;
    }
    if (!try checkPrincipalMatches(client, &p_rec)) {
        return error.PrincipalMismatch;
    }
    const epoch_ok = try fencing.checkAndUpdatePeerEpoch(
        allocator,
        p_rec.node_pubkey,
        p_rec.failover_epoch,
    );
    if (!epoch_ok) return error.StaleFailoverEpoch;

    var saved = p_rec;
    saved.local_seen_ts = now;
    try protocol.upsertPeerRecord(allocator, saved);

    var adopted = false;
    if (parsed.value.active_toml.len > 0) {
        const cur_m = client.getMission(null) catch |err| blk: {
            if (client.dev_fd != null and err != error.NotSupported) {
                return err;
            }
            break :blk std.mem.zeroes(api.MissionArgs);
        };
        if (cur_m.is_sealed == 0) {
            if (try resolveTrustedPrincipalKey(trusted_principal_hex)) |tpk| {
                const rem_c = try allocator.create(charter.ParsedCharter);
                defer allocator.destroy(rem_c);
                try charter.parseCharterTomlInto(
                    parsed.value.active_toml,
                    rem_c,
                );
                if (!rem_c.hasPrincipalPubkey() or
                    !charter_crypto.verifyCharterSignature(rem_c, &tpk))
                {
                    return error.UntrustedRemoteCharter;
                }
                const ma_box = try allocator.create(api.MissionArgs);
                defer allocator.destroy(ma_box);
                ma_box.* = try rem_c.toMissionArgs(true);
                if (client.dev_fd == null) {
                    charter_ops.saveActiveCharterFile(
                        parsed.value.active_toml,
                    );
                    adopted = true;
                } else {
                    const out_m = try allocator.create(api.MissionArgs);
                    defer allocator.destroy(out_m);
                    try client.sealMissionInto(ma_box, out_m);
                    charter_ops.saveActiveCharterFile(
                        parsed.value.active_toml,
                    );
                    adopted = true;
                }
            }
        }
    }

    const node_pk_d = try allocator.dupe(u8, p_rec.node_pubkey);
    errdefer allocator.free(node_pk_d);
    const kem_pk_d = try allocator.dupe(u8, p_rec.kem_pubkey);
    errdefer allocator.free(kem_pk_d);
    const ep_d = try allocator.dupe(u8, p_rec.endpoint);
    errdefer allocator.free(ep_d);
    const prin_pk_d = try allocator.dupe(u8, p_rec.principal_pubkey);
    errdefer allocator.free(prin_pk_d);
    const sha_d = try allocator.dupe(u8, p_rec.charter_sha384);
    errdefer allocator.free(sha_d);
    const es_d = try allocator.dupe(u8, p_rec.enroll_sig);
    errdefer allocator.free(es_d);
    const sig_d = try allocator.dupe(u8, p_rec.signature);
    errdefer allocator.free(sig_d);
    const toml_d = try allocator.dupe(u8, parsed.value.active_toml);
    errdefer allocator.free(toml_d);

    return .{
        .peer = .{
            .node_pubkey = node_pk_d,
            .kem_pubkey = kem_pk_d,
            .endpoint = ep_d,
            .principal_pubkey = prin_pk_d,
            .charter_version = p_rec.charter_version,
            .charter_sha384 = sha_d,
            .eligible_stake_pages = p_rec.eligible_stake_pages,
            .approved_stake_pages = p_rec.approved_stake_pages,
            .rejected_stake_pages = p_rec.rejected_stake_pages,
            .last_seen_ts = saved.last_seen_ts,
            .failover_epoch = p_rec.failover_epoch,
            .enroll_sig = es_d,
            .signature = sig_d,
        },
        .active_toml = toml_d,
        .adopted_charter = adopted,
    };
}

pub fn joinPeerEndpoint(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target: []const u8,
) !JoinResponse {
    return joinPeerEndpointWithTrust(allocator, client, target, null);
}

test "swarm/client: rejects malformed trusted principal pubkeys" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectError(
        error.InvalidTrustedPrincipal,
        decodeTrustedPrincipalBytes("abcd"),
    );
    var bad_hex: [api.MISSION_PUBKEY_LEN * 2]u8 = @splat('a');
    bad_hex[0] = 'g';
    try t.expectError(
        error.InvalidTrustedPrincipal,
        decodeTrustedPrincipalBytes(&bad_hex),
    );
    bad_hex[0] = 'a';
    const ok = try decodeTrustedPrincipalBytes(&bad_hex);
    try t.expectEqual(@as(u8, 0xaa), ok[0]);
}
