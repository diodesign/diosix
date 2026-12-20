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
    alloc.free(r.peer.voted_proposal_hash);
    alloc.free(r.peer.enroll_sig);
    alloc.free(r.peer.signature);
    alloc.free(r.active_toml);
}

pub fn checkPrincipalMatchesWithTrust(
    client: *api.DiosixClient,
    peer: *const protocol.SwarmPeerRecord,
    trusted_principal_hex: ?[]const u8,
) !bool {
    var sealed_pk_hex: [api.MISSION_PUBKEY_LEN * 2]u8 = undefined;
    var expected_pk: ?[]const u8 = null;
    const m_opt = client.getMission(null) catch |err| blk: {
        if (client.dev_fd != null and err != error.NotSupported) {
            return err;
        }
        break :blk null;
    };
    if (m_opt) |m| {
        if (m.is_sealed != 0 and m.has_pubkey != 0) {
            expected_pk = common.bytesToHex(
                &m.principal_pubkey,
                &sealed_pk_hex,
            );
        }
    }
    if (expected_pk == null) expected_pk = trusted_principal_hex;
    const exp = expected_pk orelse return true;
    if (peer.principal_pubkey.len == 0) {
        return peer.charter_version == 0 and
            peer.eligible_stake_pages == 0 and
            peer.approved_stake_pages == 0 and
            peer.rejected_stake_pages == 0;
    }
    return std.mem.eql(u8, exp, peer.principal_pubkey);
}

pub fn checkPrincipalMatches(
    client: *api.DiosixClient,
    peer: *const protocol.SwarmPeerRecord,
) !bool {
    return checkPrincipalMatchesWithTrust(client, peer, null);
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

pub const JoinVerifyPaths = struct {
    allowlist_path: []const u8 = sysconfig.SWARM_ALLOWLIST_PATH,
    principal_pub_path: []const u8 = sysconfig.SWARM_TRUSTED_PRINCIPAL_PUB_PATH,
    peers_path: []const u8 = sysconfig.SWARM_PEERS_PATH,
    peers_lock_path: []const u8 = sysconfig.SWARM_LOCK_PATH,
    epochs_path: []const u8 = sysconfig.SWARM_EPOCHS_PATH,
};

pub fn processJoinResponseAtPaths(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    resp_body: []const u8,
    peer_ip: u32,
    expected_node_pubkey: ?[]const u8,
    trusted_principal_hex: ?[]const u8,
    paths: JoinVerifyPaths,
    now: i64,
) !JoinResponse {
    const parsed = try std.json.parseFromSlice(
        JoinResponse,
        allocator,
        resp_body,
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
    if (!enroll.isPeerTimestampFresh(p_rec.last_seen_ts, now)) {
        return error.StalePeerTimestamp;
    }
    // DSX-013: when syncing an existing peer, pin its expected ML-DSA-87 key.
    if (expected_node_pubkey) |exp_np| {
        if (!std.mem.eql(u8, p_rec.node_pubkey, exp_np)) {
            return error.PeerKeyMismatch;
        }
    }
    // DSX-013: verify responder enrollment/allowlist BEFORE epoch/upsert.
    const enrolled = try enroll.isPeerEnrolledOrAllowedWithPrincipalAtPaths(
        allocator,
        client,
        &p_rec,
        trusted_principal_hex,
        paths.allowlist_path,
        paths.principal_pub_path,
        paths.peers_path,
    );
    if (!enrolled) return error.PeerNotEnrolled;

    if (!try checkPrincipalMatchesWithTrust(
        client,
        &p_rec,
        trusted_principal_hex,
    )) {
        return error.PrincipalMismatch;
    }
    const epoch_ok = try fencing.checkAndUpdatePeerEpochAtPath(
        allocator,
        paths.epochs_path,
        p_rec.node_pubkey,
        p_rec.failover_epoch,
    );
    if (!epoch_ok) return error.StaleFailoverEpoch;

    var saved = p_rec;
    saved.local_seen_ts = now;
    try protocol.upsertPeerRecordAtPath(
        allocator,
        paths.peers_path,
        paths.peers_lock_path,
        saved,
        now,
    );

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
    const vh_d = try allocator.dupe(u8, p_rec.voted_proposal_hash);
    errdefer allocator.free(vh_d);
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
            .voted_proposal_hash = vh_d,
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

pub fn joinPeerEndpointPinned(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target: []const u8,
    expected_node_pubkey: ?[]const u8,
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

    return processJoinResponseAtPaths(
        allocator,
        client,
        resp.body,
        peer_ip,
        expected_node_pubkey,
        trusted_principal_hex,
        .{},
        protocol.nowUnixSec(),
    );
}

pub fn joinPeerEndpointWithTrust(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target: []const u8,
    trusted_principal_hex: ?[]const u8,
) !JoinResponse {
    return joinPeerEndpointPinned(
        allocator,
        client,
        target,
        null,
        trusted_principal_hex,
    );
}

pub fn joinPeerEndpoint(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target: []const u8,
) !JoinResponse {
    return joinPeerEndpointWithTrust(allocator, client, target, null);
}

test "DSX-013: join client rejects unenrolled responder & key mismatch" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const envelope = @import("envelope.zig");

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

    // Build a valid self-signed JoinResponse from a rogue node lacking
    // Principal enroll_sig and absent from allowlist & peers store.
    const rogue_seed: [envelope.SIGN_SEED_BYTES]u8 = @splat(0x73);
    const kp = try alloc.create(envelope.MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        alloc.destroy(kp);
    }
    kp.* = try envelope.MLDSA87.KeyPair.generateDeterministic(rogue_seed);
    const pk_b = kp.public_key.toBytes();
    const pk_hex = try alloc.alloc(u8, api.MISSION_PUBKEY_LEN * 2);
    defer alloc.free(pk_hex);
    _ = common.bytesToHex(&pk_b, pk_hex);

    const kem_hex = try alloc.alloc(u8, envelope.KEM_PUBKEY_HEX_LEN);
    defer alloc.free(kem_hex);
    @memset(kem_hex, 'b');
    var ch_hex: [api.CHARTER_HASH_LEN * 2]u8 = @splat('c');
    const now: i64 = 1_760_000_000;
    var rec = protocol.SwarmPeerRecord{
        .node_pubkey = pk_hex,
        .kem_pubkey = kem_hex,
        .endpoint = "10.0.2.44:8486",
        .charter_sha384 = &ch_hex,
        .eligible_stake_pages = 500,
        .approved_stake_pages = 500,
        .last_seen_ts = now,
    };
    const pre = try protocol.buildPeerSignPreimage(alloc, &rec);
    defer alloc.free(pre);
    const sig = try envelope.signWithSeed(&rogue_seed, pre);
    const resp_json = try alloc.print(
        "{{\"peer\":{{\"node_pubkey\":\"{s}\",\"kem_pubkey\":\"{s}\"," ++
            "\"endpoint\":\"10.0.2.44:8486\",\"principal_pubkey\":\"\"," ++
            "\"charter_version\":0,\"charter_sha384\":\"{s}\"," ++
            "\"voted_proposal_hash\":\"\",\"eligible_stake_pages\":500," ++
            "\"approved_stake_pages\":500,\"rejected_stake_pages\":0," ++
            "\"last_seen_ts\":{d},\"failover_epoch\":0,\"enroll_sig\":\"\"," ++
            "\"signature\":\"{s}\"}},\"active_toml\":\"\"}}",
        .{ pk_hex, kem_hex, &ch_hex, now, &sig },
    );
    defer alloc.free(resp_json);

    const paths = JoinVerifyPaths{
        .allowlist_path = "/tmp/diosix-dsx013-allow.txt",
        .principal_pub_path = "/tmp/diosix-dsx013-prin.pub",
        .peers_path = "/tmp/diosix-dsx013-peers.json",
        .peers_lock_path = "/tmp/diosix-dsx013.lock",
        .epochs_path = "/tmp/diosix-dsx013-epochs.txt",
    };
    const cleanup_paths = [_][*:0]const u8{
        "/tmp/diosix-dsx013-allow.txt",
        "/tmp/diosix-dsx013-prin.pub",
        "/tmp/diosix-dsx013-peers.json",
        "/tmp/diosix-dsx013.lock",
        "/tmp/diosix-dsx013-epochs.txt",
        "/tmp/diosix-dsx013-epochs.txt.lock",
    };
    for (cleanup_paths) |p| _ = std.os.linux.unlink(p);
    defer for (cleanup_paths) |p| {
        _ = std.os.linux.unlink(p);
    };

    try common.writeFile(paths.peers_path, "[]");
    var client = api.DiosixClient.init();
    defer client.deinit();
    const ip_be = ssh.parseIpv4("10.0.2.44").?;
    try t.expectError(
        error.PeerNotEnrolled,
        processJoinResponseAtPaths(
            alloc,
            &client,
            resp_json,
            ip_be,
            null,
            null,
            paths,
            now,
        ),
    );
    // Verify swarm-peers.json remained untouched ("[]").
    const after = try common.readBinaryFile(paths.peers_path, 256);
    defer common.unmapBinaryFile(after);
    try t.expectEqualStrings("[]", after);

    // Allowlist peer, then verify pinned expected_node_pubkey rejects mismatch.
    try enroll.allowPeerPubkeyAtPath(
        alloc,
        paths.allowlist_path,
        paths.peers_lock_path,
        pk_hex,
    );
    var other_pk = try alloc.dupe(u8, pk_hex);
    defer alloc.free(other_pk);
    other_pk[0] = if (other_pk[0] == 'a') 'b' else 'a';
    try t.expectError(
        error.PeerKeyMismatch,
        processJoinResponseAtPaths(
            alloc,
            &client,
            resp_json,
            ip_be,
            other_pk,
            null,
            paths,
            now,
        ),
    );
    const joined = try processJoinResponseAtPaths(
        alloc,
        &client,
        resp_json,
        ip_be,
        pk_hex,
        null,
        paths,
        now,
    );
    freeJoinResponse(alloc, joined);
}
