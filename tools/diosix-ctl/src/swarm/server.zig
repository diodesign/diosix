// Multi-Host ML-DSA-87 + ML-KEM-1024 Authenticated Swarm Server (TCP 8486).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const charter = @import("../charter.zig");
const charter_crypto = @import("../charter/crypto.zig");
const charter_ops = @import("../charter/ops.zig");
const common = @import("../common.zig");
const client_mod = @import("client.zig");
const enroll = @import("enroll.zig");
const envelope = @import("envelope.zig");
const fencing = @import("fencing.zig");
const net_http = @import("../net/http.zig");
const protocol = @import("protocol.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");
const tw_http = @import("../tripwire/http_trap.zig");

const MAX_SWARM_REQ_BYTES: usize = 256 * 1024;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

pub const JoinResponse = client_mod.JoinResponse;
pub const freeJoinResponse = client_mod.freeJoinResponse;
pub const joinPeerEndpoint = client_mod.joinPeerEndpoint;
pub const joinPeerEndpointWithTrust = client_mod.joinPeerEndpointWithTrust;

fn writeJsonErr(
    cfd: i32,
    status: u16,
    reason: []const u8,
    msg: []const u8,
) void {
    var buf: [256]u8 = undefined;
    const body = std.fmt.bufPrint(&buf, "{{\"error\":\"{s}\"}}\n", .{msg}) catch
        "{\"error\":\"swarm_error\"}\n";
    net_http.writeHttpResponse(
        cfd,
        status,
        reason,
        "application/json",
        body,
    ) catch {};
}

fn handleGetStatusOrTally(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    port: u16,
    peer_ip_be: u32,
    include_tally: bool,
) void {
    const rec_json = protocol.buildSignedSelfRecordJson(
        allocator,
        client,
        port,
        peer_ip_be,
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "sign_fail");
    defer allocator.free(rec_json);

    if (!include_tally) {
        net_http.writeHttpResponse(
            cfd,
            200,
            "OK",
            "application/json",
            rec_json,
        ) catch {};
        return;
    }

    const id = protocol.ensureNodeIdentity() catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "id_fail");
    const tally = protocol.aggregateFleetTally(
        allocator,
        client,
        &id.pubkey_hex,
        null,
    );
    const body = allocator.print(
        "{{\"self\":{s},\"live_hosts\":{d}," ++
            "\"eligible_stake_pages\":{d},\"approved_stake_pages\":{d}," ++
            "\"rejected_stake_pages\":{d}}}\n",
        .{
            rec_json,
            tally.live_hosts,
            tally.eligible_stake_pages,
            tally.approved_stake_pages,
            tally.rejected_stake_pages,
        },
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(body);
    net_http.writeHttpResponse(cfd, 200, "OK", "application/json", body) catch
        {};
}

fn handlePostJoin(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    port: u16,
    peer_ip_be: u32,
    req_body: []const u8,
) void {
    const parsed = std.json.parseFromSlice(
        protocol.SwarmPeerRecord,
        allocator,
        req_body,
        .{ .ignore_unknown_fields = true },
    ) catch return writeJsonErr(cfd, 400, "Bad Request", "invalid_json");
    defer parsed.deinit();

    const peer = parsed.value;
    if (!protocol.verifyPeerSignature(allocator, &peer)) {
        return writeJsonErr(cfd, 403, "Forbidden", "invalid_peer_signature");
    }
    if (!enroll.validatePeerRecordFields(&peer, peer_ip_be)) {
        return writeJsonErr(cfd, 400, "Bad Request", "invalid_peer_record");
    }
    const now = protocol.nowUnixSec();
    if (!enroll.isPeerTimestampFresh(peer.last_seen_ts, now)) {
        return writeJsonErr(cfd, 409, "Conflict", "stale_peer_timestamp");
    }
    const enrolled = enroll.isPeerEnrolledOrAllowedAtPaths(
        allocator,
        client,
        &peer,
        sysconfig.SWARM_ALLOWLIST_PATH,
        sysconfig.SWARM_TRUSTED_PRINCIPAL_PUB_PATH,
        sysconfig.SWARM_PEERS_PATH,
    ) catch {
        return writeJsonErr(cfd, 500, "Internal Server Error", "auth_fail");
    };
    if (!enrolled) {
        return writeJsonErr(cfd, 403, "Forbidden", "peer_not_enrolled");
    }
    const prin_ok = client_mod.checkPrincipalMatches(client, &peer) catch {
        return writeJsonErr(cfd, 500, "Internal Server Error", "mission_err");
    };
    if (!prin_ok) {
        return writeJsonErr(cfd, 403, "Forbidden", "principal_mismatch");
    }
    const epoch_ok = fencing.checkAndUpdatePeerEpoch(
        allocator,
        peer.node_pubkey,
        peer.failover_epoch,
    ) catch {
        return writeJsonErr(cfd, 500, "Internal Server Error", "epoch_fail");
    };
    if (!epoch_ok) {
        return writeJsonErr(cfd, 409, "Conflict", "stale_failover_epoch");
    }

    var saved = peer;
    saved.local_seen_ts = now;
    protocol.upsertPeerRecord(allocator, saved) catch |err| {
        if (err == error.StalePeerTimestamp) {
            return writeJsonErr(cfd, 409, "Conflict", "stale_peer_timestamp");
        }
        return writeJsonErr(cfd, 500, "Internal Server Error", "save_fail");
    };

    const self_json = protocol.buildSignedSelfRecordJson(
        allocator,
        client,
        port,
        peer_ip_be,
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "sign_fail");
    defer allocator.free(self_json);

    var toml_esc: []u8 = allocator.dupe(u8, "") catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(toml_esc);
    if (common.readBinaryFile(
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |raw| {
        defer common.unmapBinaryFile(raw);
        if (common.escapeJsonAlloc(allocator, raw)) |esc| {
            allocator.free(toml_esc);
            toml_esc = esc;
        } else |_| {}
    } else |_| {}

    const resp = allocator.print(
        "{{\"peer\":{s},\"active_toml\":\"{s}\"}}\n",
        .{ self_json, toml_esc },
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(resp);
    net_http.writeHttpResponse(cfd, 200, "OK", "application/json", resp) catch
        {};
}

fn handlePostPropose(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    req_body: []const u8,
) void {
    const plain_toml = envelope.openProposal(allocator, req_body) catch |e| {
        switch (e) {
            error.InvalidJson => return writeJsonErr(
                cfd,
                400,
                "Bad Request",
                "invalid_json",
            ),
            error.PqcEnvelopeRequired => return writeJsonErr(
                cfd,
                403,
                "Forbidden",
                "pqc_envelope_required",
            ),
            error.UntrustedSwarmPeer => return writeJsonErr(
                cfd,
                403,
                "Forbidden",
                "untrusted_swarm_peer",
            ),
            error.StaleEnvelopeTimestamp => return writeJsonErr(
                cfd,
                409,
                "Conflict",
                "stale_envelope_timestamp",
            ),
            error.ReplayedEnvelope => return writeJsonErr(
                cfd,
                409,
                "Conflict",
                "replayed_envelope",
            ),
            else => return writeJsonErr(
                cfd,
                403,
                "Forbidden",
                "invalid_pqc_envelope",
            ),
        }
    };
    defer allocator.free(plain_toml);

    const parsed = allocator.create(charter.ParsedCharter) catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.destroy(parsed);
    charter.parseCharterTomlInto(plain_toml, parsed) catch
        return writeJsonErr(cfd, 400, "Bad Request", "invalid_charter_toml");

    if (!parsed.hasPrincipalPubkey()) {
        return writeJsonErr(cfd, 403, "Forbidden", "missing_principal_pubkey");
    }

    var sig_ok = false;
    if (client.getMission(null)) |m| {
        if (m.is_sealed != 0 and m.has_pubkey != 0) {
            sig_ok = charter_crypto.verifyCharterSignature(
                parsed,
                &m.principal_pubkey,
            );
        } else {
            sig_ok = charter_crypto.verifyCharterSignature(parsed, null);
        }
    } else |err| {
        if (client.dev_fd != null and err != error.NotSupported) {
            return writeJsonErr(
                cfd,
                500,
                "Internal Server Error",
                "mission_err",
            );
        }
        sig_ok = charter_crypto.verifyCharterSignature(parsed, null);
    }
    if (!sig_ok) {
        return writeJsonErr(cfd, 403, "Forbidden", "invalid_charter_sig");
    }

    const chk = charter_ops.evaluateProposalAgainstState(client, parsed);
    if (chk.allowed) {
        charter_ops.savePendingCharterFile(plain_toml);
        const lo = ssh.parseIpv4("127.0.0.1") orelse 0;
        charter_ops.postProposalToBoard(
            allocator,
            lo,
            sysconfig.DEFAULT_BOARD_PORT,
            plain_toml,
            parsed,
        ) catch {};
    }

    const r_esc = common.escapeJsonAlloc(allocator, chk.reason) catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(r_esc);
    const resp = allocator.print(
        "{{\"accepted\":{},\"version\":{d},\"sha384\":\"{s}\"," ++
            "\"reason\":\"{s}\"}}\n",
        .{ chk.allowed, parsed.version, &parsed.sha384_hex, r_esc },
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "oom");
    defer allocator.free(resp);
    net_http.writeHttpResponse(
        cfd,
        if (chk.allowed) 200 else 422,
        if (chk.allowed) "OK" else "Unprocessable Content",
        "application/json",
        resp,
    ) catch {};
}

pub fn handleSwarmClient(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    port: u16,
    peer_ip_be: u32,
) void {
    net_http.setSocketTimeouts(cfd, 10);
    // Child VMs on diosix0 must never access host fleet governance.
    if (net_http.isPeerFromDiosixBridge(peer_ip_be)) {
        tw_http.recordSwarmBridgeProbe(allocator, client, peer_ip_be);
        return writeJsonErr(cfd, 403, "Forbidden", "child_vm_denied");
    }

    const req = net_http.readHttpRequest(
        allocator,
        cfd,
        MAX_SWARM_REQ_BYTES,
    ) catch return writeJsonErr(cfd, 400, "Bad Request", "malformed_http");
    defer req.deinit(allocator);
    if (tw_http.interceptHttpRequest(allocator, client, cfd, 0, &req, false))
        return;

    if (std.mem.eql(u8, req.method, "GET") and
        std.mem.eql(u8, req.path, "/v1/swarm/status"))
    {
        return handleGetStatusOrTally(
            allocator,
            client,
            cfd,
            port,
            peer_ip_be,
            false,
        );
    }
    if (std.mem.eql(u8, req.method, "GET") and
        std.mem.eql(u8, req.path, "/v1/swarm/tally"))
    {
        return handleGetStatusOrTally(
            allocator,
            client,
            cfd,
            port,
            peer_ip_be,
            true,
        );
    }
    if (std.mem.eql(u8, req.method, "POST") and
        std.mem.eql(u8, req.path, "/v1/swarm/join"))
    {
        return handlePostJoin(
            allocator,
            client,
            cfd,
            port,
            peer_ip_be,
            req.body,
        );
    }
    if (std.mem.eql(u8, req.method, "POST") and
        std.mem.eql(u8, req.path, "/v1/swarm/propose"))
    {
        return handlePostPropose(allocator, client, cfd, req.body);
    }
    writeJsonErr(cfd, 404, "Not Found", "unknown_endpoint");
}

pub fn runSwarmServer(port: u16, daemon: bool) !void {
    if (daemon) {
        if (net_http.isPidFileRunning(sysconfig.SWARM_PID_PATH) != null) return;
    }
    _ = try protocol.ensureNodeIdentity();
    _ = try envelope.ensureKemIdentity();
    const listen_fd = try net_http.bindAndListenTcp(port);
    if (daemon) {
        const is_child = try net_http.daemonizeServer(
            listen_fd,
            sysconfig.SWARM_PID_PATH,
            sysconfig.SWARM_LOG_PATH,
        );
        if (!is_child) return;
    }
    defer _ = linux.close(listen_fd);

    const allocator = std.heap.page_allocator;
    var client = api.DiosixClient.init();
    defer client.deinit();

    while (true) {
        var peer: linux.sockaddr.in = undefined;
        var plen: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        const acc_s: isize = @bitCast(
            linux.accept4(
                listen_fd,
                @ptrCast(&peer),
                &plen,
                linux.SOCK.CLOEXEC,
            ),
        );
        if (acc_s == E_INTR) continue;
        if (acc_s < 0) continue;
        const cfd: i32 = @intCast(acc_s);
        defer _ = linux.close(cfd);

        handleSwarmClient(allocator, &client, cfd, port, peer.addr);
    }
}

test "swarm/server: rejects plaintext propose & parses PQC envelope" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const wrong_seed: [envelope.KEM_SEED_BYTES]u8 = @splat(0x22);
    try t.expectError(
        error.PqcEnvelopeRequired,
        envelope.openProposalWithSeed(
            t.allocator,
            &wrong_seed,
            "{\"toml\":\"[charter]\\nid=\\\"a\\\"\"}",
        ),
    );
}
