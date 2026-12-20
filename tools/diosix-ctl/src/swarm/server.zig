// Multi-Host ML-DSA-87 + ML-KEM-1024 Authenticated Swarm Server (TCP 8486).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const client_mod = @import("client.zig");
const enroll = @import("enroll.zig");
const envelope = @import("envelope.zig");
const fencing = @import("fencing.zig");
const net_http = @import("../net/http.zig");
const protocol = @import("protocol.zig");
const limit = @import("server/limit.zig");
const propose = @import("server/propose.zig");
const sysconfig = @import("../sysconfig.zig");
const tw_http = @import("../tripwire/http_trap.zig");

const MAX_SWARM_REQ_BYTES: usize = 256 * 1024;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

var global_limiter = limit.SwarmLimiter{};
var global_status_cache = limit.StatusCache{};

pub const JoinResponse = client_mod.JoinResponse;
pub const freeJoinResponse = client_mod.freeJoinResponse;
pub const joinPeerEndpoint = client_mod.joinPeerEndpoint;
pub const joinPeerEndpointWithTrust = client_mod.joinPeerEndpointWithTrust;
pub const verifyProposalPrincipalKey = propose.verifyProposalPrincipalKey;
const writeJsonErr = propose.writeJsonErr;

fn handleGetStatus(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    port: u16,
    peer_ip_be: u32,
) void {
    const now_ms = common.nowMonotonicMs();
    // DSX-095: never run per-GET ML-DSA-87 signing for unauthenticated WAN
    // callers; serve a 5s TTL-cached lightweight discovery response for
    // unenrolled peers and a 5s TTL-cached signed record for enrolled peers.
    const body = if (limit.isEnrolledPeerIp(allocator, peer_ip_be))
        global_status_cache.getSignedStatusAlloc(
            allocator,
            client,
            port,
            peer_ip_be,
            now_ms,
        )
    else
        global_status_cache.getPublicStatusAlloc(allocator, client, now_ms);
    const out = body catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "status_fail");
    defer allocator.free(out);
    net_http.writeHttpResponse(cfd, 200, "OK", "application/json", out) catch
        {};
}

fn handleGetTally(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    port: u16,
    peer_ip_be: u32,
    req_path: []const u8,
) void {
    // DSX-095: require enrolled peer IP (or loopback) for fleet stake tallies.
    if (!limit.isEnrolledPeerIp(allocator, peer_ip_be)) {
        return writeJsonErr(cfd, 403, "Forbidden", "peer_not_enrolled");
    }
    const prop_hash = limit.parseTallyProposalQuery(req_path) catch |e| {
        if (e == error.InvalidProposalHash) {
            return writeJsonErr(cfd, 400, "Bad Request", "invalid_proposal");
        }
        return writeJsonErr(cfd, 404, "Not Found", "unknown_endpoint");
    };
    const rec_json = protocol.buildSignedSelfRecordJsonForProposal(
        allocator,
        client,
        port,
        peer_ip_be,
        prop_hash,
    ) catch return writeJsonErr(cfd, 500, "Internal Server Error", "sign_fail");
    defer allocator.free(rec_json);

    const id = protocol.ensureNodeIdentity() catch
        return writeJsonErr(cfd, 500, "Internal Server Error", "id_fail");
    const tally = protocol.aggregateFleetTally(
        allocator,
        client,
        &id.pubkey_hex,
        prop_hash,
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

pub fn handleSwarmClient(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    cfd: i32,
    port: u16,
    peer_ip_be: u32,
) void {
    net_http.setSocketTimeouts(cfd, limit.SWARM_HEADER_TIMEOUT_SEC);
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
        return handleGetStatus(allocator, client, cfd, port, peer_ip_be);
    }
    if (std.mem.eql(u8, req.method, "GET") and
        std.mem.startsWith(u8, req.path, "/v1/swarm/tally"))
    {
        return handleGetTally(
            allocator,
            client,
            cfd,
            port,
            peer_ip_be,
            req.path,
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
        return propose.handlePostPropose(allocator, client, cfd, req.body);
    }
    writeJsonErr(cfd, 404, "Not Found", "unknown_endpoint");
}

const WorkerCtx = struct {
    cfd: i32,
    port: u16,
    peer_ip_be: u32,
};

fn swarmWorkerEntry(ctx: WorkerCtx) void {
    defer {
        _ = linux.close(ctx.cfd);
        global_limiter.release(ctx.peer_ip_be);
    }
    const allocator = std.heap.page_allocator;
    var client = api.DiosixClient.init();
    defer client.deinit();
    handleSwarmClient(allocator, &client, ctx.cfd, ctx.port, ctx.peer_ip_be);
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

        // DSX-095: bound concurrent workers & per-IP rate before spawning.
        if (!global_limiter.tryAcquireAt(peer.addr, common.nowMonotonicMs())) {
            net_http.setSocketTimeouts(cfd, 1);
            writeJsonErr(cfd, 429, "Too Many Requests", "rate_limited");
            _ = linux.close(cfd);
            continue;
        }
        const ctx = WorkerCtx{
            .cfd = cfd,
            .port = port,
            .peer_ip_be = peer.addr,
        };
        if (std.Thread.spawn(.{}, swarmWorkerEntry, .{ctx})) |thr| {
            thr.detach();
        } else |_| {
            global_limiter.release(peer.addr);
            writeJsonErr(cfd, 503, "Service Unavailable", "server_busy");
            _ = linux.close(cfd);
        }
    }
}

test "swarm/server: wire submodule tests" {
    _ = limit;
    _ = propose;
    std.testing.refAllDecls(@This());
}
