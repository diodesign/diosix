// Per-IP Rate Limiter, Concurrency Caps & TTL Status Cache for Swarm :8486.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const enroll = @import("../enroll.zig");
const protocol = @import("../protocol.zig");
const sysconfig = @import("../../sysconfig.zig");

pub const MAX_CONCURRENT_WORKERS: usize = 16;
pub const MAX_CONNS_PER_IP: u16 = 4;
pub const MAX_REQS_PER_IP_WINDOW: u16 = 30;
pub const RATE_WINDOW_SEC: i64 = 60;
pub const STATUS_CACHE_TTL_SEC: i64 = 5;
pub const SWARM_HEADER_TIMEOUT_SEC: i64 = 5;

const MAX_TRACKED_IPS: usize = 64;
const MAX_SIGNED_CACHE_SLOTS: usize = 8;
const LOOPBACK_IPV4_BE: u32 = std.mem.nativeToBig(u32, 0x7f00_0001);

const IpSlot = struct {
    ip_be: u32 = 0,
    window_start_ms: i64 = 0,
    req_count: u16 = 0,
    active_conns: u16 = 0,
};

pub const SwarmLimiter = struct {
    mu: net_http.Mutex = .{},
    total_active: usize = 0,
    slots: [MAX_TRACKED_IPS]IpSlot = @splat(.{}),

    pub fn tryAcquireAt(self: *SwarmLimiter, ip_be: u32, now_ms: i64) bool {
        self.mu.lock();
        defer self.mu.unlock();
        if (self.total_active >= MAX_CONCURRENT_WORKERS) return false;
        const win_ms: i64 = RATE_WINDOW_SEC * 1000;

        var idx_opt: ?usize = null;
        var expired_opt: ?usize = null;
        var oldest_exp_ms: i64 = std.math.maxInt(i64);
        for (&self.slots, 0..) |*s, idx| {
            if (s.ip_be == ip_be) {
                idx_opt = idx;
                break;
            }
            if (s.ip_be == 0 and idx_opt == null) {
                idx_opt = idx;
            } else if (s.active_conns == 0 and
                (now_ms < s.window_start_ms or
                    (now_ms - s.window_start_ms) >= win_ms) and
                s.window_start_ms < oldest_exp_ms)
            {
                oldest_exp_ms = s.window_start_ms;
                expired_opt = idx;
            }
        }
        const slot_idx = idx_opt orelse expired_opt orelse return false;
        const slot = &self.slots[slot_idx];
        if (slot.ip_be != ip_be) {
            if (slot.active_conns > 0) return false;
            slot.* = .{ .ip_be = ip_be, .window_start_ms = now_ms };
        }
        if (now_ms < slot.window_start_ms or
            (now_ms - slot.window_start_ms) >= win_ms)
        {
            slot.window_start_ms = now_ms;
            slot.req_count = 0;
        }
        if (slot.active_conns >= MAX_CONNS_PER_IP) return false;
        if (ip_be != LOOPBACK_IPV4_BE and
            slot.req_count >= MAX_REQS_PER_IP_WINDOW)
        {
            return false;
        }
        slot.req_count += 1;
        slot.active_conns += 1;
        self.total_active += 1;
        return true;
    }

    pub fn release(self: *SwarmLimiter, ip_be: u32) void {
        self.mu.lock();
        defer self.mu.unlock();
        self.total_active -|= 1;
        for (&self.slots) |*s| {
            if (s.ip_be == ip_be) {
                s.active_conns -|= 1;
                break;
            }
        }
    }
};

const SignedCacheSlot = struct {
    peer_ip: u32 = 0,
    ts_ms: i64 = 0,
    body: ?[]u8 = null,
};

pub const StatusCache = struct {
    mu: net_http.Mutex = .{},
    pub_ts_ms: i64 = 0,
    pub_body: ?[]u8 = null,
    signed_slots: [MAX_SIGNED_CACHE_SLOTS]SignedCacheSlot = @splat(.{}),

    /// Returns a cloned lightweight discovery status JSON (no ML-DSA-87 sign
    /// per GET, no stake/peer inventory leak) cached for 5s. Mutex is never
    /// held across crypto or file I/O.
    pub fn getPublicStatusAlloc(
        self: *StatusCache,
        allocator: std.mem.Allocator,
        client: *api.DiosixClient,
        now_ms: i64,
    ) ![]u8 {
        const ttl_ms: i64 = STATUS_CACHE_TTL_SEC * 1000;
        {
            self.mu.lock();
            defer self.mu.unlock();
            if (self.pub_body) |cached| {
                if (now_ms >= self.pub_ts_ms and
                    (now_ms - self.pub_ts_ms) < ttl_ms)
                {
                    return allocator.dupe(u8, cached);
                }
            }
        }
        const fresh = try buildPublicDiscoveryJson(allocator, client);
        errdefer allocator.free(fresh);
        const dup = try allocator.dupe(u8, fresh);
        errdefer allocator.free(dup);

        var old_to_free: ?[]u8 = null;
        {
            self.mu.lock();
            defer self.mu.unlock();
            old_to_free = self.pub_body;
            self.pub_body = fresh;
            self.pub_ts_ms = now_ms;
        }
        if (old_to_free) |old| allocator.free(old);
        return dup;
    }

    /// Returns a cloned signed self-record JSON cached per peer IP so
    /// multiple peers polling GET never thrash or block under the mutex.
    pub fn getSignedStatusAlloc(
        self: *StatusCache,
        allocator: std.mem.Allocator,
        client: *api.DiosixClient,
        port: u16,
        peer_ip_be: u32,
        now_ms: i64,
    ) ![]u8 {
        const ttl_ms: i64 = STATUS_CACHE_TTL_SEC * 1000;
        {
            self.mu.lock();
            defer self.mu.unlock();
            for (&self.signed_slots) |*slot| {
                if (slot.body) |cached| {
                    if (slot.peer_ip == peer_ip_be and
                        now_ms >= slot.ts_ms and
                        (now_ms - slot.ts_ms) < ttl_ms)
                    {
                        return allocator.dupe(u8, cached);
                    }
                }
            }
        }
        const fresh = try protocol.buildSignedSelfRecordJson(
            allocator,
            client,
            port,
            peer_ip_be,
        );
        errdefer allocator.free(fresh);
        const dup = try allocator.dupe(u8, fresh);
        errdefer allocator.free(dup);

        var old_to_free: ?[]u8 = null;
        {
            self.mu.lock();
            defer self.mu.unlock();
            var target_idx: usize = 0;
            var oldest_ts: i64 = std.math.maxInt(i64);
            for (&self.signed_slots, 0..) |*slot, idx| {
                if (slot.body != null and slot.peer_ip == peer_ip_be) {
                    target_idx = idx;
                    break;
                }
                if (slot.body == null) {
                    target_idx = idx;
                    break;
                }
                if (slot.ts_ms < oldest_ts) {
                    oldest_ts = slot.ts_ms;
                    target_idx = idx;
                }
            }
            old_to_free = self.signed_slots[target_idx].body;
            self.signed_slots[target_idx] = .{
                .peer_ip = peer_ip_be,
                .ts_ms = now_ms,
                .body = fresh,
            };
        }
        if (old_to_free) |old| allocator.free(old);
        return dup;
    }
};

fn buildPublicDiscoveryJson(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
) ![]u8 {
    const id = try protocol.ensureNodeIdentity();
    const kem = try @import("../envelope.zig").ensureKemIdentity();
    var m_args = std.mem.zeroes(api.MissionArgs);
    if (client.getMission(null)) |mi| {
        m_args = mi;
    } else |_| {}
    var pk_hex: [api.MISSION_PUBKEY_LEN * 2]u8 = undefined;
    const p_pk_slice: []const u8 = if (m_args.has_pubkey != 0)
        common.bytesToHex(&m_args.principal_pubkey, &pk_hex)
    else
        "";
    const c_ver: u32 = if (m_args.is_sealed != 0) m_args.version else 0;
    return allocator.print(
        "{{\"node_pubkey\":\"{s}\",\"kem_pubkey\":\"{s}\"," ++
            "\"principal_pubkey\":\"{s}\",\"charter_version\":{d}}}\n",
        .{ &id.pubkey_hex, &kem.pubkey_hex, p_pk_slice, c_ver },
    );
}

/// Returns true iff `peer_ip_be` is loopback (`127.0.0.1`) or matches an
/// actively tracked, non-stale enrolled peer endpoint in `peers_path`.
pub fn isEnrolledPeerIpAtPathNow(
    allocator: std.mem.Allocator,
    peers_path: []const u8,
    peer_ip_be: u32,
    now_ts: i64,
) bool {
    if (peer_ip_be == LOOPBACK_IPV4_BE) return true;
    const parsed = protocol.loadPeersAtPathAlloc(allocator, peers_path) catch
        return false;
    defer parsed.deinit();
    for (parsed.value) |p| {
        if (protocol.isPeerStale(p, now_ts)) continue;
        const ep = enroll.parseEndpointIpv4Port(p.endpoint) orelse continue;
        if (ep.ip_be == peer_ip_be) return true;
    }
    return false;
}

pub fn isEnrolledPeerIpAtPath(
    allocator: std.mem.Allocator,
    peers_path: []const u8,
    peer_ip_be: u32,
) bool {
    return isEnrolledPeerIpAtPathNow(
        allocator,
        peers_path,
        peer_ip_be,
        protocol.nowUnixSec(),
    );
}

pub fn isEnrolledPeerIp(allocator: std.mem.Allocator, peer_ip_be: u32) bool {
    return isEnrolledPeerIpAtPath(
        allocator,
        sysconfig.SWARM_PEERS_PATH,
        peer_ip_be,
    );
}

/// Parses optional `?proposal=<96-lower-hex>` query parameter on
/// `/v1/swarm/tally`. Returns `error.InvalidProposalHash` on malformed query.
pub fn parseTallyProposalQuery(
    path: []const u8,
) !?[api.CHARTER_HASH_LEN]u8 {
    if (std.mem.eql(u8, path, "/v1/swarm/tally")) return null;
    const pfx = "/v1/swarm/tally?proposal=";
    if (!std.mem.startsWith(u8, path, pfx)) return error.UnknownEndpoint;
    const hex = path[pfx.len..];
    var out: [api.CHARTER_HASH_LEN]u8 = undefined;
    if (!@import("../envelope/keys.zig").decodeFixedHex(hex, &out)) {
        return error.InvalidProposalHash;
    }
    return out;
}

test "DSX-095: per-IP rate limit, concurrency caps, and tally query parser" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    var lim = SwarmLimiter{};
    const wan_ip = std.mem.nativeToBig(u32, 0x0a00_020b);
    // Max 4 concurrent connections per IP.
    for (0..MAX_CONNS_PER_IP) |_| {
        try t.expect(lim.tryAcquireAt(wan_ip, 1000));
    }
    try t.expect(!lim.tryAcquireAt(wan_ip, 1000));
    for (0..MAX_CONNS_PER_IP) |_| lim.release(wan_ip);

    // Per-IP sliding window caps WAN bursts at MAX_REQS_PER_IP_WINDOW.
    var count: usize = MAX_CONNS_PER_IP;
    while (count < MAX_REQS_PER_IP_WINDOW) : (count += 1) {
        try t.expect(lim.tryAcquireAt(wan_ip, 2000));
        lim.release(wan_ip);
    }
    try t.expect(!lim.tryAcquireAt(wan_ip, 2000));
    // Window reset after 60s permits requests again.
    try t.expect(lim.tryAcquireAt(wan_ip, 2000 + RATE_WINDOW_SEC * 1000));
    lim.release(wan_ip);

    // Proposal hash query parsing enforces strict lowercase 96-hex.
    try t.expect((try parseTallyProposalQuery("/v1/swarm/tally")) == null);
    var good_path: [25 + 96]u8 = undefined;
    @memcpy(good_path[0..25], "/v1/swarm/tally?proposal=");
    @memset(good_path[25..], 'a');
    const ph = (try parseTallyProposalQuery(&good_path)).?;
    try t.expectEqual(@as(u8, 0xaa), ph[0]);
    good_path[25] = 'A';
    try t.expectError(
        error.InvalidProposalHash,
        parseTallyProposalQuery(&good_path),
    );

    // Full limiter table MUST NOT evict unexpired slots.
    var full_lim = SwarmLimiter{};
    for (0..MAX_TRACKED_IPS) |idx| {
        const ip = std.mem.nativeToBig(
            u32,
            0x0a00_0201 + @as(u32, @intCast(idx)),
        );
        try t.expect(full_lim.tryAcquireAt(ip, 5000));
        full_lim.release(ip);
    }
    const extra_ip = std.mem.nativeToBig(u32, 0x0a00_0999);
    try t.expect(!full_lim.tryAcquireAt(extra_ip, 5000));
    try t.expect(
        full_lim.tryAcquireAt(extra_ip, 5000 + RATE_WINDOW_SEC * 1000),
    );
    full_lim.release(extra_ip);

    // Stale peer IP MUST NOT be considered enrolled.
    const pf = ".zig-cache/test-limit-stale-peers.json";
    _ = std.os.linux.unlink(pf);
    defer _ = std.os.linux.unlink(pf);
    try common.writeFile(
        pf,
        "[{\"endpoint\":\"10.0.2.55:8486\",\"local_seen_ts\":1000}]",
    );
    const peer_ip = std.mem.nativeToBig(u32, 0x0a00_0237);
    try t.expect(isEnrolledPeerIpAtPathNow(t.allocator, pf, peer_ip, 1050));
    try t.expect(!isEnrolledPeerIpAtPathNow(t.allocator, pf, peer_ip, 1500));
}
