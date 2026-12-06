// Multi-Host ML-DSA-87 Peer Identity, State Serialization & Workload Sharding.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
pub const enroll = @import("enroll.zig");
const envelope = @import("envelope.zig");
const fencing = @import("fencing.zig");
const net_http = @import("../net/http.zig");
const ssh = @import("../ssh.zig");
const sysconfig = @import("../sysconfig.zig");

pub const PEER_STALE_WINDOW_SEC: i64 = 120;
const MAX_PEERS_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SWARM_PEERS: usize = 64;

pub const NodeIdentity = envelope.NodeIdentity;
pub const ensureNodeIdentity = envelope.ensureNodeIdentity;
pub const signWithNodeKey = envelope.signWithNodeKey;

pub const SwarmPeerRecord = struct {
    node_pubkey: []const u8 = "",
    kem_pubkey: []const u8 = "",
    endpoint: []const u8 = "",
    principal_pubkey: []const u8 = "",
    charter_version: u32 = 0,
    charter_sha384: []const u8 = "",
    eligible_stake_pages: u64 = 0,
    approved_stake_pages: u64 = 0,
    rejected_stake_pages: u64 = 0,
    last_seen_ts: i64 = 0,
    local_seen_ts: i64 = 0,
    failover_epoch: u64 = 0,
    enroll_sig: []const u8 = "",
    signature: []const u8 = "",
};

pub const FleetTally = struct {
    live_hosts: usize = 1,
    eligible_stake_pages: u64 = 0,
    approved_stake_pages: u64 = 0,
    rejected_stake_pages: u64 = 0,
};

pub const nowUnixSec = common.nowUnixSec;

pub fn buildPeerSignPreimage(
    allocator: std.mem.Allocator,
    rec: *const SwarmPeerRecord,
) ![]u8 {
    if (rec.failover_epoch > 0) {
        return allocator.print(
            "diosix-swarm-mldsa87-v2:{s}:{s}:{s}:{s}:{d}:{s}:{d}:{d}:{d}:" ++
                "{d};epoch={d}",
            .{
                rec.node_pubkey,
                rec.kem_pubkey,
                rec.endpoint,
                rec.principal_pubkey,
                rec.charter_version,
                rec.charter_sha384,
                rec.eligible_stake_pages,
                rec.approved_stake_pages,
                rec.rejected_stake_pages,
                rec.last_seen_ts,
                rec.failover_epoch,
            },
        );
    }
    return allocator.print(
        "diosix-swarm-mldsa87-v2:{s}:{s}:{s}:{s}:{d}:{s}:{d}:{d}:{d}:{d}",
        .{
            rec.node_pubkey,
            rec.kem_pubkey,
            rec.endpoint,
            rec.principal_pubkey,
            rec.charter_version,
            rec.charter_sha384,
            rec.eligible_stake_pages,
            rec.approved_stake_pages,
            rec.rejected_stake_pages,
            rec.last_seen_ts,
        },
    );
}

pub fn verifyPeerSignature(
    allocator: std.mem.Allocator,
    rec: *const SwarmPeerRecord,
) bool {
    if (!isValidHexOfLen(rec.kem_pubkey, envelope.KEM_PUBKEY_HEX_LEN)) {
        return false;
    }
    const pre = buildPeerSignPreimage(allocator, rec) catch return false;
    defer allocator.free(pre);
    return envelope.verifyMlDsa87Hex(rec.node_pubkey, pre, rec.signature);
}

fn isValidHexOfLen(hex: []const u8, expected_len: usize) bool {
    return enroll.isValidHexOfLen(hex, expected_len);
}

pub fn detectLocalAdvertiseIp(
    peer_ip_be: ?u32,
    out_buf: *[16]u8,
) []const u8 {
    if (common.readBinaryFile(sysconfig.PROC_CMDLINE_PATH, 4096)) |cmd| {
        defer common.unmapBinaryFile(cmd);
        const tag = "diosix.swarm_ip=";
        if (std.mem.indexOf(u8, cmd, tag)) |idx| {
            const after = cmd[idx + tag.len ..];
            const end = std.mem.indexOfAny(u8, after, " \t\r\n/") orelse
                after.len;
            const ip_str = after[0..end];
            if (ssh.parseIpv4(ip_str) != null) {
                const n = @min(ip_str.len, 15);
                @memcpy(out_buf[0..n], ip_str[0..n]);
                return out_buf[0..n];
            }
        }
    } else |_| {}

    if (peer_ip_be) |p_ip| {
        const stype = linux.SOCK.DGRAM | linux.SOCK.CLOEXEC;
        const fd_s: isize = @bitCast(linux.socket(linux.AF.INET, stype, 0));
        if (fd_s >= 0) {
            const fd: i32 = @intCast(fd_s);
            defer _ = linux.close(fd);
            var paddr: linux.sockaddr.in = .{
                .family = linux.AF.INET,
                .port = std.mem.nativeToBig(u16, sysconfig.DEFAULT_SWARM_PORT),
                .addr = p_ip,
                .zero = @splat(0),
            };
            const cr: isize = @bitCast(
                linux.connect(fd, @ptrCast(&paddr), @sizeOf(linux.sockaddr.in)),
            );
            if (cr == 0) {
                var loc: linux.sockaddr.in = undefined;
                var l_len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
                const gr: isize = @bitCast(
                    linux.getsockname(fd, @ptrCast(&loc), &l_len),
                );
                if (gr == 0 and loc.addr != 0) {
                    return net_http.formatIpv4(loc.addr, out_buf);
                }
            }
        }
    }
    return "127.0.0.1";
}

pub fn buildSignedSelfRecordJson(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    port: u16,
    peer_ip_be: ?u32,
) ![]u8 {
    const id = try ensureNodeIdentity();
    const kem = try envelope.ensureKemIdentity();
    var ip_buf: [16]u8 = undefined;
    const adv_ip = detectLocalAdvertiseIp(peer_ip_be, &ip_buf);
    const ep = try allocator.print("{s}:{d}", .{ adv_ip, port });
    defer allocator.free(ep);

    var m_args = std.mem.zeroes(api.MissionArgs);
    if (client.getMission(null)) |mi| {
        m_args = mi;
    } else |_| {}
    var pk_hex: [api.MISSION_PUBKEY_LEN * 2]u8 = undefined;
    const p_pk_slice: []const u8 = if (m_args.has_pubkey != 0) blk: {
        _ = common.bytesToHex(&m_args.principal_pubkey, &pk_hex);
        break :blk &pk_hex;
    } else "";
    var h_hex: [api.CHARTER_HASH_LEN * 2]u8 = @splat('0');
    _ = common.bytesToHex(&m_args.charter_hash, &h_hex);

    var failover_ep: u64 = 0;
    if (client.getCharter()) |hv_c| {
        failover_ep = hv_c.failover_epoch;
    } else |_| {}

    const enroll_sig_opt = enroll.loadLocalEnrollSigAlloc(allocator);
    defer if (enroll_sig_opt) |es| allocator.free(es);

    var rec = SwarmPeerRecord{
        .node_pubkey = &id.pubkey_hex,
        .kem_pubkey = &kem.pubkey_hex,
        .endpoint = ep,
        .principal_pubkey = p_pk_slice,
        .charter_version = if (m_args.is_sealed != 0) m_args.version else 0,
        .charter_sha384 = &h_hex,
        .eligible_stake_pages = m_args.eligible_stake_pages,
        .approved_stake_pages = m_args.approved_stake_pages,
        .rejected_stake_pages = m_args.rejected_stake_pages,
        .last_seen_ts = nowUnixSec(),
        .failover_epoch = failover_ep,
        .enroll_sig = if (enroll_sig_opt) |es| es else "",
    };
    const pre = try buildPeerSignPreimage(allocator, &rec);
    defer allocator.free(pre);
    const sig_hex = try signWithNodeKey(pre);
    const ep_esc = try common.escapeJsonAlloc(allocator, ep);
    defer allocator.free(ep_esc);
    const es_esc = try common.escapeJsonAlloc(allocator, rec.enroll_sig);
    defer allocator.free(es_esc);
    return allocator.print(
        "{{\"node_pubkey\":\"{s}\",\"kem_pubkey\":\"{s}\"," ++
            "\"endpoint\":\"{s}\",\"principal_pubkey\":\"{s}\"," ++
            "\"charter_version\":{d},\"charter_sha384\":\"{s}\"," ++
            "\"eligible_stake_pages\":{d},\"approved_stake_pages\":{d}," ++
            "\"rejected_stake_pages\":{d},\"last_seen_ts\":{d}," ++
            "\"failover_epoch\":{d},\"enroll_sig\":\"{s}\"," ++
            "\"signature\":\"{s}\"}}",
        .{
            rec.node_pubkey,
            rec.kem_pubkey,
            ep_esc,
            rec.principal_pubkey,
            rec.charter_version,
            rec.charter_sha384,
            rec.eligible_stake_pages,
            rec.approved_stake_pages,
            rec.rejected_stake_pages,
            rec.last_seen_ts,
            rec.failover_epoch,
            es_esc,
            &sig_hex,
        },
    );
}

pub fn loadPeersAtPathAlloc(
    allocator: std.mem.Allocator,
    path: []const u8,
) !std.json.Parsed([]const SwarmPeerRecord) {
    const opts = std.json.ParseOptions{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    };
    const T = []const SwarmPeerRecord;
    const raw = common.readBinaryFile(
        path,
        MAX_PEERS_FILE_BYTES,
    ) catch |err| switch (err) {
        error.FileNotFound => {
            return std.json.parseFromSlice(T, allocator, "[]", opts);
        },
        else => return err,
    };
    defer common.unmapBinaryFile(raw);
    if (common.trimWhitespace(raw).len == 0) {
        return std.json.parseFromSlice(T, allocator, "[]", opts);
    }
    return std.json.parseFromSlice(
        T,
        allocator,
        raw,
        opts,
    ) catch return error.CorruptPeerStore;
}

pub fn loadPeersAlloc(
    allocator: std.mem.Allocator,
) !std.json.Parsed([]const SwarmPeerRecord) {
    return loadPeersAtPathAlloc(allocator, sysconfig.SWARM_PEERS_PATH);
}

pub fn upsertPeerRecord(
    allocator: std.mem.Allocator,
    new_rec: SwarmPeerRecord,
) !void {
    common.ensureParentDir(sysconfig.SWARM_LOCK_PATH);
    var lk = try common.FileLock.acquireExclusive(sysconfig.SWARM_LOCK_PATH);
    defer lk.release();
    const parsed = try loadPeersAlloc(allocator);
    defer parsed.deinit();

    var list: std.ArrayList(SwarmPeerRecord) = .empty;
    defer list.deinit(allocator);
    var replaced = false;
    for (parsed.value) |old| {
        if (std.mem.eql(u8, old.node_pubkey, new_rec.node_pubkey)) {
            if (old.last_seen_ts > 0 and
                new_rec.last_seen_ts < old.last_seen_ts)
            {
                return error.StalePeerTimestamp;
            }
            if (!replaced) {
                try list.append(allocator, new_rec);
                replaced = true;
            }
        } else if (list.items.len < MAX_SWARM_PEERS) {
            try list.append(allocator, old);
        }
    }
    if (!replaced and list.items.len < MAX_SWARM_PEERS) {
        try list.append(allocator, new_rec);
    }

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(allocator);
    try out.append(allocator, '[');
    for (list.items, 0..) |r, idx| {
        if (idx > 0) try out.append(allocator, ',');
        const np_e = try common.escapeJsonAlloc(allocator, r.node_pubkey);
        defer allocator.free(np_e);
        const kp_e = try common.escapeJsonAlloc(allocator, r.kem_pubkey);
        defer allocator.free(kp_e);
        const ep_e = try common.escapeJsonAlloc(allocator, r.endpoint);
        defer allocator.free(ep_e);
        const pp_e = try common.escapeJsonAlloc(allocator, r.principal_pubkey);
        defer allocator.free(pp_e);
        const cs_e = try common.escapeJsonAlloc(allocator, r.charter_sha384);
        defer allocator.free(cs_e);
        const es_e = try common.escapeJsonAlloc(allocator, r.enroll_sig);
        defer allocator.free(es_e);
        const sg_e = try common.escapeJsonAlloc(allocator, r.signature);
        defer allocator.free(sg_e);
        const item = try allocator.print(
            "{{\"node_pubkey\":\"{s}\",\"kem_pubkey\":\"{s}\"," ++
                "\"endpoint\":\"{s}\",\"principal_pubkey\":\"{s}\"," ++
                "\"charter_version\":{d},\"charter_sha384\":\"{s}\"," ++
                "\"eligible_stake_pages\":{d},\"approved_stake_pages\":{d}," ++
                "\"rejected_stake_pages\":{d},\"last_seen_ts\":{d}," ++
                "\"local_seen_ts\":{d},\"failover_epoch\":{d}," ++
                "\"enroll_sig\":\"{s}\",\"signature\":\"{s}\"}}",
            .{
                np_e,
                kp_e,
                ep_e,
                pp_e,
                r.charter_version,
                cs_e,
                r.eligible_stake_pages,
                r.approved_stake_pages,
                r.rejected_stake_pages,
                r.last_seen_ts,
                r.local_seen_ts,
                r.failover_epoch,
                es_e,
                sg_e,
            },
        );
        defer allocator.free(item);
        try out.appendSlice(allocator, item);
    }
    try out.append(allocator, ']');
    net_http.ensureParentDir(sysconfig.SWARM_PEERS_PATH);
    try common.writeFile(sysconfig.SWARM_PEERS_PATH, out.items);
}

fn isPeerStale(p: SwarmPeerRecord, now_ts: i64) bool {
    const seen = if (p.local_seen_ts != 0) p.local_seen_ts else p.last_seen_ts;
    if (seen < 0) return true;
    return now_ts > seen and (now_ts - seen) > PEER_STALE_WINDOW_SEC;
}

/// Deterministically compute this host's shard count of `total_target` across
/// active fleet peers sorted lexicographically by node ML-DSA-87 public key.
pub fn computeLocalUnitTarget(
    allocator: std.mem.Allocator,
    self_pubkey_hex: []const u8,
    total_target: u16,
    now_ts: i64,
) u16 {
    const parsed = loadPeersAlloc(allocator) catch return total_target;
    defer parsed.deinit();

    var rank: usize = 0;
    var hosts: usize = 1;
    for (parsed.value) |p| {
        if (std.mem.eql(u8, p.node_pubkey, self_pubkey_hex)) continue;
        if (isPeerStale(p, now_ts)) continue;
        hosts += 1;
        if (std.mem.order(u8, p.node_pubkey, self_pubkey_hex) == .lt) {
            rank += 1;
        }
    }
    const base = total_target / @as(u16, @intCast(hosts));
    const rem = total_target % @as(u16, @intCast(hosts));
    return base + @as(u16, @intFromBool(rank < rem));
}

pub fn aggregateFleetTally(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    self_pubkey_hex: []const u8,
    proposal_hash: ?[api.CHARTER_HASH_LEN]u8,
) FleetTally {
    var tally = FleetTally{};
    var expected_pk_hex_buf: [api.MISSION_PUBKEY_LEN * 2]u8 = undefined;
    var expected_pk_hex: ?[]const u8 = null;
    if (client.getMission(proposal_hash)) |m| {
        tally.eligible_stake_pages +|= m.eligible_stake_pages;
        tally.approved_stake_pages +|= m.approved_stake_pages;
        tally.rejected_stake_pages +|= m.rejected_stake_pages;
        if (m.is_sealed != 0 and m.has_pubkey != 0) {
            expected_pk_hex = common.bytesToHex(
                &m.principal_pubkey,
                &expected_pk_hex_buf,
            );
        }
    } else |_| {}

    const parsed = loadPeersAlloc(allocator) catch return tally;
    defer parsed.deinit();
    const cap = fencing.loadActiveMaxHostStakePages();
    const now = nowUnixSec();
    for (parsed.value) |p| {
        if (std.mem.eql(u8, p.node_pubkey, self_pubkey_hex)) continue;
        if (expected_pk_hex) |exp_pk| {
            if (!std.ascii.eqlIgnoreCase(p.principal_pubkey, exp_pk)) continue;
        }
        if (isPeerStale(p, now)) continue;
        const clamped = fencing.clampPeerStake(
            p.eligible_stake_pages,
            p.approved_stake_pages,
            p.rejected_stake_pages,
            cap,
        );
        tally.live_hosts += 1;
        tally.eligible_stake_pages +|= clamped.eligible;
        tally.approved_stake_pages +|= clamped.approved;
        tally.rejected_stake_pages +|= clamped.rejected;
    }
    return tally;
}

test "swarm/protocol: signs peer record and shards workload deterministically" {
    _ = fencing;
    _ = envelope;
    _ = enroll;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const seed: [envelope.SIGN_SEED_BYTES]u8 = @splat(0x21);
    const kp = try alloc.create(envelope.MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp.secret_key));
        alloc.destroy(kp);
    }
    kp.* = try envelope.MLDSA87.KeyPair.generateDeterministic(seed);
    const pk_bytes = kp.public_key.toBytes();
    const pk_hex = try alloc.alloc(u8, api.MISSION_PUBKEY_LEN * 2);
    defer alloc.free(pk_hex);
    _ = common.bytesToHex(&pk_bytes, pk_hex);
    const kem_hex = try alloc.alloc(u8, envelope.KEM_PUBKEY_HEX_LEN);
    defer alloc.free(kem_hex);
    @memset(kem_hex, 'a');
    var rec = SwarmPeerRecord{
        .node_pubkey = pk_hex,
        .kem_pubkey = kem_hex,
        .endpoint = "10.0.2.11:8486",
        .charter_version = 1,
        .charter_sha384 = "aa",
        .eligible_stake_pages = 64,
        .approved_stake_pages = 64,
        .last_seen_ts = 1000,
        .local_seen_ts = 2500,
    };
    const pre = try buildPeerSignPreimage(alloc, &rec);
    defer alloc.free(pre);
    const sig_hex = try envelope.signWithSeed(&seed, pre);
    rec.signature = &sig_hex;
    try t.expect(verifyPeerSignature(alloc, &rec));
    try t.expect(!isPeerStale(rec, 2510));
    try t.expect(isPeerStale(rec, 2700));
    rec.endpoint = "10.0.2.99:8486";
    try t.expect(!verifyPeerSignature(alloc, &rec));

    // Verify `.allocate = .alloc_always` outlives freed backing JSON buffers.
    const duped = try alloc.dupe(
        u8,
        "[{\"node_pubkey\":\"abcd\",\"endpoint\":\"10.0.2.12:8486\"}]",
    );
    const parsed_ep = try std.json.parseFromSlice(
        []const SwarmPeerRecord,
        alloc,
        duped,
        .{ .ignore_unknown_fields = true, .allocate = .alloc_always },
    );
    alloc.free(duped);
    defer parsed_ep.deinit();
    try t.expectEqualStrings("abcd", parsed_ep.value[0].node_pubkey);
}
