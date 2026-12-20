// Swarm Peer Store Persistence, Workload Sharding & Proposal-Bound Tally.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const charter = @import("../../charter.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const enroll = @import("../enroll.zig");
const fencing = @import("../fencing.zig");
const protocol = @import("../protocol.zig");

const SwarmPeerRecord = protocol.SwarmPeerRecord;
const FleetTally = protocol.FleetTally;

pub const PEER_STALE_WINDOW_SEC: i64 = 120;
const MAX_PEERS_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SWARM_PEERS: usize = 64;

fn isLowerHexStr(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!ok) return false;
    }
    return true;
}

pub fn isPeerStale(p: SwarmPeerRecord, now_ts: i64) bool {
    const seen = if (p.local_seen_ts != 0) p.local_seen_ts else p.last_seen_ts;
    if (seen < 0) return true;
    return now_ts > seen and (now_ts - seen) > PEER_STALE_WINDOW_SEC;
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

fn containsPeerIgnoreCase(
    list: []const SwarmPeerRecord,
    pk: []const u8,
) bool {
    for (list) |it| {
        if (std.ascii.eqlIgnoreCase(it.node_pubkey, pk)) return true;
    }
    return false;
}

pub fn upsertPeerRecordAtPath(
    allocator: std.mem.Allocator,
    peers_path: []const u8,
    lock_path: []const u8,
    new_rec: SwarmPeerRecord,
    now_ts: i64,
) !void {
    // DSX-012: reject mixed-case / non-canonical hex node_pubkey on insert.
    if (!isLowerHexStr(new_rec.node_pubkey)) {
        return error.InvalidPeerKeyHex;
    }
    common.ensureParentDir(lock_path);
    var lk = try common.FileLock.acquireExclusive(lock_path);
    defer lk.release();
    const parsed = try loadPeersAtPathAlloc(allocator, peers_path);
    defer parsed.deinit();

    var list: std.ArrayList(SwarmPeerRecord) = .empty;
    defer list.deinit(allocator);
    var replaced = false;
    for (parsed.value) |old| {
        if (std.ascii.eqlIgnoreCase(old.node_pubkey, new_rec.node_pubkey)) {
            if (old.last_seen_ts > 0 and
                new_rec.last_seen_ts < old.last_seen_ts)
            {
                return error.StalePeerTimestamp;
            }
            if (!replaced) {
                try list.append(allocator, new_rec);
                replaced = true;
            }
        } else if (!isPeerStale(old, now_ts) and
            !containsPeerIgnoreCase(list.items, old.node_pubkey) and
            list.items.len < MAX_SWARM_PEERS)
        {
            try list.append(allocator, old);
        }
    }
    if (!replaced) {
        if (list.items.len >= MAX_SWARM_PEERS) return error.PeerStoreFull;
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
        const vh_e = try common.escapeJsonAlloc(
            allocator,
            r.voted_proposal_hash,
        );
        defer allocator.free(vh_e);
        const es_e = try common.escapeJsonAlloc(allocator, r.enroll_sig);
        defer allocator.free(es_e);
        const sg_e = try common.escapeJsonAlloc(allocator, r.signature);
        defer allocator.free(sg_e);
        const item = try allocator.print(
            "{{\"node_pubkey\":\"{s}\",\"kem_pubkey\":\"{s}\"," ++
                "\"endpoint\":\"{s}\",\"principal_pubkey\":\"{s}\"," ++
                "\"charter_version\":{d},\"charter_sha384\":\"{s}\"," ++
                "\"voted_proposal_hash\":\"{s}\"," ++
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
                vh_e,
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
    common.ensureParentDir(peers_path);
    try common.writeFile(peers_path, out.items);
}

pub fn upsertPeerRecord(
    allocator: std.mem.Allocator,
    new_rec: SwarmPeerRecord,
) !void {
    return upsertPeerRecordAtPath(
        allocator,
        sysconfig.SWARM_PEERS_PATH,
        sysconfig.SWARM_LOCK_PATH,
        new_rec,
        common.nowUnixSec(),
    );
}

fn loadLocalPrincipalHexAlloc(allocator: std.mem.Allocator) ?[]u8 {
    if (common.readBinaryFile(
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        common.MAX_MANIFEST_SIZE,
    )) |raw| {
        defer common.unmapBinaryFile(raw);
        const parsed = allocator.create(charter.ParsedCharter) catch null;
        if (parsed) |pc| {
            defer allocator.destroy(pc);
            if (charter.parseCharterTomlInto(raw, pc)) |_| {
                if (pc.decodePrincipalPubkey()) |pk| {
                    const hex = allocator.alloc(
                        u8,
                        api.MISSION_PUBKEY_LEN * 2,
                    ) catch return null;
                    _ = common.bytesToHex(&pk, hex);
                    return hex;
                }
            } else |_| {}
        }
    } else |_| {}
    if (common.readBinaryFile(
        sysconfig.SWARM_TRUSTED_PRINCIPAL_PUB_PATH,
        32 * 1024,
    )) |raw| {
        defer common.unmapBinaryFile(raw);
        const tr = common.trimWhitespace(raw);
        if (enroll.isValidHexOfLen(tr, api.MISSION_PUBKEY_LEN * 2)) {
            return allocator.dupe(u8, tr) catch null;
        }
    } else |_| {}
    return null;
}

pub fn computeLocalUnitTargetAtPath(
    allocator: std.mem.Allocator,
    peers_path: []const u8,
    self_pubkey_hex: []const u8,
    expected_principal_hex: ?[]const u8,
    total_target: u16,
    now_ts: i64,
) u16 {
    const parsed = loadPeersAtPathAlloc(allocator, peers_path) catch
        return total_target;
    defer parsed.deinit();

    var seen: std.ArrayList([]const u8) = .empty;
    defer seen.deinit(allocator);
    var rank: usize = 0;
    var hosts: usize = 1;
    for (parsed.value) |p| {
        if (std.ascii.eqlIgnoreCase(p.node_pubkey, self_pubkey_hex)) continue;
        if (expected_principal_hex) |exp_pk| {
            if (!std.ascii.eqlIgnoreCase(p.principal_pubkey, exp_pk)) continue;
        }
        if (isPeerStale(p, now_ts)) continue;
        var dup = false;
        for (seen.items) |prev| {
            if (std.ascii.eqlIgnoreCase(prev, p.node_pubkey)) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        seen.append(allocator, p.node_pubkey) catch continue;
        hosts += 1;
        if (std.ascii.orderIgnoreCase(p.node_pubkey, self_pubkey_hex) == .lt) {
            rank += 1;
        }
    }
    const base = total_target / @as(u16, @intCast(hosts));
    const rem = total_target % @as(u16, @intCast(hosts));
    return base + @as(u16, @intFromBool(rank < rem));
}

/// Deterministically compute this host's shard count of `total_target` across
/// active matching-Principal fleet peers sorted by node ML-DSA-87 public key.
pub fn computeLocalUnitTarget(
    allocator: std.mem.Allocator,
    self_pubkey_hex: []const u8,
    total_target: u16,
    now_ts: i64,
) u16 {
    const exp_pk = loadLocalPrincipalHexAlloc(allocator);
    defer if (exp_pk) |pk| allocator.free(pk);
    return computeLocalUnitTargetAtPath(
        allocator,
        sysconfig.SWARM_PEERS_PATH,
        self_pubkey_hex,
        exp_pk,
        total_target,
        now_ts,
    );
}

pub fn aggregateFleetTallyAtPath(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    peers_path: []const u8,
    self_pubkey_hex: []const u8,
    proposal_hash: ?[api.CHARTER_HASH_LEN]u8,
    now_ts: i64,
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

    var prop_hex_buf: [api.CHARTER_HASH_LEN * 2]u8 = undefined;
    const prop_hex_opt: ?[]const u8 = if (proposal_hash) |ph|
        common.bytesToHex(&ph, &prop_hex_buf)
    else
        null;

    const parsed = loadPeersAtPathAlloc(allocator, peers_path) catch
        return tally;
    defer parsed.deinit();
    const cap = fencing.loadActiveMaxHostStakePages();
    var seen: std.ArrayList([]const u8) = .empty;
    defer seen.deinit(allocator);
    for (parsed.value) |p| {
        if (std.ascii.eqlIgnoreCase(p.node_pubkey, self_pubkey_hex)) continue;
        if (expected_pk_hex) |exp_pk| {
            if (!std.ascii.eqlIgnoreCase(p.principal_pubkey, exp_pk)) continue;
        }
        if (isPeerStale(p, now_ts)) continue;
        var dup = false;
        for (seen.items) |prev| {
            if (std.ascii.eqlIgnoreCase(prev, p.node_pubkey)) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        seen.append(allocator, p.node_pubkey) catch continue;

        const clamped = fencing.clampPeerStake(
            p.eligible_stake_pages,
            p.approved_stake_pages,
            p.rejected_stake_pages,
            cap,
        );
        tally.live_hosts += 1;
        tally.eligible_stake_pages +|= clamped.eligible;
        // DSX-059: bind remote peer approvals/rejections strictly to the
        // signed `voted_proposal_hash` matching `proposal_hash`.
        const vote_matches = if (prop_hex_opt) |want|
            enroll.isValidHexOfLen(
                p.voted_proposal_hash,
                api.CHARTER_HASH_LEN * 2,
            ) and std.mem.eql(u8, p.voted_proposal_hash, want)
        else
            p.voted_proposal_hash.len == 0;
        if (vote_matches) {
            tally.approved_stake_pages +|= clamped.approved;
            tally.rejected_stake_pages +|= clamped.rejected;
        }
    }
    return tally;
}

pub fn aggregateFleetTally(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    self_pubkey_hex: []const u8,
    proposal_hash: ?[api.CHARTER_HASH_LEN]u8,
) FleetTally {
    return aggregateFleetTallyAtPath(
        allocator,
        client,
        sysconfig.SWARM_PEERS_PATH,
        self_pubkey_hex,
        proposal_hash,
        common.nowUnixSec(),
    );
}

test "DSX-012 & DSX-059: Sybil dedup, sharding & proposal_hash tally" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const pp = "/tmp/diosix-test-swarm-peers-store.json";
    const lp = "/tmp/diosix-test-swarm-peers-store.lock";
    _ = std.os.linux.unlink(pp);
    _ = std.os.linux.unlink(lp);
    defer _ = std.os.linux.unlink(pp);
    defer _ = std.os.linux.unlink(lp);

    const now: i64 = 2000;
    const prop_a: [api.CHARTER_HASH_LEN]u8 = @splat(0xaa);
    const prop_b: [api.CHARTER_HASH_LEN]u8 = @splat(0xbb);
    var prop_a_hex: [api.CHARTER_HASH_LEN * 2]u8 = undefined;
    _ = common.bytesToHex(&prop_a, &prop_a_hex);

    // 1. DSX-012: mixed-case node_pubkey is rejected by upsertPeerRecordAtPath.
    try t.expectError(
        error.InvalidPeerKeyHex,
        upsertPeerRecordAtPath(alloc, pp, lp, .{
            .node_pubkey = "DeadBeef01",
            .endpoint = "10.0.2.11:8486",
            .last_seen_ts = now,
            .local_seen_ts = now,
        }, now),
    );

    // 2. Insert peer voting for Proposal A.
    try upsertPeerRecordAtPath(alloc, pp, lp, .{
        .node_pubkey = "deadbeef01",
        .endpoint = "10.0.2.11:8486",
        .principal_pubkey = "1122",
        .voted_proposal_hash = &prop_a_hex,
        .eligible_stake_pages = 100,
        .approved_stake_pages = 80,
        .rejected_stake_pages = 10,
        .last_seen_ts = now,
        .local_seen_ts = now,
    }, now);

    // 3. Even if an on-disk store contains a mixed-case duplicate, tally &
    // sharding deduplicate and exclude self case-insensitively.
    var client = api.DiosixClient.init();
    defer client.deinit();
    const tally_a = aggregateFleetTallyAtPath(
        alloc,
        &client,
        pp,
        "aabbcc",
        prop_a,
        now,
    );
    try t.expectEqual(@as(usize, 2), tally_a.live_hosts);
    try t.expectEqual(@as(u64, 100), tally_a.eligible_stake_pages);
    try t.expectEqual(@as(u64, 80), tally_a.approved_stake_pages);
    try t.expectEqual(@as(u64, 10), tally_a.rejected_stake_pages);

    // 4. DSX-059: querying Proposal B MUST exclude Proposal A's votes while
    // retaining live peer eligible_stake_pages in the denominator.
    const tally_b = aggregateFleetTallyAtPath(
        alloc,
        &client,
        pp,
        "aabbcc",
        prop_b,
        now,
    );
    try t.expectEqual(@as(usize, 2), tally_b.live_hosts);
    try t.expectEqual(@as(u64, 100), tally_b.eligible_stake_pages);
    try t.expectEqual(@as(u64, 0), tally_b.approved_stake_pages);
    try t.expectEqual(@as(u64, 0), tally_b.rejected_stake_pages);

    // 5. DSX-012: self-exclusion is case-insensitive.
    const tally_self = aggregateFleetTallyAtPath(
        alloc,
        &client,
        pp,
        "DEADBEEF01",
        prop_a,
        now,
    );
    try t.expectEqual(@as(usize, 1), tally_self.live_hosts);
    try t.expectEqual(@as(u64, 0), tally_self.approved_stake_pages);

    // 6. DSX-013: computeLocalUnitTarget filters mismatched principal_pubkey.
    const shard_match = computeLocalUnitTargetAtPath(
        alloc,
        pp,
        "aabbcc",
        "1122",
        4,
        now,
    );
    try t.expectEqual(@as(u16, 2), shard_match);
    const shard_other = computeLocalUnitTargetAtPath(
        alloc,
        pp,
        "aabbcc",
        "9999",
        4,
        now,
    );
    try t.expectEqual(@as(u16, 4), shard_other);
}
