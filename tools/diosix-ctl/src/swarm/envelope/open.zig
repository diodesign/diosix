// Authenticated ML-KEM-1024 + ML-DSA-87 Envelope Opener & Peer Gatekeeper.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
const envelope = @import("../envelope.zig");
const protocol = @import("../protocol.zig");
const keys = @import("keys.zig");
const replay = @import("replay.zig");

fn isSenderEnrolledInPeersFile(
    allocator: std.mem.Allocator,
    peers_path: []const u8,
    sender_pubkey: []const u8,
    now_sec: i64,
) !bool {
    const parsed = try protocol.loadPeersAtPathAlloc(allocator, peers_path);
    defer parsed.deinit();
    for (parsed.value) |p| {
        if (protocol.isPeerStale(p, now_sec)) continue;
        if (std.ascii.eqlIgnoreCase(p.node_pubkey, sender_pubkey)) {
            return true;
        }
    }
    return false;
}

pub fn openProposalChecked(
    allocator: std.mem.Allocator,
    kem_seed: *const [keys.KEM_SEED_BYTES]u8,
    req_body: []const u8,
    now_sec: i64,
    peers_path_opt: ?[]const u8,
    replay_path_opt: ?[]const u8,
    replay_lock_opt: ?[]const u8,
) ![]u8 {
    const parsed = std.json.parseFromSlice(
        envelope.ProposeEnvelope,
        allocator,
        req_body,
        .{ .ignore_unknown_fields = true },
    ) catch return error.InvalidJson;
    defer parsed.deinit();
    const env = parsed.value;
    if (env.version != envelope.ENVELOPE_VERSION or
        env.sender_pubkey.len == 0 or
        env.recipient_kem_pubkey.len == 0 or env.kem_ct_hex.len == 0 or
        env.nonce_hex.len == 0 or env.tag_hex.len == 0 or
        env.signature_hex.len == 0)
    {
        return error.PqcEnvelopeRequired;
    }
    if (env.timestamp_sec <= 0) return error.StaleEnvelopeTimestamp;
    const max_w = envelope.ENVELOPE_FRESH_WINDOW_SEC;
    if ((now_sec -| env.timestamp_sec) > max_w or
        (env.timestamp_sec -| now_sec) > max_w)
    {
        return error.StaleEnvelopeTimestamp;
    }
    if (env.ciphertext_hex.len == 0 or
        env.ciphertext_hex.len % 2 != 0 or
        env.ciphertext_hex.len > envelope.MAX_PLAINTEXT_BYTES * 2)
    {
        return error.InvalidPqcEnvelope;
    }

    const DecScratch = struct {
        sender_pk: [api.MISSION_PUBKEY_LEN]u8,
        rec_chk: [keys.KEM_PUBKEY_LEN]u8,
        rec_pk: [keys.KEM_PUBKEY_LEN]u8,
        kem_ct: [keys.KEM_CT_LEN]u8,
        nonce: [envelope.NONCE_LEN]u8,
        tag: [envelope.TAG_LEN]u8,
        kem_kp: keys.MLKem1024.KeyPair,
        shared: [keys.MLKem1024.shared_length]u8,
        aes_key: [envelope.AES_KEY_LEN]u8,
    };
    const sc = try allocator.create(DecScratch);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&sc.kem_kp.secret_key));
        std.crypto.secureZero(u8, &sc.shared);
        std.crypto.secureZero(u8, &sc.aes_key);
        allocator.destroy(sc);
    }

    if (!keys.decodeFixedHex(env.sender_pubkey, &sc.sender_pk) or
        !keys.decodeFixedHex(env.recipient_kem_pubkey, &sc.rec_chk) or
        !keys.decodeFixedHex(env.kem_ct_hex, &sc.kem_ct) or
        !keys.decodeFixedHex(env.nonce_hex, &sc.nonce) or
        !keys.decodeFixedHex(env.tag_hex, &sc.tag))
    {
        return error.InvalidPqcEnvelope;
    }

    if (peers_path_opt) |pp| {
        const ok_peer = try isSenderEnrolledInPeersFile(
            allocator,
            pp,
            env.sender_pubkey,
            now_sec,
        );
        if (!ok_peer) return error.UntrustedSwarmPeer;
    }

    sc.kem_kp = try keys.MLKem1024.KeyPair.generateDeterministic(kem_seed.*);
    sc.rec_pk = sc.kem_kp.public_key.toBytes();
    if (!std.mem.eql(u8, &sc.rec_chk, &sc.rec_pk)) {
        return error.InvalidRecipientKemKey;
    }

    const ct_len = env.ciphertext_hex.len / 2;
    const ct = try allocator.alloc(u8, ct_len);
    defer allocator.free(ct);
    if (!keys.decodeFixedHex(env.ciphertext_hex, ct)) {
        return error.InvalidPqcEnvelope;
    }

    const ts_be: [8]u8 = @bitCast(
        std.mem.nativeToBig(i64, env.timestamp_sec),
    );
    const sig_msg = try envelope.buildSignatureInput(
        allocator,
        &ts_be,
        &sc.sender_pk,
        &sc.rec_pk,
        &sc.kem_ct,
        &sc.nonce,
        &sc.tag,
        ct,
    );
    defer allocator.free(sig_msg);
    if (!keys.verifyMlDsa87Hex(
        env.sender_pubkey,
        sig_msg,
        env.signature_hex,
    )) {
        return error.InvalidEnvelopeSignature;
    }

    if (replay_path_opt) |rp| {
        const lp = replay_lock_opt orelse sysconfig.SWARM_LOCK_PATH;
        var sh_hex: [96]u8 = undefined;
        _ = common.sha384Hex(&sc.sender_pk, &sh_hex);
        // DSX-039: key replay cache by canonical re-encoded binary nonce.
        var canon_nonce_hex: [envelope.NONCE_LEN * 2]u8 = undefined;
        _ = common.bytesToHex(&sc.nonce, &canon_nonce_hex);
        try replay.checkAndRecordNonceAtPath(
            allocator,
            rp,
            lp,
            &sh_hex,
            env.timestamp_sec,
            &canon_nonce_hex,
            now_sec,
        );
    }

    sc.shared = try sc.kem_kp.secret_key.decaps(&sc.kem_ct);
    const ctx = envelope.computeEnvelopeContext(
        &ts_be,
        &sc.sender_pk,
        &sc.rec_pk,
        &sc.kem_ct,
    );
    sc.aes_key = envelope.deriveAesKey(&sc.shared, &ctx.hkdf_info);

    const plain = try allocator.alloc(u8, ct_len);
    errdefer allocator.free(plain);
    envelope.Aes256Gcm.decrypt(
        plain,
        ct,
        sc.tag,
        &ctx.aad,
        sc.nonce,
        sc.aes_key,
    ) catch return error.InvalidEnvelopeTag;
    return plain;
}

pub fn openProposal(
    allocator: std.mem.Allocator,
    req_body: []const u8,
) ![]u8 {
    _ = try keys.ensureKemIdentity();
    var seed: [keys.KEM_SEED_BYTES]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    try keys.loadSeedHexFile(sysconfig.SWARM_KEM_PRIVKEY_PATH, &seed);
    return openProposalChecked(
        allocator,
        &seed,
        req_body,
        common.nowUnixSec(),
        sysconfig.SWARM_PEERS_PATH,
        sysconfig.SWARM_REPLAY_CACHE_PATH,
        sysconfig.SWARM_LOCK_PATH,
    );
}

test "swarm/envelope/open: untrusted peer rejection check" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;
    const sender_seed: [keys.SIGN_SEED_BYTES]u8 = @splat(0x11);
    const rec_seed: [keys.KEM_SEED_BYTES]u8 = @splat(0x22);
    const rec_kp = try alloc.create(keys.MLKem1024.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&rec_kp.secret_key));
        alloc.destroy(rec_kp);
    }
    rec_kp.* = try keys.MLKem1024.KeyPair.generateDeterministic(rec_seed);
    const rec_pk = rec_kp.public_key.toBytes();
    const rec_pk_hex = try alloc.alloc(u8, keys.KEM_PUBKEY_HEX_LEN);
    defer alloc.free(rec_pk_hex);
    _ = common.bytesToHex(&rec_pk, rec_pk_hex);

    const now_ts: i64 = 1_750_000_000;
    const sealed = try envelope.sealProposalWithSeedAtTime(
        alloc,
        &sender_seed,
        rec_pk_hex,
        "[charter]\nid = \"t\"\n",
        now_ts,
    );
    defer alloc.free(sealed);
    const empty_peers = ".zig-cache/test-empty-peers.json";
    _ = std.os.linux.unlink(empty_peers);
    defer _ = std.os.linux.unlink(empty_peers);
    try common.writeFile(empty_peers, "[]");
    try t.expectError(
        error.UntrustedSwarmPeer,
        openProposalChecked(
            alloc,
            &rec_seed,
            sealed,
            now_ts,
            empty_peers,
            null,
            null,
        ),
    );

    // Stale peer in swarm-peers.json MUST be rejected as untrusted.
    const stale_peers = ".zig-cache/test-stale-peers.json";
    _ = std.os.linux.unlink(stale_peers);
    defer _ = std.os.linux.unlink(stale_peers);
    const sp_tag_s = "\"sender_pubkey\":\"";
    const sp_i = std.mem.indexOf(u8, sealed, sp_tag_s).? + sp_tag_s.len;
    const sp_e = std.mem.indexOfScalarPos(u8, sealed, sp_i, '"').?;
    const sender_pk_hex = sealed[sp_i..sp_e];
    const stale_json = try std.fmt.allocPrint(
        alloc,
        "[{{\"node_pubkey\":\"{s}\",\"local_seen_ts\":{d}}}]",
        .{ sender_pk_hex, now_ts - protocol.PEER_STALE_WINDOW_SEC - 10 },
    );
    defer alloc.free(stale_json);
    try common.writeFile(stale_peers, stale_json);
    try t.expectError(
        error.UntrustedSwarmPeer,
        openProposalChecked(
            alloc,
            &rec_seed,
            sealed,
            now_ts,
            stale_peers,
            null,
            null,
        ),
    );

    // DSX-039: replaying a valid envelope with uppercase or padded nonce_hex
    // MUST fail closed and never bypass replay cache.
    const rp = ".zig-cache/test-open-replay-case.cache";
    const rlp = ".zig-cache/test-open-replay-case.lock";
    _ = std.os.linux.unlink(rp);
    _ = std.os.linux.unlink(rlp);
    defer _ = std.os.linux.unlink(rp);
    defer _ = std.os.linux.unlink(rlp);

    const first = try openProposalChecked(
        alloc,
        &rec_seed,
        sealed,
        now_ts,
        null,
        rp,
        rlp,
    );
    defer alloc.free(first);

    const nonce_tag = "\"nonce_hex\":\"";
    const n_start = std.mem.indexOf(u8, sealed, nonce_tag).? + nonce_tag.len;
    const n_end = std.mem.indexOfScalarPos(u8, sealed, n_start, '"').?;
    const orig_nonce = sealed[n_start..n_end];

    // Variant 1: leading whitespace padding in nonce_hex.
    const padded = try std.fmt.allocPrint(
        alloc,
        "{s} {s}{s}",
        .{ sealed[0..n_start], orig_nonce, sealed[n_end..] },
    );
    defer alloc.free(padded);
    try t.expectError(
        error.InvalidPqcEnvelope,
        openProposalChecked(alloc, &rec_seed, padded, now_ts, null, rp, rlp),
    );

    // Variant 2: uppercase hex in nonce_hex (or sender_pubkey).
    const upper = try alloc.dupe(u8, sealed);
    defer alloc.free(upper);
    var flipped = false;
    for (upper[n_start..n_end]) |*ch| {
        if (ch.* >= 'a' and ch.* <= 'f') {
            ch.* = std.ascii.toUpper(ch.*);
            flipped = true;
            break;
        }
    }
    if (!flipped) {
        const sp_tag = "\"sender_pubkey\":\"";
        const sp_s = std.mem.indexOf(u8, upper, sp_tag).? + sp_tag.len;
        for (upper[sp_s .. sp_s + 64]) |*ch| {
            if (ch.* >= 'a' and ch.* <= 'f') {
                ch.* = std.ascii.toUpper(ch.*);
                break;
            }
        }
    }
    try t.expectError(
        error.InvalidPqcEnvelope,
        openProposalChecked(alloc, &rec_seed, upper, now_ts, null, rp, rlp),
    );
}
