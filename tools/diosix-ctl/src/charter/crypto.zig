// Principal ML-DSA-87 Keypair Generation, Charter Signing, and Verification.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const interface = @import("interface").sbi;
const charter_mod = @import("../charter.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const passkey = @import("../passkey.zig");

const MLDSA87 = std.crypto.sign.mldsa.MLDSA87;
const ParsedCharter = charter_mod.ParsedCharter;

pub const PRIV_SEED_BYTES: usize = MLDSA87.seed_length;
pub const PRIV_SEED_HEX_LEN: usize = PRIV_SEED_BYTES * 2;
pub const PUBKEY_HEX_LEN: usize = interface.MISSION_PUBKEY_LEN * 2;

pub fn decodeSeedHexInto(
    seed_hex: []const u8,
    out_seed: *[PRIV_SEED_BYTES]u8,
) !void {
    const trimmed = common.trimWhitespace(seed_hex);
    if (trimmed.len != PRIV_SEED_HEX_LEN) return error.InvalidSeedLength;
    const dec = passkey.hexToBytes(trimmed, out_seed) orelse
        return error.InvalidHexSeed;
    if (dec.len != PRIV_SEED_BYTES) return error.InvalidSeedLength;
}

pub fn readRandomSeedBytes(out_seed: *[PRIV_SEED_BYTES]u8) !void {
    return common.generateEntropyBytes(out_seed);
}

/// Generate a fresh ML-DSA-87 Principal keypair, saving the 32-byte hex
/// seed to `priv_path` (0600) and the 2592-byte hex public key to `pub_path`.
pub fn generatePrincipalKeypair(
    priv_path: []const u8,
    pub_path: []const u8,
) ![interface.MISSION_PUBKEY_LEN]u8 {
    const allocator = std.heap.page_allocator;
    const Scratch = struct {
        seed: [PRIV_SEED_BYTES]u8,
        kp: MLDSA87.KeyPair,
        pk_bytes: [interface.MISSION_PUBKEY_LEN]u8,
        priv_hex: [PRIV_SEED_HEX_LEN + 1]u8,
        pub_hex: [PUBKEY_HEX_LEN + 1]u8,
    };
    const sc = try allocator.create(Scratch);
    defer {
        std.crypto.secureZero(u8, &sc.seed);
        std.crypto.secureZero(u8, std.mem.asBytes(&sc.kp.secret_key));
        std.crypto.secureZero(u8, &sc.priv_hex);
        allocator.destroy(sc);
    }
    try readRandomSeedBytes(&sc.seed);

    sc.kp = try MLDSA87.KeyPair.generateDeterministic(sc.seed);
    sc.pk_bytes = sc.kp.public_key.toBytes();

    _ = common.bytesToHex(&sc.seed, sc.priv_hex[0..PRIV_SEED_HEX_LEN]);
    sc.priv_hex[PRIV_SEED_HEX_LEN] = '\n';

    _ = common.bytesToHex(&sc.pk_bytes, sc.pub_hex[0..PUBKEY_HEX_LEN]);
    sc.pub_hex[PUBKEY_HEX_LEN] = '\n';

    net_http.ensureParentDir(priv_path);
    net_http.ensureParentDir(pub_path);
    try common.writePrivateFile(priv_path, &sc.priv_hex);
    try common.writeFile(pub_path, &sc.pub_hex);
    return sc.pk_bytes;
}

fn buildUnsignedWithPubkey(
    allocator: std.mem.Allocator,
    content: []const u8,
    pk_hex: []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var in_charter = false;
    var found_charter = false;
    var wrote_pk = false;
    var pos: usize = 0;

    while (pos < content.len) {
        const nl = std.mem.indexOfScalarPos(u8, content, pos, '\n');
        const next_pos = if (nl) |idx| idx + 1 else content.len;
        const raw_slice = content[pos..next_pos];
        const line = std.mem.trim(
            u8,
            common.stripTomlComment(raw_slice),
            " \t\r\n",
        );

        if (line.len > 1 and line[0] == '[' and line[line.len - 1] == ']') {
            const is_hdr = !std.mem.startsWith(u8, line, "[[");
            const hdr = if (is_hdr)
                std.mem.trim(u8, line[1 .. line.len - 1], " \t")
            else
                "";
            if (is_hdr and std.mem.eql(u8, hdr, "charter")) {
                found_charter = true;
                in_charter = true;
                try out.appendSlice(allocator, "[charter]\n");
                pos = next_pos;
                continue;
            } else if (in_charter) {
                if (!wrote_pk) {
                    const pkl = try allocator.print(
                        "principal_pubkey = \"{s}\"\n",
                        .{pk_hex},
                    );
                    defer allocator.free(pkl);
                    try out.appendSlice(allocator, pkl);
                    wrote_pk = true;
                }
                in_charter = false;
            }
        } else if (in_charter and line.len > 0 and line[0] != '#') {
            if (std.mem.indexOfScalar(u8, line, '=')) |eq| {
                const key = std.mem.trim(u8, line[0..eq], " \t");
                if (std.mem.eql(u8, key, "signature")) {
                    pos = next_pos;
                    continue;
                }
                if (std.mem.eql(u8, key, "principal_pubkey")) {
                    const pkl = try allocator.print(
                        "principal_pubkey = \"{s}\"\n",
                        .{pk_hex},
                    );
                    defer allocator.free(pkl);
                    try out.appendSlice(allocator, pkl);
                    wrote_pk = true;
                    pos = next_pos;
                    continue;
                }
            }
        }
        try out.appendSlice(allocator, raw_slice);
        pos = next_pos;
    }

    if (!found_charter) {
        var hdr_out: std.ArrayList(u8) = .empty;
        errdefer hdr_out.deinit(allocator);
        const h = try allocator.print(
            "[charter]\nprincipal_pubkey = \"{s}\"\n",
            .{pk_hex},
        );
        defer allocator.free(h);
        try hdr_out.appendSlice(allocator, h);
        try hdr_out.appendSlice(allocator, out.items);
        out.deinit(allocator);
        return hdr_out.toOwnedSlice(allocator);
    }

    if (in_charter and !wrote_pk) {
        if (out.items.len > 0 and out.items[out.items.len - 1] != '\n') {
            try out.append(allocator, '\n');
        }
        const pkl = try allocator.print(
            "principal_pubkey = \"{s}\"\n",
            .{pk_hex},
        );
        defer allocator.free(pkl);
        try out.appendSlice(allocator, pkl);
    }
    return out.toOwnedSlice(allocator);
}

fn insertSignatureLine(
    allocator: std.mem.Allocator,
    unsigned_toml: []const u8,
    sig_hex: []const u8,
) ![]u8 {
    var pos: usize = 0;
    while (pos < unsigned_toml.len) {
        const nl = std.mem.indexOfScalarPos(u8, unsigned_toml, pos, '\n');
        const next_pos = if (nl) |idx| idx + 1 else unsigned_toml.len;
        const raw_line = unsigned_toml[pos..next_pos];
        const clean = std.mem.trim(
            u8,
            common.stripTomlComment(raw_line),
            " \t\r\n",
        );
        if (std.mem.eql(u8, clean, "[charter]")) {
            return allocator.print(
                "{s}signature = \"{s}\"\n{s}",
                .{
                    unsigned_toml[0..next_pos],
                    sig_hex,
                    unsigned_toml[next_pos..],
                },
            );
        }
        pos = next_pos;
    }
    return error.MissingCharterSection;
}

/// Sign a `charter.toml` document with `priv_seed_hex` (or rotate keys by
/// signing the new `principal_pubkey` with `old_priv_seed_hex_opt`).
pub fn signCharterContent(
    allocator: std.mem.Allocator,
    content: []const u8,
    priv_seed_hex: []const u8,
    old_priv_seed_hex_opt: ?[]const u8,
) ![]u8 {
    const SignScratch = struct {
        new_seed: [PRIV_SEED_BYTES]u8,
        old_seed: [PRIV_SEED_BYTES]u8,
        new_kp: MLDSA87.KeyPair,
        sign_kp: MLDSA87.KeyPair,
        new_pk: [interface.MISSION_PUBKEY_LEN]u8,
        pk_hex: [PUBKEY_HEX_LEN]u8,
        parsed: ParsedCharter,
        margs: interface.MissionArgs,
        msg: [interface.MISSION_SIGN_MSG_LEN]u8,
        sig_bytes: [interface.MISSION_SIG_LEN]u8,
        sig_hex: [interface.MISSION_SIG_LEN * 2]u8,
    };
    const sc = try allocator.create(SignScratch);
    defer {
        std.crypto.secureZero(u8, &sc.new_seed);
        std.crypto.secureZero(u8, &sc.old_seed);
        std.crypto.secureZero(u8, std.mem.asBytes(&sc.new_kp.secret_key));
        std.crypto.secureZero(u8, std.mem.asBytes(&sc.sign_kp.secret_key));
        allocator.destroy(sc);
    }

    try decodeSeedHexInto(priv_seed_hex, &sc.new_seed);
    sc.new_kp = try MLDSA87.KeyPair.generateDeterministic(sc.new_seed);
    sc.new_pk = sc.new_kp.public_key.toBytes();
    sc.sign_kp = sc.new_kp;
    if (old_priv_seed_hex_opt) |old_hex| {
        try decodeSeedHexInto(old_hex, &sc.old_seed);
        sc.sign_kp = try MLDSA87.KeyPair.generateDeterministic(sc.old_seed);
    }

    _ = common.bytesToHex(&sc.new_pk, &sc.pk_hex);
    const unsigned = try buildUnsignedWithPubkey(
        allocator,
        content,
        &sc.pk_hex,
    );
    defer allocator.free(unsigned);

    try charter_mod.parseCharterTomlInto(unsigned, &sc.parsed);
    sc.margs = try sc.parsed.toMissionArgs(false);
    interface.buildMissionSignMessageInto(&sc.margs, &sc.msg);
    const sig = try sc.sign_kp.sign(&sc.msg, null);
    sc.sig_bytes = sig.toBytes();
    _ = common.bytesToHex(&sc.sig_bytes, &sc.sig_hex);

    return insertSignatureLine(allocator, unsigned, &sc.sig_hex);
}

/// Cryptographically verify a parsed Charter's ML-DSA-87 signature.
pub fn verifyCharterSignature(
    parsed: *const ParsedCharter,
    expected_pubkey_override: ?*const [interface.MISSION_PUBKEY_LEN]u8,
) bool {
    const VerifyScratch = struct {
        sig_bytes: [interface.MISSION_SIG_LEN]u8,
        own_pk: [interface.MISSION_PUBKEY_LEN]u8,
        pk: MLDSA87.PublicKey,
        sig: MLDSA87.Signature,
        margs: interface.MissionArgs,
        msg: [interface.MISSION_SIGN_MSG_LEN]u8,
    };
    const allocator = std.heap.page_allocator;
    const sc = allocator.create(VerifyScratch) catch return false;
    defer allocator.destroy(sc);

    sc.sig_bytes = parsed.decodeSignature() orelse return false;
    sc.own_pk = parsed.decodePrincipalPubkey() orelse return false;
    const verify_pk = if (expected_pubkey_override) |p| p.* else sc.own_pk;
    sc.pk = MLDSA87.PublicKey.fromBytes(verify_pk) catch return false;
    sc.margs = parsed.toMissionArgs(false) catch return false;
    interface.buildMissionSignMessageInto(&sc.margs, &sc.msg);
    sc.sig = MLDSA87.Signature.fromBytes(sc.sig_bytes) catch return false;
    sc.sig.verify(&sc.msg, sc.pk) catch return false;
    return true;
}

test "charter/crypto: sign, verify, tamper rejection, and key rotation" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const seed1: [PRIV_SEED_BYTES]u8 = @splat(0x31);
    const seed2: [PRIV_SEED_BYTES]u8 = @splat(0x52);
    var s1_hex: [PRIV_SEED_HEX_LEN]u8 = undefined;
    var s2_hex: [PRIV_SEED_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&seed1, &s1_hex);
    _ = common.bytesToHex(&seed2, &s2_hex);
    const kp1 = try t.allocator.create(MLDSA87.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&kp1.secret_key));
        t.allocator.destroy(kp1);
    }
    kp1.* = try MLDSA87.KeyPair.generateDeterministic(seed1);
    const pk1_bytes = kp1.public_key.toBytes();

    const raw =
        \\[charter]
        \\id = "mesh-signed"
        \\version = 1
        \\principal_pubkey = ""
        \\[[units]]
        \\id = "db"
        \\instances = { min = 3, target = 3, max = 5 }
    ;
    const signed1 = try signCharterContent(t.allocator, raw, &s1_hex, null);
    defer t.allocator.free(signed1);
    const p1 = try t.allocator.create(ParsedCharter);
    defer t.allocator.destroy(p1);
    p1.* = try charter_mod.parseCharterToml(signed1);
    try t.expect(verifyCharterSignature(p1, null));
    try t.expect(verifyCharterSignature(p1, &pk1_bytes));

    // Rotating to seed2 signed by seed1 verifies against old key kp1.
    const rotated = try signCharterContent(
        t.allocator,
        raw,
        &s2_hex,
        &s1_hex,
    );
    defer t.allocator.free(rotated);
    const p_rot = try t.allocator.create(ParsedCharter);
    defer t.allocator.destroy(p_rot);
    p_rot.* = try charter_mod.parseCharterToml(rotated);
    try t.expect(verifyCharterSignature(p_rot, &pk1_bytes));
    try t.expect(!verifyCharterSignature(p_rot, null));

    // Tampering goal/version invalidates signature.
    const tampered = try std.mem.replaceOwned(
        u8,
        t.allocator,
        signed1,
        "min = 3",
        "min = 0",
    );
    defer t.allocator.free(tampered);
    const p_bad = try t.allocator.create(ParsedCharter);
    defer t.allocator.destroy(p_bad);
    p_bad.* = try charter_mod.parseCharterToml(tampered);
    try t.expect(!verifyCharterSignature(p_bad, null));

    // Inline TOML comments on [charter] and custom quorum bind into signature.
    const commented =
        \\[charter] # header comment
        \\id = "mesh-comment"
        \\version = 1
        \\quorum = { required = 4, total = 5 }
        \\root_failover = { standby_replicas = 2 }
        \\principal_pubkey = "" # replaced on sign
    ;
    const sc_out = try signCharterContent(
        t.allocator,
        commented,
        &s1_hex,
        null,
    );
    defer t.allocator.free(sc_out);
    const pc = try t.allocator.create(ParsedCharter);
    defer t.allocator.destroy(pc);
    pc.* = try charter_mod.parseCharterToml(sc_out);
    try t.expect(verifyCharterSignature(pc, &pk1_bytes));
    const margs = try pc.toMissionArgs(true);
    try t.expectEqual(@as(u8, 4), margs.quorum_required);
    try t.expectEqual(@as(u8, 5), margs.quorum_total);
    try t.expectEqual(@as(u8, 2), margs.standby_replicas);
}
