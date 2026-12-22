// Trusted Principal Public Key Resolution & Matching for Swarm Clients.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const common = @import("../../common.zig");
const passkey = @import("../../passkey.zig");
const sysconfig = @import("../../sysconfig.zig");
const enroll = @import("../enroll.zig");
const protocol = @import("../protocol.zig");

const MAX_PRINCIPAL_PUB_BYTES: usize = 32 * 1024;

pub fn decodeTrustedPrincipalBytes(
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

pub fn resolveTrustedPrincipalKeyAtPath(
    explicit_hex: ?[]const u8,
    principal_pub_path: []const u8,
) !?[api.MISSION_PUBKEY_LEN]u8 {
    if (explicit_hex) |eh| {
        return try decodeTrustedPrincipalBytes(eh);
    }
    const raw = common.readBinaryFile(
        principal_pub_path,
        MAX_PRINCIPAL_PUB_BYTES,
    ) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    defer common.unmapBinaryFile(raw);
    return try decodeTrustedPrincipalBytes(raw);
}

pub fn checkPrincipalMatchesWithTrustAtPath(
    client: *api.DiosixClient,
    peer: *const protocol.SwarmPeerRecord,
    trusted_principal_hex: ?[]const u8,
    principal_pub_path: []const u8,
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
    var file_pk_hex: [api.MISSION_PUBKEY_LEN * 2]u8 = undefined;
    if (expected_pk == null) {
        if (try resolveTrustedPrincipalKeyAtPath(
            null,
            principal_pub_path,
        )) |pk| {
            expected_pk = common.bytesToHex(&pk, &file_pk_hex);
        }
    }
    const exp = expected_pk orelse return true;
    if (peer.principal_pubkey.len == 0) {
        return peer.charter_version == 0 and
            peer.eligible_stake_pages == 0 and
            peer.approved_stake_pages == 0 and
            peer.rejected_stake_pages == 0;
    }
    return std.mem.eql(u8, exp, peer.principal_pubkey);
}

pub fn checkPrincipalMatchesWithTrust(
    client: *api.DiosixClient,
    peer: *const protocol.SwarmPeerRecord,
    trusted_principal_hex: ?[]const u8,
) !bool {
    return checkPrincipalMatchesWithTrustAtPath(
        client,
        peer,
        trusted_principal_hex,
        sysconfig.SWARM_TRUSTED_PRINCIPAL_PUB_PATH,
    );
}

pub fn checkPrincipalMatches(
    client: *api.DiosixClient,
    peer: *const protocol.SwarmPeerRecord,
) !bool {
    return checkPrincipalMatchesWithTrust(client, peer, null);
}

test "swarm/client/trust: unsealed node enforces principal.pub match" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const pub_f = ".zig-cache/test-client-principal.pub";
    _ = std.os.linux.unlink(pub_f);
    defer _ = std.os.linux.unlink(pub_f);

    var pinned_hex: [api.MISSION_PUBKEY_LEN * 2]u8 = @splat('a');
    var other_hex: [api.MISSION_PUBKEY_LEN * 2]u8 = @splat('b');
    try common.writeFile(pub_f, &pinned_hex);

    var cl = api.DiosixClient.init();
    defer cl.deinit();
    const rec_bad = protocol.SwarmPeerRecord{
        .principal_pubkey = &other_hex,
    };
    const rec_ok = protocol.SwarmPeerRecord{
        .principal_pubkey = &pinned_hex,
    };
    try t.expect(
        !try checkPrincipalMatchesWithTrustAtPath(&cl, &rec_bad, null, pub_f),
    );
    try t.expect(
        try checkPrincipalMatchesWithTrustAtPath(&cl, &rec_ok, null, pub_f),
    );
}
