// Swarm Server PQC Proposal Verification & Ingestion (DSX-038).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const charter = @import("../../charter.zig");
const charter_crypto = @import("../../charter/crypto.zig");
const charter_ops = @import("../../charter/ops.zig");
const common = @import("../../common.zig");
const envelope = @import("../envelope.zig");
const net_http = @import("../../net/http.zig");
const ssh = @import("../../ssh.zig");
const sysconfig = @import("../../sysconfig.zig");

pub fn writeJsonErr(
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

/// Verifies a proposed Charter strictly against either the M-mode sealed
/// Principal public key or an explicitly pinned Principal public key. Never
/// accepts self-embedded keys on unsealed nodes (DSX-038).
pub fn verifyProposalPrincipalKey(
    client: *api.DiosixClient,
    parsed: *const charter.ParsedCharter,
    pinned_pk_opt: ?*const [api.MISSION_PUBKEY_LEN]u8,
) !bool {
    if (!parsed.hasPrincipalPubkey()) return false;
    if (client.getMission(null)) |m| {
        if (m.is_sealed != 0 and m.has_pubkey != 0) {
            return charter_crypto.verifyCharterSignature(
                parsed,
                &m.principal_pubkey,
            );
        }
    } else |err| {
        if (client.dev_fd != null and err != error.NotSupported) {
            return err;
        }
    }
    const pinned = pinned_pk_opt orelse return error.UnpinnedPrincipalKey;
    return charter_crypto.verifyCharterSignature(parsed, pinned);
}

pub fn handlePostPropose(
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
            error.ReplayCacheFull => return writeJsonErr(
                cfd,
                503,
                "Service Unavailable",
                "replay_cache_full",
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

    const pinned_pk = charter_ops.loadPinnedPrincipalKey();
    const pinned_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pinned_pk) |*pk| pk else null;
    const sig_ok = verifyProposalPrincipalKey(
        client,
        parsed,
        pinned_ptr,
    ) catch |err| {
        if (err == error.UnpinnedPrincipalKey) {
            return writeJsonErr(cfd, 403, "Forbidden", "unpinned_node_denied");
        }
        return writeJsonErr(cfd, 500, "Internal Server Error", "mission_err");
    };
    if (!sig_ok) {
        return writeJsonErr(cfd, 403, "Forbidden", "invalid_charter_sig");
    }

    const chk = charter_ops.evaluateProposalAgainstState(client, parsed);
    if (chk.allowed) {
        charter_ops.savePendingCharterFileChecked(plain_toml) catch {
            return writeJsonErr(cfd, 500, "Internal Server Error", "save_fail");
        };
        const lo = ssh.parseIpv4("127.0.0.1") orelse 0;
        charter_ops.postProposalToBoard(
            allocator,
            lo,
            sysconfig.DEFAULT_BOARD_PORT,
            plain_toml,
            parsed,
        ) catch {
            return writeJsonErr(
                cfd,
                500,
                "Internal Server Error",
                "board_post_fail",
            );
        };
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

test "swarm/server/propose: DSX-038 rejects unpinned self-signed proposal" {
    const t = std.testing;
    const alloc = t.allocator;
    const wrong_seed: [envelope.KEM_SEED_BYTES]u8 = @splat(0x22);
    try t.expectError(
        error.PqcEnvelopeRequired,
        envelope.openProposalChecked(
            alloc,
            &wrong_seed,
            "{\"toml\":\"[charter]\\nid=\\\"a\\\"\"}",
            common.nowUnixSec(),
            null,
            null,
            null,
        ),
    );

    const raw =
        \\[charter]
        \\id = "self-signed-test"
        \\version = 1
        \\principal_pubkey = ""
    ;
    const s1: [charter_crypto.PRIV_SEED_BYTES]u8 = @splat(0x19);
    var s1_hex: [charter_crypto.PRIV_SEED_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&s1, &s1_hex);
    const signed = try charter_crypto.signCharterContent(
        alloc,
        raw,
        &s1_hex,
        null,
    );
    defer alloc.free(signed);
    const parsed = try alloc.create(charter.ParsedCharter);
    defer alloc.destroy(parsed);
    try charter.parseCharterTomlInto(signed, parsed);

    var client = api.DiosixClient.init();
    defer client.deinit();
    try t.expectError(
        error.UnpinnedPrincipalKey,
        verifyProposalPrincipalKey(&client, parsed, null),
    );
    var wrong_pk: [api.MISSION_PUBKEY_LEN]u8 = @splat(0x42);
    try t.expect(!try verifyProposalPrincipalKey(&client, parsed, &wrong_pk));
    const right_pk = parsed.decodePrincipalPubkey().?;
    try t.expect(try verifyProposalPrincipalKey(&client, parsed, &right_pk));
}
