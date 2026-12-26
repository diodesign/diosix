// Diosix Charter Dissemination & Quota-Stake Voting Operations.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const board_client = @import("../board/client.zig");
const charter = @import("../charter.zig");
const common = @import("../common.zig");
const net_http = @import("../net/http.zig");
const passkey = @import("../passkey.zig");
const sysconfig = @import("../sysconfig.zig");
const amend = @import("amend.zig");
const crypto = @import("crypto.zig");
const ops_cmd = @import("ops/cmd.zig");

const MAX_PINNED_PRINCIPAL_BYTES: usize = 32 * 1024;

/// Loads the pinned Principal ML-DSA-87 public key from `path` (defaulting to
/// `/etc/diosix/principal.pub`), requiring canonical lowercase hex.
pub fn loadPinnedPrincipalKeyAtPath(
    path: []const u8,
) ?[api.MISSION_PUBKEY_LEN]u8 {
    const raw = common.readBinaryFile(path, MAX_PINNED_PRINCIPAL_BYTES) catch
        return null;
    defer common.unmapBinaryFile(raw);
    const trimmed = common.trimWhitespace(raw);
    if (trimmed.len != api.MISSION_PUBKEY_LEN * 2) return null;
    for (trimmed) |c| {
        const ok = (c >= '0' and c <= '9') or (c >= 'a' and c <= 'f');
        if (!ok) return null;
    }
    var out: [api.MISSION_PUBKEY_LEN]u8 = undefined;
    const dec = passkey.hexToBytes(trimmed, &out) orelse return null;
    if (dec.len != api.MISSION_PUBKEY_LEN) return null;
    return out;
}

pub fn loadPinnedPrincipalKey() ?[api.MISSION_PUBKEY_LEN]u8 {
    return loadPinnedPrincipalKeyAtPath(
        sysconfig.SWARM_TRUSTED_PRINCIPAL_PUB_PATH,
    );
}

pub const cmdCharterDisseminate = ops_cmd.cmdCharterDisseminate;
pub const cmdCharterVote = ops_cmd.cmdCharterVote;

pub const VoteMode = enum { auto, approve, reject };

pub const VoteOutcome = struct {
    version: u32,
    sha384_hex: [charter.SHA384_HEX_LEN]u8,
    decision: api.MissionVoteDecision,
    check: amend.AmendmentCheckResult,
    vote_args: api.MissionVoteArgs,
};

pub fn saveActiveCharterFileChecked(content: []const u8) !void {
    net_http.ensureParentDir(sysconfig.ACTIVE_CHARTER_STATE_PATH);
    try common.writeFileWithMode(
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        content,
        0o644,
    );
}

pub fn saveActiveCharterFile(content: []const u8) void {
    saveActiveCharterFileChecked(content) catch {};
}

pub fn savePendingCharterFileChecked(content: []const u8) !void {
    net_http.ensureParentDir(sysconfig.CHARTER_PENDING_PATH);
    try common.writeFile(sysconfig.CHARTER_PENDING_PATH, content);
}

pub fn savePendingCharterFile(content: []const u8) void {
    savePendingCharterFileChecked(content) catch {};
}

pub fn loadActiveCharterFileInto(out: *charter.ParsedCharter) bool {
    const raw = common.readBinaryFile(
        sysconfig.ACTIVE_CHARTER_STATE_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return false;
    defer common.unmapBinaryFile(raw);
    charter.parseCharterTomlInto(raw, out) catch return false;
    return true;
}

pub fn loadActiveCharterFile() ?charter.ParsedCharter {
    const alloc = std.heap.page_allocator;
    const out = alloc.create(charter.ParsedCharter) catch return null;
    defer alloc.destroy(out);
    if (!loadActiveCharterFileInto(out)) return null;
    return out.*;
}

pub fn postProposalToBoard(
    allocator: std.mem.Allocator,
    ip_be: u32,
    port: u16,
    content: []const u8,
    parsed: *const charter.ParsedCharter,
) !void {
    const toml_esc = try common.escapeJsonAlloc(allocator, content);
    defer allocator.free(toml_esc);
    const id_esc = try common.escapeJsonAlloc(allocator, parsed.id());
    defer allocator.free(id_esc);

    const inner = try allocator.print(
        "{{\"kind\":\"charter_proposal\",\"id\":\"{s}\"," ++
            "\"version\":{d},\"sha384\":\"{s}\",\"toml\":\"{s}\"}}",
        .{ id_esc, parsed.version, &parsed.sha384_hex, toml_esc },
    );
    defer allocator.free(inner);
    const body_esc = try common.escapeJsonAlloc(allocator, inner);
    defer allocator.free(body_esc);

    const payload = try allocator.print(
        "{{\"topic\":\"charter\",\"target_cid\":0,\"body\":\"{s}\"}}",
        .{body_esc},
    );
    defer allocator.free(payload);

    const resp = try board_client.requestByIp(
        allocator,
        ip_be,
        port,
        "POST",
        "/v1/messages",
        "application/json",
        payload,
        64 * 1024,
    );
    defer resp.deinit(allocator);
    if (resp.status >= 400) return error.BoardRejected;
}

pub fn evaluateProposalWithTrustPolicy(
    client: *api.DiosixClient,
    proposed: *const charter.ParsedCharter,
    pinned_pk_opt: ?*const [api.MISSION_PUBKEY_LEN]u8,
    trust_first_seal: bool,
) amend.AmendmentCheckResult {
    const alloc = std.heap.page_allocator;
    // DSX-038: reject unsigned proposals unconditionally.
    if (!proposed.hasPrincipalPubkey()) {
        return .{
            .allowed = false,
            .reason = "Unsigned Charter proposal missing Principal public key",
        };
    }

    var has_mmode = false;
    var mmode_info = std.mem.zeroes(api.MissionArgs);
    if (client.getMission(null)) |mi| {
        mmode_info = mi;
        has_mmode = mi.is_sealed != 0;
    } else |err| {
        if (client.dev_fd != null and err != error.NotSupported) {
            return .{
                .allowed = false,
                .reason = "Failed to query M-mode Mission state",
            };
        }
    }

    if (has_mmode and mmode_info.has_pubkey != 0) {
        if (!crypto.verifyCharterSignature(
            proposed,
            &mmode_info.principal_pubkey,
        )) {
            return .{
                .allowed = false,
                .reason = "Invalid signature for sealed M-mode Principal key",
            };
        }
        if (proposed.version <= mmode_info.version) {
            return .{
                .allowed = false,
                .reason = "Amendment rejects M-mode version rollback/replay",
            };
        }
        const m_prot =
            (mmode_info.flags & api.MissionFlags.PROTECT_REPLICAS) != 0;
        const m_enc = (mmode_info.flags &
            api.MissionFlags.FORBID_UNRATIFIED_ENCRYPT) != 0;
        if (m_enc and (proposed.encrypt_volumes or proposed.wipe_volumes)) {
            return .{
                .allowed = false,
                .reason = "M-mode guard forbids volume encryption/wipe",
            };
        }
        const prop_reps = proposed.totalMinReplicas();
        if (m_prot and mmode_info.min_total_replicas > 0 and prop_reps == 0) {
            return .{
                .allowed = false,
                .reason = "M-mode floor blocks dropping replicas to zero",
            };
        }
        if (m_prot and prop_reps < mmode_info.min_total_replicas) {
            const lost: u64 = mmode_info.min_total_replicas - prop_reps;
            const lim: u64 = @as(u64, mmode_info.min_total_replicas) *
                @as(u64, mmode_info.max_stepdown_pct);
            if (lost * 100 > lim) {
                return .{
                    .allowed = false,
                    .reason = "M-mode floor blocks excessive replica drop",
                };
            }
        }
    } else {
        // DSX-038 / GAP-118: unsealed hosts require /etc/diosix/principal.pub
        // unless `--trust-first-seal` was explicitly passed on deploy.
        if (pinned_pk_opt) |pinned| {
            if (!crypto.verifyCharterSignature(proposed, pinned)) {
                return .{
                    .allowed = false,
                    .reason = "Invalid ML-DSA-87 signature for pinned " ++
                        "Principal",
                };
            }
        } else if (trust_first_seal) {
            if (!crypto.verifyCharterSignature(proposed, null)) {
                return .{
                    .allowed = false,
                    .reason = "Invalid ML-DSA-87 signature over Charter",
                };
            }
        } else {
            return .{
                .allowed = false,
                .reason = "Unpinned Charter verification denied " ++
                    "(pin /etc/diosix/principal.pub or pass " ++
                    "--trust-first-seal)",
            };
        }
    }

    const active = alloc.create(charter.ParsedCharter) catch return .{
        .allowed = false,
        .reason = "Out of memory loading active charter",
    };
    defer alloc.destroy(active);
    if (loadActiveCharterFileInto(active)) {
        return amend.verifyCharterAmendment(active, proposed);
    }
    if (proposed.wipe_volumes or
        (proposed.forbid_unratified_encryption and proposed.encrypt_volumes))
    {
        return .{
            .allowed = false,
            .reason = "Ransomware guard blocks unratified volume mutation",
        };
    }
    return .{ .allowed = true, .reason = "Signature and invariants valid" };
}

pub fn evaluateProposalWithPinnedKey(
    client: *api.DiosixClient,
    proposed: *const charter.ParsedCharter,
    pinned_pk_opt: ?*const [api.MISSION_PUBKEY_LEN]u8,
) amend.AmendmentCheckResult {
    return evaluateProposalWithTrustPolicy(
        client,
        proposed,
        pinned_pk_opt,
        false,
    );
}

pub fn evaluateProposalAgainstState(
    client: *api.DiosixClient,
    proposed: *const charter.ParsedCharter,
) amend.AmendmentCheckResult {
    const pinned = loadPinnedPrincipalKey();
    const pinned_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pinned) |*pk| pk else null;
    return evaluateProposalWithTrustPolicy(client, proposed, pinned_ptr, false);
}

pub fn evaluateDeployAgainstState(
    client: *api.DiosixClient,
    proposed: *const charter.ParsedCharter,
    trust_first_seal: bool,
) amend.AmendmentCheckResult {
    const pinned = loadPinnedPrincipalKey();
    const pinned_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pinned) |*pk| pk else null;
    return evaluateProposalWithTrustPolicy(
        client,
        proposed,
        pinned_ptr,
        trust_first_seal,
    );
}

pub fn postVoteReceiptToParent(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    port: u16,
    out: *const VoteOutcome,
) void {
    if (!net_http.isHasParent(client)) return;
    const dec_s = if (out.decision == .approve) "approve" else "reject";
    const r_esc = common.escapeJsonAlloc(allocator, out.check.reason) catch
        return;
    defer allocator.free(r_esc);
    const inner = allocator.print(
        "{{\"kind\":\"charter_vote\",\"version\":{d},\"sha384\":\"{s}\"," ++
            "\"decision\":\"{s}\",\"stake_pages\":{d},\"reason\":\"{s}\"}}",
        .{
            out.version,
            &out.sha384_hex,
            dec_s,
            out.vote_args.caller_stake_pages,
            r_esc,
        },
    ) catch return;
    defer allocator.free(inner);
    const b_esc = common.escapeJsonAlloc(allocator, inner) catch return;
    defer allocator.free(b_esc);
    const payload = allocator.print(
        "{{\"topic\":\"charter-vote\",\"target_cid\":0,\"body\":\"{s}\"}}",
        .{b_esc},
    ) catch return;
    defer allocator.free(payload);

    const ip_be = net_http.resolveParentIpv4(client);
    const resp = net_http.httpClientRequest(
        allocator,
        ip_be,
        port,
        "POST",
        "/v1/messages",
        "application/json",
        payload,
        16384,
    ) catch return;
    resp.deinit(allocator);
}

pub fn castMissionVote(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    proposed_content: []const u8,
    mode: VoteMode,
    board_port: u16,
) !VoteOutcome {
    const parsed = try allocator.create(charter.ParsedCharter);
    defer allocator.destroy(parsed);
    try charter.parseCharterTomlInto(proposed_content, parsed);
    const check = evaluateProposalAgainstState(client, parsed);
    if (!check.allowed and mode == .approve) {
        return error.ConstitutionalViolation;
    }
    const decision: api.MissionVoteDecision = switch (mode) {
        .approve => .approve,
        .reject => .reject,
        .auto => if (check.allowed) .approve else .reject,
    };
    const prop_hash = try parsed.proposalHash();
    const v_res = try client.voteMission(prop_hash, decision);
    const outcome = VoteOutcome{
        .version = parsed.version,
        .sha384_hex = parsed.sha384_hex,
        .decision = decision,
        .check = check,
        .vote_args = v_res,
    };
    postVoteReceiptToParent(allocator, client, board_port, &outcome);
    return outcome;
}

/// Exits the process with status 1 on CLI errors outside unit tests.
pub fn failExit() void {
    common.failExit();
}

/// Seeds custom Steward quorum and standby counts into M-mode before sealing
/// the first ML-DSA-87-signed Mission Charter so `[quorum]` takes effect.
pub fn sealSignedMissionWithQuorum(
    client: *api.DiosixClient,
    parsed: *const charter.ParsedCharter,
    out_mission: *api.MissionArgs,
) !void {
    const alloc = std.heap.page_allocator;
    const m_args = try alloc.create(api.MissionArgs);
    defer alloc.destroy(m_args);
    m_args.* = try parsed.toMissionArgs(true);

    var pub_override: ?[api.MISSION_PUBKEY_LEN]u8 = null;
    if (client.getMission(null)) |cur_m| {
        if (cur_m.is_sealed != 0 and cur_m.has_pubkey != 0) {
            pub_override = cur_m.principal_pubkey;
        }
    } else |err| {
        if (client.dev_fd != null and err != error.NotSupported) {
            return err;
        }
    }
    const pk_ptr: ?*const [api.MISSION_PUBKEY_LEN]u8 =
        if (pub_override) |*pk| pk else null;
    if (!crypto.verifyCharterSignature(parsed, pk_ptr)) {
        return error.InvalidCharterSignature;
    }

    // DSX-022: invoke sealMissionInto directly (atomically seals the Charter
    // hash & Mission in M-mode without a separate pre-call to sealCharter).
    try client.sealMissionInto(m_args, out_mission);
}

test "charter/ops: DSX-038 rejects unsigned & unpinned proposals" {
    std.testing.refAllDecls(@This());
    _ = ops_cmd;
    const t = std.testing;
    const alloc = t.allocator;
    try t.expectEqual(
        VoteMode.reject,
        std.meta.stringToEnum(VoteMode, "reject").?,
    );
    try t.expect(std.meta.hasFn(@This(), "failExit"));
    try t.expect(
        std.meta.hasFn(@This(), "sealSignedMissionWithQuorum"),
    );

    var client = api.DiosixClient.init();
    defer client.deinit();

    // 1. Unsigned proposal MUST be rejected unconditionally.
    const unsigned = try alloc.create(charter.ParsedCharter);
    defer alloc.destroy(unsigned);
    try charter.parseCharterTomlInto(
        "[charter]\nid = \"unsigned\"\nversion = 1\n",
        unsigned,
    );
    const r_uns = evaluateProposalWithTrustPolicy(
        &client,
        unsigned,
        null,
        false,
    );
    try t.expect(!r_uns.allowed);

    // 2. Self-signed proposal without pinned key MUST fail closed.
    const s1: [crypto.PRIV_SEED_BYTES]u8 = @splat(0x27);
    var s1_hex: [crypto.PRIV_SEED_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&s1, &s1_hex);
    const signed_toml = try crypto.signCharterContent(
        alloc,
        "[charter]\nid = \"signed\"\nversion = 1\nprincipal_pubkey = \"\"\n",
        &s1_hex,
        null,
    );
    defer alloc.free(signed_toml);
    const signed_p = try alloc.create(charter.ParsedCharter);
    defer alloc.destroy(signed_p);
    try charter.parseCharterTomlInto(signed_toml, signed_p);

    try t.expect(
        !evaluateProposalWithTrustPolicy(&client, signed_p, null, false)
            .allowed,
    );
    try t.expect(
        evaluateProposalWithTrustPolicy(&client, signed_p, null, true).allowed,
    );
    var wrong_pk: [api.MISSION_PUBKEY_LEN]u8 = @splat(0xaa);
    try t.expect(
        !evaluateProposalWithTrustPolicy(
            &client,
            signed_p,
            &wrong_pk,
            false,
        ).allowed,
    );
    try t.expect(
        !evaluateProposalWithTrustPolicy(
            &client,
            signed_p,
            &wrong_pk,
            true,
        ).allowed,
    );
    const right_pk = signed_p.decodePrincipalPubkey().?;
    try t.expect(
        evaluateProposalWithTrustPolicy(
            &client,
            signed_p,
            &right_pk,
            false,
        ).allowed,
    );
}
