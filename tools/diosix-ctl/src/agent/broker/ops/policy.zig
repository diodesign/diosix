// Pure Governance, Charter-Vote, Delegation & Inspect Policy Decision Kernels.
//
// Extracted from `ops.zig` so formal verification can prove fail-closed
// authorization, anti-replay, anti-self-escalation, and non-elevation across
// all symbolic combinations without OS/network I/O.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const board_policy = @import("../../../board/store/policy.zig");
const charter_ops = @import("../../../charter/ops.zig");
const common = @import("../../../common.zig");
const broker_inspect = @import("../inspect.zig");
const types = @import("../types.zig");

pub const VoteMode = charter_ops.VoteMode;

pub const CharterVoteInput = struct {
    role: types.BrokerRole,
    mode: ?charter_ops.VoteMode,
    toml_len: usize,
    has_principal_pubkey: bool,
    has_auth_pubkey: bool,
    sig_valid: bool,
    mmode_is_sealed: bool,
    hash_matches_mmode: bool,
    mmode_version: u32,
    has_active: bool,
    active_version: u32,
    parsed_version: u32,
    proposal_allowed: bool,
};

pub const CharterVoteDecision = enum {
    already_sealed,
    cast_vote,
    deny_root_role,
    deny_invalid_decision,
    deny_empty_toml,
    deny_unsigned_charter,
    deny_missing_auth_key,
    deny_invalid_signature,
    deny_version_replay,
    deny_auto_vote_non_bootstrap,
    deny_constitutional_violation,
};

pub const DelegateTaskDecision = enum {
    allow,
    deny_leaf_role,
    deny_invalid_body,
    deny_target_cid,
    deny_dlp_secret,
};

pub const InspectGateDecision = enum {
    execute_privileged,
    deny_disallowed,
    deny_board_elevation,
    reject_run_unprivileged,
};

/// Only the Root VM may seal pending Charter amendments via `charter/deploy`.
pub fn checkCharterDeployRole(role: types.BrokerRole) bool {
    return role == .root;
}

/// Only non-root child/Steward VMs perform parent mission sync and FIM defense.
pub fn shouldSelfSyncChild(role: types.BrokerRole) bool {
    return role != .root;
}

/// Pure fail-closed governance decision kernel for `charter/vote`.
/// Enforces child-only role, valid vote mode, non-empty TOML, authoritative
/// ML-DSA-87 signature verification before any state change, version replay
/// prevention, v1-only auto-bootstrap, and constitutional checks on approve.
pub fn decideCharterVote(in: CharterVoteInput) CharterVoteDecision {
    if (in.role == .root) return .deny_root_role;
    const mode = in.mode orelse return .deny_invalid_decision;
    if (in.toml_len == 0) return .deny_empty_toml;
    if (!in.has_principal_pubkey) return .deny_unsigned_charter;
    if (!in.has_auth_pubkey) return .deny_missing_auth_key;
    if (!in.sig_valid) return .deny_invalid_signature;
    if (in.mmode_is_sealed and in.hash_matches_mmode) return .already_sealed;
    if ((in.mmode_is_sealed and in.parsed_version <= in.mmode_version) or
        (in.has_active and in.parsed_version <= in.active_version))
    {
        return .deny_version_replay;
    }
    if (mode == .auto and (in.has_active or in.parsed_version != 1)) {
        return .deny_auto_vote_non_bootstrap;
    }
    if (!in.proposal_allowed and mode == .approve) {
        return .deny_constitutional_violation;
    }
    return .cast_vote;
}

/// Pure fail-closed gate for `delegate-task` (anti-self-escalation + DLP).
pub fn decideDelegateTask(
    role: types.BrokerRole,
    body: []const u8,
    target_cid: usize,
    has_dlp_hit: bool,
) DelegateTaskDecision {
    if (role == .leaf) return .deny_leaf_role;
    if (body.len == 0 or
        body.len > board_policy.DEFAULT_MAX_BODY_BYTES or
        board_policy.hasUnsafeBodyControlChars(body))
    {
        return .deny_invalid_body;
    }
    if (target_cid < common.CID_FIRST_CHILD) return .deny_target_cid;
    if (has_dlp_hit) return .deny_dlp_secret;
    return .allow;
}

/// Pure fail-closed gate for `inspect` preventing unprivileged/board elevation.
pub fn decideInspectGate(argv: []const []const u8) InspectGateDecision {
    const cls = broker_inspect.classify(argv) orelse return .deny_disallowed;
    if (cls == .unprivileged) {
        if (broker_inspect.isBoardCommand(argv)) return .deny_board_elevation;
        return .reject_run_unprivileged;
    }
    return .execute_privileged;
}

pub const DenyInfo = struct {
    status: u16,
    code: []const u8,
    detail: []const u8,
};

pub fn delegateDenyInfo(dec: DelegateTaskDecision) ?DenyInfo {
    return switch (dec) {
        .allow => null,
        .deny_leaf_role => .{
            .status = 403,
            .code = "leaf_vm_denied",
            .detail = "leaf denied",
        },
        .deny_invalid_body => .{
            .status = 400,
            .code = "invalid_task_body",
            .detail = "bad task body",
        },
        .deny_target_cid => .{
            .status = 403,
            .code = "delegate_target_denied",
            .detail = "cid < 2",
        },
        .deny_dlp_secret => .{
            .status = 403,
            .code = "dlp_secret_detected",
            .detail = "host secret or canary detected",
        },
    };
}

pub fn inspectDenyInfo(dec: InspectGateDecision) ?DenyInfo {
    return switch (dec) {
        .execute_privileged => null,
        .deny_disallowed => .{
            .status = 403,
            .code = "inspect_denied",
            .detail = "disallowed inspect",
        },
        .deny_board_elevation => .{
            .status = 403,
            .code = "board_elevation_denied",
            .detail = "board commands must execute unprivileged",
        },
        .reject_run_unprivileged => .{
            .status = 400,
            .code = "run_unprivileged",
            .detail = "execute unprivileged inspect locally",
        },
    };
}

test "agent/broker/ops/policy: pure governance decision kernels" {
    std.testing.refAllDecls(@This());
    const t = std.testing;

    try t.expect(checkCharterDeployRole(.root));
    try t.expect(!checkCharterDeployRole(.steward));
    try t.expect(!checkCharterDeployRole(.leaf));
    try t.expect(!shouldSelfSyncChild(.root));
    try t.expect(shouldSelfSyncChild(.steward));

    const base_vote = CharterVoteInput{
        .role = .steward,
        .mode = .approve,
        .toml_len = 64,
        .has_principal_pubkey = true,
        .has_auth_pubkey = true,
        .sig_valid = true,
        .mmode_is_sealed = true,
        .hash_matches_mmode = false,
        .mmode_version = 1,
        .has_active = true,
        .active_version = 1,
        .parsed_version = 2,
        .proposal_allowed = true,
    };
    try t.expectEqual(
        CharterVoteDecision.cast_vote,
        decideCharterVote(base_vote),
    );
    var bad_sig = base_vote;
    bad_sig.sig_valid = false;
    try t.expectEqual(
        CharterVoteDecision.deny_invalid_signature,
        decideCharterVote(bad_sig),
    );
    try t.expectEqual(
        DelegateTaskDecision.deny_target_cid,
        decideDelegateTask(.steward, "work", common.CID_SELF, false),
    );
    try t.expectEqual(
        DelegateTaskDecision.allow,
        decideDelegateTask(.steward, "work", common.CID_FIRST_CHILD, false),
    );
    try t.expectEqual(
        InspectGateDecision.deny_board_elevation,
        decideInspectGate(&.{ "board", "status" }),
    );
}
