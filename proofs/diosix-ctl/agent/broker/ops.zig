// Formal verification proofs for broker governance, charter-vote, task
// delegation, and inspect non-elevation policy kernels.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const ops_policy = ctl.agent.broker.ops.policy;
const types = ctl.agent.broker.types;

pub const panic = ziguard.panic;

fn pickRole(v: u8) types.BrokerRole {
    return switch (v) {
        0 => .root,
        1 => .steward,
        else => .leaf,
    };
}

fn pickVoteMode(v: u8) ?ops_policy.VoteMode {
    return switch (v) {
        0 => .auto,
        1 => .approve,
        2 => .reject,
        else => null,
    };
}

pub export fn proof_charter_deploy_and_self_sync_roles() void {
    const role = pickRole(ziguard.anyRange(u8, 0, 2));
    const can_deploy = ops_policy.checkCharterDeployRole(role);
    const should_sync = ops_policy.shouldSelfSyncChild(role);

    ziguard.assert(
        can_deploy == (role == .root),
        "INV-BRK-004: charter/deploy is strictly Root VM only",
    );
    ziguard.assert(
        should_sync == (role != .root),
        "INV-BRK-004: child mission self-sync runs only on non-root VMs",
    );
    ziguard.assert(
        can_deploy != should_sync,
        "INV-BRK-004: root deploy role and child self-sync role are disjoint",
    );

    ziguard.cover(role == .root);
    ziguard.cover(role == .steward);
    ziguard.cover(role == .leaf);
}

pub export fn proof_charter_vote_governance_fail_closed() void {
    const in = ops_policy.CharterVoteInput{
        .role = pickRole(ziguard.anyRange(u8, 0, 2)),
        .mode = pickVoteMode(ziguard.anyRange(u8, 0, 3)),
        .toml_len = ziguard.any(usize),
        .has_principal_pubkey = ziguard.any(bool),
        .has_auth_pubkey = ziguard.any(bool),
        .sig_valid = ziguard.any(bool),
        .mmode_is_sealed = ziguard.any(bool),
        .hash_matches_mmode = ziguard.any(bool),
        .mmode_version = ziguard.any(u32),
        .has_active = ziguard.any(bool),
        .active_version = ziguard.any(u32),
        .parsed_version = ziguard.any(u32),
        .proposal_allowed = ziguard.any(bool),
    };

    const dec = ops_policy.decideCharterVote(in);
    const allowed = dec == .cast_vote or dec == .already_sealed;

    if (allowed) {
        ziguard.assert(
            in.role != .root,
            "INV-BRK-004: Root VM is always denied on child charter/vote",
        );
        ziguard.assert(
            in.mode != null and in.toml_len > 0,
            "INV-BRK-004: charter vote requires valid mode and non-empty TOML",
        );
        ziguard.assert(
            in.has_principal_pubkey and in.has_auth_pubkey and in.sig_valid,
            "INV-BRK-004: unsigned or bad-signature charter never accepted",
        );
    }

    if (dec == .already_sealed) {
        ziguard.assert(
            in.mmode_is_sealed and in.hash_matches_mmode,
            "INV-BRK-004: already_sealed requires sealed matching M-mode hash",
        );
    }

    if (dec == .cast_vote) {
        if (in.mmode_is_sealed) {
            ziguard.assert(
                in.parsed_version > in.mmode_version,
                "INV-BRK-004: vote rejects version replay against M-mode",
            );
        }
        if (in.has_active) {
            ziguard.assert(
                in.parsed_version > in.active_version,
                "INV-BRK-004: vote rejects version replay against active",
            );
        }
        if (in.mode.? == .auto) {
            ziguard.assert(
                !in.has_active and in.parsed_version == 1,
                "INV-BRK-004: auto vote restricted to initial v1 bootstrap",
            );
        }
        if (in.mode.? == .approve) {
            ziguard.assert(
                in.proposal_allowed,
                "INV-BRK-004: constitutional violation blocks approve vote",
            );
        }
    }

    ziguard.cover(dec == .cast_vote and in.mode.? == .approve);
    ziguard.cover(dec == .cast_vote and in.mode.? == .reject and
        !in.proposal_allowed);
    ziguard.cover(dec == .cast_vote and in.mode.? == .auto);
    ziguard.cover(dec == .already_sealed);
    ziguard.cover(dec == .deny_root_role);
    ziguard.cover(dec == .deny_invalid_signature);
    ziguard.cover(dec == .deny_version_replay);
    ziguard.cover(dec == .deny_auto_vote_non_bootstrap);
    ziguard.cover(dec == .deny_constitutional_violation);
}

pub export fn proof_delegate_task_anti_escalation_and_dlp() void {
    const role = pickRole(ziguard.anyRange(u8, 0, 2));
    var body_buf: [4]u8 = undefined;
    const body = ziguard.anySlice(&body_buf);
    const target_cid = ziguard.any(usize);
    const has_dlp_hit = ziguard.any(bool);

    const dec = ops_policy.decideDelegateTask(
        role,
        body,
        target_cid,
        has_dlp_hit,
    );

    if (dec == .allow) {
        ziguard.assert(
            role != .leaf,
            "INV-BRK-004: leaf VM cannot delegate tasks",
        );
        ziguard.assert(
            body.len > 0,
            "INV-BRK-004: delegated task body must be non-empty",
        );
        ziguard.assert(
            target_cid >= ctl.common.CID_FIRST_CHILD,
            "INV-BRK-004: delegate-task blocks self/parent/root escalation",
        );
        ziguard.assert(
            !has_dlp_hit,
            "INV-BRK-004: delegate-task blocks DLP secret or canary leaks",
        );
    }

    ziguard.cover(dec == .allow);
    ziguard.cover(dec == .deny_leaf_role);
    ziguard.cover(dec == .deny_invalid_body);
    ziguard.cover(dec == .deny_target_cid);
    ziguard.cover(dec == .deny_dlp_secret);
}

pub export fn proof_inspect_gate_no_board_elevation() void {
    const pick = ziguard.anyRange(u8, 0, 3);
    const dec = switch (pick) {
        0 => ops_policy.decideInspectGate(&.{ "board", "status" }),
        1 => ops_policy.decideInspectGate(&.{ "info", "vm-1" }),
        2 => ops_policy.decideInspectGate(&.{"ps"}),
        else => ops_policy.decideInspectGate(&.{ "spawn", "evil" }),
    };

    if (pick == 0) {
        ziguard.assert(
            dec == .deny_board_elevation,
            "INV-BRK-004: board inspect commands never elevate to UID 0",
        );
    }
    if (pick == 3) {
        ziguard.assert(
            dec == .deny_disallowed,
            "INV-BRK-004: disallowed commands rejected by inspect gate",
        );
    }

    ziguard.cover(dec == .execute_privileged);
    ziguard.cover(dec == .deny_board_elevation);
    ziguard.cover(dec == .deny_disallowed);
}
