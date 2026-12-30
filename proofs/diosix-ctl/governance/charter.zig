// Formal verification proofs for charter stake quorum, invariants, & whisper.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const api = ctl.api;
const charter = ctl.charter;
const contract = charter.contract;
const pending = charter.pending;
const whisper = charter.whisper_wire;
const cmd_parse = charter.cmd_parse;

pub const panic = ziguard.panic;

pub export fn proof_charter_stake_quorum_exact() void {
    var m: api.MissionArgs = undefined;
    m.is_sealed = ziguard.anyRange(u8, 0, 1);
    const elig: u64 = ziguard.any(u8);
    const appr: u64 = ziguard.any(u8);
    m.eligible_stake_pages = elig;
    m.approved_stake_pages = appr;
    m.stake_quorum_pct = ziguard.anyRange(u8, 0, 100);

    const ok = pending.hasStakeQuorum(&m);
    if (m.is_sealed == 0) {
        ziguard.assert(
            ok,
            "INV-GOV-001: unsealed mission passes stake quorum check",
        );
    } else if (elig == 0 or m.stake_quorum_pct == 0) {
        ziguard.assert(
            !ok,
            "INV-GOV-001: zero eligible stake or zero pct fails closed",
        );
    } else {
        const lhs: u64 = appr * 100;
        const rhs: u64 = elig * @as(u64, m.stake_quorum_pct);
        ziguard.assert(
            ok == (lhs >= rhs),
            "INV-GOV-001: stake quorum exact in u128 arithmetic",
        );
    }

    // High-u64 anti-saturation checks: 25% of huge u64 must NOT pass 67%,
    // while maxInt(u64) unanimous 100% passes without overflow.
    var m_sat: api.MissionArgs = undefined;
    m_sat.is_sealed = 1;
    m_sat.eligible_stake_pages = 0x1000_0000_0000_0000;
    m_sat.approved_stake_pages = 0x0400_0000_0000_0000;
    m_sat.stake_quorum_pct = 67;
    ziguard.assert(
        !pending.hasStakeQuorum(&m_sat),
        "INV-GOV-001: huge u64 25% stake never saturates to pass 67% quorum",
    );
    m_sat.eligible_stake_pages = std.math.maxInt(u64);
    m_sat.approved_stake_pages = std.math.maxInt(u64);
    m_sat.stake_quorum_pct = 100;
    ziguard.assert(
        pending.hasStakeQuorum(&m_sat),
        "INV-GOV-001: maxInt(u64) unanimous stake passes without overflow",
    );

    ziguard.cover(m.is_sealed == 0);
    ziguard.cover(m.is_sealed != 0 and elig == 0);
    ziguard.cover(m.is_sealed != 0 and m.stake_quorum_pct == 0 and elig > 0);
    ziguard.cover(m.is_sealed != 0 and ok and elig > 0);
    ziguard.cover(m.is_sealed != 0 and !ok and elig > 0 and appr > 0);
}

pub export fn proof_charter_proposal_invariants() void {
    var ch: charter.ParsedCharter = undefined;
    ch.min_stewards = ziguard.anyRange(u16, 1, 5);
    ch.max_simultaneous_unit_termination_pct = ziguard.anyRange(u8, 0, 100);
    ch.require_quorum_for_volume_deletion = ziguard.any(bool);
    ch.volume_deletion_timelock_sec = ziguard.any(u32);
    ch.forbid_zero_replicas = ziguard.any(bool);
    ch.unit_count = 1;
    ch.units[0].id_buf[0] = 'd';
    ch.units[0].id_buf[1] = 'b';
    ch.units[0].id_len = 2;
    ch.units[0].min_instances = ziguard.anyRange(u16, 0, 5);
    ch.units[0].forbid_volume_export = ziguard.any(bool);
    ch.units[0].allow_wan_egress = ziguard.any(bool);

    const act_pick = ziguard.anyRange(u8, 0, 7);
    const action: charter.ProposalAction = switch (act_pick) {
        0 => .amend_charter,
        1 => .terminate_steward,
        2 => .reset_steward,
        3 => .root_failover,
        4 => .terminate_units,
        5 => .delete_volume,
        6 => .export_volume,
        else => .enable_wan_egress,
    };
    const known_unit = ziguard.any(bool);
    const affected = ziguard.anyRange(u32, 0, 6);
    const total = ziguard.anyRange(u32, 0, 6);
    const has_quorum = ziguard.any(bool);

    const res = if (known_unit)
        charter.verifyProposalAgainstInvariants(
            &ch,
            action,
            "db",
            affected,
            total,
            has_quorum,
        )
    else
        charter.verifyProposalAgainstInvariants(
            &ch,
            action,
            "zz",
            affected,
            total,
            has_quorum,
        );

    switch (action) {
        .amend_charter, .reset_steward, .root_failover => {
            ziguard.assert(
                res.allowed == has_quorum and res.requires_quorum,
                "INV-GOV-002: governance actions require M-of-N quorum",
            );
        },
        .terminate_steward => {
            const valid_cnt = affected > 0 and affected <= total;
            const keeps_floor = (total -| affected) >= ch.min_stewards;
            ziguard.assert(
                res.allowed == (valid_cnt and keeps_floor and has_quorum),
                "INV-GOV-002: steward termination enforces floor & quorum",
            );
        },
        .terminate_units => {
            const valid_cnt = total > 0 and affected > 0 and affected <= total;
            const rem = total -| affected;
            const zero_ok = !ch.forbid_zero_replicas or rem > 0;
            const min_ok = !known_unit or rem >= ch.units[0].min_instances;
            const pct_ok = @as(u64, affected) * 100 <=
                @as(u64, total) *
                    @as(u64, ch.max_simultaneous_unit_termination_pct);
            ziguard.assert(
                res.allowed == (valid_cnt and zero_ok and min_ok and pct_ok),
                "INV-GOV-002: unit termination enforces zero, min, & pct caps",
            );
        },
        .delete_volume => {
            const exp = !ch.require_quorum_for_volume_deletion or has_quorum;
            ziguard.assert(
                res.allowed == exp and
                    res.timelock_sec == ch.volume_deletion_timelock_sec,
                "INV-GOV-002: volume deletion enforces quorum & timelock",
            );
        },
        .export_volume => {
            const exp_exp = known_unit and !ch.units[0].forbid_volume_export;
            ziguard.assert(
                res.allowed == exp_exp,
                "INV-GOV-002: export_volume fails closed on unknown/forbidden",
            );
        },
        .enable_wan_egress => {
            ziguard.assert(
                res.allowed == (known_unit and ch.units[0].allow_wan_egress),
                "INV-GOV-002: enable_wan_egress fails closed on unknown/denied",
            );
        },
    }

    ziguard.cover(action == .terminate_steward and !res.allowed);
    ziguard.cover(action == .terminate_units and res.allowed);
    ziguard.cover(action == .terminate_units and !res.allowed);
    ziguard.cover(action == .export_volume and !known_unit);
    ziguard.cover(action == .enable_wan_egress and known_unit and res.allowed);
    ziguard.cover(action == .delete_volume and !res.allowed);
}

pub export fn proof_charter_bundle_path() void {
    var pbuf: [3]u8 = undefined;
    const rel = ziguard.anySlice(&pbuf);
    const p_ok = contract.isSafeBundleRelPath(rel);
    var bad = rel.len == 0 or rel[0] == '/';
    for (rel, 0..) |c, i| {
        if (i + 1 < rel.len and c == '.' and rel[i + 1] == '.') bad = true;
        if (c == '/') {
            if (i + 1 >= rel.len or rel[i + 1] == '/' or rel[i + 1] == '.') {
                bad = true;
            }
        } else {
            if (i == 0 and c == '.') bad = true;
            const ch_ok = std.ascii.isAlphanumeric(c) or
                c == '.' or c == '_' or c == '-';
            if (!ch_ok) bad = true;
        }
    }
    ziguard.assert(
        p_ok == !bad,
        "INV-GOV-003: isSafeBundleRelPath blocks /, .., hidden, & unsafe",
    );

    ziguard.cover(p_ok);
    ziguard.cover(!p_ok and rel.len > 0 and rel[0] == '/');
    ziguard.cover(!p_ok and rel.len >= 2 and rel[0] == '.' and rel[1] == '.');
    ziguard.cover(p_ok and rel.len == 3 and rel[1] == '/');
}

pub export fn proof_charter_ops_and_agent_contract() void {
    var pc = contract.PrincipalContract{};
    pc.llm_provider_configured = ziguard.any(bool);
    pc.min_daily_tokens = ziguard.anyRange(u64, 0, 2);
    pc.min_daily_budget_usd_micros = ziguard.anyRange(u64, 0, 2);
    pc.wan_uplink_required = ziguard.any(bool);
    const exp_has = pc.llm_provider_configured or pc.min_daily_tokens > 0 or
        pc.min_daily_budget_usd_micros > 0 or pc.wan_uplink_required;
    ziguard.assert(
        pc.hasClauses() == exp_has,
        "INV-GOV-003: PrincipalContract.hasClauses exact across clause flags",
    );

    var ac = contract.AgentDeliveryContract{};
    const t_pick = ziguard.anyRange(u8, 0, 2);
    switch (t_pick) {
        0 => contract.applyAgentKey(&ac, "health_topic", "mesh.ok"),
        1 => contract.applyAgentKey(&ac, "health_topic", "bad\"inj"),
        else => contract.applyAgentKey(&ac, "report_interval_sec", "0"),
    }
    switch (t_pick) {
        0 => ziguard.assert(
            std.mem.eql(u8, ac.healthTopic(), "mesh.ok"),
            "INV-GOV-003: valid agent health_topic is accepted",
        ),
        1 => ziguard.assert(
            std.mem.eql(u8, ac.healthTopic(), "ops"),
            "INV-GOV-003: invalid health_topic rejected, keeps ops default",
        ),
        else => ziguard.assert(
            ac.report_interval_sec == 300,
            "INV-GOV-003: zero report_interval_sec clamps to 300s default",
        ),
    }

    const r_pick = ziguard.anyRange(u8, 0, 3);
    const r_op = switch (r_pick) {
        0 => cmd_parse.parseRatifyOp("amend-charter"),
        1 => cmd_parse.parseRatifyOp("host-shutdown"),
        2 => cmd_parse.parseRatifyOp("root-failover"),
        else => cmd_parse.parseRatifyOp("bogus"),
    };
    ziguard.assert(
        (r_op != null) == (r_pick <= 2),
        "INV-GOV-003: parseRatifyOp fails closed on unknown op names",
    );

    const a_pick = ziguard.anyRange(u8, 0, 3);
    const p_act = switch (a_pick) {
        0 => cmd_parse.parseProposalAction("amend-charter"),
        1 => cmd_parse.parseProposalAction("retire-steward"),
        2 => cmd_parse.parseProposalAction("promote-standby-root"),
        else => cmd_parse.parseProposalAction("invalid"),
    };
    ziguard.assert(
        (p_act != null) == (a_pick <= 2),
        "INV-GOV-003: parseProposalAction maps aliases & rejects unknown",
    );

    ziguard.cover(exp_has and t_pick == 0 and r_pick == 0 and a_pick == 0);
    ziguard.cover(!exp_has and t_pick == 1 and r_pick == 3 and a_pick == 3);
    ziguard.cover(t_pick == 2 and r_pick == 1 and a_pick == 1);
    ziguard.cover(r_pick == 2 and a_pick == 2);
}

pub export fn proof_charter_whisper_framing() void {
    const f_pick = ziguard.anyRange(u8, 0, 4);
    const res = switch (f_pick) {
        0 => whisper.parseWhisperFrame("whisper:v1:ratify:2:3:ok"),
        1 => whisper.parseWhisperFrame("whisper:v1:heartbeat:1:2:p"),
        2 => whisper.parseWhisperFrame("whisper:v2:ratify:2:3:ok"),
        3 => whisper.parseWhisperFrame("whisper:v1:bogus:2:3:ok"),
        else => whisper.parseWhisperFrame("whisper:v1:ratify:x:3:ok"),
    };
    if (res) |frame| {
        ziguard.assert(
            f_pick <= 1 and
                ((f_pick == 0 and frame.msg_type == .ratify and
                    frame.sender_cid == 2 and frame.target_cid == 3) or
                    (f_pick == 1 and frame.msg_type == .heartbeat and
                        frame.sender_cid == 1 and frame.target_cid == 2)),
            "INV-GOV-004: parseWhisperFrame decodes valid v1 frames accurately",
        );
    } else |_| {
        ziguard.assert(
            f_pick >= 2,
            "INV-GOV-004: bad version, type, or non-numeric CID rejected",
        );
    }

    const m_pick = ziguard.anyRange(u8, 0, 2);
    const mcid = switch (m_pick) {
        0 => whisper.parseSelfManifestCid("[vm]\ncid = 4\n"),
        1 => whisper.parseSelfManifestCid("[other]\ncid = 4\n"),
        else => whisper.parseSelfManifestCid("[vm]\ncid = 1\n"),
    };
    ziguard.assert(
        (m_pick == 0 and mcid == 4) or (m_pick >= 1 and mcid == null),
        "INV-GOV-004: parseSelfManifestCid extracts only [vm] child CID >= 2",
    );

    ziguard.cover(f_pick == 0 and m_pick == 0);
    ziguard.cover(f_pick == 1 and m_pick == 1);
    ziguard.cover(f_pick == 2 and m_pick == 2);
    ziguard.cover(f_pick == 4);
}
