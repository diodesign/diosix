// Formal verification proofs for Andon trap mapping, taxonomy, & rate limits.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const api = ctl.api;
const tw = ctl.tripwire;
const andon = tw.andon;
const rl_mod = andon.ledger.rot.rate_limit;
const taxonomy = tw.siem.taxonomy;

pub const panic = ziguard.panic;

pub export fn proof_tripwire_trap_code_and_taxonomy() void {
    // 1. M-mode trap code mapping is total and fails closed on unknown codes.
    const code = ziguard.any(u32);
    const kind = andon.trapKindFromCode(code);
    const low: u8 = @truncate(code & 0xff);
    const Trap = api.SecurityTrapKind;
    const exp_kind: andon.TripwireKind = switch (low) {
        @backingInt(Trap.stage2_guard_fault) => .stage2_guard_fault,
        @backingInt(Trap.l2_frame_spoof) => .l2_frame_spoof,
        @backingInt(Trap.upward_port_probe) => .upward_port_probe,
        @backingInt(Trap.east_west_lateral_scan) => .east_west_lateral_scan,
        else => .sbi_privilege_violation,
    };
    ziguard.assert(
        kind == exp_kind,
        "INV-TWR-001: trapKindFromCode total & unknown codes fail closed",
    );

    // 2. DSX-084: waitEvent flags carry both NOHANG & SECURITY_TRAP_FLAG.
    const wf = andon.securityTrapWaitFlags();
    ziguard.assert(
        (wf & api.WAIT_EVENT_FLAG_NOHANG) != 0 and
            (wf & api.WAIT_EVENT_SECURITY_TRAP_FLAG) != 0,
        "INV-TWR-002: security trap drain passes flags in flags field",
    );

    // 3. SIEM taxonomy covers every TripwireKind with valid OCSF/syslog/CEF.
    const all_kinds = std.enums.values(andon.TripwireKind);
    const k_idx = ziguard.anyRange(usize, 0, all_kinds.len - 1);
    const tk = all_kinds[k_idx];
    const meta = taxonomy.classifyKind(tk);
    ziguard.assert(
        meta.ocsf_severity_id >= 1 and meta.ocsf_severity_id <= 5 and
            meta.syslog_severity <= 7 and
            meta.cef_severity >= 1 and meta.cef_severity <= 10 and
            meta.finding_title.len > 0 and
            meta.mitre_attack_id.len > 1 and meta.mitre_attack_id[0] == 'T' and
            meta.mitre_atlas_id.len > 5,
        "INV-TWR-003: every TripwireKind maps to valid OCSF/syslog/CEF/MITRE",
    );
    switch (tk) {
        .canary_token_used,
        .canary_prompt_exfil,
        .parent_secret_exfil,
        .sbi_privilege_violation,
        .l2_frame_spoof,
        .upward_port_probe,
        .guest_canary_tamper,
        .decoy_vm_interaction,
        .dns_canary_hit,
        .dns_secret_exfil,
        => {
            ziguard.assert(
                meta.ocsf_severity_id == 5 and meta.syslog_severity == 2,
                "INV-TWR-003: critical security traps always map to Critical",
            );
        },
        else => {},
    }

    ziguard.cover(kind == .stage2_guard_fault);
    ziguard.cover(kind == .l2_frame_spoof);
    ziguard.cover(kind == .east_west_lateral_scan);
    ziguard.cover(low > 10 and kind == .sbi_privilege_violation);
    ziguard.cover(meta.ocsf_severity_id == 5);
    ziguard.cover(meta.ocsf_severity_id == 3);
}

pub export fn proof_tripwire_rate_limiter_isolation() void {
    var rl = rl_mod.BoundedPerCidRateLimiter(2, 2){};
    const cid_a = ziguard.anyRange(usize, 2, 100);
    const cid_b = ziguard.anyRange(usize, 2, 100);
    // ASSUME(precondition): Distinct child CIDs test sibling alert isolation.
    ziguard.assume(cid_a != cid_b);

    const win_start = ziguard.any(i64);
    const now_mono = ziguard.any(i64);
    const tot_before = ziguard.anyRange(
        usize,
        0,
        rl_mod.MAX_CID_NON_JAIL_PER_WIN,
    );
    const dup_before = ziguard.anyRange(
        usize,
        0,
        rl_mod.MAX_DUP_NON_JAIL_PER_WIN,
    );
    const ovf_before = ziguard.any(bool);

    const ev_path = "ev";
    const k_name = "k1";
    const p_hash = std.hash.Wyhash.hash(0, ev_path);
    const k_hash = std.hash.Wyhash.hash(1, k_name);

    rl.slots[0] = .{
        .active = true,
        .path_hash = p_hash,
        .cid = cid_a,
        .window_start = win_start,
        .total_count = tot_before,
        .overflow_emitted = ovf_before,
        .kinds = .{
            .{ .kind_hash = k_hash, .count = dup_before },
            .{},
        },
    };
    rl.slots[1] = .{
        .active = true,
        .path_hash = p_hash,
        .cid = cid_b,
        .window_start = win_start,
        .total_count = 0,
        .overflow_emitted = false,
    };

    const expired = now_mono < win_start or
        (now_mono -| win_start) >= rl_mod.NON_JAIL_WINDOW_SEC;
    const dec_a = rl.checkUnlocked(now_mono, ev_path, cid_a, k_name);

    if (expired) {
        ziguard.assert(
            dec_a == .allow and rl.slots[0].total_count == 1 and
                !rl.slots[0].overflow_emitted,
            "INV-TWR-004: expired window resets per-CID counters cleanly",
        );
    } else if (tot_before >= rl_mod.MAX_CID_NON_JAIL_PER_WIN or
        dup_before >= rl_mod.MAX_DUP_NON_JAIL_PER_WIN)
    {
        const exp_dec: rl_mod.RateLimitDecision = if (!ovf_before)
            .overflow_summary
        else
            .drop;
        ziguard.assert(
            dec_a == exp_dec and rl.slots[0].overflow_emitted,
            "INV-TWR-004: saturated CID emits 1 overflow_summary then drops",
        );
    } else {
        ziguard.assert(
            dec_a == .allow and rl.slots[0].total_count == tot_before + 1,
            "INV-TWR-004: under-limit non-jail event allowed & counted",
        );
    }

    // Sibling cid_b MUST remain unaffected by cid_a's saturation.
    const dec_b = rl.checkUnlocked(now_mono, ev_path, cid_b, k_name);
    ziguard.assert(
        dec_b == .allow,
        "INV-TWR-004: noisy CID saturation never suppresses sibling CID",
    );

    ziguard.cover(expired);
    ziguard.cover(!expired and dec_a == .allow);
    ziguard.cover(!expired and dec_a == .overflow_summary);
    ziguard.cover(!expired and dec_a == .drop);
}
