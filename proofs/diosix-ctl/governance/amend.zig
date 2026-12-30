// Formal verification proof for anti-ransomware Charter amendment monotonicity.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const charter = ctl.charter;

pub const panic = ziguard.panic;

fn initBaseCharter(ch: *charter.ParsedCharter, id_ch: u8) void {
    ch.id_buf[0] = 'c';
    ch.id_buf[1] = id_ch;
    ch.id_len = 2;
    ch.principal_pubkey_len = 0;
    ch.signature_len = 0;
    ch.unit_count = 1;
    ch.units[0].id_buf[0] = 'u';
    ch.units[0].id_len = 1;
    ch.units[0].packages_len = 0;
    ch.units[0].skills_len = 0;
    ch.bundle_file_count = 0;
}

pub export fn proof_charter_amendment_anti_ransomware() void {
    var cur: charter.ParsedCharter = undefined;
    var prop: charter.ParsedCharter = undefined;
    initBaseCharter(&cur, '1');
    const same_id = ziguard.any(bool);
    initBaseCharter(&prop, if (same_id) '1' else '2');

    cur.version = ziguard.anyRange(u32, 1, 10);
    prop.version = ziguard.anyRange(u32, 1, 10);
    prop.wipe_volumes = ziguard.any(bool);
    prop.encrypt_volumes = ziguard.any(bool);

    cur.forbid_unratified_encryption = ziguard.any(bool);
    prop.forbid_unratified_encryption = ziguard.any(bool);
    cur.forbid_zero_replicas = ziguard.any(bool);
    prop.forbid_zero_replicas = ziguard.any(bool);
    cur.require_quorum_for_volume_deletion = ziguard.any(bool);
    prop.require_quorum_for_volume_deletion = ziguard.any(bool);
    cur.volume_deletion_timelock_sec = ziguard.any(u32);
    prop.volume_deletion_timelock_sec = ziguard.any(u32);
    cur.max_simultaneous_unit_termination_pct = ziguard.anyRange(u8, 0, 100);
    prop.max_simultaneous_unit_termination_pct = ziguard.anyRange(u8, 0, 100);
    cur.stake_quorum_pct = ziguard.anyRange(u8, 1, 100);
    prop.stake_quorum_pct = ziguard.anyRange(u8, 1, 100);
    cur.quorum_required = ziguard.anyRange(u16, 1, 10);
    prop.quorum_required = ziguard.anyRange(u16, 1, 10);
    cur.min_stewards = ziguard.anyRange(u16, 1, 10);
    prop.min_stewards = ziguard.anyRange(u16, 1, 10);
    cur.max_host_stake_pages = ziguard.any(u64);
    prop.max_host_stake_pages = ziguard.any(u64);

    cur.units[0].min_instances = ziguard.anyRange(u16, 0, 6);
    prop.units[0].min_instances = ziguard.anyRange(u16, 0, 6);
    cur.units[0].forbid_volume_export = ziguard.any(bool);
    prop.units[0].forbid_volume_export = ziguard.any(bool);
    cur.units[0].confidential_memory = ziguard.any(bool);
    prop.units[0].confidential_memory = ziguard.any(bool);
    cur.units[0].allow_wan_egress = ziguard.any(bool);
    prop.units[0].allow_wan_egress = ziguard.any(bool);

    cur.principal_contract.llm_provider_configured = ziguard.any(bool);
    prop.principal_contract.llm_provider_configured = ziguard.any(bool);
    cur.principal_contract.min_daily_tokens = ziguard.any(u64);
    prop.principal_contract.min_daily_tokens = ziguard.any(u64);
    cur.principal_contract.min_daily_budget_usd_micros = ziguard.any(u64);
    prop.principal_contract.min_daily_budget_usd_micros = ziguard.any(u64);

    const res = charter.verifyCharterAmendmentInvariants(&cur, &prop);

    if (res.allowed) {
        ziguard.assert(
            same_id and prop.version > cur.version,
            "INV-GOV-005: amendment requires matching ID & strict version bump",
        );
        ziguard.assert(
            !prop.wipe_volumes and
                !(cur.forbid_unratified_encryption and prop.encrypt_volumes),
            "INV-GOV-005: amendment vetoes wipe_volumes & unratified encrypt",
        );
        ziguard.assert(
            (!cur.require_quorum_for_volume_deletion or
                prop.require_quorum_for_volume_deletion) and
                prop.volume_deletion_timelock_sec >=
                    cur.volume_deletion_timelock_sec and
                prop.max_simultaneous_unit_termination_pct <=
                    cur.max_simultaneous_unit_termination_pct and
                prop.stake_quorum_pct >= cur.stake_quorum_pct and
                prop.quorum_required >= cur.quorum_required and
                prop.min_stewards >= cur.min_stewards and
                prop.max_host_stake_pages <= cur.max_host_stake_pages and
                (!cur.forbid_zero_replicas or prop.forbid_zero_replicas) and
                (!cur.forbid_unratified_encryption or
                    prop.forbid_unratified_encryption),
            "INV-GOV-005: amendment never weakens constitutional invariants",
        );
        ziguard.assert(
            (!cur.units[0].forbid_volume_export or
                prop.units[0].forbid_volume_export) and
                (!cur.units[0].confidential_memory or
                    prop.units[0].confidential_memory) and
                (cur.units[0].allow_wan_egress or
                    !prop.units[0].allow_wan_egress),
            "INV-GOV-005: amendment never weakens unit isolation flags",
        );
        if (cur.units[0].min_instances > 0) {
            ziguard.assert(
                !(prop.units[0].min_instances == 0 and
                    cur.forbid_zero_replicas),
                "INV-GOV-005: forbid_zero_replicas blocks dropping min to 0",
            );
            if (prop.units[0].min_instances < cur.units[0].min_instances) {
                const lost: u64 =
                    cur.units[0].min_instances - prop.units[0].min_instances;
                const cap: u64 = @as(u64, cur.units[0].min_instances) *
                    @as(u64, cur.max_simultaneous_unit_termination_pct);
                ziguard.assert(
                    lost * 100 <= cap,
                    "INV-GOV-005: replica stepdown obeys max_termination_pct",
                );
            }
        }
        ziguard.assert(
            (!cur.principal_contract.llm_provider_configured or
                prop.principal_contract.llm_provider_configured) and
                prop.principal_contract.min_daily_tokens >=
                    cur.principal_contract.min_daily_tokens and
                prop.principal_contract.min_daily_budget_usd_micros >=
                    cur.principal_contract.min_daily_budget_usd_micros,
            "INV-GOV-005: amendment never weakens principal contract floors",
        );
    }

    ziguard.cover(res.allowed);
    ziguard.cover(!res.allowed and prop.version <= cur.version);
    ziguard.cover(!res.allowed and prop.wipe_volumes);
    ziguard.cover(!res.allowed and cur.forbid_unratified_encryption and
        prop.encrypt_volumes);
    ziguard.cover(!res.allowed and cur.units[0].confidential_memory and
        !prop.units[0].confidential_memory);
}
