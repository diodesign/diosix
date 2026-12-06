// Charter Amendment & Anti-Ransomware Transition Invariant Verifier.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const charter_mod = @import("../charter.zig");
const crypto = @import("crypto.zig");

const ParsedCharter = charter_mod.ParsedCharter;

pub const AmendmentCheckResult = struct {
    allowed: bool,
    reason: []const u8,
};

fn okResult(reason: []const u8) AmendmentCheckResult {
    return .{ .allowed = true, .reason = reason };
}

fn denyResult(reason: []const u8) AmendmentCheckResult {
    return .{ .allowed = false, .reason = reason };
}

/// Deterministically verify that `proposed` is an authorized, invariant-safe
/// successor to `current`, vetoing ransomware attacks even if validly signed
/// by a compromised Principal key.
pub fn verifyCharterAmendment(
    current: *const ParsedCharter,
    proposed: *const ParsedCharter,
) AmendmentCheckResult {
    if (!std.mem.eql(u8, current.id(), proposed.id())) {
        return denyResult("Charter ID mismatch across amendment");
    }
    if (proposed.version <= current.version) {
        return denyResult("Amendment rejects version rollback or replay");
    }

    if (current.decodePrincipalPubkey()) |curr_pk| {
        if (!crypto.verifyCharterSignature(proposed, &curr_pk)) {
            return denyResult(
                "Invalid ML-DSA-87 Principal signature over amendment",
            );
        }
    } else if (proposed.hasPrincipalPubkey()) {
        if (!crypto.verifyCharterSignature(proposed, null)) {
            return denyResult("Invalid self-signed Principal signature");
        }
    }

    if (proposed.wipe_volumes) {
        return denyResult(
            "Ransomware guard: wipe_volumes prohibited in Mission update",
        );
    }
    if (current.forbid_unratified_encryption and proposed.encrypt_volumes) {
        return denyResult(
            "Ransomware guard: encrypt_volumes violates Charter invariants",
        );
    }

    if (current.require_quorum_for_volume_deletion and
        !proposed.require_quorum_for_volume_deletion)
    {
        return denyResult(
            "Cannot weaken [invariants] require_quorum_for_volume_deletion",
        );
    }
    if (proposed.volume_deletion_timelock_sec <
        current.volume_deletion_timelock_sec)
    {
        return denyResult(
            "Cannot weaken [invariants] volume_deletion_timelock_sec",
        );
    }
    if (proposed.max_simultaneous_unit_termination_pct >
        current.max_simultaneous_unit_termination_pct)
    {
        return denyResult(
            "Cannot raise max_simultaneous_unit_termination_pct",
        );
    }
    if (proposed.stake_quorum_pct < current.stake_quorum_pct) {
        return denyResult("Cannot reduce stake_quorum_pct threshold");
    }
    if (proposed.quorum_required < current.quorum_required) {
        return denyResult("Cannot reduce Steward quorum_required");
    }
    if (proposed.min_stewards < current.min_stewards) {
        return denyResult("Cannot reduce [invariants] min_stewards");
    }
    if (current.forbid_zero_replicas and !proposed.forbid_zero_replicas) {
        return denyResult("Cannot disable [invariants] forbid_zero_replicas");
    }
    if (current.forbid_unratified_encryption and
        !proposed.forbid_unratified_encryption)
    {
        return denyResult(
            "Cannot disable [invariants] forbid_unratified_encryption",
        );
    }

    for (current.units[0..current.unit_count]) |*u| {
        const pu_opt = proposed.findUnit(u.id());
        if (u.min_instances > 0) {
            if (pu_opt == null or pu_opt.?.min_instances == 0) {
                if (current.forbid_zero_replicas) {
                    return denyResult(
                        "Availability guard: cannot drop unit replicas to zero",
                    );
                }
            }
            if (pu_opt) |pu| {
                if (pu.min_instances < u.min_instances) {
                    const lost: u64 = u.min_instances - pu.min_instances;
                    const max_num: u64 = @as(u64, u.min_instances) *
                        @as(u64, current.max_simultaneous_unit_termination_pct);
                    if (lost * 100 > max_num) {
                        return denyResult(
                            "Violates max_simultaneous_unit_termination_pct",
                        );
                    }
                }
            }
        }
        if (u.forbid_volume_export) {
            if (pu_opt == null or !pu_opt.?.forbid_volume_export) {
                return denyResult(
                    "Violates [invariants.isolation] forbid_volume_export",
                );
            }
        }
        if (u.confidential_memory) {
            if (pu_opt == null or !pu_opt.?.confidential_memory) {
                return denyResult(
                    "Violates unit confidential_memory invariant",
                );
            }
        }
        if (!u.allow_wan_egress and
            (u.confidential_memory or u.forbid_volume_export))
        {
            if (pu_opt == null or pu_opt.?.allow_wan_egress) {
                return denyResult(
                    "Violates unit WAN isolation invariant",
                );
            }
        }
    }

    return okResult("Signature and all Constitutional invariants satisfied");
}

test "charter/amend: vetoes ransomware replica drop+encrypt, allows scale" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const common = @import("../common.zig");
    const seed: [crypto.PRIV_SEED_BYTES]u8 = @splat(0x44);
    var seed_hex: [crypto.PRIV_SEED_HEX_LEN]u8 = undefined;
    _ = common.bytesToHex(&seed, &seed_hex);

    const v1_raw =
        \\[charter]
        \\id = "dist-db"
        \\version = 1
        \\[invariants]
        \\max_simultaneous_unit_termination_pct = 34
        \\forbid_zero_replicas = true
        \\forbid_unratified_encryption = true
        \\[invariants.isolation."db"]
        \\forbid_volume_export = true
        \\[[units]]
        \\id = "db"
        \\instances = { min = 3, target = 3, max = 6 }
    ;
    const v1_s = try crypto.signCharterContent(
        t.allocator,
        v1_raw,
        &seed_hex,
        null,
    );
    defer t.allocator.free(v1_s);
    const v1 = try charter_mod.parseCharterToml(v1_s);

    // 1. Compromised owner ransomware attack (3 -> 0 + encrypt_volumes = true).
    const ransom_raw =
        \\[charter]
        \\id = "dist-db"
        \\version = 2
        \\[spec]
        \\encrypt_volumes = true
        \\[invariants]
        \\max_simultaneous_unit_termination_pct = 34
        \\forbid_zero_replicas = true
        \\forbid_unratified_encryption = true
        \\[invariants.isolation."db"]
        \\forbid_volume_export = true
        \\[[units]]
        \\id = "db"
        \\instances = { min = 0, target = 0, max = 6 }
    ;
    const ransom_s = try crypto.signCharterContent(
        t.allocator,
        ransom_raw,
        &seed_hex,
        null,
    );
    defer t.allocator.free(ransom_s);
    const ransom = try charter_mod.parseCharterToml(ransom_s);
    try t.expect(!verifyCharterAmendment(&v1, &ransom).allowed);

    // 2. Excess step-down (3 -> 1 = 66% > 34%).
    const step_bad_raw =
        \\[charter]
        \\id = "dist-db"
        \\version = 2
        \\[invariants]
        \\max_simultaneous_unit_termination_pct = 34
        \\forbid_zero_replicas = true
        \\forbid_unratified_encryption = true
        \\[invariants.isolation."db"]
        \\forbid_volume_export = true
        \\[[units]]
        \\id = "db"
        \\instances = { min = 1, target = 1, max = 6 }
    ;
    const sb_s = try crypto.signCharterContent(
        t.allocator,
        step_bad_raw,
        &seed_hex,
        null,
    );
    defer t.allocator.free(sb_s);
    const sb = try charter_mod.parseCharterToml(sb_s);
    try t.expect(!verifyCharterAmendment(&v1, &sb).allowed);

    // 3. Safe scale-up (3 -> 4) passes both signature and invariant checks.
    const good_raw =
        \\[charter]
        \\id = "dist-db"
        \\version = 2
        \\[invariants]
        \\max_simultaneous_unit_termination_pct = 34
        \\forbid_zero_replicas = true
        \\forbid_unratified_encryption = true
        \\[invariants.isolation."db"]
        \\forbid_volume_export = true
        \\[[units]]
        \\id = "db"
        \\instances = { min = 4, target = 4, max = 6 }
    ;
    const good_s = try crypto.signCharterContent(
        t.allocator,
        good_raw,
        &seed_hex,
        null,
    );
    defer t.allocator.free(good_s);
    const good = try charter_mod.parseCharterToml(good_s);
    try t.expect(verifyCharterAmendment(&v1, &good).allowed);

    // 4. Downgrading confidential_memory or WAN airgap is rejected.
    const cv1_raw =
        \\[charter]
        \\id = "vault-gov"
        \\version = 1
        \\[invariants]
        \\forbid_zero_replicas = true
        \\forbid_unratified_encryption = true
        \\[[units]]
        \\id = "vault"
        \\confidential_memory = true
        \\allow_wan_egress = false
        \\forbid_volume_export = true
        \\instances = { min = 1, target = 1, max = 2 }
    ;
    const cv1_s = try crypto.signCharterContent(
        t.allocator,
        cv1_raw,
        &seed_hex,
        null,
    );
    defer t.allocator.free(cv1_s);
    const cv1 = try charter_mod.parseCharterToml(cv1_s);

    const drop_conf_raw =
        \\[charter]
        \\id = "vault-gov"
        \\version = 2
        \\[invariants]
        \\forbid_zero_replicas = true
        \\forbid_unratified_encryption = true
        \\[[units]]
        \\id = "vault"
        \\confidential_memory = false
        \\allow_wan_egress = false
        \\forbid_volume_export = true
        \\instances = { min = 1, target = 1, max = 2 }
    ;
    const dc_s = try crypto.signCharterContent(
        t.allocator,
        drop_conf_raw,
        &seed_hex,
        null,
    );
    defer t.allocator.free(dc_s);
    const dc = try charter_mod.parseCharterToml(dc_s);
    try t.expect(!verifyCharterAmendment(&cv1, &dc).allowed);

    const open_wan_raw =
        \\[charter]
        \\id = "vault-gov"
        \\version = 2
        \\[invariants]
        \\forbid_zero_replicas = true
        \\forbid_unratified_encryption = true
        \\[[units]]
        \\id = "vault"
        \\confidential_memory = true
        \\allow_wan_egress = true
        \\forbid_volume_export = true
        \\instances = { min = 1, target = 1, max = 2 }
    ;
    const ow_s = try crypto.signCharterContent(
        t.allocator,
        open_wan_raw,
        &seed_hex,
        null,
    );
    defer t.allocator.free(ow_s);
    const ow = try charter_mod.parseCharterToml(ow_s);
    try t.expect(!verifyCharterAmendment(&cv1, &ow).allowed);
}
