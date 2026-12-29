// Pure GAP-012 DMA passthrough and guest-role mutual-exclusion policy.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const RoleCommitInput = struct {
    cur_steward: bool,
    cur_standby: bool,
    cur_confidential: bool,
    parent_has_parent: bool,
    want_dma_trusted: bool,
    want_steward: bool,
    want_standby: bool,
    want_confidential: bool,
    hw_iommu_active: bool,
    charter_sealed_or_sealing: bool,
    tree_has_protected: bool,
    tree_has_unisolated_dma: bool,
};

pub const RoleCommitDecision = struct {
    allowed: bool,
    eff_dma_trusted: bool,
    eff_steward: bool,
    eff_standby: bool,
    eff_confidential: bool,
};

/// Pure GAP-012 DMA passthrough policy predicate: without an active hardware
/// RISC-V IOMMU, DMA passthrough is rejected whenever the charter is sealed or
/// sealing or any Confidential/Steward/Standby guest exists in the tree.
pub fn isDmaPolicyAllowed(
    hw_iommu_active: bool,
    charter_sealed_or_sealing: bool,
    tree_has_protected: bool,
) bool {
    return hw_iommu_active or (!charter_sealed_or_sealing and
        !tree_has_protected);
}

/// Pure GAP-012 guest-role mutual-exclusion evaluator used by
/// `tryCommitGuestRoles` before mutating any guest role bits.
pub fn evaluateGuestRoleCommit(in: RoleCommitInput) RoleCommitDecision {
    const eff_steward = in.cur_steward or in.want_steward;
    const eff_standby = in.cur_standby or
        (in.want_standby and !in.parent_has_parent);
    const eff_conf = in.cur_confidential or eff_steward or
        eff_standby or in.want_confidential;

    if (in.want_dma_trusted) {
        const dma_ok = isDmaPolicyAllowed(
            in.hw_iommu_active,
            in.charter_sealed_or_sealing,
            in.tree_has_protected,
        );
        if (eff_conf or !dma_ok) {
            return .{
                .allowed = false,
                .eff_dma_trusted = false,
                .eff_steward = eff_steward,
                .eff_standby = eff_standby,
                .eff_confidential = eff_conf,
            };
        }
    } else if (eff_conf and !in.hw_iommu_active and
        in.tree_has_unisolated_dma)
    {
        return .{
            .allowed = false,
            .eff_dma_trusted = false,
            .eff_steward = eff_steward,
            .eff_standby = eff_standby,
            .eff_confidential = eff_conf,
        };
    }

    return .{
        .allowed = true,
        .eff_dma_trusted = in.want_dma_trusted,
        .eff_steward = eff_steward,
        .eff_standby = eff_standby,
        .eff_confidential = eff_conf,
    };
}

test "GAP-012 role exclusion policy" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expect(!isDmaPolicyAllowed(false, true, false));
    try t.expect(!isDmaPolicyAllowed(false, false, true));
    try t.expect(isDmaPolicyAllowed(true, true, true));
    const dec = evaluateGuestRoleCommit(.{
        .cur_steward = false,
        .cur_standby = false,
        .cur_confidential = false,
        .parent_has_parent = false,
        .want_dma_trusted = true,
        .want_steward = false,
        .want_standby = false,
        .want_confidential = true,
        .hw_iommu_active = true,
        .charter_sealed_or_sealing = false,
        .tree_has_protected = false,
        .tree_has_unisolated_dma = false,
    });
    try t.expect(!dec.allowed);
}
