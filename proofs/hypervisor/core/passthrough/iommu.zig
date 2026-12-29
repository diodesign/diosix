// Formal verification proofs for IOMMU MMIO range math, forbidden/allowlist
// enforcement, and GAP-012 guest-role mutual exclusion
// (`mmode-device-passthrough`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const hv = @import("hv");
const hal = hv.hal;
const iommu = hv.passthrough_iommu;

pub const diosix_proof_harness = true;
pub const panic = ziguard.panic;

pub export fn proof_iommu_range_math_and_gap012_policy() void {
    // 1. rangesOverlap symmetry, reflexivity, zero-size, and saturating spec.
    const a_s = ziguard.any(u64);
    const a_n = ziguard.any(u64);
    const b_s = ziguard.any(u64);
    const b_n = ziguard.any(u64);

    const ov_ab = iommu.rangesOverlap(a_s, a_n, b_s, b_n);
    const ov_ba = iommu.rangesOverlap(b_s, b_n, a_s, a_n);
    ziguard.assert(
        ov_ab == ov_ba,
        "INV-PAS-001: rangesOverlap is symmetric for all u64 spans",
    );
    if (a_n == 0 or b_n == 0) {
        ziguard.assert(
            !ov_ab,
            "INV-PAS-001: empty MMIO range never overlaps any span",
        );
    } else {
        ziguard.assert(
            iommu.rangesOverlap(a_s, a_n, a_s, a_n),
            "INV-PAS-001: non-empty range always overlaps itself",
        );
    }

    // 2. alignMmioOutward page alignment and outward-coverage guarantee.
    const base = ziguard.any(u64);
    const size = ziguard.any(u64);
    const aligned = iommu.alignMmioOutward(base, size);
    if (size == 0) {
        ziguard.assert(
            aligned == null,
            "INV-PAS-002: alignMmioOutward returns null on zero size",
        );
    } else if (aligned) |r| {
        const raw_end = base +| size;
        const r_end = std.math.add(u64, r.base, r.size) catch null;
        ziguard.assert(
            (r.base & 0xfff) == 0 and r.size > 0 and r_end != null,
            "INV-PAS-002: outward-aligned range is 4 KiB base-aligned & valid",
        );
        ziguard.assert(
            r.base <= base and r_end.? >= raw_end,
            "INV-PAS-002: outward-aligned range fully covers [base, base+size)",
        );
        if (raw_end <= std.math.maxInt(u64) - 0xfff) {
            ziguard.assert(
                (r.size & 0xfff) == 0,
                "INV-PAS-002: non-saturating outward range is page-aligned",
            );
        }
    }

    // 3. Exhaustive GAP-012 guest-role mutual exclusion over all 12 booleans.
    const in = iommu.RoleCommitInput{
        .cur_steward = ziguard.any(bool),
        .cur_standby = ziguard.any(bool),
        .cur_confidential = ziguard.any(bool),
        .parent_has_parent = ziguard.any(bool),
        .want_dma_trusted = ziguard.any(bool),
        .want_steward = ziguard.any(bool),
        .want_standby = ziguard.any(bool),
        .want_confidential = ziguard.any(bool),
        .hw_iommu_active = ziguard.any(bool),
        .charter_sealed_or_sealing = ziguard.any(bool),
        .tree_has_protected = ziguard.any(bool),
        .tree_has_unisolated_dma = ziguard.any(bool),
    };
    const dec = iommu.evaluateGuestRoleCommit(in);

    if (dec.eff_steward or dec.eff_standby) {
        ziguard.assert(
            dec.eff_confidential,
            "INV-PAS-003: Steward and Standby roles always imply Confidential",
        );
    }
    if (in.parent_has_parent and !in.cur_standby) {
        ziguard.assert(
            !dec.eff_standby,
            "INV-PAS-003: non-root parent cannot promote child to Standby",
        );
    }
    if (dec.allowed) {
        ziguard.assert(
            !(dec.eff_dma_trusted and dec.eff_confidential),
            "INV-PAS-003: DMA_TRUSTED and Confidential are mutually exclusive",
        );
        if (!in.hw_iommu_active and dec.eff_dma_trusted) {
            ziguard.assert(
                !in.charter_sealed_or_sealing and !in.tree_has_protected,
                "INV-PAS-003: unisolated DMA blocked by charter/protected VM",
            );
        }
        if (!in.hw_iommu_active and dec.eff_confidential) {
            ziguard.assert(
                !in.tree_has_unisolated_dma,
                "INV-PAS-003: Confidential blocked while unisolated DMA exists",
            );
        }
    } else {
        ziguard.assert(
            !dec.eff_dma_trusted,
            "INV-PAS-003: rejected role commit never grants DMA_TRUSTED",
        );
    }

    const dma_ok = iommu.isDmaPolicyAllowed(
        in.hw_iommu_active,
        in.charter_sealed_or_sealing,
        in.tree_has_protected,
    );
    if (!in.hw_iommu_active and
        (in.charter_sealed_or_sealing or in.tree_has_protected))
    {
        ziguard.assert(
            !dma_ok,
            "INV-PAS-003: isDmaPolicyAllowed fails closed without IOMMU",
        );
    }

    ziguard.cover(ov_ab);
    ziguard.cover(!ov_ab and a_n > 0 and b_n > 0);
    ziguard.cover(aligned != null);
    ziguard.cover(aligned == null);
    ziguard.cover(dec.allowed and dec.eff_dma_trusted and !in.hw_iommu_active);
    ziguard.cover(dec.allowed and dec.eff_confidential);
    ziguard.cover(!dec.allowed and in.want_dma_trusted);
    ziguard.cover(!dec.allowed and !in.want_dma_trusted);
}

pub export fn proof_iommu_forbidden_and_fdt_allowlist() void {
    hal.proof.initHavoc();
    iommu.resetForTest();

    // 1. Default TPM TIS MMIO aperture is always forbidden.
    const q_pa = ziguard.any(u64);
    const q_sz = ziguard.any(u64);
    const tpm_hit = iommu.rangesOverlap(
        q_pa,
        q_sz,
        iommu.TPM_TIS_MMIO_BASE,
        iommu.TPM_TIS_MMIO_SIZE,
    );
    const forb_base_only = iommu.overlapsRegisteredForbidden(q_pa, q_sz);
    ziguard.assert(
        forb_base_only == tpm_hit,
        "INV-PAS-004: TPM TIS MMIO is unconditionally forbidden",
    );

    // 2. Registered forbidden range & hardware IOMMU block are enforced.
    const f_base = ziguard.anyRange(u64, 0x0100_0000, 0x0200_0000);
    const f_sz = ziguard.anyRange(u64, 1, 0x2000);
    iommu.registerHostForbiddenMmio(f_base, f_sz);
    const f_al = iommu.alignMmioOutward(f_base, f_sz).?;
    const iommu_base: usize = 0x0301_0000;
    iommu.registerHardwareIommu(iommu_base, 0x1000);

    const forb_after = iommu.overlapsRegisteredForbidden(q_pa, q_sz);
    const exp_forb = tpm_hit or
        iommu.rangesOverlap(q_pa, q_sz, f_al.base, f_al.size) or
        iommu.rangesOverlap(q_pa, q_sz, iommu_base, 0x1000);
    ziguard.assert(
        forb_after == exp_forb,
        "INV-PAS-004: overlapsRegisteredForbidden matches TPM + registered set",
    );

    // 3. Empty active allowlist fails closed for every query.
    iommu.activateFdtAllowlist();
    ziguard.assert(
        !iommu.isAllowedByFdtAllowlist(q_pa, q_sz),
        "INV-PAS-005: empty activated FDT allowlist fails closed",
    );

    // 4. Registering one assignable region allows only contained spans and
    // rejects u64 addition overflow.
    const a_base = ziguard.anyRange(u64, 0x1000_0000, 0x2000_0000);
    const a_sz = ziguard.anyRange(u64, 1, 0x4000);
    iommu.registerAssignableMmio(a_base, a_sz);
    const a_al = iommu.alignMmioOutward(a_base, a_sz).?;

    const allowed = iommu.isAllowedByFdtAllowlist(q_pa, q_sz);
    const q_end = std.math.add(u64, q_pa, q_sz) catch null;
    const exp_allow = q_end != null and
        q_pa >= a_al.base and q_end.? <= a_al.base + a_al.size;
    ziguard.assert(
        allowed == exp_allow,
        "INV-PAS-005: FDT allowlist permits iff [pa, pa+sz) fits inside region",
    );

    hal.proof.assertQuiescent();

    ziguard.cover(tpm_hit);
    ziguard.cover(forb_after and !tpm_hit);
    ziguard.cover(!forb_after and q_sz > 0);
    ziguard.cover(allowed and q_sz > 0);
    ziguard.cover(!allowed and q_end == null);
    ziguard.cover(!allowed and q_end != null and q_sz > 0);
}
