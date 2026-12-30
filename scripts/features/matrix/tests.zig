// Unit tests for deterministic support-matrix Markdown rendering.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const model = @import("../model.zig");
const proofs = @import("../proofs.zig");
const coverage = @import("../coverage.zig");
const matrix = @import("../matrix.zig");

const FeatureManifest = model.FeatureManifest;
const ProofsManifest = proofs.ProofsManifest;
const CoverageSummary = coverage.CoverageSummary;

fn expectHas(haystack: []const u8, needle: []const u8) !void {
    try std.testing.expect(std.mem.indexOf(u8, haystack, needle) != null);
}

test "matrix: renders links, assurance, proof counts, and coverage summary" {
    const gpa = std.testing.allocator;

    const manifest: FeatureManifest = .{
        .roots = &.{"boot-entry"},
        .tracked_dirs = &.{},
        .tracked_files = &.{"hypervisor/main.zig"},
        .matrix_path = "docs/support-matrix.md",
        .checked_docs = &.{"docs/architecture.md"},
        .features = &.{
            .{
                .id = "boot-entry",
                .name = "Boot entry",
                .layer = .m_mode,
                .status = .active,
                .assurance = .bounded_proof,
                .files = &.{
                    "hypervisor/main.zig",
                    "proofs/hypervisor/core/physmem/regions.zig",
                },
                .summary = "Boots\nthe hypervisor.",
                .docs = &.{
                    "docs/architecture.md#core",
                    "README.md#quickstart",
                },
            },
            .{
                .id = "unused-tree",
                .name = "Unused tree",
                .layer = .m_mode,
                .status = .unintegrated,
                .files = &.{"hypervisor/core/dsa/rbtree.zig"},
                .summary = "No callers.",
            },
        },
    };

    const md_null = try matrix.renderSupportMatrix(
        gpa,
        manifest,
        null,
        null,
        "build/features.zon",
        "scripts/features.zig",
    );
    defer gpa.free(md_null);
    try expectHas(md_null, "[`main.zig`](../hypervisor/main.zig)");
    try expectHas(md_null, "[`architecture.md`](architecture.md#core)");
    try expectHas(md_null, "[`README.md`](../README.md#quickstart)");
    try expectHas(
        md_null,
        "| **Total** | **1** | **0** | **1** | **1** | **0** | **3** |",
    );
    try expectHas(md_null, "| Active | Bounded proof | \xe2\x80\x94 |");

    const pm: ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{.{
            .id = "regions",
            .feature_id = "boot-entry",
            .tier = .fast,
            .root = "proofs/hypervisor/core/physmem/regions.zig",
            .imports = &.{.hv},
            .input_dirs = &.{"proofs"},
            .expected_harnesses = &.{ "proof_a", "proof_b", "proof_c" },
        }},
    };
    const md_pm = try matrix.renderSupportMatrix(
        gpa,
        manifest,
        pm,
        null,
        "build/features.zon",
        "scripts/features.zig",
    );
    defer gpa.free(md_pm);
    try expectHas(
        md_pm,
        "| **Total** | **1** | **0** | **1** | **1** | **3** | **3** |",
    );
    try expectHas(
        md_pm,
        "Bounded proof | Tier-1: [`regions.zig`]" ++
            "(../proofs/hypervisor/core/physmem/regions.zig) (3)",
    );

    var cs: CoverageSummary = .{
        .report_path = "docs/verification-coverage.md",
    };
    cs.by_layer[CoverageSummary.layerIndex(.m_mode)] = .{
        .proved_bounded = 1,
        .deferred_provable = 1,
    };
    cs.totals = cs.by_layer[CoverageSummary.layerIndex(.m_mode)];
    const md_cov = try matrix.renderSupportMatrix(
        gpa,
        manifest,
        pm,
        &cs,
        "build/features.zon",
        "scripts/features.zig",
    );
    defer gpa.free(md_cov);
    try expectHas(
        md_cov,
        "[Formal verification coverage](verification-coverage.md)",
    );
    try expectHas(
        md_cov,
        "| **Total** | **1** | **0** | **1** | **1** | **1 / 2** | " ++
            "**3** | **3** |",
    );
}
