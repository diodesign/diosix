// Negative-trap unit tests for coverage ledger rules and LayoutRoots parsing.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const cov = @import("../../coverage.zig");
const feat_model = @import("../../model.zig");
const proofs = @import("../../proofs.zig");

const StrMap = proofs.ast.StrMap;
const AssumeCounts = proofs.ast.AssumeCounts;

fn testLayout() cov.LayoutRoots {
    return .{
        .modules = .{
            .hypervisor_root = "hypervisor/main.zig",
            .interface_root = "hypervisor/interface/lib.zig",
            .emulation_root = "hypervisor/emulation/mod.zig",
            .metadata_root = "hypervisor/core/metadata.zig",
            .libdiosix_root = "tools/libdiosix/src/lib.zig",
            .libdiosix_c_abi = "tools/libdiosix/src/c_abi.zig",
            .ctl_root = "tools/diosix-ctl/src/main.zig",
        },
        .guest_shim = .{
            .root_source = "tools/guest-shim/src/main.zig",
        },
        .verify = .{
            .hypervisor_verify_root = "hypervisor/verify.zig",
            .shim_verify_root = "tools/guest-shim/src/verify.zig",
            .models_verify_root = "proofs/models/mod.zig",
        },
    };
}

test "coverage: rejects negative traps across boundaries, reach, fns, rules" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = std.testing;
    const layout = testLayout();

    // Allowlist rejects production `verify.zig` while allowing verify roots.
    var allow: StrMap(void) = .empty;
    try allow.put(arena, "scripts/lib/llm_mock.py", {});
    try t.expect(
        cov.verify.isTestOrSupportPath("hypervisor/verify.zig", layout, &allow),
    );
    try t.expect(cov.verify.isTestOrSupportPath(
        "tools/guest-shim/src/verify.zig",
        layout,
        &allow,
    ));
    try t.expect(
        cov.verify.isTestOrSupportPath("scripts/test_pqc.py", layout, &allow),
    );
    try t.expect(
        cov.verify.isTestOrSupportPath("scripts/bench_hv.py", layout, &allow),
    );
    try t.expect(
        cov.verify.isTestOrSupportPath("a/tests_ha.zig", layout, &allow),
    );
    try t.expect(cov.verify.isTestOrSupportPath(
        "scripts/lib/llm_mock.py",
        layout,
        &allow,
    ));
    try t.expect(!cov.verify.isTestOrSupportPath(
        "tools/diosix-ctl/src/vm/run/verify.zig",
        layout,
        &allow,
    ));

    var sources: StrMap([:0]const u8) = .empty;
    try sources.put(arena, "hypervisor/main.zig",
        \\const a = @import("core/a.zig");
        \\const b = @import("core/b.zig");
        \\pub fn entry() u32 { return a.used() + a.uncalled() + b.x(); }
    );
    try sources.put(arena, "hypervisor/verify.zig",
        \\pub const a = @import("core/a.zig");
        \\pub const b = @import("core/b.zig");
        \\pub const dead = @import("core/dead.zig");
    );
    try sources.put(arena, "hypervisor/core/a.zig",
        \\pub fn used() u32 { return 1; }
        \\pub fn uncalled() u32 { return 2; }
        \\pub fn omitted() u32 { return 3; }
    );
    try sources.put(arena, "hypervisor/core/b.zig",
        \\pub fn x() u32 { return 4; }
    );
    try sources.put(arena, "hypervisor/core/dead.zig",
        \\pub fn z() u32 { return 5; }
    );
    try sources.put(arena, "proofs/a.zig",
        \\const a = @import("hv").a;
        \\const d = @import("hv").dead;
        \\pub export fn proof_a() void { _ = a.used() + d.z(); }
    );

    const manifest: feat_model.FeatureManifest = .{
        .roots = &.{"f"},
        .tracked_dirs = &.{},
        .tracked_files = &.{},
        .matrix_path = "docs/support-matrix.md",
        .checked_docs = &.{},
        .features = &.{.{
            .id = "f",
            .name = "F",
            .layer = .m_mode,
            .status = .active,
            .assurance = .bounded_proof,
            .files = &.{
                "hypervisor/main.zig",
                "hypervisor/verify.zig",
                "hypervisor/core/a.zig",
                "hypervisor/core/b.zig",
                "hypervisor/core/dead.zig",
                "proofs/a.zig",
                "hypervisor/core/missing.zig",
            },
            .summary = "F.",
            .docs = &.{"docs/r.md"},
        }},
    };
    const pm: proofs.ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{.{
            .id = "p-a",
            .feature_id = "f",
            .tier = .fast,
            .root = "proofs/a.zig",
            .imports = &.{.hv},
            .input_dirs = &.{"proofs"},
            .expected_harnesses = &.{"proof_a"},
        }},
    };
    var docs: StrMap([]const feat_model.DocHeading) = .empty;
    try docs.put(
        arena,
        "docs/r.md",
        try feat_model.parseMarkdownHeadings(arena, "# R\n## Ok\n"),
    );

    const bad_cm: cov.CoverageManifest = .{
        .report_path = "docs/verification-coverage.md",
        .boundaries = &.{
            .{
                .id = "B1",
                .title = "T",
                .doc_anchor = "docs/r.md#missing",
                .insulation_proofs = &.{"no-such-proof"},
                .insulation_plan = "",
            },
            .{
                .id = "B1",
                .title = "",
                .doc_anchor = "docs/r.md",
                .insulation_plan = "Plan.",
            },
        },
        .files = &.{
            .{
                .path = "hypervisor/core/a.zig",
                .disposition = .proved_bounded,
                .proof_ids = &.{"p-a"},
                .covered_fns = &.{ "used", "uncalled", "phantom" },
            },
            .{
                .path = "hypervisor/core/b.zig",
                .disposition = .proved_bounded,
                .proof_ids = &.{"p-a"},
                .pure_types = true,
            },
            .{
                .path = "hypervisor/core/dead.zig",
                .disposition = .proved_bounded,
                .proof_ids = &.{"p-a"},
                .covered_fns = &.{"z"},
            },
            .{
                .path = "hypervisor/main.zig",
                .disposition = .test_or_support,
            },
            .{
                .path = "hypervisor/verify.zig",
                .disposition = .proof_harness,
            },
            .{
                .path = "proofs/a.zig",
                .disposition = .proved_bounded,
                .proof_ids = &.{"p-a"},
            },
            .{
                .path = "proofs/a.zig",
                .disposition = .proof_harness,
            },
            .{
                .path = "hypervisor/core/ghost.zig",
                .disposition = .unverifiable_boundary,
                .boundary_id = "NO-BOUNDARY",
            },
        },
    };
    var empty_assumes: StrMap(AssumeCounts) = .empty;
    const bad = try cov.verify.verifyCoverageModel(
        gpa,
        arena,
        manifest,
        pm,
        layout,
        bad_cm,
        &sources,
        &docs,
        &empty_assumes,
    );
    try t.expect(bad.errors.len >= 15);

    // LayoutRoots parses real layout.zon fields with ignore_unknown_fields.
    const sample_layout =
        \\.{
        \\    .min_zig_version = "0.17.0",
        \\    .modules = .{
        \\        .hypervisor_root = "hypervisor/main.zig",
        \\        .interface_root = "hypervisor/interface/lib.zig",
        \\        .emulation_root = "hypervisor/hardware/emulation/mod.zig",
        \\        .metadata_root = "hypervisor/core/metadata.zig",
        \\        .libdiosix_root = "tools/libdiosix/src/lib.zig",
        \\        .libdiosix_c_abi = "tools/libdiosix/src/c_abi.zig",
        \\        .ctl_root = "tools/diosix-ctl/src/main.zig",
        \\    },
        \\    .guest_shim = .{
        \\        .name = "shim.elf",
        \\        .root_source = "tools/guest-shim/src/main.zig",
        \\    },
        \\    .verify = .{
        \\        .proofs_zon = "build/proofs.zon",
        \\        .hypervisor_verify_root = "hypervisor/verify.zig",
        \\        .shim_verify_root = "tools/guest-shim/src/verify.zig",
        \\        .models_verify_root = "proofs/models/mod.zig",
        \\    },
        \\}
    ;
    var diag: std.zon.parse.Diagnostics = undefined;
    const parsed_layout = try std.zon.parse.fromSlice(cov.LayoutRoots, .{
        .gpa = gpa,
        .arena = arena,
        .source = sample_layout,
        .diagnostics = &diag,
        .ignore_unknown_fields = true,
    });
    try t.expectEqualStrings(
        "hypervisor/main.zig",
        parsed_layout.modules.hypervisor_root,
    );
    try t.expectEqualStrings(
        "proofs/models/mod.zig",
        parsed_layout.verify.models_verify_root,
    );
}
