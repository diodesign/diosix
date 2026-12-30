// Unit tests for coverage ledger validation, selective reach, `pub fn`
// accounting, and report rendering.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const cov = @import("../coverage.zig");
const feat_model = @import("../model.zig");
const proofs = @import("../proofs.zig");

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

fn expectContains(haystack: []const u8, needle: []const u8) !void {
    try std.testing.expect(std.mem.indexOf(u8, haystack, needle) != null);
}

test "coverage: selective proof reach, prod wiring, fns, and report render" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = std.testing;
    const layout = testLayout();

    var sources: StrMap([:0]const u8) = .empty;
    try sources.put(arena, "hypervisor/main.zig",
        \\const core = @import("core/math.zig");
        \\const abi = @import("interface");
        \\const hal = @import("core/hal.zig");
        \\const test_only = @import("core/tests/extra.zig");
        \\pub fn entry() u32 {
        \\    return core.pubTop(1) + abi.types.VER + hal.op();
        \\}
        \\test { _ = test_only; _ = @import("core/orphan.zig"); }
    );
    try sources.put(arena, "hypervisor/verify.zig",
        \\pub const math = @import("core/math.zig");
        \\pub const unused = @import("core/unused.zig");
        \\pub const orphan = @import("core/orphan.zig");
    );
    try sources.put(arena, "hypervisor/core/hal.zig",
        \\const backend: enum { native, mock, proof } = .native;
        \\const impl = switch (backend) {
        \\    .native => @import("hal/native.zig"),
        \\    .mock => @import("hal/mock.zig"),
        \\    .proof => @import("hal/proof.zig"),
        \\};
        \\pub fn op() u32 { return impl.raw(); }
    );
    try sources.put(arena, "hypervisor/core/hal/native.zig",
        \\pub fn raw() u32 { return 1; }
    );
    try sources.put(arena, "hypervisor/core/hal/mock.zig",
        \\pub fn raw() u32 { return 2; }
    );
    try sources.put(arena, "hypervisor/core/hal/proof.zig",
        \\pub fn raw() u32 { return 3; }
    );
    try sources.put(arena, "hypervisor/core/math.zig",
        \\const PrivHelper = struct {
        \\    pub fn privateIgnored() u32 { return 0; }
        \\};
        \\const ExposedPriv = struct {
        \\    pub fn aliasedFn() u32 { return 9; }
        \\};
        \\pub const Exposed = ExposedPriv;
        \\pub const Outer = struct {
        \\    pub const Inner = struct {
        \\        pub fn nestedViaHelper() u32 { return 4; }
        \\    };
        \\};
        \\pub fn RbTree(comptime T: type) type {
        \\    return struct {
        \\        pub fn insert(v: T) T { return v; }
        \\    };
        \\}
        \\fn midHelper() u32 { return Outer.Inner.nestedViaHelper(); }
        \\pub fn pubTop(x: u32) u32 {
        \\    return x + midHelper() + Exposed.aliasedFn();
        \\}
        \\pub fn deferredFn() u32 { return 0; }
        \\pub fn hwBoundaryFn() u32 { return 0; }
        \\test { _ = PrivHelper.privateIgnored(); }
    );
    try sources.put(arena, "hypervisor/core/unused.zig",
        \\pub fn neverReached() u32 { return 7; }
    );
    try sources.put(arena, "hypervisor/core/orphan.zig",
        \\pub fn deadProd() u32 { return 8; }
    );
    try sources.put(arena, "hypervisor/core/tests/extra.zig",
        \\pub const X = 1;
    );
    try sources.put(arena, "hypervisor/interface/lib.zig",
        \\pub const types = @import("types.zig");
    );
    try sources.put(arena, "hypervisor/interface/types.zig",
        \\pub const VER: u32 = 1;
        \\pub fn Doc(comptime T: type) type {
        \\    return struct { val: T };
        \\}
    );
    try sources.put(arena, "proofs/models/mod.zig",
        \\pub const helper = @import("helper.zig");
    );
    try sources.put(arena, "proofs/models/helper.zig",
        \\pub fn Harness(comptime hv: type) type {
        \\    const m = hv.math;
        \\    return struct {
        \\        pub fn run(x: u32) u32 {
        \\            const T = m.RbTree(u32);
        \\            return m.pubTop(T.insert(x));
        \\        }
        \\    };
        \\}
    );
    try sources.put(arena, "proofs/math.zig",
        \\const hv = @import("hv");
        \\const H = @import("models").helper.Harness(hv);
        \\const abi = @import("interface").types;
        \\pub export fn proof_m() void {
        \\    _ = H.run(abi.VER);
        \\}
    );

    const manifest: feat_model.FeatureManifest = .{
        .roots = &.{"f-hv"},
        .tracked_dirs = &.{},
        .tracked_files = &.{},
        .matrix_path = "docs/support-matrix.md",
        .checked_docs = &.{},
        .features = &.{
            .{
                .id = "f-hv",
                .name = "HV",
                .layer = .m_mode,
                .status = .active,
                .assurance = .bounded_proof,
                .files = &.{
                    "hypervisor/main.zig",
                    "hypervisor/verify.zig",
                    "hypervisor/core/hal.zig",
                    "hypervisor/core/hal/native.zig",
                    "hypervisor/core/hal/mock.zig",
                    "hypervisor/core/hal/proof.zig",
                    "hypervisor/core/math.zig",
                    "hypervisor/core/unused.zig",
                    "hypervisor/core/orphan.zig",
                    "hypervisor/core/tests/extra.zig",
                    "proofs/models/mod.zig",
                    "proofs/models/helper.zig",
                    "proofs/math.zig",
                },
                .summary = "HV.",
                .docs = &.{"docs/roadmap.md"},
            },
            .{
                .id = "f-abi",
                .name = "ABI",
                .layer = .interface,
                .status = .active,
                .assurance = .bounded_proof,
                .files = &.{
                    "hypervisor/interface/lib.zig",
                    "hypervisor/interface/types.zig",
                },
                .summary = "ABI.",
                .docs = &.{"docs/roadmap.md"},
            },
        },
    };

    const pm: proofs.ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{.{
            .id = "p-math",
            .feature_id = "f-hv",
            .tier = .fast,
            .root = "proofs/math.zig",
            .imports = &.{ .hv, .interface, .models },
            .input_dirs = &.{"proofs"},
            .expected_harnesses = &.{"proof_m"},
        }},
    };

    var docs: StrMap([]const feat_model.DocHeading) = .empty;
    try docs.put(
        arena,
        "docs/roadmap.md",
        try feat_model.parseMarkdownHeadings(
            arena,
            "# Roadmap\n## Hardware assembly boundary\n",
        ),
    );

    const cm: cov.CoverageManifest = .{
        .report_path = "docs/verification-coverage.md",
        .boundaries = &.{.{
            .id = "BOUNDARY-001",
            .title = "Inline RV64 assembly",
            .doc_anchor = "docs/roadmap.md#hardware-assembly-boundary",
            .insulation_proofs = &.{"p-math"},
            .insulation_plan = "Keep CSR wrappers minimal and insulated.",
        }},
        .files = &.{
            .{
                .path = "hypervisor/main.zig",
                .disposition = .deferred_provable,
                .stage = .stage2_zig_depth,
                .priority = .p0_tcb,
                .reason = "Pending boot sequence harness.",
            },
            .{
                .path = "hypervisor/verify.zig",
                .disposition = .test_or_support,
            },
            .{
                .path = "hypervisor/core/hal.zig",
                .disposition = .deferred_provable,
                .stage = .stage2_zig_depth,
                .priority = .p1_boundary,
                .reason = "Pending HAL contract proof.",
            },
            .{
                .path = "hypervisor/core/hal/native.zig",
                .disposition = .unverifiable_boundary,
                .boundary_id = "BOUNDARY-001",
            },
            .{
                .path = "hypervisor/core/hal/mock.zig",
                .disposition = .test_or_support,
            },
            .{
                .path = "hypervisor/core/hal/proof.zig",
                .disposition = .test_or_support,
            },
            .{
                .path = "hypervisor/core/math.zig",
                .disposition = .proved_bounded,
                .proof_ids = &.{"p-math"},
                .covered_fns = &.{
                    "pubTop",
                    "Outer.Inner.nestedViaHelper",
                    "Exposed.aliasedFn",
                    "RbTree.insert",
                },
                .deferred_fns = &.{.{
                    .name = "deferredFn",
                    .reason = "Stage-2 proof planned.",
                }},
                .boundary_fns = &.{.{
                    .name = "hwBoundaryFn",
                    .boundary_id = "BOUNDARY-001",
                }},
            },
            .{
                .path = "hypervisor/core/unused.zig",
                .disposition = .deferred_provable,
                .stage = .stage2_zig_depth,
                .priority = .p2_cli_policy,
                .reason = "Not yet proved.",
            },
            .{
                .path = "hypervisor/core/orphan.zig",
                .disposition = .deferred_provable,
                .stage = .stage3_non_zig,
                .priority = .p0_tcb,
                .reason = "Awaiting wiring.",
            },
            .{
                .path = "hypervisor/core/tests/extra.zig",
                .disposition = .test_or_support,
            },
            .{
                .path = "proofs/models/mod.zig",
                .disposition = .proof_harness,
            },
            .{
                .path = "proofs/models/helper.zig",
                .disposition = .proof_harness,
            },
            .{
                .path = "proofs/math.zig",
                .disposition = .proof_harness,
            },
            .{
                .path = "hypervisor/interface/lib.zig",
                .disposition = .deferred_provable,
                .stage = .stage2_zig_depth,
                .priority = .p1_boundary,
                .reason = "Barrel facade.",
            },
            .{
                .path = "hypervisor/interface/types.zig",
                .disposition = .proved_inductive,
                .proof_ids = &.{"p-math"},
                .pure_types = true,
            },
        },
    };

    var assumes: StrMap(AssumeCounts) = .empty;
    try assumes.put(arena, "proofs/math.zig", .{
        .precondition = 1,
        .bound = 2,
        .model = 1,
    });

    const res = try cov.verify.verifyCoverageModel(
        gpa,
        arena,
        manifest,
        pm,
        layout,
        cm,
        &sources,
        &docs,
        &assumes,
    );
    try t.expectEqual(@as(usize, 0), res.errors.len);
    try t.expectEqual(@as(usize, 2), res.summary.totals.proved());
    try t.expectEqual(@as(usize, 7), res.summary.totals.provable());
    try t.expectEqual(@as(usize, 4), res.summary.fns.covered);
    try t.expectEqual(@as(usize, 1), res.summary.fns.deferred);
    try t.expectEqual(@as(usize, 1), res.summary.fns.boundary);
    try t.expectEqual(@as(usize, 1), res.summary.fns.pure_type_files);
    try t.expectEqual(@as(usize, 1), res.summary.boundaries[0].file_count);
    try t.expectEqual(@as(usize, 1), res.summary.top_bound_files.len);
    // Deferred queue sorted: p0+stage2, p0+stage3, p1, p2.
    try t.expectEqualStrings(
        "hypervisor/main.zig",
        res.summary.deferred_queue[0].path,
    );
    try t.expectEqualStrings(
        "hypervisor/core/orphan.zig",
        res.summary.deferred_queue[1].path,
    );

    // Verify prod_reach skipped test-only & .mock/.proof switch branches.
    var cache = cov.graph.AstCache.init(gpa, &sources);
    defer cache.deinit();
    const pr = try cov.graph.computeProdReach(arena, &cache, layout, &.{});
    try t.expect(pr.contains("hypervisor/core/hal/native.zig"));
    try t.expect(!pr.contains("hypervisor/core/hal/mock.zig"));
    try t.expect(!pr.contains("hypervisor/core/hal/proof.zig"));
    try t.expect(!pr.contains("hypervisor/core/orphan.zig"));
    try t.expect(!pr.contains("hypervisor/core/tests/extra.zig"));

    // Verify selective proof reach did NOT falsely pull in unused.zig.
    const reach = try cov.graph.computeProofReach(
        arena,
        &cache,
        layout,
        "proofs",
        pm.proofs[0],
    );
    try t.expect(reach.reached.contains("hypervisor/core/math.zig"));
    try t.expect(reach.reached.contains("hypervisor/interface/types.zig"));
    try t.expect(!reach.reached.contains("hypervisor/core/unused.zig"));
    try t.expect(!reach.reached.contains("hypervisor/core/orphan.zig"));

    const md = try cov.render.renderCoverageReport(
        gpa,
        res.summary,
        "build/coverage.zon",
        "scripts/features.zig",
    );
    defer gpa.free(md);
    try expectContains(md, "# Formal verification coverage");
    try expectContains(md, "## Repository-wide file accounting");
    try expectContains(md, "## Function-level coverage in proved modules");
    try expectContains(md, "## Proof assumption audit");
    try expectContains(md, "### Top bound-constrained proof files");
    try expectContains(md, "## Hypervisor-insulation boundary matrix");
    try expectContains(md, "## Prioritized burn-down queue");
    try expectContains(md, "`BOUNDARY-001`");
    try expectContains(md, "[`math.zig`](../proofs/math.zig)");
}

test {
    _ = @import("tests/traps.zig");
    _ = @import("tests/hardening.zig");
    _ = @import("tests/round2.zig");
}
