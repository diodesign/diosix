// Unit tests for proof-registry validation and production AST scanning.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const model = @import("../model.zig");
const proofs = @import("../proofs.zig");

const FeatureManifest = model.FeatureManifest;
const FeatureNode = model.FeatureNode;
const Assurance = model.Assurance;
const ProofsManifest = proofs.ProofsManifest;
const ProofEntry = proofs.ProofEntry;
const Tier = proofs.Tier;
const StrMap = proofs.ast.StrMap;
const ErrList = proofs.ast.ErrList;

fn tManifest(feats: []const FeatureNode) FeatureManifest {
    return .{
        .roots = &.{"feat-a"},
        .tracked_dirs = &.{"proofs"},
        .tracked_files = &.{},
        .matrix_path = "docs/support-matrix.md",
        .checked_docs = &.{},
        .features = feats,
    };
}

fn tNode(id: []const u8, a: Assurance, fs: []const []const u8) FeatureNode {
    return .{
        .id = id,
        .name = id,
        .layer = .m_mode,
        .status = .active,
        .assurance = a,
        .files = fs,
        .summary = "S.",
        .docs = &.{"docs/a.md"},
    };
}

fn tEntry(
    id: []const u8,
    tier: Tier,
    root: []const u8,
    hs: []const []const u8,
    flt: ?[]const u8,
) ProofEntry {
    return .{
        .id = id,
        .feature_id = "feat-a",
        .tier = tier,
        .root = root,
        .imports = &.{.hv},
        .input_dirs = &.{"proofs"},
        .expected_harnesses = hs,
        .filter = flt,
    };
}

test "proofs: validates filter slices, system proofs, and negative traps" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const fv_files = &.{
        "proofs/README.md", "proofs/models/h.zig", "proofs/system/e.zig",
    };
    const ok_m = tManifest(&.{
        tNode("feat-a", .bounded_proof, &.{"proofs/a.zig"}),
        tNode("formal-verification", .bounded_proof, fv_files),
    });
    const ok_pm: ProofsManifest = .{ .min_cbmc_version = "6.8.0", .proofs = &.{
        tEntry("a1", .fast, "proofs/a.zig", &.{"proof_sa"}, "sa"),
        tEntry("a2", .full, "proofs/a.zig", &.{"proof_sb"}, "sb"),
        tEntry("sy", .fast, "proofs/system/e.zig", &.{"proof_e"}, null),
    } };
    var ok_s: StrMap([:0]const u8) = .empty;
    try ok_s.put(arena, "proofs/a.zig",
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_sa() void {
        \\    const x = ziguard.any(u32);
        \\    // ASSUME(bound): cap x below 10.
        \\    ziguard.assume(x < 10);
        \\    ziguard.cover(x == 5);
        \\}
        \\pub export fn proof_sb() void { ziguard.cover(ziguard.any(bool)); }
    );
    try ok_s.put(arena, "proofs/system/e.zig",
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_e() void { ziguard.cover(ziguard.any(bool)); }
    );
    try ok_s.put(arena, "proofs/models/h.zig", "pub const X = 1;\n");

    var assumes: StrMap(proofs.ast.AssumeCounts) = .empty;
    const ok_e = try proofs.verifyProofModel(
        gpa,
        arena,
        ok_m,
        ok_pm,
        &ok_s,
        true,
        &assumes,
    );
    try std.testing.expectEqual(@as(usize, 0), ok_e.len);
    try std.testing.expectEqual(
        @as(usize, 1),
        assumes.get("proofs/a.zig").?.bound,
    );

    // B1: overly broad filter matches extra harness; bad filter misses harness;
    // duplicate harness within expected_harnesses is rejected.
    const flt_pm: ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{
            tEntry("broad", .fast, "proofs/a.zig", &.{"proof_sa"}, "proof_s"),
            tEntry(
                "miss",
                .full,
                "proofs/a.zig",
                &.{ "proof_sb", "proof_sb" },
                "no_match",
            ),
            tEntry("sy", .fast, "proofs/system/e.zig", &.{"proof_e"}, null),
        },
    };
    const flt_e = try proofs.verifyProofModel(
        gpa,
        arena,
        ok_m,
        flt_pm,
        &ok_s,
        false,
        null,
    );
    try std.testing.expectEqual(@as(usize, 3), flt_e.len);

    // B2: 0-harness orphan .zig file under proofs/ (outside models/) fails.
    var z_s: StrMap([:0]const u8) = .empty;
    try z_s.put(arena, "proofs/a.zig", ok_s.get("proofs/a.zig").?);
    const sys_src = ok_s.get("proofs/system/e.zig").?;
    try z_s.put(arena, "proofs/system/e.zig", sys_src);
    try z_s.put(arena, "proofs/empty_orphan.zig", "pub const X = 1;\n");
    const z_e = try proofs.verifyProofModel(
        gpa,
        arena,
        ok_m,
        ok_pm,
        &z_s,
        false,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), z_e.len);

    // B4 + missing panic hook + dropped/extra harness + orphan file.
    var bad_s: StrMap([:0]const u8) = .empty;
    try bad_s.put(arena, "proofs/a.zig",
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_bad() void {
        \\    @setRuntimeSafety(!true);
        \\    (ziguard).cover(true);
        \\    (ziguard).assume(false);
        \\}
    );
    try bad_s.put(arena, "proofs/orphan.zig",
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_o() void { ziguard.cover(ziguard.any(bool)); }
    );
    const bad_pm: ProofsManifest = .{ .min_cbmc_version = "6.8.0", .proofs = &.{
        tEntry("d1", .fast, "proofs/a.zig", &.{"proof_drop"}, null),
        tEntry("d2", .full, "proofs/a.zig", &.{"proof_drop"}, null),
    } };
    const bad_e = try proofs.verifyProofModel(
        gpa,
        arena,
        ok_m,
        bad_pm,
        &bad_s,
        false,
        null,
    );
    try std.testing.expect(bad_e.len >= 9);

    var a_errs: ErrList = .empty;
    try proofs.checkAssurance(arena, tManifest(&.{
        tNode("u", .tested, &.{"proofs/x.zig"}),
        tNode("o", .inductive_proof, &.{"hypervisor/a.zig"}),
        tNode("fv", .tested, &.{ "proofs/README.md", "proofs/models/m.zig" }),
    }), &a_errs);
    try std.testing.expectEqual(@as(usize, 2), a_errs.items.len);

    // Production AST scanner scans verified features and skips .tested/mocks.
    const pm_prod = tManifest(&.{
        tNode("v", .bounded_proof, &.{
            "hypervisor/core/ok.zig",
            "hypervisor/core/bad.zig",
            "hypervisor/core/hal/mock.zig",
            "proofs/a.zig",
        }),
        tNode("t", .tested, &.{"hypervisor/core/unverified.zig"}),
    });
    var prod_map: StrMap([:0]const u8) = .empty;
    try prod_map.put(arena, "hypervisor/core/ok.zig", "pub const X = 1;\n");
    try prod_map.put(
        arena,
        "hypervisor/core/bad.zig",
        "pub fn f() void { @setRuntimeSafety(false); }\n",
    );
    const p_errs =
        try proofs.verifyProductionSources(gpa, arena, pm_prod, &prod_map);
    try std.testing.expectEqual(@as(usize, 1), p_errs.len);

    // Out-of-tree `.proof` backend model files are scanned as models.
    try std.testing.expect(proofs.isProofBackendModelFile(
        "proofs",
        "hypervisor/core/hal/proof.zig",
    ));
    try std.testing.expect(proofs.isProofBackendModelFile(
        "proofs",
        "hypervisor/core/physmem/window/proof/bytes.zig",
    ));
    try std.testing.expect(
        !proofs.isProofBackendModelFile("proofs", "proofs/models/sv39x4.zig"),
    );
    var m_s: StrMap([:0]const u8) = .empty;
    try m_s.put(arena, "proofs/a.zig", ok_s.get("proofs/a.zig").?);
    try m_s.put(
        arena,
        "proofs/system/e.zig",
        ok_s.get("proofs/system/e.zig").?,
    );
    try m_s.put(arena, "hypervisor/core/hal/proof.zig",
        \\const ziguard = @import("ziguard");
        \\pub fn read() u8 {
        \\    const v = ziguard.any(u8);
        \\    // ASSUME(model): symbolic CSR lies in range.
        \\    ziguard.assume(v < 4);
        \\    return v;
        \\}
    );
    var m_assumes: StrMap(proofs.ast.AssumeCounts) = .empty;
    const m_e = try proofs.verifyProofModel(
        gpa,
        arena,
        ok_m,
        ok_pm,
        &m_s,
        true,
        &m_assumes,
    );
    try std.testing.expectEqual(@as(usize, 0), m_e.len);
    try std.testing.expectEqual(
        @as(usize, 1),
        m_assumes.get("hypervisor/core/hal/proof.zig").?.model,
    );

    // Untagged assume in out-of-tree `.proof` backend fails when enforced.
    try m_s.put(arena, "hypervisor/core/hal/proof.zig",
        \\const ziguard = @import("ziguard");
        \\pub fn read() u8 {
        \\    const v = ziguard.any(u8);
        \\    ziguard.assume(v < 4);
        \\    return v;
        \\}
    );
    const m_bad = try proofs.verifyProofModel(
        gpa,
        arena,
        ok_m,
        ok_pm,
        &m_s,
        true,
        null,
    );
    try std.testing.expectEqual(@as(usize, 1), m_bad.len);
}
