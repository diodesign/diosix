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
        .guest_shim = .{ .root_source = "tools/guest-shim/src/main.zig" },
        .verify = .{
            .hypervisor_verify_root = "hypervisor/verify.zig",
            .shim_verify_root = "tools/guest-shim/src/verify.zig",
            .models_verify_root = "proofs/models/mod.zig",
        },
    };
}

fn expectOk(res: cov.verify.VerifyResult) !void {
    try std.testing.expectEqual(@as(usize, 0), res.errors.len);
}

fn expectErr(errs: []const []const u8, needle: []const u8) !void {
    for (errs) |msg| {
        if (std.mem.indexOf(u8, msg, needle) != null) return;
    }
    return error.TestExpectedError;
}

fn mkProof(
    comptime id: []const u8,
    comptime root: []const u8,
    comptime h: []const u8,
    comptime d: proofs.DepKind,
) proofs.ProofEntry {
    return .{
        .id = id,
        .feature_id = "f",
        .tier = .fast,
        .root = root,
        .imports = if (d == .hv) &.{.hv} else &.{.interface},
        .input_dirs = &.{"proofs"},
        .expected_harnesses = &.{h},
    };
}

fn mkManifest(
    arena: std.mem.Allocator,
    files: []const []const u8,
) !feat_model.FeatureManifest {
    const feats = try arena.alloc(feat_model.FeatureNode, 1);
    feats[0] = .{
        .id = "f",
        .name = "F",
        .layer = .m_mode,
        .status = .active,
        .assurance = .bounded_proof,
        .files = files,
        .summary = "F.",
        .docs = &.{"docs/r.md"},
    };
    return .{
        .roots = &.{"f"},
        .tracked_dirs = &.{},
        .tracked_files = &.{},
        .matrix_path = "docs/support-matrix.md",
        .checked_docs = &.{},
        .features = feats,
    };
}

fn deferFile(path: []const u8) cov.model.FileEntry {
    return .{
        .path = path,
        .disposition = .deferred_provable,
        .stage = .stage2_zig_depth,
        .priority = .p0_tcb,
        .reason = "Pending.",
    };
}

fn provedFile(
    path: []const u8,
    pids: []const []const u8,
    fns: []const []const u8,
) cov.model.FileEntry {
    return .{
        .path = path,
        .disposition = .proved_bounded,
        .proof_ids = pids,
        .covered_fns = fns,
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
    const allowed = [_][]const u8{
        "hypervisor/verify.zig",
        "tools/guest-shim/src/verify.zig",
        "scripts/test_pqc.py",
        "scripts/bench_hv.py",
        "a/tests_ha.zig",
        "scripts/lib/llm_mock.py",
    };
    for (allowed) |p| {
        try t.expect(cov.verify.isTestOrSupportPath(p, layout, &allow));
    }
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
    try sources.put(
        arena,
        "hypervisor/core/b.zig",
        "pub fn x() u32 { return 4; }",
    );
    try sources.put(
        arena,
        "hypervisor/core/dead.zig",
        "pub fn z() u32 { return 5; }",
    );
    try sources.put(arena, "proofs/a.zig",
        \\const a = @import("hv").a;
        \\const d = @import("hv").dead;
        \\pub export fn proof_a() void { _ = a.used() + d.z(); }
    );

    const manifest = try mkManifest(arena, &.{
        "hypervisor/main.zig",
        "hypervisor/verify.zig",
        "hypervisor/core/a.zig",
        "hypervisor/core/b.zig",
        "hypervisor/core/dead.zig",
        "proofs/a.zig",
        "hypervisor/core/missing.zig",
    });
    const pm: proofs.ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{mkProof("p-a", "proofs/a.zig", "proof_a", .hv)},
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
            provedFile(
                "hypervisor/core/a.zig",
                &.{"p-a"},
                &.{ "used", "uncalled", "phantom" },
            ),
            .{
                .path = "hypervisor/core/b.zig",
                .disposition = .proved_bounded,
                .proof_ids = &.{"p-a"},
                .pure_types = true,
            },
            provedFile("hypervisor/core/dead.zig", &.{"p-a"}, &.{"z"}),
            .{ .path = "hypervisor/main.zig", .disposition = .test_or_support },
            .{ .path = "hypervisor/verify.zig", .disposition = .proof_harness },
            .{
                .path = "proofs/a.zig",
                .disposition = .proved_bounded,
                .proof_ids = &.{"p-a"},
            },
            .{ .path = "proofs/a.zig", .disposition = .proof_harness },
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

const BarrelCtx = struct {
    arena: std.mem.Allocator,
    files: std.ArrayList(cov.model.FileEntry) = .empty,
    proofs: std.ArrayList(proofs.ProofEntry) = .empty,
    sources: StrMap([:0]const u8) = .empty,

    fn put(self: *BarrelCtx, path: []const u8, src: [:0]const u8) !void {
        try self.sources.put(self.arena, path, src);
    }

    fn init(arena: std.mem.Allocator) !BarrelCtx {
        var ctx: BarrelCtx = .{ .arena = arena };
        try ctx.put("hypervisor/main.zig",
            \\const i = @import("interface");
            \\pub fn entry() void { _ = i.a.ok() + i.b.ok(); }
        );
        try ctx.put("hypervisor/interface/lib.zig",
            \\const std = @import("std");
            \\pub const a = @import("a.zig");
            \\pub const b = @import("b.zig");
        );
        const ok1 = "pub fn ok() u32 { return 1; }";
        const ok2 = "pub fn ok() u32 { return 2; }";
        try ctx.put("hypervisor/interface/a.zig", ok1);
        try ctx.put("hypervisor/interface/b.zig", ok2);
        try ctx.put("proofs/a.zig",
            \\const a = @import("interface").a;
            \\pub export fn proof_a() void { _ = a.ok(); }
        );
        try ctx.put("proofs/b.zig",
            \\const b = @import("interface").b;
            \\pub export fn proof_b() void { _ = b.ok(); }
        );
        try ctx.files.appendSlice(arena, &.{
            deferFile("hypervisor/main.zig"),
            .{
                .path = "hypervisor/interface/lib.zig",
                .disposition = .proved_bounded,
                .proof_ids = &.{ "p-a", "p-b" },
                .pure_types = true,
            },
            provedFile("hypervisor/interface/a.zig", &.{"p-a"}, &.{"ok"}),
            provedFile("hypervisor/interface/b.zig", &.{"p-b"}, &.{"ok"}),
            .{ .path = "proofs/a.zig", .disposition = .proof_harness },
            .{ .path = "proofs/b.zig", .disposition = .proof_harness },
        });
        try ctx.proofs.appendSlice(arena, &.{
            mkProof("p-a", "proofs/a.zig", "proof_a", .interface),
            mkProof("p-b", "proofs/b.zig", "proof_b", .interface),
        });
        return ctx;
    }

    fn run(
        self: *const BarrelCtx,
        gpa: std.mem.Allocator,
    ) !cov.verify.VerifyResult {
        const paths = try self.arena.alloc([]const u8, self.files.items.len);
        for (self.files.items, 0..) |f, i| paths[i] = f.path;
        var docs: StrMap([]const feat_model.DocHeading) = .empty;
        var empty_a: StrMap(AssumeCounts) = .empty;
        return cov.verify.verifyCoverageModel(
            gpa,
            self.arena,
            try mkManifest(self.arena, paths),
            .{ .min_cbmc_version = "6.8.0", .proofs = self.proofs.items },
            testLayout(),
            .{
                .report_path = "docs/verification-coverage.md",
                .files = self.files.items,
            },
            &self.sources,
            &docs,
            &empty_a,
        );
    }
};

const LIB_UNREACHED = "does not reach 'hypervisor/interface/lib.zig'";

test "pure re-export barrel requires all targets proved and proof traversal" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    var ctx = try BarrelCtx.init(arena_state.allocator());
    try expectOk(try ctx.run(gpa));

    ctx.files.items[3] = deferFile("hypervisor/interface/b.zig");
    try expectErr((try ctx.run(gpa)).errors, LIB_UNREACHED);
}

test "pure barrel rejects local decls and struct fields" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const base =
        "pub const a = @import(\"a.zig\");\n" ++
        "pub const b = @import(\"b.zig\");\n";
    const bad_barrels = [_][:0]const u8{
        base ++ "export fn bad() void {}\n",
        base ++ "fn priv() void {}\n",
        base ++ "var state: u64 = 0;\n",
        base ++ "const Local = struct {};\n",
        base ++ "comptime { _ = 1; }\n",
        "x: u32,\n" ++ base,
    };
    for (bad_barrels) |src| {
        var ctx = try BarrelCtx.init(arena_state.allocator());
        try ctx.put("hypervisor/interface/lib.zig", src);
        try expectErr((try ctx.run(gpa)).errors, LIB_UNREACHED);
    }
}

test "pure barrel resolves 2-hop member chains and rejects bad targets" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var ctx = try BarrelCtx.init(arena);
    try ctx.put("hypervisor/main.zig",
        \\const i = @import("interface");
        \\pub fn entry() void { _ = i.a.ok() + i.mid.m() + i.leaf.ok(); }
    );
    try ctx.put("hypervisor/interface/lib.zig",
        \\pub const a = @import("a.zig");
        \\pub const mid = @import("mid.zig");
        \\pub const leaf = mid.leaf;
    );
    try ctx.put("hypervisor/interface/mid.zig",
        \\pub const leaf = @import("b.zig");
        \\pub fn m() u32 { return 3; }
    );
    try ctx.put("proofs/a.zig",
        \\const i = @import("interface");
        \\pub export fn proof_a() void { _ = i.a.ok() + i.mid.m(); }
    );
    try ctx.put("proofs/b.zig",
        \\const leaf = @import("interface").leaf;
        \\pub export fn proof_b() void { _ = leaf.ok(); }
    );
    try ctx.files.append(
        arena,
        provedFile("hypervisor/interface/mid.zig", &.{"p-a"}, &.{"m"}),
    );
    try expectOk(try ctx.run(gpa));

    // Unproved 2-hop target fails even though intermediate `mid.zig` is proved.
    const saved_b = ctx.files.items[3];
    ctx.files.items[1].proof_ids = &.{"p-a"};
    ctx.files.items[3] = deferFile("hypervisor/interface/b.zig");
    try expectErr((try ctx.run(gpa)).errors, "proof 'p-a' " ++ LIB_UNREACHED);

    // Nonexistent member chain target is rejected.
    ctx.files.items[3] = saved_b;
    try ctx.put("hypervisor/interface/lib.zig",
        \\pub const a = @import("a.zig");
        \\pub const mid = @import("mid.zig");
        \\pub const bad = mid.missing;
    );
    try expectErr((try ctx.run(gpa)).errors, LIB_UNREACHED);
}

test "pure barrel rejects unreachable proof_id and inductive over bounded" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Unreachable proof_id on a pure barrel must fail.
    var ctx = try BarrelCtx.init(arena);
    try ctx.put("hypervisor/main.zig",
        \\const i = @import("interface");
        \\const o = @import("core/other.zig");
        \\pub fn entry() void { _ = i.a.ok() + i.b.ok() + o.z(); }
    );
    try ctx.put(
        "hypervisor/verify.zig",
        "pub const other = @import(\"core/other.zig\");",
    );
    try ctx.put("hypervisor/core/other.zig", "pub fn z() u32 { return 9; }");
    try ctx.put("proofs/other.zig",
        \\const o = @import("hv").other;
        \\pub export fn proof_o() void { _ = o.z(); }
    );
    try ctx.files.appendSlice(arena, &.{
        .{ .path = "hypervisor/verify.zig", .disposition = .test_or_support },
        provedFile("hypervisor/core/other.zig", &.{"p-other"}, &.{"z"}),
        .{ .path = "proofs/other.zig", .disposition = .proof_harness },
    });
    try ctx.proofs.append(
        arena,
        mkProof("p-other", "proofs/other.zig", "proof_o", .hv),
    );
    ctx.files.items[1].proof_ids = &.{ "p-a", "p-b", "p-other" };
    try expectErr(
        (try ctx.run(gpa)).errors,
        "proof 'p-other' " ++ LIB_UNREACHED,
    );

    // `.proved_inductive` pure barrel over `.proved_bounded` target must fail.
    var ind = try BarrelCtx.init(arena);
    ind.files.items[1].disposition = .proved_inductive;
    ind.files.items[2].disposition = .proved_inductive;
    try expectErr((try ind.run(gpa)).errors, LIB_UNREACHED);
    ind.files.items[3].disposition = .proved_inductive;
    try expectOk(try ind.run(gpa));
}
