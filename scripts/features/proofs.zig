// Proof-registry schema, AST anti-drop, and anti-vacuity verifier.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
pub const ast = @import("proofs/ast.zig");
const model = @import("model.zig");
const verify = @import("verify.zig");

const FeatureManifest = model.FeatureManifest;
const FeatureNode = model.FeatureNode;
const Assurance = model.Assurance;
const ErrList = ast.ErrList;
const FileScan = ast.FileScan;
const Sink = ast.Sink;
const StrMap = ast.StrMap;

const MODELS_SUBDIR = "models/";
const SYSTEM_SUBDIR = "system/";
const INFRA_OWNER_ID = "formal-verification";

pub const Tier = enum { fast, full };

pub const DepKind = enum {
    hv,
    interface,
    emulation,
    config,
    shim,
    ctl,
    libdiosix,
    models,
};

pub const ProofEntry = struct {
    id: []const u8,
    feature_id: []const u8,
    tier: Tier,
    root: []const u8,
    target: ?[]const u8 = null,
    imports: []const DepKind,
    input_dirs: []const []const u8,
    expected_harnesses: []const []const u8,
    filter: ?[]const u8 = null,
    unwind: ?u32 = null,
    object_bits: ?u32 = null,
    timeout_secs: u32 = 30,
    max_rss_mb: u32 = 512,
    min_properties: usize = 1,
    verify_release_safe: bool = true,
};

pub const ProofsManifest = struct {
    min_cbmc_version: []const u8,
    proofs: []const ProofEntry,
};

fn lessThanStrings(_: void, lhs: []const u8, rhs: []const u8) bool {
    return std.mem.lessThan(u8, lhs, rhs);
}

fn sortedKeys(arena: Allocator, map: anytype) ![][]const u8 {
    var list: ErrList = .empty;
    var it = map.keyIterator();
    while (it.next()) |k| try list.append(arena, k.*);
    std.mem.sort([]const u8, list.items, {}, lessThanStrings);
    return list.items;
}

fn isUnderRoot(root: []const u8, path: []const u8) bool {
    return root.len > 0 and path.len > root.len and
        std.mem.startsWith(u8, path, root) and path[root.len] == '/';
}

fn hasSubdir(root: []const u8, path: []const u8, sub: []const u8) bool {
    return isUnderRoot(root, path) and
        std.mem.startsWith(u8, path[root.len + 1 ..], sub);
}

pub fn isProofZigFile(root: []const u8, path: []const u8) bool {
    return isUnderRoot(root, path) and
        !hasSubdir(root, path, MODELS_SUBDIR) and
        std.mem.endsWith(u8, path, ".zig");
}

fn matchesFilter(harness: []const u8, filter: ?[]const u8) bool {
    const f = filter orelse return true;
    return std.mem.indexOf(u8, harness, f) != null;
}

/// Verifies feature-node assurance consistency against claimed proof files.
pub fn checkAssurance(a: Allocator, m: FeatureManifest, errs: *ErrList) !void {
    const s: Sink = .{ .arena = a, .errs = errs };
    const pr = m.proofs_root;
    for (m.features) |node| {
        var has_zig = false;
        for (node.files) |f| {
            if (isProofZigFile(pr, f)) {
                has_zig = true;
                break;
            }
        }
        if (has_zig and node.assurance == .tested) {
            try s.fail("'{s}' has proofs in '{s}', .tested", .{ node.id, pr });
        } else if (!has_zig and node.assurance != .tested) {
            const t = @tagName(node.assurance);
            try s.fail("'{s}' .{s} lacks proofs in '{s}'", .{ node.id, t, pr });
        }
    }
}

/// Parses `zon_path` into a `ProofsManifest`, or returns `null` when empty.
pub fn loadManifest(
    gpa: Allocator,
    arena: Allocator,
    dir: std.Io.Dir,
    io: std.Io,
    zon_path: []const u8,
) !?ProofsManifest {
    if (zon_path.len == 0) return null;
    const src = try verify.readTextFileAllocSentinel(dir, io, arena, zon_path);
    var diag: std.zon.parse.Diagnostics = undefined;
    return std.zon.parse.fromSlice(ProofsManifest, .{
        .gpa = gpa,
        .arena = arena,
        .source = src,
        .diagnostics = &diag,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => diag.fatal(zon_path),
    };
}

/// Pure proof-registry and AST verifier over in-memory proof sources.
pub fn verifyProofModel(
    gpa: Allocator,
    arena: Allocator,
    manifest: FeatureManifest,
    proofs_manifest: ProofsManifest,
    proof_sources: *const StrMap([:0]const u8),
) ![][]const u8 {
    var errors: ErrList = .empty;
    const s: Sink = .{ .arena = arena, .errs = &errors };
    var feat_by_id: StrMap(FeatureNode) = .empty;
    var file_owner: StrMap([]const u8) = .empty;
    for (manifest.features) |node| {
        try feat_by_id.put(arena, node.id, node);
        for (node.files) |f| try file_owner.put(arena, f, node.id);
    }

    var seen_ids: StrMap(void) = .empty;
    var expected_by_root: StrMap(StrMap([]const u8)) = .empty;

    for (proofs_manifest.proofs) |e| {
        if (std.mem.trim(u8, e.id, " \t\r\n").len == 0) {
            try errors.append(arena, "proof entry has an empty id");
            continue;
        }
        if (seen_ids.contains(e.id)) {
            try s.fail("duplicate proof id '{s}'", .{e.id});
        } else try seen_ids.put(arena, e.id, {});

        if (feat_by_id.get(e.feature_id)) |feat| {
            if (feat.status == .unintegrated)
                try s.fail("'{s}' unintegrated '{s}'", .{ e.id, e.feature_id });
        } else try s.fail("'{s}' unknown '{s}'", .{ e.id, e.feature_id });

        if (file_owner.get(e.root)) |owner| {
            const sys_ok = std.mem.eql(u8, owner, INFRA_OWNER_ID) and
                hasSubdir(manifest.proofs_root, e.root, SYSTEM_SUBDIR);
            if (!std.mem.eql(u8, owner, e.feature_id) and !sys_ok) {
                const msg = "'{s}' owned by '{s}', not '{s}'";
                try s.fail(msg, .{ e.root, owner, e.feature_id });
            }
        } else try s.fail("'{s}' ({s}) not in features.zon", .{ e.root, e.id });

        if (e.min_properties == 0)
            try s.fail("proof '{s}' has min_properties == 0", .{e.id});
        if (e.expected_harnesses.len == 0)
            try s.fail("proof '{s}' has zero harnesses", .{e.id});
        const gop = try expected_by_root.getOrPut(arena, e.root);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        var entry_seen: StrMap(void) = .empty;
        for (e.expected_harnesses) |h| {
            if (entry_seen.contains(h)) {
                try s.fail("dup harness '{s}' in proof '{s}'", .{ h, e.id });
                continue;
            }
            try entry_seen.put(arena, h, {});
            if (gop.value_ptr.get(h)) |prev| {
                const msg = "dup '{s}' in '{s}' ({s}/{s})";
                try s.fail(msg, .{ h, e.root, prev, e.id });
            } else try gop.value_ptr.put(arena, h, e.id);
        }
    }

    var scans: StrMap(FileScan) = .empty;
    for (try sortedKeys(arena, proof_sources)) |f_path| {
        const src = proof_sources.get(f_path).?;
        const is_model = hasSubdir(manifest.proofs_root, f_path, MODELS_SUBDIR);
        const scan = try ast.scanProofAst(gpa, s, f_path, is_model, src);
        try scans.put(arena, f_path, scan);
        if (isProofZigFile(manifest.proofs_root, f_path) and
            !expected_by_root.contains(f_path))
            try s.fail("orphan proof '{s}' not in proofs.zon", .{f_path});
    }

    for (proofs_manifest.proofs) |e| {
        if (std.mem.trim(u8, e.id, " \t\r\n").len == 0) continue;
        const scan = scans.get(e.root) orelse continue;
        var matched: StrMap(void) = .empty;
        var it = scan.harnesses.keyIterator();
        while (it.next()) |h| {
            if (matchesFilter(h.*, e.filter)) try matched.put(arena, h.*, {});
        }
        var exp_set: StrMap(void) = .empty;
        for (e.expected_harnesses) |h| try exp_set.put(arena, h, {});
        for (try sortedKeys(arena, exp_set)) |h| {
            if (!matched.contains(h))
                try s.fail("proof '{s}' missing matched '{s}'", .{ e.id, h });
        }
        for (try sortedKeys(arena, matched)) |h| {
            if (!exp_set.contains(h))
                try s.fail("proof '{s}' extra matched '{s}'", .{ e.id, h });
        }
    }

    for (try sortedKeys(arena, expected_by_root)) |root_path| {
        const scan = scans.get(root_path) orelse {
            try s.fail("missing proof root '{s}'", .{root_path});
            continue;
        };
        if (!scan.has_panic_hook)
            try s.fail("'{s}' missing panic = ziguard.panic", .{root_path});
        const exp = expected_by_root.get(root_path).?;
        for (try sortedKeys(arena, scan.harnesses)) |h| {
            if (!exp.contains(h))
                try s.fail("extra harness '{s}' in '{s}'", .{ h, root_path });
        }
    }
    return errors.toOwnedSlice(arena);
}

/// Pure production-source AST verifier over verified feature `.zig` files.
pub fn verifyProductionSources(
    gpa: Allocator,
    arena: Allocator,
    manifest: FeatureManifest,
    prod_sources: *const StrMap([:0]const u8),
) ![][]const u8 {
    var errors: ErrList = .empty;
    const s: Sink = .{ .arena = arena, .errs = &errors };
    var required: StrMap(void) = .empty;
    for (manifest.features) |node| {
        if (node.assurance == .tested) continue;
        for (node.files) |f| {
            if (!ast.prod.isVerifiedProdZigFile(manifest.proofs_root, f)) {
                continue;
            }
            try required.put(arena, f, {});
        }
    }
    for (try sortedKeys(arena, required)) |f_path| {
        const src = prod_sources.get(f_path) orelse {
            try s.fail("missing verified production source '{s}'", .{f_path});
            continue;
        };
        try ast.prod.scanProductionAst(gpa, s, f_path, src);
    }
    return errors.toOwnedSlice(arena);
}

/// Walks `manifest.proofs_root` and verified production sources, parsing and
/// validating both proof harnesses and verified production modules.
pub fn verifyWorkspace(
    gpa: Allocator,
    arena: Allocator,
    dir: std.Io.Dir,
    io: std.Io,
    manifest: FeatureManifest,
    proofs_manifest: ProofsManifest,
) !void {
    var sources: StrMap([:0]const u8) = .empty;
    const pr = manifest.proofs_root;
    if (pr.len > 0) {
        if (dir.openDir(io, pr, .{ .iterate = true })) |d| {
            var sub = d;
            defer sub.close(io);
            var walker = try sub.walk(gpa);
            defer walker.deinit();
            while (try walker.next(io)) |entry| {
                if (entry.kind != .file or
                    !std.mem.endsWith(u8, entry.path, ".zig")) continue;
                const rel = try arena.print("{s}/{s}", .{ pr, entry.path });
                const src =
                    try verify.readTextFileAllocSentinel(dir, io, arena, rel);
                try sources.put(arena, rel, src);
            }
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }
    }
    var prod_sources: StrMap([:0]const u8) = .empty;
    for (manifest.features) |node| {
        if (node.assurance == .tested) continue;
        for (node.files) |f| {
            if (!ast.prod.isVerifiedProdZigFile(pr, f)) continue;
            if (prod_sources.contains(f)) continue;
            const src =
                try verify.readTextFileAllocSentinel(dir, io, arena, f);
            try prod_sources.put(arena, f, src);
        }
    }
    const errs =
        try verifyProofModel(gpa, arena, manifest, proofs_manifest, &sources);
    const prod_errs =
        try verifyProductionSources(gpa, arena, manifest, &prod_sources);
    if (errs.len > 0 or prod_errs.len > 0) {
        for (errs) |msg| std.debug.print("proofs.zon error: {s}\n", .{msg});
        for (prod_errs) |msg| {
            std.debug.print("verified prod AST error: {s}\n", .{msg});
        }
        return error.ProofRegistryInvalid;
    }
}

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
    std.testing.refAllDecls(@This());
    _ = ast;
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
    const ok_e = try verifyProofModel(gpa, arena, ok_m, ok_pm, &ok_s);
    try std.testing.expectEqual(@as(usize, 0), ok_e.len);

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
    const flt_e = try verifyProofModel(gpa, arena, ok_m, flt_pm, &ok_s);
    try std.testing.expectEqual(@as(usize, 3), flt_e.len);

    // B2: 0-harness orphan .zig file under proofs/ (outside models/) fails.
    var z_s: StrMap([:0]const u8) = .empty;
    try z_s.put(arena, "proofs/a.zig", ok_s.get("proofs/a.zig").?);
    const sys_src = ok_s.get("proofs/system/e.zig").?;
    try z_s.put(arena, "proofs/system/e.zig", sys_src);
    try z_s.put(arena, "proofs/empty_orphan.zig", "pub const X = 1;\n");
    const z_e = try verifyProofModel(gpa, arena, ok_m, ok_pm, &z_s);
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
    const bad_e = try verifyProofModel(gpa, arena, ok_m, bad_pm, &bad_s);
    try std.testing.expect(bad_e.len >= 9);

    var a_errs: ErrList = .empty;
    try checkAssurance(arena, tManifest(&.{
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
    const p_errs = try verifyProductionSources(gpa, arena, pm_prod, &prod_map);
    try std.testing.expectEqual(@as(usize, 1), p_errs.len);
}
