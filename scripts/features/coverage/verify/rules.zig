// Boundary-catalog validation and strict `.test_or_support` path allowlist.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const cov_model = @import("../model.zig");
const graph = @import("../graph.zig");
const feat_model = @import("../../model.zig");
const proofs = @import("../../proofs.zig");
const ast = @import("../../proofs/ast.zig");

const StrMap = ast.StrMap;
const Sink = ast.Sink;
const DocHeading = feat_model.DocHeading;
const ProofEntry = proofs.ProofEntry;
const BoundaryDef = cov_model.BoundaryDef;
const BoundaryStats = cov_model.BoundaryStats;
const LayoutRoots = cov_model.LayoutRoots;

pub const ValidatedBoundaries = struct {
    ids: StrMap(void),
    index_by_id: StrMap(usize),
    stats: []BoundaryStats,
};

/// Validates declarative `support_allowlist` entries, forbidding empty,
/// duplicate, or production-wired `.zig` paths.
pub fn validateSupportAllowlist(
    arena: Allocator,
    allowlist: []const []const u8,
    prod_reached: *const StrMap(void),
    s: Sink,
) !StrMap(void) {
    var set: StrMap(void) = .empty;
    for (allowlist) |path| {
        if (std.mem.trim(u8, path, " \t\r\n").len == 0) {
            try s.fail("support_allowlist contains empty path", .{});
            continue;
        }
        if (set.contains(path)) {
            try s.fail("duplicate support_allowlist entry '{s}'", .{path});
            continue;
        }
        if (std.mem.endsWith(u8, path, ".zig") and
            prod_reached.contains(path))
        {
            try s.fail(
                "support_allowlist cannot include prod-wired Zig '{s}'",
                .{path},
            );
            continue;
        }
        try set.put(arena, path, {});
    }
    return set;
}

/// Strict allowlist for `.test_or_support` disposition paths.
pub fn isTestOrSupportPath(
    path: []const u8,
    layout: LayoutRoots,
    support_allowlist: *const StrMap(void),
) bool {
    if (support_allowlist.contains(path)) return true;
    if (std.mem.eql(u8, path, layout.verify.hypervisor_verify_root) or
        std.mem.eql(u8, path, layout.verify.shim_verify_root))
    {
        return true;
    }
    const base = std.fs.path.basename(path);
    if (std.mem.eql(u8, base, "tests.zig") or
        std.mem.eql(u8, base, "mock.zig") or
        std.mem.eql(u8, base, "proof.zig") or
        std.mem.eql(u8, base, ".gitkeep"))
    {
        return true;
    }
    if (std.mem.startsWith(u8, base, "tests_") and
        std.mem.endsWith(u8, base, ".zig"))
    {
        return true;
    }
    if (ast.prod.hasPathSegment(path, "tests") or
        ast.prod.hasPathSegment(path, "proof") or
        ast.prod.hasPathSegment(path, "examples"))
    {
        return true;
    }
    if (std.fs.path.dirname(path)) |dir| {
        if (std.mem.eql(u8, dir, "scripts") and
            std.mem.endsWith(u8, base, ".py") and
            (std.mem.startsWith(u8, base, "test_") or
                std.mem.startsWith(u8, base, "bench_")))
        {
            return true;
        }
    }
    return false;
}

fn verifyDocAnchor(
    s: Sink,
    boundary_id: []const u8,
    doc_anchor: []const u8,
    doc_headings: *const StrMap([]const DocHeading),
) !void {
    const hash_idx = std.mem.indexOfScalar(u8, doc_anchor, '#') orelse {
        try s.fail(
            "boundary '{s}' doc_anchor '{s}' must include '#slug'",
            .{ boundary_id, doc_anchor },
        );
        return;
    };
    const doc_path = doc_anchor[0..hash_idx];
    const slug = doc_anchor[hash_idx + 1 ..];
    if (doc_path.len == 0 or slug.len == 0) {
        try s.fail(
            "boundary '{s}' has malformed doc_anchor '{s}'",
            .{ boundary_id, doc_anchor },
        );
        return;
    }
    const headings = doc_headings.get(doc_path) orelse {
        try s.fail(
            "boundary '{s}' references missing doc '{s}'",
            .{ boundary_id, doc_path },
        );
        return;
    };
    for (headings) |h| {
        if (std.mem.eql(u8, h.slug, slug)) return;
    }
    try s.fail(
        "boundary '{s}' has broken doc anchor '{s}'",
        .{ boundary_id, doc_anchor },
    );
}

/// Validates boundary IDs, doc anchors, and insulation proof references.
pub fn validateBoundaries(
    arena: Allocator,
    boundaries: []const BoundaryDef,
    proof_by_id: *const StrMap(ProofEntry),
    doc_headings: *const StrMap([]const DocHeading),
    s: Sink,
) !ValidatedBoundaries {
    var ids: StrMap(void) = .empty;
    var index_by_id: StrMap(usize) = .empty;
    const stats = try arena.alloc(BoundaryStats, boundaries.len);

    for (boundaries, 0..) |b, idx| {
        stats[idx] = .{ .def = b, .file_count = 0 };
        if (std.mem.trim(u8, b.id, " \t\r\n").len == 0) {
            try s.fail("boundary[{d}] has empty id", .{idx});
            continue;
        }
        if (ids.contains(b.id)) {
            try s.fail("duplicate boundary id '{s}'", .{b.id});
        } else {
            try ids.put(arena, b.id, {});
            try index_by_id.put(arena, b.id, idx);
        }
        if (std.mem.trim(u8, b.title, " \t\r\n").len == 0) {
            try s.fail("boundary '{s}' has empty title", .{b.id});
        }
        if (std.mem.trim(u8, b.insulation_plan, " \t\r\n").len == 0) {
            try s.fail("boundary '{s}' has empty insulation_plan", .{b.id});
        }
        try verifyDocAnchor(s, b.id, b.doc_anchor, doc_headings);
        var seen_ip: StrMap(void) = .empty;
        for (b.insulation_proofs) |pid| {
            if (!proof_by_id.contains(pid)) {
                try s.fail(
                    "boundary '{s}' unknown insulation proof '{s}'",
                    .{ b.id, pid },
                );
            } else if (seen_ip.contains(pid)) {
                try s.fail(
                    "boundary '{s}' duplicate insulation proof '{s}'",
                    .{ b.id, pid },
                );
            } else {
                try seen_ip.put(arena, pid, {});
            }
        }
    }

    return .{ .ids = ids, .index_by_id = index_by_id, .stats = stats };
}

/// Collects all `.proved_bounded` / `.proved_inductive` paths and their
/// dispositions in `files`.
pub fn collectProvedFiles(
    arena: Allocator,
    files: []const cov_model.FileEntry,
) !StrMap(cov_model.Disposition) {
    var out: StrMap(cov_model.Disposition) = .empty;
    for (files) |ce| {
        if (ce.disposition == .proved_bounded or
            ce.disposition == .proved_inductive)
        {
            try out.put(arena, ce.path, ce.disposition);
        }
    }
    return out;
}

/// Returns true iff `entry.path` is a pure re-export barrel whose direct
/// re-exported targets are all proved in `proved_files` (with
/// `.proved_inductive` required for every target when `entry.disposition` is
/// `.proved_inductive`), and `reached` hits at least one file transitively
/// re-exported through `entry.path`.
pub fn isPureBarrelCoveredByProof(
    arena: Allocator,
    ast_cache: *graph.AstCache,
    layout: LayoutRoots,
    proofs_root: []const u8,
    pe: ProofEntry,
    entry: cov_model.FileEntry,
    proved_files: *const StrMap(cov_model.Disposition),
    reached: *const StrMap(void),
) !bool {
    var resolver: graph.resolve.Resolver = .{
        .arena = arena,
        .cache = ast_cache,
        .layout = layout,
        .proofs_root = proofs_root,
        .proof_deps = pe.imports,
    };
    const targets = (try resolver.pureReexportTargets(entry.path)) orelse
        return false;
    for (targets) |target| {
        const disp = proved_files.get(target) orelse return false;
        if (entry.disposition == .proved_inductive and
            disp != .proved_inductive)
        {
            return false;
        }
    }
    return resolver.reachesViaExports(entry.path, reached);
}

/// Validates that `entry.path` is reached by proof `pe` (or covered as a pure
/// re-export barrel whose submodules are all proved), merging external symbol
/// refs into `combined_refs`.
pub fn checkProofCoverageForFile(
    arena: Allocator,
    ast_cache: *graph.AstCache,
    layout: LayoutRoots,
    proofs_root: []const u8,
    pe: ProofEntry,
    entry: cov_model.FileEntry,
    proved_files: *const StrMap(cov_model.Disposition),
    pr: graph.ProofReachResult,
    combined_refs: *StrMap(void),
    s: Sink,
) !void {
    if (!pr.reached.contains(entry.path)) {
        const ok = entry.pure_types and try isPureBarrelCoveredByProof(
            arena,
            ast_cache,
            layout,
            proofs_root,
            pe,
            entry,
            proved_files,
            &pr.reached,
        );
        if (!ok) {
            try s.fail(
                "proof '{s}' does not reach '{s}'",
                .{ pe.id, entry.path },
            );
        }
    } else if (pr.ext_refs.get(entry.path)) |refs| {
        var it = refs.keyIterator();
        while (it.next()) |k| try combined_refs.put(arena, k.*, {});
    }
}

test {
    std.testing.refAllDecls(@This());
}
