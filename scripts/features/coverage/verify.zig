// Master verification coverage-ledger validator and summary builder.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const cov_model = @import("model.zig");
const graph = @import("graph.zig");
const fns = @import("fns.zig");
pub const rules = @import("verify/rules.zig");
const feat_model = @import("../model.zig");
const feat_verify = @import("../verify.zig");
const proofs = @import("../proofs.zig");
const ast = @import("../proofs/ast.zig");

const StrMap = ast.StrMap;
const ErrList = ast.ErrList;
const Sink = ast.Sink;
const FeatureManifest = feat_model.FeatureManifest;
const FeatureNode = feat_model.FeatureNode;
const DocHeading = feat_model.DocHeading;
const ProofsManifest = proofs.ProofsManifest;
const ProofEntry = proofs.ProofEntry;
const CoverageManifest = cov_model.CoverageManifest;
const CoverageSummary = cov_model.CoverageSummary;
const LayoutRoots = cov_model.LayoutRoots;

pub const isTestOrSupportPath = rules.isTestOrSupportPath;

pub const VerifyResult = struct {
    errors: [][]const u8,
    summary: CoverageSummary,
};

fn proofReachCacheKey(
    arena: Allocator,
    pe: ProofEntry,
) ![]const u8 {
    comptime std.debug.assert(
        @typeInfo(proofs.DepKind).@"enum".field_names.len <= 16,
    );
    var mask: u16 = 0;
    for (pe.imports) |dep| {
        mask |= @as(u16, 1) << @intCast(@backingInt(dep));
    }
    return arena.print("{s}|{x}", .{ pe.root, mask });
}

fn lessThanStrings(_: void, lhs: []const u8, rhs: []const u8) bool {
    return std.mem.lessThan(u8, lhs, rhs);
}

fn lessThanAssumeStat(
    _: void,
    a: cov_model.AssumeFileStat,
    b: cov_model.AssumeFileStat,
) bool {
    if (a.counts.bound != b.counts.bound) {
        return a.counts.bound > b.counts.bound;
    }
    return std.mem.lessThan(u8, a.path, b.path);
}

fn lessThanDeferred(
    _: void,
    a: cov_model.DeferredItem,
    b: cov_model.DeferredItem,
) bool {
    if (@backingInt(a.priority) != @backingInt(b.priority)) {
        return @backingInt(a.priority) < @backingInt(b.priority);
    }
    if (@backingInt(a.stage) != @backingInt(b.stage)) {
        return @backingInt(a.stage) < @backingInt(b.stage);
    }
    return std.mem.lessThan(u8, a.path, b.path);
}

/// Pure in-memory validator for the coverage ledger, boundary catalog,
/// selective proof reach, live production wiring, and `pub fn` coverage.
pub fn verifyCoverageModel(
    gpa: Allocator,
    arena: Allocator,
    manifest: FeatureManifest,
    proofs_manifest: ProofsManifest,
    layout: LayoutRoots,
    coverage: CoverageManifest,
    zig_sources: *const StrMap([:0]const u8),
    doc_headings: *const StrMap([]const DocHeading),
    assume_by_file: *const StrMap(ast.AssumeCounts),
) !VerifyResult {
    var errors: ErrList = .empty;
    const s: Sink = .{ .arena = arena, .errs = &errors };

    var proof_by_id: StrMap(ProofEntry) = .empty;
    for (proofs_manifest.proofs) |pe| {
        try proof_by_id.put(arena, pe.id, pe);
    }

    var tracked: StrMap(FeatureNode) = .empty;
    for (manifest.features) |node| {
        for (node.files) |f| try tracked.put(arena, f, node);
    }

    const bounds = try rules.validateBoundaries(
        arena,
        coverage.boundaries,
        &proof_by_id,
        doc_headings,
        s,
    );

    var ast_cache = graph.AstCache.init(gpa, zig_sources);
    defer ast_cache.deinit();
    const prod_reached = try graph.computeProdReach(
        arena,
        &ast_cache,
        layout,
        manifest.tracked_files,
    );
    const support_allowlist = try rules.validateSupportAllowlist(
        arena,
        coverage.support_allowlist,
        &prod_reached,
        s,
    );
    var reach_cache: StrMap(graph.ProofReachResult) = .empty;

    var seen_files: StrMap(void) = .empty;
    var summary: CoverageSummary = .{ .report_path = coverage.report_path };
    var deferred_list: std.ArrayList(cov_model.DeferredItem) = .empty;

    for (coverage.files) |entry| {
        if (seen_files.contains(entry.path)) {
            try s.fail("duplicate coverage entry '{s}'", .{entry.path});
            continue;
        }
        try seen_files.put(arena, entry.path, {});

        const owner_opt = tracked.get(entry.path);
        if (owner_opt == null) {
            try s.fail(
                "untracked file '{s}' in coverage manifest",
                .{entry.path},
            );
        }

        const is_proof_path =
            graph.isUnderRoot(manifest.proofs_root, entry.path);
        const is_support =
            isTestOrSupportPath(entry.path, layout, &support_allowlist);

        switch (entry.disposition) {
            .proved_bounded, .proved_inductive => {
                if (entry.proof_ids.len == 0) {
                    try s.fail(
                        "proved '{s}' has empty proof_ids",
                        .{entry.path},
                    );
                }
                if (entry.stage != null or entry.priority != null or
                    entry.boundary_id != null)
                {
                    try s.fail(
                        "proved '{s}' forbids stage/priority/boundary_id",
                        .{entry.path},
                    );
                }
                if (is_proof_path or is_support) {
                    try s.fail(
                        "proof/test/support '{s}' cannot be proved",
                        .{entry.path},
                    );
                }

                var seen_pids: StrMap(void) = .empty;
                var combined_refs: StrMap(void) = .empty;
                const is_zig = std.mem.endsWith(u8, entry.path, ".zig");
                if (!is_zig) {
                    try s.fail(
                        "non-Zig file '{s}' cannot claim .{s}",
                        .{ entry.path, @tagName(entry.disposition) },
                    );
                    if (entry.pure_types) {
                        try s.fail(
                            "non-Zig file '{s}' cannot set pure_types",
                            .{entry.path},
                        );
                    }
                } else if (!prod_reached.contains(entry.path)) {
                    try s.fail(
                        "proved '{s}' is not wired from production roots",
                        .{entry.path},
                    );
                }
                for (entry.proof_ids) |pid| {
                    if (seen_pids.contains(pid)) {
                        try s.fail(
                            "duplicate proof_id '{s}' on '{s}'",
                            .{ pid, entry.path },
                        );
                        continue;
                    }
                    try seen_pids.put(arena, pid, {});
                    const pe = proof_by_id.get(pid) orelse {
                        try s.fail(
                            "unknown proof_id '{s}' on '{s}'",
                            .{ pid, entry.path },
                        );
                        continue;
                    };
                    if (!is_zig) continue;
                    const cache_key = try proofReachCacheKey(arena, pe);
                    const pr = if (reach_cache.get(cache_key)) |c| c else blk: {
                        const r = try graph.computeProofReach(
                            arena,
                            &ast_cache,
                            layout,
                            manifest.proofs_root,
                            pe,
                        );
                        try reach_cache.put(arena, cache_key, r);
                        break :blk r;
                    };
                    if (!pr.reached.contains(entry.path)) {
                        try s.fail(
                            "proof '{s}' does not reach '{s}'",
                            .{ pid, entry.path },
                        );
                    } else if (pr.ext_refs.get(entry.path)) |refs| {
                        var it = refs.keyIterator();
                        while (it.next()) |k| {
                            try combined_refs.put(arena, k.*, {});
                        }
                    }
                }
                if (is_zig) {
                    if (try ast_cache.get(entry.path)) |tree| {
                        const fc = try fns.verifyProvedFile(
                            arena,
                            tree,
                            entry,
                            &combined_refs,
                            &bounds.ids,
                            s,
                        );
                        summary.fns.covered += fc.covered;
                        summary.fns.deferred += fc.deferred;
                        summary.fns.boundary += fc.boundary;
                        summary.fns.pure_type_files += fc.pure_type_files;
                    } else {
                        try s.fail(
                            "missing or invalid Zig source '{s}'",
                            .{entry.path},
                        );
                    }
                } else if (entry.covered_fns.len != 0 or
                    entry.deferred_fns.len != 0 or
                    entry.boundary_fns.len != 0)
                {
                    try s.fail(
                        "non-Zig proved '{s}' forbids *_fns",
                        .{entry.path},
                    );
                }
            },
            .deferred_provable => {
                if (entry.stage == null or entry.priority == null or
                    std.mem.trim(u8, entry.reason, " \t\r\n").len == 0)
                {
                    try s.fail(
                        "deferred '{s}' requires stage, priority, and reason",
                        .{entry.path},
                    );
                }
                if (entry.proof_ids.len != 0 or entry.boundary_id != null or
                    entry.pure_types or entry.covered_fns.len != 0 or
                    entry.deferred_fns.len != 0 or entry.boundary_fns.len != 0)
                {
                    try s.fail(
                        "deferred '{s}' forbids proof/boundary/fn fields",
                        .{entry.path},
                    );
                }
                if (owner_opt) |owner| {
                    if (entry.stage != null and entry.priority != null) {
                        try deferred_list.append(arena, .{
                            .path = entry.path,
                            .feature_id = owner.id,
                            .layer = owner.layer,
                            .stage = entry.stage.?,
                            .priority = entry.priority.?,
                            .reason = entry.reason,
                        });
                    }
                }
            },
            .unverifiable_boundary => {
                const bid = entry.boundary_id orelse "";
                if (bid.len == 0 or !bounds.ids.contains(bid)) {
                    try s.fail(
                        "boundary '{s}' requires valid boundary_id",
                        .{entry.path},
                    );
                } else if (bounds.index_by_id.get(bid)) |bi| {
                    bounds.stats[bi].file_count += 1;
                }
                if (entry.proof_ids.len != 0 or entry.stage != null or
                    entry.priority != null or entry.pure_types or
                    entry.covered_fns.len != 0 or
                    entry.deferred_fns.len != 0 or entry.boundary_fns.len != 0)
                {
                    try s.fail(
                        "boundary '{s}' forbids proof/deferred/fn fields",
                        .{entry.path},
                    );
                }
            },
            .proof_harness => {
                if (!is_proof_path) {
                    try s.fail(
                        "proof_harness '{s}' must be under '{s}/'",
                        .{ entry.path, manifest.proofs_root },
                    );
                }
                if (entry.proof_ids.len != 0 or
                    std.mem.trim(u8, entry.reason, " \t\r\n").len != 0 or
                    entry.stage != null or entry.priority != null or
                    entry.boundary_id != null or entry.pure_types or
                    entry.covered_fns.len != 0 or
                    entry.deferred_fns.len != 0 or entry.boundary_fns.len != 0)
                {
                    try s.fail(
                        "proof_harness '{s}' forbids extra fields",
                        .{entry.path},
                    );
                }
            },
            .test_or_support => {
                if (!is_support) {
                    try s.fail(
                        "'{s}' is not an allowlisted test_or_support path",
                        .{entry.path},
                    );
                }
                if (entry.proof_ids.len != 0 or entry.stage != null or
                    entry.priority != null or entry.boundary_id != null or
                    entry.pure_types or entry.covered_fns.len != 0 or
                    entry.deferred_fns.len != 0 or entry.boundary_fns.len != 0)
                {
                    try s.fail(
                        "test_or_support '{s}' forbids extra fields",
                        .{entry.path},
                    );
                }
            },
        }

        if (owner_opt) |owner| {
            const idx = CoverageSummary.layerIndex(owner.layer);
            const lc = &summary.by_layer[idx];
            switch (entry.disposition) {
                .proved_bounded => lc.proved_bounded += 1,
                .proved_inductive => lc.proved_inductive += 1,
                .deferred_provable => lc.deferred_provable += 1,
                .unverifiable_boundary => lc.unverifiable_boundary += 1,
                .proof_harness => lc.proof_harness += 1,
                .test_or_support => lc.test_or_support += 1,
            }
        }
    }

    var missing: ErrList = .empty;
    var tr_it = tracked.keyIterator();
    while (tr_it.next()) |k| {
        if (!seen_files.contains(k.*)) try missing.append(arena, k.*);
    }
    std.mem.sort([]const u8, missing.items, {}, lessThanStrings);
    for (missing.items) |m_path| {
        try s.fail(
            "tracked file '{s}' missing from coverage ledger",
            .{m_path},
        );
    }

    for (summary.by_layer) |lc| summary.totals.add(lc);

    var top_bounds: std.ArrayList(cov_model.AssumeFileStat) = .empty;
    var a_it = assume_by_file.iterator();
    while (a_it.next()) |e| {
        const layer = if (tracked.get(e.key_ptr.*)) |node|
            node.layer
        else
            feat_model.Layer.build_infra;
        const idx = CoverageSummary.layerIndex(layer);
        summary.assumes_by_layer[idx].add(e.value_ptr.*);
        summary.assumes_total.add(e.value_ptr.*);
        if (e.value_ptr.bound > 0) {
            try top_bounds.append(arena, .{
                .path = e.key_ptr.*,
                .layer = layer,
                .counts = e.value_ptr.*,
            });
        }
    }
    std.mem.sort(
        cov_model.AssumeFileStat,
        top_bounds.items,
        {},
        lessThanAssumeStat,
    );
    std.mem.sort(
        cov_model.DeferredItem,
        deferred_list.items,
        {},
        lessThanDeferred,
    );

    summary.top_bound_files = top_bounds.items;
    summary.boundaries = bounds.stats;
    summary.deferred_queue = deferred_list.items;
    return .{ .errors = errors.items, .summary = summary };
}

/// Reads workspace Zig sources and referenced boundary docs, then runs
/// `verifyCoverageModel`. Prints diagnostics and returns an error on drift.
pub fn verifyWorkspace(
    gpa: Allocator,
    arena: Allocator,
    dir: std.Io.Dir,
    io: std.Io,
    manifest: FeatureManifest,
    proofs_manifest: ProofsManifest,
    layout: LayoutRoots,
    coverage: CoverageManifest,
    assume_by_file: *const StrMap(ast.AssumeCounts),
) !CoverageSummary {
    var zig_sources: StrMap([:0]const u8) = .empty;
    for (manifest.features) |node| {
        for (node.files) |f| {
            if (!std.mem.endsWith(u8, f, ".zig")) continue;
            if (zig_sources.contains(f)) continue;
            const src =
                try feat_verify.readTextFileAllocSentinel(dir, io, arena, f);
            try zig_sources.put(arena, f, src);
        }
    }

    var doc_headings: StrMap([]const DocHeading) = .empty;
    for (coverage.boundaries) |b| {
        const hash_idx = std.mem.indexOfScalar(u8, b.doc_anchor, '#') orelse
            continue;
        const doc_path = b.doc_anchor[0..hash_idx];
        if (doc_path.len == 0 or doc_headings.contains(doc_path)) continue;
        const raw = feat_verify.readTextFileAllocSentinel(
            dir,
            io,
            arena,
            doc_path,
        ) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => return err,
        };
        const parsed = try feat_model.parseMarkdownHeadings(arena, raw);
        try doc_headings.put(arena, try arena.dupe(u8, doc_path), parsed);
    }

    const res = try verifyCoverageModel(
        gpa,
        arena,
        manifest,
        proofs_manifest,
        layout,
        coverage,
        &zig_sources,
        &doc_headings,
        assume_by_file,
    );
    if (res.errors.len > 0) {
        for (res.errors) |msg| {
            std.debug.print("coverage.zon error: {s}\n", .{msg});
        }
        return error.CoverageLedgerInvalid;
    }
    return res.summary;
}

test {
    std.testing.refAllDecls(@This());
    _ = rules;
}
