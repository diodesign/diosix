// Deterministic Markdown support-matrix generator for Diosix.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const model = @import("model.zig");
const proofs = @import("proofs.zig");

const Layer = model.Layer;
const FeatureManifest = model.FeatureManifest;
const FeatureNode = model.FeatureNode;
const ProofsManifest = proofs.ProofsManifest;

fn appendFmt(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    comptime fmt: []const u8,
    args: anytype,
) !void {
    const s = try allocator.print(fmt, args);
    defer allocator.free(s);
    try out.appendSlice(allocator, s);
}

fn relLinkFromDir(
    allocator: Allocator,
    from_dir: []const u8,
    target_ref: []const u8,
) ![]u8 {
    if (from_dir.len == 0 or std.mem.eql(u8, from_dir, ".")) {
        return allocator.dupe(u8, target_ref);
    }

    const hash_idx = std.mem.indexOfScalar(u8, target_ref, '#');
    const path_part = if (hash_idx) |i| target_ref[0..i] else target_ref;
    const frag_part = if (hash_idx) |i| target_ref[i..] else "";

    if (path_part.len > from_dir.len and
        std.mem.startsWith(u8, path_part, from_dir) and
        path_part[from_dir.len] == '/')
    {
        return allocator.print("{s}{s}", .{
            path_part[from_dir.len + 1 ..], frag_part,
        });
    }

    var up_prefix: std.ArrayList(u8) = .empty;
    defer up_prefix.deinit(allocator);
    var seg_it = std.mem.tokenizeScalar(u8, from_dir, '/');
    while (seg_it.next()) |_| try up_prefix.appendSlice(allocator, "../");
    return allocator.print("{s}{s}{s}", .{
        up_prefix.items, path_part, frag_part,
    });
}

fn appendFileLinks(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    matrix_dir: []const u8,
    files: []const []const u8,
) !void {
    for (files, 0..) |f_path, i| {
        if (i > 0) try out.appendSlice(allocator, ", ");
        const rel = try relLinkFromDir(allocator, matrix_dir, f_path);
        defer allocator.free(rel);
        try appendFmt(out, allocator, "[`{s}`]({s})", .{
            std.fs.path.basename(f_path), rel,
        });
    }
}

fn appendDocLinks(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    matrix_dir: []const u8,
    docs: []const []const u8,
) !void {
    for (docs, 0..) |doc_ref, i| {
        if (i > 0) try out.appendSlice(allocator, ", ");
        const rel = try relLinkFromDir(allocator, matrix_dir, doc_ref);
        defer allocator.free(rel);
        const path_part = if (std.mem.indexOfScalar(u8, doc_ref, '#')) |h|
            doc_ref[0..h]
        else
            doc_ref;
        try appendFmt(out, allocator, "[`{s}`]({s})", .{
            std.fs.path.basename(path_part), rel,
        });
    }
}

fn appendActivators(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    callers: []const []const u8,
) !void {
    if (callers.len == 0) {
        try out.appendSlice(allocator, "Root entry");
        return;
    }
    for (callers, 0..) |caller, i| {
        if (i > 0) try out.appendSlice(allocator, ", ");
        try appendFmt(out, allocator, "`{s}`", .{caller});
    }
}

fn appendProofLinks(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    matrix_dir: []const u8,
    feature_id: []const u8,
    proofs_manifest: ?ProofsManifest,
) !void {
    const pm = proofs_manifest orelse {
        try out.appendSlice(allocator, "\xe2\x80\x94");
        return;
    };
    const RootSummary = struct {
        root: []const u8,
        has_fast: bool,
        has_full: bool,
        harnesses: usize,
    };
    var summaries: std.ArrayList(RootSummary) = .empty;
    defer summaries.deinit(allocator);

    for (pm.proofs) |entry| {
        if (!std.mem.eql(u8, entry.feature_id, feature_id)) continue;
        var found: ?*RootSummary = null;
        for (summaries.items) |*item| {
            if (std.mem.eql(u8, item.root, entry.root)) {
                found = item;
                break;
            }
        }
        if (found) |item| {
            if (entry.tier == .fast) item.has_fast = true;
            if (entry.tier == .full) item.has_full = true;
            item.harnesses += entry.expected_harnesses.len;
        } else {
            try summaries.append(allocator, .{
                .root = entry.root,
                .has_fast = entry.tier == .fast,
                .has_full = entry.tier == .full,
                .harnesses = entry.expected_harnesses.len,
            });
        }
    }

    if (summaries.items.len == 0) {
        try out.appendSlice(allocator, "\xe2\x80\x94");
        return;
    }
    for (summaries.items, 0..) |item, i| {
        if (i > 0) try out.appendSlice(allocator, ", ");
        const tier_str = if (item.has_fast and item.has_full)
            "Tier-1/2"
        else if (item.has_fast)
            "Tier-1"
        else
            "Tier-2";
        const rel = try relLinkFromDir(allocator, matrix_dir, item.root);
        defer allocator.free(rel);
        try appendFmt(out, allocator, "{s}: [`{s}`]({s}) ({d})", .{
            tier_str, std.fs.path.basename(item.root), rel, item.harnesses,
        });
    }
}

fn countLayerProofs(
    manifest: FeatureManifest,
    proofs_manifest: ?ProofsManifest,
    layer: Layer,
) usize {
    const pm = proofs_manifest orelse return 0;
    var total: usize = 0;
    for (pm.proofs) |entry| {
        for (manifest.features) |node| {
            if (node.layer == layer and
                std.mem.eql(u8, node.id, entry.feature_id))
            {
                total += entry.expected_harnesses.len;
                break;
            }
        }
    }
    return total;
}

fn appendSummaryTable(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    manifest: FeatureManifest,
    proofs_manifest: ?ProofsManifest,
) !void {
    try out.appendSlice(
        allocator,
        "| Layer | Active | Partial | Unintegrated | Verified | " ++
            "Proofs | Files |\n" ++
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n",
    );

    var totals = [_]usize{ 0, 0, 0, 0, 0 };
    var all_files: std.StringHashMapUnmanaged(void) = .empty;
    defer all_files.deinit(allocator);

    for (std.enums.values(Layer)) |layer| {
        var c_act: usize = 0;
        var c_par: usize = 0;
        var c_uni: usize = 0;
        var c_ver: usize = 0;
        var layer_files: std.StringHashMapUnmanaged(void) = .empty;
        defer layer_files.deinit(allocator);

        for (manifest.features) |node| {
            if (node.layer != layer) continue;
            switch (node.status) {
                .active => c_act += 1,
                .partial => c_par += 1,
                .unintegrated => c_uni += 1,
            }
            if (node.assurance != .tested) c_ver += 1;
            for (node.files) |f| {
                try layer_files.put(allocator, f, {});
                try all_files.put(allocator, f, {});
            }
        }

        const c_prf = countLayerProofs(manifest, proofs_manifest, layer);
        totals[0] += c_act;
        totals[1] += c_par;
        totals[2] += c_uni;
        totals[3] += c_ver;
        totals[4] += c_prf;

        const r_fmt = "| {s} | {d} | {d} | {d} | {d} | {d} | {d} |\n";
        try appendFmt(out, allocator, r_fmt, .{
            layer.heading(),     c_act, c_par, c_uni, c_ver, c_prf,
            layer_files.count(),
        });
    }

    const t_fmt = "| **Total** | **{d}** | **{d}** | **{d}** | **{d}** | " ++
        "**{d}** | **{d}** |\n";
    try appendFmt(out, allocator, t_fmt, .{
        totals[0],         totals[1], totals[2], totals[3], totals[4],
        all_files.count(),
    });
}

fn appendActiveLayerSection(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    matrix_dir: []const u8,
    layer: Layer,
    features: []const FeatureNode,
    proofs_manifest: ?ProofsManifest,
) !void {
    var has_live = false;
    for (features) |node| {
        if (node.layer == layer and node.status != .unintegrated) {
            has_live = true;
            break;
        }
    }
    if (!has_live) return;

    try appendFmt(
        out,
        allocator,
        "\n---\n\n## {s}\n\n" ++
            "| Feature | Status | Verification | Formal proofs | " ++
            "Activated by | Source files | Documentation |\n" ++
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n",
        .{layer.heading()},
    );

    for (features) |node| {
        if (node.layer != layer or node.status == .unintegrated) continue;
        const clean = try model.collapseWhitespace(allocator, node.summary);
        defer allocator.free(clean);

        const p_fmt = "| **{s}** (`{s}`) — {s} | {s} | {s} | ";
        try appendFmt(out, allocator, p_fmt, .{
            node.name,              node.id, clean, node.status.label(),
            node.assurance.label(),
        });
        try appendProofLinks(
            out,
            allocator,
            matrix_dir,
            node.id,
            proofs_manifest,
        );
        try out.appendSlice(allocator, " | ");
        try appendActivators(out, allocator, node.activated_by);
        try out.appendSlice(allocator, " | ");
        try appendFileLinks(out, allocator, matrix_dir, node.files);
        try out.appendSlice(allocator, " | ");
        try appendDocLinks(out, allocator, matrix_dir, node.docs);
        try out.appendSlice(allocator, " |\n");
    }
}

/// Renders the full `docs/support-matrix.md` Markdown document.
/// Caller owns the returned slice.
pub fn renderSupportMatrix(
    allocator: Allocator,
    manifest: FeatureManifest,
    proofs_manifest: ?ProofsManifest,
    zon_path: []const u8,
    tool_path: []const u8,
) ![]u8 {
    const matrix_dir = std.fs.path.dirname(manifest.matrix_path) orelse ".";
    const zon_rel = try relLinkFromDir(allocator, matrix_dir, zon_path);
    defer allocator.free(zon_rel);
    const tool_rel = try relLinkFromDir(allocator, matrix_dir, tool_path);
    defer allocator.free(tool_rel);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try appendFmt(&out, allocator,
        \\# Feature and support matrix
        \\
        \\This page maps every tracked source file, boot configuration, and
        \\script in Diosix from the machine-mode (M-mode) assembly reset vector
        \\and build graph to its callers and documentation.
        \\
        \\> [!NOTE]
        \\> Generated from [`{s}`]({s})
        \\> by [`{s}`]({s}).
        \\> Run `./scripts/build.sh features` to regenerate this file after
        \\> changing source files or documentation headings.
        \\
        \\---
        \\
        \\## Summary
        \\
        \\Components across the M-mode hypervisor, shared application binary
        \\interface (ABI), supervisor-mode (S-mode) emulation layer, root
        \\virtual machine (VM), and user-mode (U-mode) tools are grouped into
        \\three status tiers: active, partial, and unintegrated.
        \\
        \\
    , .{
        std.fs.path.basename(zon_path),
        zon_rel,
        std.fs.path.basename(tool_path),
        tool_rel,
    });

    try appendSummaryTable(&out, allocator, manifest, proofs_manifest);
    for (std.enums.values(Layer)) |layer| {
        try appendActiveLayerSection(
            &out,
            allocator,
            matrix_dir,
            layer,
            manifest.features,
            proofs_manifest,
        );
    }

    var has_unint = false;
    for (manifest.features) |node| {
        if (node.status == .unintegrated) {
            has_unint = true;
            break;
        }
    }
    if (has_unint) {
        try out.appendSlice(
            allocator,
            "\n---\n\n## Unintegrated modules awaiting review\n\n" ++
                "The modules below exist in the repository with unit tests " ++
                "or standalone\ndefinitions, but have no production call " ++
                "path from the M-mode reset vector or build graph.\n\n" ++
                "| Module | Layer | Source files | Summary |\n" ++
                "| :--- | :--- | :--- | :--- |\n",
        );
        for (manifest.features) |node| {
            if (node.status != .unintegrated) continue;
            const clean = try model.collapseWhitespace(allocator, node.summary);
            defer allocator.free(clean);
            try appendFmt(&out, allocator, "| **{s}** (`{s}`) | {s} | ", .{
                node.name, node.id, node.layer.heading(),
            });
            try appendFileLinks(&out, allocator, matrix_dir, node.files);
            try appendFmt(&out, allocator, " | {s} |\n", .{clean});
        }
    }

    return out.toOwnedSlice(allocator);
}

fn expectHas(haystack: []const u8, needle: []const u8) !void {
    try std.testing.expect(std.mem.indexOf(u8, haystack, needle) != null);
}

test "matrix: renders links, assurance, and proof summary counts" {
    std.testing.refAllDecls(@This());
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

    const md_null = try renderSupportMatrix(
        gpa,
        manifest,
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
    const md_pm = try renderSupportMatrix(
        gpa,
        manifest,
        pm,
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
}
