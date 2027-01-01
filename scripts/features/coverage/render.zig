// Deterministic Markdown renderer for `docs/verification-coverage.md`.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const cov_model = @import("model.zig");
const feat_model = @import("../model.zig");

const Layer = feat_model.Layer;
const Priority = cov_model.Priority;
const CoverageSummary = cov_model.CoverageSummary;
const appendFmt = feat_model.appendFmt;
const relLinkFromDir = feat_model.relLinkFromDir;

const EM_DASH = "\xe2\x80\x94";

fn appendPct(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    num: usize,
    den: usize,
) !void {
    if (den == 0) {
        try out.appendSlice(allocator, EM_DASH);
        return;
    }
    const tenths: usize = (num * 1000 + (den / 2)) / den;
    try appendFmt(out, allocator, "{d}.{d}%", .{ tenths / 10, tenths % 10 });
}

fn appendBaseLink(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    report_dir: []const u8,
    target_ref: []const u8,
) !void {
    const rel = try relLinkFromDir(allocator, report_dir, target_ref);
    defer allocator.free(rel);
    const path_part = if (std.mem.indexOfScalar(u8, target_ref, '#')) |h|
        target_ref[0..h]
    else
        target_ref;
    try appendFmt(out, allocator, "[`{s}`]({s})", .{
        std.fs.path.basename(path_part), rel,
    });
}

fn appendFileAccounting(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    summary: CoverageSummary,
) !void {
    try out.appendSlice(
        allocator,
        "## Repository-wide file accounting\n\n" ++
            "Every tracked file in the repository falls into one of six " ++
            "dispositions.\nProved and deferred-provable files form the " ++
            "provable denominator.\n\n" ++
            "| Layer | Proved | Deferred provable | Unverifiable boundary | " ++
            "Proof harnesses | Test and support | Total | " ++
            "Provable proved |\n" ++
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n",
    );

    for (std.enums.values(Layer)) |layer| {
        const lc = summary.by_layer[CoverageSummary.layerIndex(layer)];
        try appendFmt(
            out,
            allocator,
            "| {s} | {d} | {d} | {d} | {d} | {d} | {d} | ",
            .{
                layer.heading(),
                lc.proved(),
                lc.deferred_provable,
                lc.unverifiable_boundary,
                lc.proof_harness,
                lc.test_or_support,
                lc.total(),
            },
        );
        try appendPct(out, allocator, lc.proved(), lc.provable());
        try out.appendSlice(allocator, " |\n");
    }

    const t = summary.totals;
    try appendFmt(
        out,
        allocator,
        "| **Total** | **{d}** | **{d}** | **{d}** | **{d}** | **{d}** | " ++
            "**{d}** | **",
        .{
            t.proved(),
            t.deferred_provable,
            t.unverifiable_boundary,
            t.proof_harness,
            t.test_or_support,
            t.total(),
        },
    );
    try appendPct(out, allocator, t.proved(), t.provable());
    try out.appendSlice(allocator, "** |\n");
}

fn appendFunctionCoverage(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    summary: CoverageSummary,
) !void {
    const f = summary.fns;
    const total = f.total();
    const provable = f.provable();

    try out.appendSlice(
        allocator,
        "\n---\n\n## Function-level coverage in proved modules\n\n" ++
            "Every public function in a proved Zig file is partitioned into " ++
            "covered,\ndeferred, or boundary-excluded entries.\n\n" ++
            "| Metric | Count | Share |\n" ++
            "| :--- | ---: | ---: |\n",
    );

    try appendFmt(out, allocator, "| Covered public functions | {d} | ", .{
        f.covered,
    });
    try appendPct(out, allocator, f.covered, total);
    try out.appendSlice(allocator, " |\n");

    try appendFmt(out, allocator, "| Deferred public functions | {d} | ", .{
        f.deferred,
    });
    try appendPct(out, allocator, f.deferred, total);
    try out.appendSlice(allocator, " |\n");

    try appendFmt(
        out,
        allocator,
        "| Boundary-excluded public functions | {d} | ",
        .{f.boundary},
    );
    try appendPct(out, allocator, f.boundary, total);
    try out.appendSlice(allocator, " |\n");

    try appendFmt(
        out,
        allocator,
        "| Total public functions in proved files | {d} | ",
        .{total},
    );
    try appendPct(out, allocator, total, total);
    try out.appendSlice(allocator, " |\n");

    try appendFmt(
        out,
        allocator,
        "| Provable public functions covered | {d} / {d} | ",
        .{ f.covered, provable },
    );
    try appendPct(out, allocator, f.covered, provable);
    try out.appendSlice(allocator, " |\n\n");

    try appendFmt(
        out,
        allocator,
        "Pure-type ABI proved files without public functions: {d}.\n",
        .{f.pure_type_files},
    );
}

fn appendAssumeAudit(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    report_dir: []const u8,
    summary: CoverageSummary,
) !void {
    try out.appendSlice(
        allocator,
        "\n---\n\n## Proof assumption audit\n\n" ++
            "Every proof assumption is tagged as a caller precondition, a " ++
            "solver bound, or\nan environment model constraint.\n\n" ++
            "| Layer | Precondition | Bound | Model | Total |\n" ++
            "| :--- | ---: | ---: | ---: | ---: |\n",
    );

    for (std.enums.values(Layer)) |layer| {
        const ac = summary.assumes_by_layer[CoverageSummary.layerIndex(layer)];
        try appendFmt(
            out,
            allocator,
            "| {s} | {d} | {d} | {d} | {d} |\n",
            .{
                layer.heading(),
                ac.precondition,
                ac.bound,
                ac.model,
                ac.total(),
            },
        );
    }

    const at = summary.assumes_total;
    try appendFmt(
        out,
        allocator,
        "| **Total** | **{d}** | **{d}** | **{d}** | **{d}** |\n",
        .{ at.precondition, at.bound, at.model, at.total() },
    );

    try out.appendSlice(
        allocator,
        "\n### Top bound-constrained proof files\n\n",
    );
    if (summary.top_bound_files.len == 0) {
        try out.appendSlice(
            allocator,
            "No proof files currently declare bound assumptions.\n",
        );
        return;
    }

    try out.appendSlice(
        allocator,
        "| Proof file | Layer | Bound | Precondition | Model | Total |\n" ++
            "| :--- | :--- | ---: | ---: | ---: | ---: |\n",
    );
    for (summary.top_bound_files) |item| {
        try out.appendSlice(allocator, "| ");
        try appendBaseLink(out, allocator, report_dir, item.path);
        try appendFmt(
            out,
            allocator,
            " | {s} | {d} | {d} | {d} | {d} |\n",
            .{
                item.layer.heading(),
                item.counts.bound,
                item.counts.precondition,
                item.counts.model,
                item.counts.total(),
            },
        );
    }
}

fn appendBoundaryMatrix(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    report_dir: []const u8,
    summary: CoverageSummary,
) !void {
    try out.appendSlice(
        allocator,
        "\n---\n\n## Hypervisor-insulation boundary matrix\n\n" ++
            "Files outside direct Zig bounded model checking belong to a " ++
            "registered\nboundary category with documented insulation " ++
            "proofs and roadmap tracking.\n\n" ++
            "| Boundary ID | Category | Files | Roadmap section | " ++
            "Existing insulation proofs | Planned insulation |\n" ++
            "| :--- | :--- | ---: | :--- | :--- | :--- |\n",
    );

    for (summary.boundaries) |bs| {
        const clean_plan = try feat_model.collapseWhitespace(
            allocator,
            bs.def.insulation_plan,
        );
        defer allocator.free(clean_plan);
        try appendFmt(out, allocator, "| `{s}` | {s} | {d} | ", .{
            bs.def.id, bs.def.title, bs.file_count,
        });
        try appendBaseLink(out, allocator, report_dir, bs.def.doc_anchor);
        try out.appendSlice(allocator, " | ");
        if (bs.def.insulation_proofs.len == 0) {
            try out.appendSlice(allocator, EM_DASH);
        } else {
            for (bs.def.insulation_proofs, 0..) |pid, i| {
                if (i > 0) try out.appendSlice(allocator, ", ");
                try appendFmt(out, allocator, "`{s}`", .{pid});
            }
        }
        try appendFmt(out, allocator, " | {s} |\n", .{clean_plan});
    }
}

fn appendBurnDownQueue(
    out: *std.ArrayList(u8),
    allocator: Allocator,
    report_dir: []const u8,
    summary: CoverageSummary,
) !void {
    try out.appendSlice(
        allocator,
        "\n---\n\n## Prioritized burn-down queue\n\n" ++
            "Deferred provable files are ordered by priority tier, stage, " ++
            "and path so\nmaintainers can systematically raise coverage " ++
            "across the trusted computing\nbase (TCB) and userland tools.\n",
    );

    for (std.enums.values(Priority)) |prio| {
        try appendFmt(out, allocator, "\n### {s}\n\n", .{prio.heading()});
        var count: usize = 0;
        for (summary.deferred_queue) |item| {
            if (item.priority == prio) count += 1;
        }
        if (count == 0) {
            try out.appendSlice(
                allocator,
                "No deferred files remain in this priority tier.\n",
            );
            continue;
        }
        try out.appendSlice(
            allocator,
            "| File | Stage | Feature | Reason |\n" ++
                "| :--- | :--- | :--- | :--- |\n",
        );
        for (summary.deferred_queue) |item| {
            if (item.priority != prio) continue;
            const clean_reason = try feat_model.collapseWhitespace(
                allocator,
                item.reason,
            );
            defer allocator.free(clean_reason);
            try out.appendSlice(allocator, "| ");
            try appendBaseLink(out, allocator, report_dir, item.path);
            try appendFmt(
                out,
                allocator,
                " | {s} | `{s}` | {s} |\n",
                .{ item.stage.label(), item.feature_id, clean_reason },
            );
        }
    }
}

/// Renders the deterministic `docs/verification-coverage.md` report.
/// Caller owns the returned slice.
pub fn renderCoverageReport(
    allocator: Allocator,
    summary: CoverageSummary,
    coverage_zon_path: []const u8,
    tool_path: []const u8,
) ![]u8 {
    const report_dir = std.fs.path.dirname(summary.report_path) orelse ".";
    const zon_rel =
        try relLinkFromDir(allocator, report_dir, coverage_zon_path);
    defer allocator.free(zon_rel);
    const tool_rel = try relLinkFromDir(allocator, report_dir, tool_path);
    defer allocator.free(tool_rel);

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    try appendFmt(&out, allocator,
        \\# Formal verification coverage
        \\
        \\This report tracks formal verification coverage across every file in
        \\Diosix, including the machine-mode (M-mode) hypervisor, shared
        \\application binary interface (ABI), supervisor-mode (S-mode) emulation
        \\layer, root virtual machine (VM), and user-mode (U-mode) tools. See
        \\the [Diosix glossary and concept index](glossary.md) for plain-English
        \\definitions of verification terms and links to related guides.
        \\
        \\> [!NOTE]
        \\> Generated from [`{s}`]({s})
        \\> by [`{s}`]({s}).
        \\> Run `./scripts/build.sh features` to regenerate this report after
        \\> changing proof harnesses, source files, or coverage entries.
        \\
        \\---
        \\
        \\
    , .{
        std.fs.path.basename(coverage_zon_path),
        zon_rel,
        std.fs.path.basename(tool_path),
        tool_rel,
    });

    try appendFileAccounting(&out, allocator, summary);
    try appendFunctionCoverage(&out, allocator, summary);
    try appendAssumeAudit(&out, allocator, report_dir, summary);
    try appendBoundaryMatrix(&out, allocator, report_dir, summary);
    try appendBurnDownQueue(&out, allocator, report_dir, summary);

    return out.toOwnedSlice(allocator);
}

test {
    std.testing.refAllDecls(@This());
}
