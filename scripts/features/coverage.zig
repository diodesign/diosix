// Public facade and ZON loaders for the verification coverage ledger engine.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const feat_verify = @import("verify.zig");

pub const model = @import("coverage/model.zig");
pub const graph = @import("coverage/graph.zig");
pub const fns = @import("coverage/fns.zig");
pub const verify = @import("coverage/verify.zig");
pub const render = @import("coverage/render.zig");

pub const CoverageManifest = model.CoverageManifest;
pub const CoverageSummary = model.CoverageSummary;
pub const LayoutRoots = model.LayoutRoots;
pub const verifyWorkspace = verify.verifyWorkspace;

/// Parses `layout_zon` (ignoring build fields unrelated to module roots).
pub fn loadLayoutRoots(
    gpa: Allocator,
    arena: Allocator,
    dir: std.Io.Dir,
    io: std.Io,
    layout_zon: []const u8,
) !LayoutRoots {
    const src =
        try feat_verify.readTextFileAllocSentinel(dir, io, arena, layout_zon);
    var diag: std.zon.parse.Diagnostics = undefined;
    return std.zon.parse.fromSlice(LayoutRoots, .{
        .gpa = gpa,
        .arena = arena,
        .source = src,
        .diagnostics = &diag,
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => diag.fatal(layout_zon),
    };
}

/// Parses `coverage_zon` and merges any split `boundaries_file` and
/// `entry_files` shards into a single `CoverageManifest`.
pub fn loadManifest(
    gpa: Allocator,
    arena: Allocator,
    dir: std.Io.Dir,
    io: std.Io,
    coverage_zon: []const u8,
) !CoverageManifest {
    const src =
        try feat_verify.readTextFileAllocSentinel(dir, io, arena, coverage_zon);
    var diag: std.zon.parse.Diagnostics = undefined;
    var cm = std.zon.parse.fromSlice(CoverageManifest, .{
        .gpa = gpa,
        .arena = arena,
        .source = src,
        .diagnostics = &diag,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => diag.fatal(coverage_zon),
    };

    if (cm.boundaries_file.len > 0) {
        var combined_b: std.ArrayList(model.BoundaryDef) = .empty;
        try combined_b.appendSlice(arena, cm.boundaries);
        const b_src = try feat_verify.readTextFileAllocSentinel(
            dir,
            io,
            arena,
            cm.boundaries_file,
        );
        var b_diag: std.zon.parse.Diagnostics = undefined;
        const parsed_b = std.zon.parse.fromSlice([]const model.BoundaryDef, .{
            .gpa = gpa,
            .arena = arena,
            .source = b_src,
            .diagnostics = &b_diag,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ParseZon => b_diag.fatal(cm.boundaries_file),
        };
        try combined_b.appendSlice(arena, parsed_b);
        cm.boundaries = combined_b.items;
    }

    if (cm.entry_files.len > 0) {
        var combined_f: std.ArrayList(model.FileEntry) = .empty;
        try combined_f.appendSlice(arena, cm.files);
        for (cm.entry_files) |sub_path| {
            const sub_src = try feat_verify.readTextFileAllocSentinel(
                dir,
                io,
                arena,
                sub_path,
            );
            var sub_diag: std.zon.parse.Diagnostics = undefined;
            const parsed_f = std.zon.parse.fromSlice([]const model.FileEntry, .{
                .gpa = gpa,
                .arena = arena,
                .source = sub_src,
                .diagnostics = &sub_diag,
            }) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.ParseZon => sub_diag.fatal(sub_path),
            };
            try combined_f.appendSlice(arena, parsed_f);
        }
        cm.files = combined_f.items;
    }

    return cm;
}

test {
    std.testing.refAllDecls(@This());
    _ = model;
    _ = graph;
    _ = fns;
    _ = verify;
    _ = render;
    _ = @import("coverage/tests.zig");
}
