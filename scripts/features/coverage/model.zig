// ZON schemas and aggregated summary types for the verification coverage
// ledger.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const feat_model = @import("../model.zig");
const proofs_ast = @import("../proofs/ast.zig");

pub const Layer = feat_model.Layer;
pub const AssumeCounts = proofs_ast.AssumeCounts;

pub const LAYER_COUNT = std.enums.values(Layer).len;

pub const Disposition = enum {
    proved_bounded,
    proved_inductive,
    deferred_provable,
    unverifiable_boundary,
    proof_harness,
    test_or_support,
};

pub const DeferredStage = enum {
    stage2_zig_depth,
    stage3_non_zig,

    pub fn label(self: DeferredStage) []const u8 {
        return switch (self) {
            .stage2_zig_depth => "Stage 2 (Zig depth)",
            .stage3_non_zig => "Stage 3 (non-Zig)",
        };
    }
};

pub const Priority = enum {
    p0_tcb,
    p1_boundary,
    p2_cli_policy,

    pub fn heading(self: Priority) []const u8 {
        return switch (self) {
            .p0_tcb => "Priority 0: trusted computing base",
            .p1_boundary => "Priority 1: isolation and protocol boundaries",
            .p2_cli_policy => "Priority 2: CLI policy and workflows",
        };
    }
};

pub const BoundaryDef = struct {
    id: []const u8,
    title: []const u8,
    doc_anchor: []const u8,
    insulation_proofs: []const []const u8 = &.{},
    insulation_plan: []const u8,
};

pub const FnNote = struct {
    name: []const u8,
    reason: []const u8,
};

pub const FnBoundary = struct {
    name: []const u8,
    boundary_id: []const u8,
};

pub const FileEntry = struct {
    path: []const u8,
    disposition: Disposition,
    proof_ids: []const []const u8 = &.{},
    stage: ?DeferredStage = null,
    priority: ?Priority = null,
    reason: []const u8 = "",
    boundary_id: ?[]const u8 = null,
    pure_types: bool = false,
    covered_fns: []const []const u8 = &.{},
    deferred_fns: []const FnNote = &.{},
    boundary_fns: []const FnBoundary = &.{},
};

pub const CoverageManifest = struct {
    report_path: []const u8,
    boundaries_file: []const u8 = "",
    entry_files: []const []const u8 = &.{},
    support_allowlist: []const []const u8 = &.{},
    boundaries: []const BoundaryDef = &.{},
    files: []const FileEntry = &.{},
};

/// Declarative module and verification root paths parsed from `layout.zon`.
pub const LayoutRoots = struct {
    modules: struct {
        hypervisor_root: []const u8,
        interface_root: []const u8,
        emulation_root: []const u8,
        metadata_root: []const u8,
        libdiosix_root: []const u8,
        libdiosix_c_abi: []const u8,
        ctl_root: []const u8,
    },
    guest_shim: struct {
        root_source: []const u8,
    },
    features: struct {
        tool_root: []const u8 = "",
    } = .{},
    verify: struct {
        hypervisor_verify_root: []const u8,
        shim_verify_root: []const u8,
        models_verify_root: []const u8,
        preflight_root: []const u8 = "",
        report_root: []const u8 = "",
    },
};

pub const LayerCounts = struct {
    proved_bounded: usize = 0,
    proved_inductive: usize = 0,
    deferred_provable: usize = 0,
    unverifiable_boundary: usize = 0,
    proof_harness: usize = 0,
    test_or_support: usize = 0,

    pub fn proved(self: LayerCounts) usize {
        return self.proved_bounded + self.proved_inductive;
    }

    pub fn provable(self: LayerCounts) usize {
        return self.proved() + self.deferred_provable;
    }

    pub fn total(self: LayerCounts) usize {
        return self.proved() + self.deferred_provable +
            self.unverifiable_boundary + self.proof_harness +
            self.test_or_support;
    }

    pub fn add(self: *LayerCounts, other: LayerCounts) void {
        self.proved_bounded += other.proved_bounded;
        self.proved_inductive += other.proved_inductive;
        self.deferred_provable += other.deferred_provable;
        self.unverifiable_boundary += other.unverifiable_boundary;
        self.proof_harness += other.proof_harness;
        self.test_or_support += other.test_or_support;
    }
};

pub const FnCounts = struct {
    covered: usize = 0,
    deferred: usize = 0,
    boundary: usize = 0,
    pure_type_files: usize = 0,

    pub fn total(self: FnCounts) usize {
        return self.covered + self.deferred + self.boundary;
    }

    pub fn provable(self: FnCounts) usize {
        return self.covered + self.deferred;
    }
};

pub const BoundaryStats = struct {
    def: BoundaryDef,
    file_count: usize = 0,
};

pub const AssumeFileStat = struct {
    path: []const u8,
    layer: Layer,
    counts: AssumeCounts,
};

pub const DeferredItem = struct {
    path: []const u8,
    feature_id: []const u8,
    layer: Layer,
    stage: DeferredStage,
    priority: Priority,
    reason: []const u8,
};

pub const CoverageSummary = struct {
    report_path: []const u8,
    by_layer: [LAYER_COUNT]LayerCounts = @splat(.{}),
    totals: LayerCounts = .{},
    fns: FnCounts = .{},
    assumes_by_layer: [LAYER_COUNT]AssumeCounts = @splat(.{}),
    assumes_total: AssumeCounts = .{},
    top_bound_files: []const AssumeFileStat = &.{},
    boundaries: []const BoundaryStats = &.{},
    deferred_queue: []const DeferredItem = &.{},

    pub fn layerIndex(layer: Layer) usize {
        return @backingInt(layer);
    }
};

test {
    std.testing.refAllDecls(@This());
}
