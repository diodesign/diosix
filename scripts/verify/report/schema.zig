// Schema definitions and CLI spec parser for formal verification reports.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub const SCHEMA_VERSION: u32 = 1;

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

pub const PreflightSummary = struct {
    cbmc: []const u8,
    goto_cc: []const u8,
    ziguard: []const u8,
    canary: []const u8,
};

pub const ZiguardCover = struct {
    checked: bool,
    covered: usize,
    total: usize,
};

pub const ZiguardResult = struct {
    file: []const u8 = "",
    function: []const u8,
    status: []const u8,
    reason: []const u8 = "",
    properties_checked: usize,
    cover: ZiguardCover,
};

pub const ZiguardReport = struct {
    version: []const u8,
    passed: usize,
    failed: usize,
    total: usize,
    results: []const ZiguardResult,
};

pub const ReportInput = struct {
    proof_id: []const u8,
    optimize: []const u8,
    json_bytes: []const u8,
};

pub const ReportArg = struct {
    proof_id: []const u8,
    optimize: []const u8,
    path: []const u8,
};

pub const OutHarness = struct {
    function: []const u8,
    status: []const u8,
    properties_checked: usize,
    cover_covered: usize,
    cover_total: usize,
};

pub const OutProof = struct {
    id: []const u8,
    feature_id: []const u8,
    tier: []const u8,
    optimize: []const u8,
    root: []const u8,
    min_properties: usize,
    properties_checked: usize,
    passed: usize,
    failed: usize,
    total: usize,
    harnesses: []const OutHarness,
};

pub const OutTools = struct {
    zig: []const u8,
    cbmc: []const u8,
    goto_cc: []const u8,
    ziguard: []const u8,
};

pub const OutSummary = struct {
    total_proofs: usize,
    total_harnesses: usize,
    passed: usize,
    failed: usize,
};

pub const AggregatedReport = struct {
    schema_version: u32,
    git_revision: []const u8,
    tools: OutTools,
    summary: OutSummary,
    proofs: []const OutProof,
};

pub fn parseReportSpec(raw: []const u8) !ReportArg {
    const eq = std.mem.indexOfScalar(u8, raw, '=') orelse
        return error.InvalidReportSpec;
    const lhs = raw[0..eq];
    const path = raw[eq + 1 ..];
    const colon = std.mem.indexOfScalar(u8, lhs, ':') orelse
        return error.InvalidReportSpec;
    const id = lhs[0..colon];
    const opt = lhs[colon + 1 ..];
    if (id.len == 0 or opt.len == 0 or path.len == 0)
        return error.InvalidReportSpec;
    if (!std.mem.eql(u8, opt, "Debug") and
        !std.mem.eql(u8, opt, "ReleaseSafe"))
        return error.InvalidOptimizeMode;
    return .{ .proof_id = id, .optimize = opt, .path = path };
}

test "schema: parseReportSpec accepts Debug/ReleaseSafe and rejects others" {
    std.testing.refAllDecls(@This());
    const spec = try parseReportSpec("mmode-sv39x4:Debug=/tmp/a.json");
    try std.testing.expectEqualStrings("mmode-sv39x4", spec.proof_id);
    try std.testing.expectEqualStrings("Debug", spec.optimize);
    try std.testing.expectEqualStrings("/tmp/a.json", spec.path);

    const rs = try parseReportSpec("mmode-pmp:ReleaseSafe=/tmp/b.json");
    try std.testing.expectEqualStrings("ReleaseSafe", rs.optimize);

    try std.testing.expectError(
        error.InvalidOptimizeMode,
        parseReportSpec("mmode-sv39x4:ReleaseFast=/tmp/a.json"),
    );
    try std.testing.expectError(
        error.InvalidReportSpec,
        parseReportSpec("missing-equals"),
    );
    try std.testing.expectError(
        error.InvalidReportSpec,
        parseReportSpec(":Debug=/tmp/a.json"),
    );
}
