// Soundness validator and JSON aggregator for formal verification receipts.
//
// Enforces preflight canary status, exact harness matching, non-zero per-
// harness properties, per-proof `min_properties` regression floors, and full
// cover reachability across both Debug and ReleaseSafe runs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const schema = @import("schema.zig");

const ProofEntry = schema.ProofEntry;
const ProofsManifest = schema.ProofsManifest;
const PreflightSummary = schema.PreflightSummary;
const ZiguardReport = schema.ZiguardReport;
const ReportInput = schema.ReportInput;
const OutHarness = schema.OutHarness;
const OutProof = schema.OutProof;
const AggregatedReport = schema.AggregatedReport;

fn findProofEntry(manifest: ProofsManifest, id: []const u8) ?ProofEntry {
    for (manifest.proofs) |entry| {
        if (std.mem.eql(u8, entry.id, id)) return entry;
    }
    return null;
}

fn proofOrder(_: void, a: OutProof, b: OutProof) bool {
    const id_ord = std.mem.order(u8, a.id, b.id);
    if (id_ord != .eq) return id_ord == .lt;
    return std.mem.lessThan(u8, a.optimize, b.optimize);
}

pub fn validateAndAggregate(
    arena: Allocator,
    manifest: ProofsManifest,
    preflight: PreflightSummary,
    git_revision: []const u8,
    zig_version: []const u8,
    inputs: []const ReportInput,
) ![]u8 {
    if (!std.mem.eql(u8, preflight.canary, "ok"))
        return error.PreflightCanaryFailed;
    if (manifest.proofs.len == 0) return error.EmptyProofManifest;
    for (manifest.proofs) |entry| {
        if (entry.min_properties < 1) return error.InvalidMinProperties;
    }

    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var out_proofs: std.ArrayList(OutProof) = .empty;
    var total_harnesses: usize = 0;
    var total_passed: usize = 0;

    for (inputs) |inp| {
        const entry = findProofEntry(manifest, inp.proof_id) orelse
            return error.UnknownProofId;
        const is_dbg = std.mem.eql(u8, inp.optimize, "Debug");
        const is_rs = std.mem.eql(u8, inp.optimize, "ReleaseSafe");
        if (!is_dbg and !is_rs) return error.InvalidOptimizeMode;
        if (is_rs and !entry.verify_release_safe) {
            return error.UnexpectedReleaseSafeReport;
        }
        const key = try arena.print("{s}:{s}", .{ inp.proof_id, inp.optimize });
        if (seen.contains(key)) return error.DuplicateProofReport;
        try seen.put(arena, key, {});

        const parsed = std.json.parseFromSlice(
            ZiguardReport,
            arena,
            inp.json_bytes,
            .{ .ignore_unknown_fields = true },
        ) catch return error.InvalidProofJson;
        const rep = parsed.value;
        if (rep.failed != 0) return error.VerificationFailed;
        if (rep.total == 0 or rep.passed != rep.total or
            rep.results.len != rep.total)
            return error.InvalidHarnessCount;

        var seen_fns: std.StringHashMapUnmanaged(void) = .empty;
        const harnesses = try arena.alloc(OutHarness, rep.results.len);
        var entry_properties_sum: usize = 0;
        for (rep.results, 0..) |res, idx| {
            if (seen_fns.contains(res.function))
                return error.DuplicateHarnessResult;
            try seen_fns.put(arena, res.function, {});
            if (!std.mem.eql(u8, res.status, "pass"))
                return error.HarnessDidNotPass;
            if (res.properties_checked == 0) return error.ZeroPropertiesChecked;
            if (!res.cover.checked or res.cover.total == 0 or
                res.cover.covered != res.cover.total)
                return error.IncompleteCover;
            entry_properties_sum +|= res.properties_checked;
            harnesses[idx] = .{
                .function = res.function,
                .status = res.status,
                .properties_checked = res.properties_checked,
                .cover_covered = res.cover.covered,
                .cover_total = res.cover.total,
            };
        }

        var exp_set: std.StringHashMapUnmanaged(void) = .empty;
        for (entry.expected_harnesses) |exp_fn| {
            if (exp_set.contains(exp_fn)) return error.DuplicateExpectedHarness;
            try exp_set.put(arena, exp_fn, {});
            if (!seen_fns.contains(exp_fn))
                return error.MissingExpectedHarness;
        }
        for (rep.results) |res| {
            if (!exp_set.contains(res.function))
                return error.UnexpectedHarnessResult;
        }
        if (rep.results.len != entry.expected_harnesses.len)
            return error.HarnessCountMismatch;
        if (entry_properties_sum < entry.min_properties)
            return error.PropertiesBelowFloor;

        total_harnesses += rep.total;
        total_passed += rep.passed;
        try out_proofs.append(arena, .{
            .id = entry.id,
            .feature_id = entry.feature_id,
            .tier = @tagName(entry.tier),
            .optimize = inp.optimize,
            .root = entry.root,
            .min_properties = entry.min_properties,
            .properties_checked = entry_properties_sum,
            .passed = rep.passed,
            .failed = rep.failed,
            .total = rep.total,
            .harnesses = harnesses,
        });
    }

    for (manifest.proofs) |entry| {
        const dbg_key = try arena.print("{s}:Debug", .{entry.id});
        if (!seen.contains(dbg_key)) return error.MissingDebugReport;
        if (entry.verify_release_safe) {
            const rs_key = try arena.print("{s}:ReleaseSafe", .{entry.id});
            if (!seen.contains(rs_key)) return error.MissingReleaseSafeReport;
        }
    }
    if (total_harnesses == 0) return error.ZeroHarnessesVerified;

    std.mem.sort(OutProof, out_proofs.items, {}, proofOrder);

    const payload: AggregatedReport = .{
        .schema_version = schema.SCHEMA_VERSION,
        .git_revision = git_revision,
        .tools = .{
            .zig = zig_version,
            .cbmc = preflight.cbmc,
            .goto_cc = preflight.goto_cc,
            .ziguard = preflight.ziguard,
        },
        .summary = .{
            .total_proofs = out_proofs.items.len,
            .total_harnesses = total_harnesses,
            .passed = total_passed,
            .failed = 0,
        },
        .proofs = out_proofs.items,
    };

    var out: Io.Writer.Allocating = .init(arena);
    const fmt_opts: std.json.Stringify.Options = .{ .whitespace = .indent_2 };
    try std.json.Stringify.value(payload, fmt_opts, &out.writer);
    try out.writer.writeByte('\n');
    return out.toOwnedSlice();
}

fn mkReportJson(a: Allocator, p: usize, f: usize, body: []const u8) ![]u8 {
    return a.print(
        "{{\"version\":\"26.2.0\",\"passed\":{d},\"failed\":{d}," ++
            "\"total\":{d},\"results\":[{s}]}}",
        .{ p, f, p + f, body },
    );
}

fn testPreflight() PreflightSummary {
    return .{
        .cbmc = "6.8.0",
        .goto_cc = "goto-cc 6.8.0",
        .ziguard = "26.2.0",
        .canary = "ok",
    };
}

fn testEntry(
    hs: []const []const u8,
    min_props: usize,
    verify_rs: bool,
) ProofEntry {
    return .{
        .id = "p1",
        .feature_id = "f1",
        .tier = .fast,
        .root = "proofs/p1.zig",
        .imports = &.{.interface},
        .input_dirs = &.{"proofs"},
        .expected_harnesses = hs,
        .min_properties = min_props,
        .verify_release_safe = verify_rs,
    };
}

test "validate: strict soundness aggregation and failure rejections" {
    std.testing.refAllDecls(@This());
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const pf = testPreflight();

    const manifest: ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{testEntry(&.{"proof_a"}, 1, true)},
    };
    const r_ok =
        \\{"function":"proof_a","status":"pass","properties_checked":7,
        \\"cover":{"checked":true,"covered":2,"total":2}}
    ;
    const ok_json = try mkReportJson(arena, 1, 0, r_ok);
    const both = [_]ReportInput{
        .{ .proof_id = "p1", .optimize = "Debug", .json_bytes = ok_json },
        .{ .proof_id = "p1", .optimize = "ReleaseSafe", .json_bytes = ok_json },
    };
    const out = try validateAndAggregate(
        arena,
        manifest,
        pf,
        "abc",
        "0.17.1",
        &both,
    );
    var parsed = try std.json.parseFromSlice(std.json.Value, arena, out, .{});
    defer parsed.deinit();
    const sum = parsed.value.object.get("summary").?.object;
    const eq = std.testing.expectEqual;
    try eq(@as(i64, 2), sum.get("total_proofs").?.integer);
    try eq(@as(i64, 2), sum.get("total_harnesses").?.integer);
    try eq(@as(i64, 0), sum.get("failed").?.integer);
    try std.testing.expectError(
        error.MissingReleaseSafeReport,
        validateAndAggregate(arena, manifest, pf, "abc", "0.17.1", both[0..1]),
    );

    const m_dbg: ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{testEntry(&.{"proof_a"}, 1, false)},
    };
    const r_zero =
        \\{"function":"proof_a","status":"pass","properties_checked":0,
        \\"cover":{"checked":true,"covered":1,"total":1}}
    ;
    const r_cov =
        \\{"function":"proof_a","status":"pass","properties_checked":3,
        \\"cover":{"checked":true,"covered":1,"total":2}}
    ;
    const r_other =
        \\{"function":"proof_b","status":"pass","properties_checked":3,
        \\"cover":{"checked":true,"covered":1,"total":1}}
    ;
    const r_fail =
        \\{"function":"proof_a","status":"fail","properties_checked":3,
        \\"cover":{"checked":true,"covered":1,"total":1}}
    ;
    const bad = [_]struct { []const u8, anyerror }{
        .{ try mkReportJson(arena, 1, 0, r_zero), error.ZeroPropertiesChecked },
        .{ try mkReportJson(arena, 1, 0, r_cov), error.IncompleteCover },
        .{
            try mkReportJson(arena, 1, 0, r_other),
            error.MissingExpectedHarness,
        },
        .{ try mkReportJson(arena, 0, 1, r_fail), error.VerificationFailed },
        .{
            try mkReportJson(arena, 2, 0, r_ok ++ "," ++ r_ok),
            error.DuplicateHarnessResult,
        },
        .{
            try mkReportJson(arena, 2, 0, r_ok ++ "," ++ r_other),
            error.UnexpectedHarnessResult,
        },
    };
    for (bad) |tc| {
        const inp = [_]ReportInput{
            .{ .proof_id = "p1", .optimize = "Debug", .json_bytes = tc[0] },
        };
        try std.testing.expectError(
            tc[1],
            validateAndAggregate(arena, m_dbg, pf, "rev", "0.17.1", &inp),
        );
    }
    // Invalid optimize mode and unexpected ReleaseSafe report are rejected.
    const bad_opt = [_]ReportInput{
        .{ .proof_id = "p1", .optimize = "ReleaseFast", .json_bytes = ok_json },
    };
    try std.testing.expectError(
        error.InvalidOptimizeMode,
        validateAndAggregate(arena, m_dbg, pf, "rev", "0.17.1", &bad_opt),
    );
    const unexp_rs = [_]ReportInput{
        .{ .proof_id = "p1", .optimize = "Debug", .json_bytes = ok_json },
        .{ .proof_id = "p1", .optimize = "ReleaseSafe", .json_bytes = ok_json },
    };
    try std.testing.expectError(
        error.UnexpectedReleaseSafeReport,
        validateAndAggregate(arena, m_dbg, pf, "rev", "0.17.1", &unexp_rs),
    );
}

test "validate: min_properties floor pass, boundary, below-floor, and zero" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const pf = testPreflight();

    const r_a =
        \\{"function":"proof_a","status":"pass","properties_checked":4,
        \\"cover":{"checked":true,"covered":1,"total":1}}
    ;
    const r_b =
        \\{"function":"proof_b","status":"pass","properties_checked":6,
        \\"cover":{"checked":true,"covered":1,"total":1}}
    ;
    const two_json = try mkReportJson(arena, 2, 0, r_a ++ "," ++ r_b);
    const inp = [_]ReportInput{
        .{ .proof_id = "p1", .optimize = "Debug", .json_bytes = two_json },
    };
    const hs = &.{ "proof_a", "proof_b" };

    // Above floor (10 >= 8) passes.
    const m_above: ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{testEntry(hs, 8, false)},
    };
    _ = try validateAndAggregate(arena, m_above, pf, "rev", "0.17.1", &inp);

    // Exact boundary (10 == 10) passes and emits floor + sum.
    const m_exact: ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{testEntry(hs, 10, false)},
    };
    const exact_out = try validateAndAggregate(
        arena,
        m_exact,
        pf,
        "rev",
        "0.17.1",
        &inp,
    );
    var parsed = try std.json.parseFromSlice(
        std.json.Value,
        arena,
        exact_out,
        .{},
    );
    defer parsed.deinit();
    const p0 = parsed.value.object.get("proofs").?.array.items[0].object;
    try std.testing.expectEqual(
        @as(i64, 10),
        p0.get("min_properties").?.integer,
    );
    try std.testing.expectEqual(
        @as(i64, 10),
        p0.get("properties_checked").?.integer,
    );

    // Below floor (10 < 11) fails loudly.
    const m_below: ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{testEntry(hs, 11, false)},
    };
    try std.testing.expectError(
        error.PropertiesBelowFloor,
        validateAndAggregate(arena, m_below, pf, "rev", "0.17.1", &inp),
    );

    // min_properties == 0 is rejected as InvalidMinProperties.
    const m_zero: ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{testEntry(hs, 0, false)},
    };
    try std.testing.expectError(
        error.InvalidMinProperties,
        validateAndAggregate(arena, m_zero, pf, "rev", "0.17.1", &inp),
    );
}
