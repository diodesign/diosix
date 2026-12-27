// Diosix formal verification report validator and VERIFY-REPORT.json builder.
//
// Consumes all ziguard --json outputs from verify-full, enforces soundness
// invariants (failed == 0, every expected harness passes with
// properties_checked > 0 and full cover reachability), and writes
// VERIFY-REPORT.json.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const SCHEMA_VERSION: u32 = 1;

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
pub const ZiguardCover = struct { checked: bool, covered: usize, total: usize };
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
const ReportArg = struct {
    proof_id: []const u8,
    optimize: []const u8,
    path: []const u8,
};
const OutHarness = struct {
    function: []const u8,
    status: []const u8,
    properties_checked: usize,
    cover_covered: usize,
    cover_total: usize,
};
const OutProof = struct {
    id: []const u8,
    feature_id: []const u8,
    tier: []const u8,
    optimize: []const u8,
    root: []const u8,
    passed: usize,
    failed: usize,
    total: usize,
    harnesses: []const OutHarness,
};
const OutTools = struct {
    zig: []const u8,
    cbmc: []const u8,
    goto_cc: []const u8,
    ziguard: []const u8,
};
const OutSummary = struct {
    total_proofs: usize,
    total_harnesses: usize,
    passed: usize,
    failed: usize,
};
const AggregatedReport = struct {
    schema_version: u32,
    git_revision: []const u8,
    tools: OutTools,
    summary: OutSummary,
    proofs: []const OutProof,
};

const CliOption = enum {
    @"--out",
    @"--preflight",
    @"--proofs-zon",
    @"--git-revision",
    @"--zig-version",
    @"--report",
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

fn readFileAllocSentinel(
    dir: Io.Dir,
    io: Io,
    allocator: Allocator,
    sub_path: []const u8,
) ![:0]u8 {
    var file = try dir.openFile(io, sub_path, .{});
    defer file.close(io);
    const st = try file.stat(io);
    if (st.size > MAX_FILE_BYTES) return error.FileTooLarge;
    const size: usize = @intCast(st.size);
    const buf = try allocator.allocSentinel(u8, size, 0);
    errdefer allocator.free(buf);
    var reader = file.reader(io, &.{});
    const n = reader.interface.readSliceShort(buf) catch |err| switch (err) {
        error.ReadFailed => return reader.err.?,
    };
    if (n != size) return error.ShortRead;
    return buf;
}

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

    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var out_proofs: std.ArrayList(OutProof) = .empty;
    var total_harnesses: usize = 0;
    var total_passed: usize = 0;

    for (inputs) |inp| {
        const entry = findProofEntry(manifest, inp.proof_id) orelse
            return error.UnknownProofId;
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

        total_harnesses += rep.total;
        total_passed += rep.passed;
        try out_proofs.append(arena, .{
            .id = entry.id,
            .feature_id = entry.feature_id,
            .tier = @tagName(entry.tier),
            .optimize = inp.optimize,
            .root = entry.root,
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
        .schema_version = SCHEMA_VERSION,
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

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const io = init.io;
    const raw_args = try init.minimal.args.toSlice(arena);

    var out_path: ?[]const u8 = null;
    var preflight_path: ?[]const u8 = null;
    var proofs_zon_path: ?[]const u8 = null;
    var git_rev: []const u8 = "unknown";
    var zig_ver: []const u8 = "unknown";
    var report_args: std.ArrayList(ReportArg) = .empty;

    var i: usize = 1;
    while (i < raw_args.len) : (i += 1) {
        const opt = std.meta.stringToEnum(CliOption, raw_args[i]) orelse {
            std.debug.print("report: unknown option '{s}'\n", .{raw_args[i]});
            return error.InvalidArguments;
        };
        if (i + 1 >= raw_args.len) return error.MissingOptionValue;
        i += 1;
        const val = raw_args[i];
        switch (opt) {
            .@"--out" => out_path = val,
            .@"--preflight" => preflight_path = val,
            .@"--proofs-zon" => proofs_zon_path = val,
            .@"--git-revision" => git_rev = val,
            .@"--zig-version" => zig_ver = val,
            .@"--report" => try report_args.append(
                arena,
                try parseReportSpec(val),
            ),
        }
    }

    const dst_path = out_path orelse return error.MissingOutPath;
    const pf_path = preflight_path orelse return error.MissingPreflightPath;
    const zon_path = proofs_zon_path orelse return error.MissingProofsZonPath;

    const cwd = Io.Dir.cwd();
    const zon_src = try readFileAllocSentinel(cwd, io, arena, zon_path);
    var diag: std.zon.parse.Diagnostics = undefined;
    const manifest = std.zon.parse.fromSlice(ProofsManifest, .{
        .gpa = gpa,
        .arena = arena,
        .source = zon_src,
        .diagnostics = &diag,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => diag.fatal(zon_path),
    };
    const pf_src = try readFileAllocSentinel(cwd, io, arena, pf_path);
    const pf_parsed = try std.json.parseFromSlice(
        PreflightSummary,
        arena,
        pf_src,
        .{ .ignore_unknown_fields = true },
    );
    const inputs = try arena.alloc(ReportInput, report_args.items.len);
    for (report_args.items, 0..) |ra, idx| {
        inputs[idx] = .{
            .proof_id = ra.proof_id,
            .optimize = ra.optimize,
            .json_bytes = try readFileAllocSentinel(cwd, io, arena, ra.path),
        };
    }
    const rendered = try validateAndAggregate(
        arena,
        manifest,
        pf_parsed.value,
        git_rev,
        zig_ver,
        inputs,
    );
    try cwd.writeFile(io, .{ .sub_path = dst_path, .data = rendered });
}

fn mkReportJson(a: Allocator, p: usize, f: usize, body: []const u8) ![]u8 {
    return a.print(
        "{{\"version\":\"26.2.0\",\"passed\":{d},\"failed\":{d}," ++
            "\"total\":{d},\"results\":[{s}]}}",
        .{ p, f, p + f, body },
    );
}

test "report: parseReportSpec and strict soundness aggregation" {
    std.testing.refAllDecls(@This());
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const spec = try parseReportSpec("mmode-sv39x4:Debug=/tmp/a.json");
    try std.testing.expectEqualStrings("mmode-sv39x4", spec.proof_id);
    try std.testing.expectEqualStrings("Debug", spec.optimize);
    try std.testing.expectEqualStrings("/tmp/a.json", spec.path);
    try std.testing.expectError(
        error.InvalidOptimizeMode,
        parseReportSpec("mmode-sv39x4:ReleaseFast=/tmp/a.json"),
    );

    const pf: PreflightSummary = .{
        .cbmc = "6.8.0",
        .goto_cc = "goto-cc 6.8.0",
        .ziguard = "26.2.0",
        .canary = "ok",
    };
    const manifest: ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{.{
            .id = "p1",
            .feature_id = "f1",
            .tier = .fast,
            .root = "proofs/p1.zig",
            .imports = &.{.interface},
            .input_dirs = &.{"proofs"},
            .expected_harnesses = &.{"proof_a"},
            .verify_release_safe = true,
        }},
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

    var single = [_]ProofEntry{manifest.proofs[0]};
    single[0].verify_release_safe = false;
    const m_dbg: ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &single,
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
}
