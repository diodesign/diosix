// Diosix formal verification toolchain preflight and negative-control canary.
//
// Verifies CBMC >= min_cbmc_version, goto-cc availability, and executes three
// tiny must-fail canary harnesses via ziguard to guarantee CBMC and the
// ziguard shim have not silently degraded into false-passing proofs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_TEMP_DIR_RETRIES: usize = 16;
const RANDOM_SUFFIX_BYTES: usize = 8;
const IO_BUF_SIZE: usize = 4096;
const TEMP_DIR_MODE: Io.Dir.Permissions = .fromMode(0o700);

const CANARY_SOURCE =
    \\const ziguard = @import("ziguard");
    \\pub const panic = ziguard.panic;
    \\
    \\pub export fn proof_canary_overflow() void {
    \\    const a = ziguard.any(u8);
    \\    const b = ziguard.any(u8);
    \\    const sum = a + b;
    \\    ziguard.cover(sum == 10);
    \\}
    \\
    \\pub export fn proof_canary_assert() void {
    \\    const x = ziguard.any(u8);
    \\    ziguard.assert(x != 42, "canary assert");
    \\    ziguard.cover(x == 0);
    \\}
    \\
    \\pub export fn proof_canary_vacuity() void {
    \\    const x = ziguard.any(u8);
    \\    ziguard.assume(false);
    \\    ziguard.assert(x == 0, "vacuity");
    \\    ziguard.cover(x == 0);
    \\}
    \\
;

const CanaryFn = enum {
    proof_canary_overflow,
    proof_canary_assert,
    proof_canary_vacuity,
};
const CliOption = enum {
    @"--min-cbmc",
    @"--cbmc",
    @"--goto-cc",
    @"--ziguard",
    @"--ziguard-lib",
    @"--shim",
};
const Config = struct {
    min_cbmc: []const u8,
    cbmc_path: []const u8,
    goto_cc_path: []const u8,
    ziguard_path: []const u8,
    ziguard_lib: []const u8,
    shim_path: []const u8,
};
const CanaryCover = struct { checked: bool, covered: usize, total: usize };
const CanaryResult = struct {
    function: []const u8,
    status: []const u8,
    cover: ?CanaryCover = null,
};
const CanaryReport = struct {
    version: []const u8,
    passed: usize,
    failed: usize,
    total: usize,
    results: []const CanaryResult,
};
pub const PreflightOutput = struct {
    cbmc: []const u8,
    goto_cc: []const u8,
    ziguard: []const u8,
    canary: []const u8,
};

fn printInstallHint(min_ver: []const u8) void {
    std.debug.print(
        \\Install CBMC >= {s} and goto-cc before building Diosix:
        \\  Fedora 44         : sudo dnf install cbmc
        \\  Ubuntu 26.04      : build pinned CBMC {s} from source
        \\                      (see dockerfiles/ubuntu-26.04.Dockerfile;
        \\                       Ubuntu 26.04 apt ships 6.6.0 which is too old)
        \\  Containerized     : docker build -f dockerfiles/fedora-44.Dockerfile
        \\                      -t diosix-fedora . &&
        \\                      docker run --rm diosix-fedora ./scripts/build.sh
        \\
    , .{ min_ver, min_ver });
}

pub fn firstNonEmptyLine(text: []const u8) ?[]const u8 {
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len > 0) return line;
    }
    return null;
}

pub fn parseCbmcSemver(version_output: []const u8) !std.SemanticVersion {
    const line = firstNonEmptyLine(version_output) orelse
        return error.InvalidCbmcVersion;
    var tok_it = std.mem.tokenizeAny(u8, line, " \t");
    const token = tok_it.next() orelse return error.InvalidCbmcVersion;
    return std.SemanticVersion.parse(token) catch
        return error.InvalidCbmcVersion;
}

pub fn checkCbmcVersion(
    version_output: []const u8,
    min_version_str: []const u8,
) ![]const u8 {
    const min_ver = std.SemanticVersion.parse(min_version_str) catch
        return error.InvalidMinCbmcVersion;
    const found = try parseCbmcSemver(version_output);
    if (found.order(min_ver) == .lt) return error.CbmcTooOld;
    return firstNonEmptyLine(version_output).?;
}

pub fn validateCanaryJson(
    arena: Allocator,
    stdout_json: []const u8,
) ![]const u8 {
    const parsed = std.json.parseFromSlice(
        CanaryReport,
        arena,
        stdout_json,
        .{ .ignore_unknown_fields = true },
    ) catch return error.InvalidCanaryReport;
    const rep = parsed.value;
    if (rep.version.len == 0) return error.InvalidCanaryReport;
    if (rep.total != 3 or rep.passed != 0 or rep.failed != 3 or
        rep.results.len != 3)
    {
        return error.CanaryDidNotFail;
    }

    var saw_overflow = false;
    var saw_assert = false;
    var saw_vacuity = false;
    for (rep.results) |res| {
        const kind = std.meta.stringToEnum(CanaryFn, res.function) orelse
            return error.CanaryUnexpectedHarness;
        switch (kind) {
            .proof_canary_overflow => {
                if (!std.mem.eql(u8, res.status, "fail"))
                    return error.CanaryUnexpectedStatus;
                saw_overflow = true;
            },
            .proof_canary_assert => {
                if (!std.mem.eql(u8, res.status, "fail"))
                    return error.CanaryUnexpectedStatus;
                saw_assert = true;
            },
            .proof_canary_vacuity => {
                if (!std.mem.eql(u8, res.status, "cover_fail"))
                    return error.CanaryUnexpectedStatus;
                const cov = res.cover orelse return error.CanaryInvalidCover;
                if (!cov.checked or cov.total != 1 or cov.covered != 0)
                    return error.CanaryInvalidCover;
                saw_vacuity = true;
            },
        }
    }
    if (!saw_overflow or !saw_assert or !saw_vacuity)
        return error.CanaryMissingHarness;
    return rep.version;
}

pub fn resolveTmpRoot(raw: ?[]const u8) []const u8 {
    const val = raw orelse return "/tmp";
    if (val.len == 0) return "/tmp";
    for (val) |ch| if (ch == 0) return "/tmp";
    var end = val.len;
    while (end > 1 and val[end - 1] == '/') end -= 1;
    return val[0..end];
}

fn createTempDir(gpa: Allocator, io: Io, tmp_root_opt: ?[]const u8) ![]u8 {
    const tmp_root = resolveTmpRoot(tmp_root_opt);
    var parent = Io.Dir.cwd().openDir(io, tmp_root, .{}) catch
        return error.TempDirCreationFailed;
    defer parent.close(io);

    var attempt: usize = 0;
    while (attempt < MAX_TEMP_DIR_RETRIES) : (attempt += 1) {
        var rand_bytes: [RANDOM_SUFFIX_BYTES]u8 = undefined;
        io.random(&rand_bytes);
        const hex = std.fmt.bytesToHex(rand_bytes, .lower);
        const leaf = try gpa.print("diosix-preflight-{s}", .{hex});
        defer gpa.free(leaf);
        const full = try std.fs.path.join(gpa, &.{ tmp_root, leaf });

        parent.createDir(io, leaf, TEMP_DIR_MODE) catch |err| {
            gpa.free(full);
            if (err == error.PathAlreadyExists) continue;
            return error.TempDirCreationFailed;
        };
        return full;
    }
    return error.TempDirCreationFailed;
}

fn runCapture(
    gpa: Allocator,
    io: Io,
    argv: []const []const u8,
    env_map: ?*const std.process.Environ.Map,
) !std.process.RunResult {
    return std.process.run(gpa, io, .{
        .argv = argv,
        .environ_map = env_map,
        .stdout_limit = .limited(MAX_OUTPUT_BYTES),
        .stderr_limit = .limited(MAX_OUTPUT_BYTES),
    });
}

fn exitCode(term: std.process.Child.Term) ?u8 {
    return switch (term) {
        .exited => |code| code,
        else => null,
    };
}

fn parseArgs(arena: Allocator, argv: []const []const u8) !Config {
    var min_cbmc: ?[]const u8 = null;
    var cbmc_path: ?[]const u8 = null;
    var goto_cc_path: ?[]const u8 = null;
    var ziguard_path: ?[]const u8 = null;
    var ziguard_lib: ?[]const u8 = null;
    var shim_path: ?[]const u8 = null;

    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const opt = std.meta.stringToEnum(CliOption, argv[i]) orelse {
            std.debug.print("preflight: unknown option '{s}'\n", .{argv[i]});
            return error.InvalidArguments;
        };
        if (i + 1 >= argv.len) return error.MissingOptionValue;
        i += 1;
        const val = try arena.dupe(u8, argv[i]);
        switch (opt) {
            .@"--min-cbmc" => min_cbmc = val,
            .@"--cbmc" => cbmc_path = val,
            .@"--goto-cc" => goto_cc_path = val,
            .@"--ziguard" => ziguard_path = val,
            .@"--ziguard-lib" => ziguard_lib = val,
            .@"--shim" => shim_path = val,
        }
    }

    return .{
        .min_cbmc = min_cbmc orelse return error.MissingMinCbmc,
        .cbmc_path = cbmc_path orelse return error.MissingCbmcPath,
        .goto_cc_path = goto_cc_path orelse return error.MissingGotoCcPath,
        .ziguard_path = ziguard_path orelse return error.MissingZiguardPath,
        .ziguard_lib = ziguard_lib orelse return error.MissingZiguardLib,
        .shim_path = shim_path orelse return error.MissingShimPath,
    };
}

fn writeStdout(io: Io, bytes: []const u8) !void {
    var buf: [IO_BUF_SIZE]u8 = undefined;
    var writer: Io.File.Writer = .init(.stdout(), io, &buf);
    try writer.interface.writeAll(bytes);
    try writer.interface.flush();
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const arena = init.arena.allocator();
    const io = init.io;
    const cfg = try parseArgs(arena, try init.minimal.args.toSlice(arena));

    const cbmc_res = runCapture(
        gpa,
        io,
        &.{ cfg.cbmc_path, "--version" },
        init.environ_map,
    ) catch |err| {
        std.debug.print(
            "verify-preflight: failed '{s}': {s}\n",
            .{ cfg.cbmc_path, @errorName(err) },
        );
        printInstallHint(cfg.min_cbmc);
        return err;
    };
    defer gpa.free(cbmc_res.stdout);
    defer gpa.free(cbmc_res.stderr);
    if (exitCode(cbmc_res.term) != 0) {
        std.debug.print("verify-preflight: '{s} --version' failed\n", .{
            cfg.cbmc_path,
        });
        printInstallHint(cfg.min_cbmc);
        return error.CbmcFailed;
    }

    const cbmc_ver_line = checkCbmcVersion(
        cbmc_res.stdout,
        cfg.min_cbmc,
    ) catch |err| {
        const found = firstNonEmptyLine(cbmc_res.stdout) orelse "unknown";
        std.debug.print(
            "verify-preflight: CBMC '{s}' < {s} ({s})\n",
            .{ found, cfg.min_cbmc, @errorName(err) },
        );
        printInstallHint(cfg.min_cbmc);
        return err;
    };

    const goto_res = runCapture(
        gpa,
        io,
        &.{ cfg.goto_cc_path, "--version" },
        init.environ_map,
    ) catch |err| {
        std.debug.print(
            "verify-preflight: failed '{s}': {s}\n",
            .{ cfg.goto_cc_path, @errorName(err) },
        );
        printInstallHint(cfg.min_cbmc);
        return err;
    };
    defer gpa.free(goto_res.stdout);
    defer gpa.free(goto_res.stderr);
    if (exitCode(goto_res.term) != 0) {
        std.debug.print("verify-preflight: '{s} --version' failed\n", .{
            cfg.goto_cc_path,
        });
        printInstallHint(cfg.min_cbmc);
        return error.GotoCcFailed;
    }
    const goto_ver_line = firstNonEmptyLine(goto_res.stdout) orelse
        firstNonEmptyLine(goto_res.stderr) orelse {
        printInstallHint(cfg.min_cbmc);
        return error.GotoCcEmptyVersion;
    };

    const tmp_dir = try createTempDir(gpa, io, init.environ_map.get("TMPDIR"));
    defer {
        Io.Dir.cwd().deleteTree(io, tmp_dir) catch {};
        gpa.free(tmp_dir);
    }
    const canary_path = try std.fs.path.join(gpa, &.{ tmp_dir, "canary.zig" });
    defer gpa.free(canary_path);
    try Io.Dir.cwd().writeFile(io, .{
        .sub_path = canary_path,
        .data = CANARY_SOURCE,
    });

    const canary_res = try runCapture(
        gpa,
        io,
        &.{
            cfg.ziguard_path, "verify",      "--json",        "--cover",
            "--timeout",      "30",          "--ziguard-lib", cfg.ziguard_lib,
            "--shim",         cfg.shim_path, canary_path,
        },
        init.environ_map,
    );
    defer gpa.free(canary_res.stdout);
    defer gpa.free(canary_res.stderr);

    if (exitCode(canary_res.term) != 1) {
        std.debug.print(
            "verify-preflight: canary exit {any}\nstdout: {s}\nstderr: {s}\n",
            .{ canary_res.term, canary_res.stdout, canary_res.stderr },
        );
        return error.CanaryUnexpectedExitCode;
    }

    const ziguard_ver = validateCanaryJson(
        arena,
        canary_res.stdout,
    ) catch |err| {
        std.debug.print(
            "verify-preflight: canary failed ({s})\nstdout: {s}\n",
            .{ @errorName(err), canary_res.stdout },
        );
        return err;
    };

    const payload: PreflightOutput = .{
        .cbmc = cbmc_ver_line,
        .goto_cc = goto_ver_line,
        .ziguard = ziguard_ver,
        .canary = "ok",
    };
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try std.json.Stringify.value(
        payload,
        .{ .whitespace = .indent_2 },
        &out.writer,
    );
    try out.writer.writeByte('\n');
    try writeStdout(io, out.written());
}

test "preflight: semver parsing and version threshold checks" {
    std.testing.refAllDecls(@This());
    const v1 = try parseCbmcSemver("6.8.0 (ad933aa-dirty)\n");
    try std.testing.expectEqual(@as(usize, 6), v1.major);
    try std.testing.expectEqual(@as(usize, 8), v1.minor);
    try std.testing.expectEqual(@as(usize, 0), v1.patch);

    const line = try checkCbmcVersion("6.8.0 (ad933aa-dirty)\n", "6.8.0");
    try std.testing.expectEqualStrings("6.8.0 (ad933aa-dirty)", line);
    _ = try checkCbmcVersion("6.10.2\n", "6.8.0");
    _ = try checkCbmcVersion("7.0.0\n", "6.8.0");
    try std.testing.expectError(
        error.CbmcTooOld,
        checkCbmcVersion("6.6.0-4ubuntu2\n", "6.8.0"),
    );
    try std.testing.expectError(
        error.InvalidCbmcVersion,
        checkCbmcVersion("not-a-version\n", "6.8.0"),
    );
    try std.testing.expectEqualStrings("/tmp", resolveTmpRoot(null));
    try std.testing.expectEqualStrings("/var/tmp", resolveTmpRoot("/var/tmp/"));
}

test "preflight: canary JSON validation enforces all three must-fail verdicts" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const valid_json =
        \\{"version":"26.2.0","passed":0,"failed":3,"total":3,"results":[
        \\{"function":"proof_canary_overflow","status":"fail"},
        \\{"function":"proof_canary_assert","status":"fail"},
        \\{"function":"proof_canary_vacuity","status":"cover_fail",
        \\"cover":{"checked":true,"covered":0,"total":1}}]}
    ;
    try std.testing.expectEqualStrings(
        "26.2.0",
        try validateCanaryJson(arena, valid_json),
    );

    const bad = [_]struct { []const u8, anyerror }{
        .{
            \\{"version":"26.2.0","passed":1,"failed":2,"total":3,"results":[
            \\{"function":"proof_canary_overflow","status":"pass"},
            \\{"function":"proof_canary_assert","status":"fail"},
            \\{"function":"proof_canary_vacuity","status":"cover_fail",
            \\"cover":{"checked":true,"covered":0,"total":1}}]}
            ,
            error.CanaryDidNotFail,
        },
        .{
            \\{"version":"26.2.0","passed":0,"failed":3,"total":3,"results":[
            \\{"function":"proof_canary_overflow","status":"tool_error"},
            \\{"function":"proof_canary_assert","status":"fail"},
            \\{"function":"proof_canary_vacuity","status":"cover_fail",
            \\"cover":{"checked":true,"covered":0,"total":1}}]}
            ,
            error.CanaryUnexpectedStatus,
        },
        .{
            \\{"version":"26.2.0","passed":0,"failed":3,"total":3,"results":[
            \\{"function":"proof_canary_overflow","status":"fail"},
            \\{"function":"proof_canary_assert","status":"fail"},
            \\{"function":"proof_canary_vacuity","status":"cover_fail",
            \\"cover":{"checked":true,"covered":1,"total":1}}]}
            ,
            error.CanaryInvalidCover,
        },
        .{
            \\{"version":"26.2.0","passed":0,"failed":3,"total":3,"results":[
            \\{"function":"proof_canary_overflow","status":"fail"},
            \\{"function":"proof_canary_assert","status":"fail"},
            \\{"function":"proof_canary_vacuity","status":"cover_fail"}]}
            ,
            error.CanaryInvalidCover,
        },
    };
    for (bad) |tc| {
        try std.testing.expectError(tc[1], validateCanaryJson(arena, tc[0]));
    }
}
