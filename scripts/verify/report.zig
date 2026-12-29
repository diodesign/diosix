// Diosix formal verification report validator and VERIFY-REPORT.json builder.
//
// Consumes all ziguard --json outputs from verify-full, enforces soundness
// invariants (failed == 0, every expected harness passes with
// properties_checked > 0, entry properties >= min_properties, and full cover
// reachability), and writes VERIFY-REPORT.json.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const schema = @import("report/schema.zig");
pub const validate = @import("report/validate.zig");

const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

pub const Tier = schema.Tier;
pub const DepKind = schema.DepKind;
pub const ProofEntry = schema.ProofEntry;
pub const ProofsManifest = schema.ProofsManifest;
pub const PreflightSummary = schema.PreflightSummary;
pub const ZiguardCover = schema.ZiguardCover;
pub const ZiguardResult = schema.ZiguardResult;
pub const ZiguardReport = schema.ZiguardReport;
pub const ReportInput = schema.ReportInput;
pub const ReportArg = schema.ReportArg;

pub const parseReportSpec = schema.parseReportSpec;
pub const validateAndAggregate = validate.validateAndAggregate;

const CliOption = enum {
    @"--out",
    @"--preflight",
    @"--proofs-zon",
    @"--git-revision",
    @"--zig-version",
    @"--report",
};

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

test "report: wires schema and validate submodules" {
    std.testing.refAllDecls(@This());
    _ = schema;
    _ = validate;
}
