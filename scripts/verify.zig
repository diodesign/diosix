// Diosix formal verification build step registration (ziguard + CBMC).
//
// Reads declarative proof specifications from `build/proofs.zon` and wires
// cached, parallel-schedulable verification steps (`verify-preflight`,
// `verify-fast`, `verify-full`, `verify`, and interactive `verify-proof`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const layout = @import("../build/layout.zon");
const build_guests = @import("guests.zig");
const report_mod = @import("verify/report.zig");

const DepKind = report_mod.DepKind;
const ProofEntry = report_mod.ProofEntry;
const ProofsManifest = report_mod.ProofsManifest;

const proofs_zon_src = @embedFile("../" ++ layout.verify.proofs_zon);

pub const VerifyConfig = struct {
    hypervisor_options: *std.Build.Step.Options,
    git_revision: []const u8,
    zig_version: []const u8,
};

pub const VerifySteps = struct {
    preflight: *std.Build.Step,
    fast: *std.Build.Step,
    full: *std.Build.Step,
};

const ProofRunResult = struct {
    step: *std.Build.Step,
    json_out: std.Build.LazyPath,
};

fn resolveImport(
    b: *std.Build,
    kind: DepKind,
    hv_opts: *std.Build.Step.Options,
) ziguard.ModuleImport {
    return switch (kind) {
        .hv => .{
            .name = "hv",
            .source_file = b.path(layout.verify.hypervisor_verify_root),
        },
        .interface => .{
            .name = "interface",
            .source_file = b.path(layout.modules.interface_root),
        },
        .emulation => .{
            .name = "emulation",
            .source_file = b.path(layout.modules.emulation_root),
        },
        .config => .{
            .name = "config",
            .source_file = hv_opts.getOutput(),
        },
        .shim => .{
            .name = "shim",
            .source_file = b.path(layout.verify.shim_verify_root),
        },
        .ctl => .{
            .name = "ctl",
            .source_file = b.path(layout.modules.ctl_root),
        },
        .libdiosix => .{
            .name = "libdiosix",
            .source_file = b.path(layout.modules.libdiosix_root),
        },
        .models => .{
            .name = "models",
            .source_file = b.path(layout.verify.models_verify_root),
        },
    };
}

fn resolveImports(
    b: *std.Build,
    kinds: []const DepKind,
    hv_opts: *std.Build.Step.Options,
) ![]const ziguard.ModuleImport {
    const out = try b.allocator.alloc(ziguard.ModuleImport, kinds.len);
    for (kinds, 0..) |kind, idx| {
        out[idx] = resolveImport(b, kind, hv_opts);
    }
    return out;
}

fn addCachedProofRun(
    b: *std.Build,
    ziguard_dep: *std.Build.Dependency,
    preflight_step: *std.Build.Step,
    cbmc_bin: std.Build.LazyPath,
    goto_cc_bin: std.Build.LazyPath,
    hv_opts: *std.Build.Step.Options,
    entry: ProofEntry,
    opt_mode: []const u8,
) !ProofRunResult {
    const imports = try resolveImports(b, entry.imports, hv_opts);
    const run = ziguard.addVerifyRun(b, ziguard_dep, .{
        .root_source_file = b.path(entry.root),
        .imports = imports,
        .target = entry.target,
        .optimize = opt_mode,
        .unwind = entry.unwind,
        .object_bits = entry.object_bits,
        .timeout_secs = entry.timeout_secs,
        .filter = entry.filter,
        .cover = true,
        .allow_no_cover = false,
        .json = true,
        .passthru_args = false,
    });
    run.expectExitCode(0);
    const json_out = run.captureStdOut(.{
        .basename = b.fmt("{s}-{s}.json", .{ entry.id, opt_mode }),
    });
    run.addFileInput(cbmc_bin);
    run.addFileInput(goto_cc_bin);
    for (entry.input_dirs) |dir_path| {
        try build_guests.addTreeInputs(b, run, dir_path);
    }
    run.step.max_rss = @as(u64, entry.max_rss_mb) * 1024 * 1024;
    run.step.dependOn(preflight_step);
    return .{ .step = &run.step, .json_out = json_out };
}

fn addPreflightStep(
    b: *std.Build,
    ziguard_dep: *std.Build.Dependency,
    cbmc_bin: std.Build.LazyPath,
    goto_cc_bin: std.Build.LazyPath,
    min_cbmc_version: []const u8,
) struct { step: *std.Build.Step, json_out: std.Build.LazyPath } {
    const preflight_exe = b.addExecutable(.{
        .name = layout.verify.preflight_name,
        .root_module = b.createModule(.{
            .root_source_file = b.path(layout.verify.preflight_root),
            .optimize = .ReleaseSafe,
            .target = b.graph.host,
        }),
    });
    build_guests.hardenLinuxUserland(preflight_exe, true);

    const ziguard_exe = ziguard_dep.artifact(layout.verify.ziguard_exe_name);
    const ziguard_lib = ziguard_dep.path(layout.verify.ziguard_lib_root);
    const ziguard_shim = ziguard_dep.path(layout.verify.ziguard_shim_header);

    const run = b.addRunArtifact(preflight_exe);
    run.addArgs(&.{ "--min-cbmc", min_cbmc_version });
    run.addArg("--cbmc");
    run.addFileArg(cbmc_bin);
    run.addArg("--goto-cc");
    run.addFileArg(goto_cc_bin);
    run.addArg("--ziguard");
    run.addFileArg(ziguard_exe.getEmittedBin());
    run.addArg("--ziguard-lib");
    run.addFileArg(ziguard_lib);
    inline for (layout.verify.ziguard_lib_submodules) |sub| {
        run.addFileInput(ziguard_dep.path(sub));
    }
    run.addArg("--shim");
    run.addFileArg(ziguard_shim);
    run.expectExitCode(0);
    const json_out = run.captureStdOut(.{
        .basename = layout.verify.preflight_out_name,
    });
    run.step.max_rss = @as(u64, layout.verify.preflight_max_rss_mb) *
        1024 * 1024;

    const step = b.step(
        "verify-preflight",
        "Check CBMC/goto-cc version and run negative-control canary",
    );
    step.dependOn(&run.step);
    return .{ .step = step, .json_out = json_out };
}

fn addInteractiveProofStep(
    b: *std.Build,
    ziguard_dep: *std.Build.Dependency,
    preflight_step: *std.Build.Step,
    cbmc_bin: std.Build.LazyPath,
    goto_cc_bin: std.Build.LazyPath,
    hv_opts: *std.Build.Step.Options,
    manifest: ProofsManifest,
) !void {
    const proof_opt = b.option(
        []const u8,
        "proof",
        "Proof id from build/proofs.zon for interactive verify-proof",
    );
    const proof_step = b.step(
        "verify-proof",
        "Interactively run one proof (-Dproof=<id> -- --filter <fn>)",
    );
    const wanted = proof_opt orelse {
        const fail = b.addFail(
            "Error: Pass -Dproof=<id> when running verify-proof.",
        );
        proof_step.dependOn(&fail.step);
        return;
    };

    for (manifest.proofs) |entry| {
        if (!std.mem.eql(u8, entry.id, wanted)) continue;
        const imports = try resolveImports(b, entry.imports, hv_opts);
        const run = ziguard.addVerifyRun(b, ziguard_dep, .{
            .root_source_file = b.path(entry.root),
            .imports = imports,
            .target = entry.target,
            .optimize = layout.verify.opt_debug,
            .unwind = entry.unwind,
            .object_bits = entry.object_bits,
            .timeout_secs = entry.timeout_secs,
            .filter = entry.filter,
            .cover = true,
            .allow_no_cover = false,
            .json = false,
            .passthru_args = true,
        });
        run.addFileInput(cbmc_bin);
        run.addFileInput(goto_cc_bin);
        run.step.max_rss = @as(u64, entry.max_rss_mb) * 1024 * 1024;
        run.step.dependOn(preflight_step);
        proof_step.dependOn(&run.step);
        return;
    }

    const unknown = b.addFail(
        b.fmt("Error: Unknown -Dproof '{s}' (check build/proofs.zon).", .{
            wanted,
        }),
    );
    proof_step.dependOn(&unknown.step);
}

pub fn registerVerifySteps(
    b: *std.Build,
    cfg: VerifyConfig,
) !VerifySteps {
    var diag: std.zon.parse.Diagnostics = undefined;
    const manifest = std.zon.parse.fromSlice(ProofsManifest, .{
        .gpa = b.allocator,
        .arena = b.allocator,
        .source = proofs_zon_src,
        .diagnostics = &diag,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => diag.fatal(layout.verify.proofs_zon),
    };

    const ziguard_dep = b.dependency(layout.verify.ziguard_dep_name, .{
        .optimize = .ReleaseSafe,
    });
    const cbmc_bin = b.findProgramLazy(.{
        .names = &.{layout.verify.cbmc_bin},
    });
    const goto_cc_bin = b.findProgramLazy(.{
        .names = &.{layout.verify.goto_cc_bin},
    });

    const preflight = addPreflightStep(
        b,
        ziguard_dep,
        cbmc_bin,
        goto_cc_bin,
        manifest.min_cbmc_version,
    );

    const verify_fast = b.step(
        "verify-fast",
        "Run Tier-1 cached formal proofs (Debug)",
    );
    verify_fast.dependOn(preflight.step);

    const verify_full = b.step(
        "verify-full",
        "Run full formal verification suite and install VERIFY-REPORT.json",
    );
    verify_full.dependOn(verify_fast);

    const report_exe = b.addExecutable(.{
        .name = layout.verify.report_name,
        .root_module = b.createModule(.{
            .root_source_file = b.path(layout.verify.report_root),
            .optimize = .ReleaseSafe,
            .target = b.graph.host,
        }),
    });
    build_guests.hardenLinuxUserland(report_exe, true);

    const run_report = b.addRunArtifact(report_exe);
    run_report.addArg("--out");
    const report_file = run_report.addOutputFileArg(
        layout.verify.report_filename,
    );
    run_report.addArg("--preflight");
    run_report.addFileArg(preflight.json_out);
    run_report.addArg("--proofs-zon");
    run_report.addFileArg(b.path(layout.verify.proofs_zon));
    run_report.addArgs(&.{ "--git-revision", cfg.git_revision });
    run_report.addArgs(&.{ "--zig-version", cfg.zig_version });
    run_report.expectExitCode(0);
    run_report.step.dependOn(preflight.step);

    for (manifest.proofs) |entry| {
        const dbg = try addCachedProofRun(
            b,
            ziguard_dep,
            preflight.step,
            cbmc_bin,
            goto_cc_bin,
            cfg.hypervisor_options,
            entry,
            layout.verify.opt_debug,
        );
        switch (entry.tier) {
            .fast => verify_fast.dependOn(dbg.step),
            .full => verify_full.dependOn(dbg.step),
        }
        run_report.addArg("--report");
        run_report.addPrefixedFileArg(
            b.fmt("{s}:{s}=", .{ entry.id, layout.verify.opt_debug }),
            dbg.json_out,
        );
        run_report.step.dependOn(dbg.step);

        if (entry.verify_release_safe) {
            const rs = try addCachedProofRun(
                b,
                ziguard_dep,
                preflight.step,
                cbmc_bin,
                goto_cc_bin,
                cfg.hypervisor_options,
                entry,
                layout.verify.opt_release_safe,
            );
            verify_full.dependOn(rs.step);
            run_report.addArg("--report");
            run_report.addPrefixedFileArg(
                b.fmt("{s}:{s}=", .{
                    entry.id,
                    layout.verify.opt_release_safe,
                }),
                rs.json_out,
            );
            run_report.step.dependOn(rs.step);
        }
    }

    const install_report = b.addInstallFileWithDir(
        report_file,
        .{ .custom = layout.verify.report_install_dir },
        layout.verify.report_filename,
    );
    verify_full.dependOn(&install_report.step);

    const verify_alias = b.step(
        "verify",
        "Run full formal verification suite (alias for verify-full)",
    );
    verify_alias.dependOn(verify_full);

    try addInteractiveProofStep(
        b,
        ziguard_dep,
        preflight.step,
        cbmc_bin,
        goto_cc_bin,
        cfg.hypervisor_options,
        manifest,
    );

    return .{
        .preflight = preflight.step,
        .fast = verify_fast,
        .full = verify_full,
    };
}
