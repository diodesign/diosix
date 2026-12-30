// Proof-registry schema, AST anti-drop, and anti-vacuity verifier.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
pub const ast = @import("proofs/ast.zig");
const model = @import("model.zig");
const verify = @import("verify.zig");

const FeatureManifest = model.FeatureManifest;
const FeatureNode = model.FeatureNode;
const Assurance = model.Assurance;
const ErrList = ast.ErrList;
const FileScan = ast.FileScan;
const Sink = ast.Sink;
const StrMap = ast.StrMap;

const MODELS_SUBDIR = "models/";
const SYSTEM_SUBDIR = "system/";
const INFRA_OWNER_ID = "formal-verification";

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

fn lessThanStrings(_: void, lhs: []const u8, rhs: []const u8) bool {
    return std.mem.lessThan(u8, lhs, rhs);
}

fn sortedKeys(arena: Allocator, map: anytype) ![][]const u8 {
    var list: ErrList = .empty;
    var it = map.keyIterator();
    while (it.next()) |k| try list.append(arena, k.*);
    std.mem.sort([]const u8, list.items, {}, lessThanStrings);
    return list.items;
}

pub fn isUnderRoot(root: []const u8, path: []const u8) bool {
    return root.len > 0 and path.len > root.len and
        std.mem.startsWith(u8, path, root) and path[root.len] == '/';
}

pub fn isProofBackendModelFile(root: []const u8, path: []const u8) bool {
    if (!std.mem.endsWith(u8, path, ".zig") or isUnderRoot(root, path)) {
        return false;
    }
    return std.mem.eql(u8, std.fs.path.basename(path), "proof.zig") or
        ast.prod.hasPathSegment(path, "proof");
}

fn hasSubdir(root: []const u8, path: []const u8, sub: []const u8) bool {
    return isUnderRoot(root, path) and
        std.mem.startsWith(u8, path[root.len + 1 ..], sub);
}

pub fn isProofZigFile(root: []const u8, path: []const u8) bool {
    return isUnderRoot(root, path) and
        !hasSubdir(root, path, MODELS_SUBDIR) and
        std.mem.endsWith(u8, path, ".zig");
}

fn matchesFilter(harness: []const u8, filter: ?[]const u8) bool {
    const f = filter orelse return true;
    return std.mem.indexOf(u8, harness, f) != null;
}

/// Verifies feature-node assurance consistency against claimed proof files.
pub fn checkAssurance(a: Allocator, m: FeatureManifest, errs: *ErrList) !void {
    const s: Sink = .{ .arena = a, .errs = errs };
    const pr = m.proofs_root;
    for (m.features) |node| {
        var has_zig = false;
        for (node.files) |f| {
            if (isProofZigFile(pr, f)) {
                has_zig = true;
                break;
            }
        }
        if (has_zig and node.assurance == .tested) {
            try s.fail("'{s}' has proofs in '{s}', .tested", .{ node.id, pr });
        } else if (!has_zig and node.assurance != .tested) {
            const t = @tagName(node.assurance);
            try s.fail("'{s}' .{s} lacks proofs in '{s}'", .{ node.id, t, pr });
        }
    }
}

/// Parses `zon_path` into a `ProofsManifest`, or returns `null` when empty.
pub fn loadManifest(
    gpa: Allocator,
    arena: Allocator,
    dir: std.Io.Dir,
    io: std.Io,
    zon_path: []const u8,
) !?ProofsManifest {
    if (zon_path.len == 0) return null;
    const src = try verify.readTextFileAllocSentinel(dir, io, arena, zon_path);
    var diag: std.zon.parse.Diagnostics = undefined;
    return std.zon.parse.fromSlice(ProofsManifest, .{
        .gpa = gpa,
        .arena = arena,
        .source = src,
        .diagnostics = &diag,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.ParseZon => diag.fatal(zon_path),
    };
}

/// Pure proof-registry and AST verifier over in-memory proof sources.
pub fn verifyProofModel(
    gpa: Allocator,
    arena: Allocator,
    manifest: FeatureManifest,
    proofs_manifest: ProofsManifest,
    proof_sources: *const StrMap([:0]const u8),
    enforce_assume_tags: bool,
    assume_by_file: ?*StrMap(ast.AssumeCounts),
) ![][]const u8 {
    var errors: ErrList = .empty;
    const s: Sink = .{ .arena = arena, .errs = &errors };
    var feat_by_id: StrMap(FeatureNode) = .empty;
    var file_owner: StrMap([]const u8) = .empty;
    for (manifest.features) |node| {
        try feat_by_id.put(arena, node.id, node);
        for (node.files) |f| try file_owner.put(arena, f, node.id);
    }

    var seen_ids: StrMap(void) = .empty;
    var expected_by_root: StrMap(StrMap([]const u8)) = .empty;

    for (proofs_manifest.proofs) |e| {
        if (std.mem.trim(u8, e.id, " \t\r\n").len == 0) {
            try errors.append(arena, "proof entry has an empty id");
            continue;
        }
        if (seen_ids.contains(e.id)) {
            try s.fail("duplicate proof id '{s}'", .{e.id});
        } else try seen_ids.put(arena, e.id, {});

        if (feat_by_id.get(e.feature_id)) |feat| {
            if (feat.status == .unintegrated)
                try s.fail("'{s}' unintegrated '{s}'", .{ e.id, e.feature_id });
        } else try s.fail("'{s}' unknown '{s}'", .{ e.id, e.feature_id });

        if (file_owner.get(e.root)) |owner| {
            const sys_ok = std.mem.eql(u8, owner, INFRA_OWNER_ID) and
                hasSubdir(manifest.proofs_root, e.root, SYSTEM_SUBDIR);
            if (!std.mem.eql(u8, owner, e.feature_id) and !sys_ok) {
                const msg = "'{s}' owned by '{s}', not '{s}'";
                try s.fail(msg, .{ e.root, owner, e.feature_id });
            }
        } else try s.fail("'{s}' ({s}) not in features.zon", .{ e.root, e.id });

        if (e.min_properties == 0)
            try s.fail("proof '{s}' has min_properties == 0", .{e.id});
        if (e.expected_harnesses.len == 0)
            try s.fail("proof '{s}' has zero harnesses", .{e.id});
        const gop = try expected_by_root.getOrPut(arena, e.root);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        var entry_seen: StrMap(void) = .empty;
        for (e.expected_harnesses) |h| {
            if (entry_seen.contains(h)) {
                try s.fail("dup harness '{s}' in proof '{s}'", .{ h, e.id });
                continue;
            }
            try entry_seen.put(arena, h, {});
            if (gop.value_ptr.get(h)) |prev| {
                const msg = "dup '{s}' in '{s}' ({s}/{s})";
                try s.fail(msg, .{ h, e.root, prev, e.id });
            } else try gop.value_ptr.put(arena, h, e.id);
        }
    }

    var scans: StrMap(FileScan) = .empty;
    for (try sortedKeys(arena, proof_sources)) |f_path| {
        const src = proof_sources.get(f_path).?;
        const is_model =
            hasSubdir(manifest.proofs_root, f_path, MODELS_SUBDIR) or
            isProofBackendModelFile(manifest.proofs_root, f_path);
        const scan = try ast.scanProofAst(
            gpa,
            s,
            f_path,
            is_model,
            enforce_assume_tags,
            src,
        );
        try scans.put(arena, f_path, scan);
        if (assume_by_file) |map| {
            try map.put(arena, f_path, scan.assume_counts);
        }
        if (isProofZigFile(manifest.proofs_root, f_path) and
            !expected_by_root.contains(f_path))
            try s.fail("orphan proof '{s}' not in proofs.zon", .{f_path});
    }

    for (proofs_manifest.proofs) |e| {
        if (std.mem.trim(u8, e.id, " \t\r\n").len == 0) continue;
        const scan = scans.get(e.root) orelse continue;
        var matched: StrMap(void) = .empty;
        var it = scan.harnesses.keyIterator();
        while (it.next()) |h| {
            if (matchesFilter(h.*, e.filter)) try matched.put(arena, h.*, {});
        }
        var exp_set: StrMap(void) = .empty;
        for (e.expected_harnesses) |h| try exp_set.put(arena, h, {});
        for (try sortedKeys(arena, exp_set)) |h| {
            if (!matched.contains(h))
                try s.fail("proof '{s}' missing matched '{s}'", .{ e.id, h });
        }
        for (try sortedKeys(arena, matched)) |h| {
            if (!exp_set.contains(h))
                try s.fail("proof '{s}' extra matched '{s}'", .{ e.id, h });
        }
    }

    for (try sortedKeys(arena, expected_by_root)) |root_path| {
        const scan = scans.get(root_path) orelse {
            try s.fail("missing proof root '{s}'", .{root_path});
            continue;
        };
        if (!scan.has_panic_hook)
            try s.fail("'{s}' missing panic = ziguard.panic", .{root_path});
        const exp = expected_by_root.get(root_path).?;
        for (try sortedKeys(arena, scan.harnesses)) |h| {
            if (!exp.contains(h))
                try s.fail("extra harness '{s}' in '{s}'", .{ h, root_path });
        }
    }
    return errors.toOwnedSlice(arena);
}

/// Pure production-source AST verifier over verified feature `.zig` files.
pub fn verifyProductionSources(
    gpa: Allocator,
    arena: Allocator,
    manifest: FeatureManifest,
    prod_sources: *const StrMap([:0]const u8),
) ![][]const u8 {
    var errors: ErrList = .empty;
    const s: Sink = .{ .arena = arena, .errs = &errors };
    var required: StrMap(void) = .empty;
    for (manifest.features) |node| {
        if (node.assurance == .tested) continue;
        for (node.files) |f| {
            if (!ast.prod.isVerifiedProdZigFile(manifest.proofs_root, f)) {
                continue;
            }
            try required.put(arena, f, {});
        }
    }
    for (try sortedKeys(arena, required)) |f_path| {
        const src = prod_sources.get(f_path) orelse {
            try s.fail("missing verified production source '{s}'", .{f_path});
            continue;
        };
        try ast.prod.scanProductionAst(gpa, s, f_path, src);
    }
    return errors.toOwnedSlice(arena);
}

/// Walks `manifest.proofs_root` and verified production sources, parsing and
/// validating both proof harnesses and verified production modules.
pub fn verifyWorkspace(
    gpa: Allocator,
    arena: Allocator,
    dir: std.Io.Dir,
    io: std.Io,
    manifest: FeatureManifest,
    proofs_manifest: ProofsManifest,
    enforce_assume_tags: bool,
) !StrMap(ast.AssumeCounts) {
    var sources: StrMap([:0]const u8) = .empty;
    const pr = manifest.proofs_root;
    if (pr.len > 0) {
        if (dir.openDir(io, pr, .{ .iterate = true })) |d| {
            var sub = d;
            defer sub.close(io);
            var walker = try sub.walk(gpa);
            defer walker.deinit();
            while (try walker.next(io)) |entry| {
                if (entry.kind != .file or
                    !std.mem.endsWith(u8, entry.path, ".zig")) continue;
                const rel = try arena.print("{s}/{s}", .{ pr, entry.path });
                const src =
                    try verify.readTextFileAllocSentinel(dir, io, arena, rel);
                try sources.put(arena, rel, src);
            }
        } else |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        }
    }
    for (manifest.features) |node| {
        for (node.files) |f| {
            if (!isProofBackendModelFile(pr, f) or sources.contains(f)) {
                continue;
            }
            const src =
                try verify.readTextFileAllocSentinel(dir, io, arena, f);
            try sources.put(arena, f, src);
        }
    }
    var prod_sources: StrMap([:0]const u8) = .empty;
    for (manifest.features) |node| {
        if (node.assurance == .tested) continue;
        for (node.files) |f| {
            if (!ast.prod.isVerifiedProdZigFile(pr, f)) continue;
            if (prod_sources.contains(f)) continue;
            const src =
                try verify.readTextFileAllocSentinel(dir, io, arena, f);
            try prod_sources.put(arena, f, src);
        }
    }
    var assume_by_file: StrMap(ast.AssumeCounts) = .empty;
    const errs = try verifyProofModel(
        gpa,
        arena,
        manifest,
        proofs_manifest,
        &sources,
        enforce_assume_tags,
        &assume_by_file,
    );
    const prod_errs =
        try verifyProductionSources(gpa, arena, manifest, &prod_sources);
    if (errs.len > 0 or prod_errs.len > 0) {
        for (errs) |msg| std.debug.print("proofs.zon error: {s}\n", .{msg});
        for (prod_errs) |msg| {
            std.debug.print("verified prod AST error: {s}\n", .{msg});
        }
        return error.ProofRegistryInvalid;
    }
    return assume_by_file;
}

test {
    std.testing.refAllDecls(@This());
    _ = ast;
    _ = @import("proofs/tests.zig");
}
