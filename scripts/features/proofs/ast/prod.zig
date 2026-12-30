// Production-file AST scanner for verified feature modules.
//
// Enforces sound verification hygiene across production `.zig` sources owned
// by features with `assurance != .tested`: bans `@setRuntimeSafety`, raw
// `@enumFromInt` / `@fromBackingInt`, narrowing `@errorCast`, and non-canonical
// or disallowed `builtin.mode` / `builtin.cpu` / `builtin.target.cpu` branches
// outside a tight, declarative allowlist.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;
const ast = @import("../ast.zig");

const Sink = ast.Sink;
const StrMap = ast.StrMap;

pub const ProdRule = enum {
    set_runtime_safety,
    raw_enum_int,
    error_cast,
    builtin_mode,
    builtin_cpu,
};

pub const AllowlistEntry = struct {
    path: []const u8,
    rule: ProdRule,
    reason: []const u8,
};

pub const ALLOWLIST = [_]AllowlistEntry{
    .{
        .path = "tools/diosix-ctl/src/agent/broker.zig",
        .rule = .raw_enum_int,
        .reason = "Linux kill(pid, 0) probe uses linux.SIG zero sentinel",
    },
    .{
        .path = "tools/diosix-ctl/src/agent/daemon.zig",
        .rule = .raw_enum_int,
        .reason = "Linux kill(pid, 0) probe uses linux.SIG zero sentinel",
    },
    .{
        .path = "hypervisor/core/sbi/info.zig",
        .rule = .builtin_cpu,
        .reason = "RV64 hardware CSR/ISA info target guard",
    },
    .{
        .path = "hypervisor/hardware/emulation/engine/dynarec/cache.zig",
        .rule = .builtin_cpu,
        .reason = "RV64 fence.i cache flush target guard",
    },
    .{
        .path = "hypervisor/hardware/emulation/engine/dynarec/engine.zig",
        .rule = .builtin_cpu,
        .reason = "RV64 JIT execution target guard",
    },
    .{
        .path = "hypervisor/hardware/emulation/engine/dynarec/interpreter.zig",
        .rule = .builtin_cpu,
        .reason = "RV64 interpreter host-vs-target guard",
    },
    .{
        .path = "hypervisor/hardware/emulation/engine/emitters/rv64.zig",
        .rule = .builtin_cpu,
        .reason = "RV64 fence.i instruction target guard",
    },
    .{
        .path = "tools/guest-shim/src/main.zig",
        .rule = .builtin_cpu,
        .reason = "RV64 freestanding boot-entry target guard",
    },
    .{
        .path = "hypervisor/core/debug.zig",
        .rule = .builtin_mode,
        .reason = "Debug-mode UART diagnostic output guard",
    },
    .{
        .path = "hypervisor/core/status.zig",
        .rule = .builtin_mode,
        .reason = "Debug-mode periodic status telemetry guard",
    },
    .{
        .path = "hypervisor/core/metadata.zig",
        .rule = .builtin_mode,
        .reason = "Debug-mode build user/hostname metadata guard",
    },
    .{
        .path = "hypervisor/hardware/emulation/vcpu.zig",
        .rule = .builtin_cpu,
        .reason = "RV64 host CSR access target guard",
    },
    .{
        .path = "hypervisor/hardware/emulation/sync.zig",
        .rule = .builtin_cpu,
        .reason = "RV64 memory fence target guard",
    },
    .{
        .path = "hypervisor/hardware/emulation/devices/bus.zig",
        .rule = .builtin_cpu,
        .reason = "RV64 MMIO memoryBarrier target guard",
    },
};

pub fn isAllowlisted(path: []const u8, rule: ProdRule) bool {
    for (ALLOWLIST) |entry| {
        if (entry.rule == rule and std.mem.eql(u8, entry.path, path)) {
            return true;
        }
    }
    return false;
}

fn hasPathSuffix(path: []const u8, leaf: []const u8) bool {
    if (std.mem.eql(u8, path, leaf)) return true;
    return path.len > leaf.len and
        std.mem.endsWith(u8, path, leaf) and
        path[path.len - leaf.len - 1] == '/';
}

pub fn hasPathSegment(path: []const u8, seg: []const u8) bool {
    if (std.mem.startsWith(u8, path, seg) and
        path.len > seg.len and path[seg.len] == '/')
    {
        return true;
    }
    var i: usize = 0;
    while (i + seg.len + 2 <= path.len) : (i += 1) {
        if (path[i] == '/' and
            std.mem.eql(u8, path[i + 1 .. i + 1 + seg.len], seg) and
            path[i + 1 + seg.len] == '/')
        {
            return true;
        }
    }
    return false;
}

/// Returns true iff `path` is a production `.zig` source subject to the
/// verified-module AST scanner (excludes proofs, tests, mocks, and backends).
pub fn isVerifiedProdZigFile(proofs_root: []const u8, path: []const u8) bool {
    if (!std.mem.endsWith(u8, path, ".zig")) return false;
    if (proofs_root.len > 0 and path.len > proofs_root.len and
        std.mem.startsWith(u8, path, proofs_root) and
        path[proofs_root.len] == '/')
    {
        return false;
    }
    if (hasPathSuffix(path, "tests.zig") or hasPathSegment(path, "tests")) {
        return false;
    }
    if (hasPathSuffix(path, "mock.zig") or
        hasPathSuffix(path, "proof.zig") or
        hasPathSegment(path, "proof") or
        hasPathSuffix(path, "native.zig"))
    {
        return false;
    }
    return true;
}

fn stringLitValue(
    arena: Allocator,
    tree: *const Ast,
    node: NodeIdx,
) !?[]const u8 {
    const inner = ast.unwrapGrouped(tree, node);
    if (tree.nodeTag(inner) != .string_literal) return null;
    return ast.stringLitName(arena, tree.tokenSlice(tree.nodeMainToken(inner)));
}

fn isDirectImportName(
    arena: Allocator,
    tree: *const Ast,
    node: NodeIdx,
    want: []const u8,
) !bool {
    var b_buf: [2]NodeIdx = undefined;
    const params = tree.builtinCallParams(&b_buf, node) orelse return false;
    const bn = tree.tokenSlice(tree.nodeMainToken(node));
    if (!std.mem.eql(u8, bn, "@import") or params.len != 1) return false;
    const val = (try stringLitValue(arena, tree, params[0])) orelse
        return false;
    return std.mem.eql(u8, val, want);
}

fn isDirectImportBuiltin(
    arena: Allocator,
    tree: *const Ast,
    node: NodeIdx,
) !bool {
    return isDirectImportName(arena, tree, node, "builtin");
}

fn isDirectBuiltinIdent(
    arena: Allocator,
    tree: *const Ast,
    node: NodeIdx,
) !bool {
    if (tree.nodeTag(node) != .identifier) return false;
    const nm = try ast.identName(
        arena,
        tree.tokenSlice(tree.nodeMainToken(node)),
    );
    return std.mem.eql(u8, nm, "builtin");
}

fn isDirectBuiltin(arena: Allocator, tree: *const Ast, node: NodeIdx) !bool {
    return (try isDirectBuiltinIdent(arena, tree, node)) or
        (try isDirectImportBuiltin(arena, tree, node));
}

fn isDirectBuiltinTarget(
    arena: Allocator,
    tree: *const Ast,
    node: NodeIdx,
) !bool {
    if (tree.nodeTag(node) != .field_access) return false;
    const lhs, const ftok = tree.nodeData(node).node_and_token;
    const field = try ast.identName(arena, tree.tokenSlice(ftok));
    return std.mem.eql(u8, field, "target") and
        try isDirectBuiltin(arena, tree, lhs);
}

fn isAtThisCall(tree: *const Ast, node: NodeIdx) bool {
    const inner = ast.unwrapValueExpr(tree, node);
    var b_buf: [2]NodeIdx = undefined;
    const params = tree.builtinCallParams(&b_buf, inner) orelse return false;
    return params.len == 0 and
        std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(inner)), "@This");
}

/// Scans a verified production `.zig` source for forbidden safety-bypass,
/// unchecked-enum, narrowing-error-cast, or non-canonical/banned `builtin`
/// constructs using a positive syntactic whitelist.
pub fn scanProductionAst(
    gpa: Allocator,
    s: Sink,
    path: []const u8,
    source: [:0]const u8,
) !void {
    var tree = try Ast.parse(gpa, source, .{ .mode = .zig });
    defer tree.deinit(gpa);
    if (tree.errors.len > 0) {
        try s.fail("syntax error in '{s}'", .{path});
        return;
    }

    const n = tree.nodes.len;
    const ok_import_init = try s.arena.alloc(bool, n);
    const ok_fa_lhs = try s.arena.alloc(bool, n);
    @memset(ok_import_init, false);
    @memset(ok_fa_lhs, false);

    var has_builtin_binding = false;
    var canonical_std_node: ?NodeIdx = null;
    for (tree.rootDecls()) |decl| {
        const vd = tree.fullVarDecl(decl) orelse continue;
        if (vd.visib_token != null) continue;
        if (tree.tokenTag(vd.ast.mut_token) != .keyword_const) continue;
        const raw_nm = tree.tokenSlice(vd.ast.mut_token + 1);
        const init_n = vd.ast.init_node.unwrap() orelse continue;
        if (std.mem.eql(u8, raw_nm, "builtin") and
            try isDirectImportBuiltin(s.arena, &tree, init_n))
        {
            ok_import_init[@backingInt(init_n)] = true;
            has_builtin_binding = true;
        } else if (std.mem.eql(u8, raw_nm, "std") and
            try isDirectImportName(s.arena, &tree, init_n, "std"))
        {
            canonical_std_node = decl;
        }
    }

    var std_shadowed = false;
    var p_buf: [1]NodeIdx = undefined;
    for (0..n) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.nodeTag(node) == .field_access) {
            const lhs, _ = tree.nodeData(node).node_and_token;
            ok_fa_lhs[@backingInt(lhs)] = true;
        }
        if (tree.fullVarDecl(node)) |vd| {
            const nm = try ast.identName(
                s.arena,
                tree.tokenSlice(vd.ast.mut_token + 1),
            );
            if (std.mem.eql(u8, nm, "std") and
                (canonical_std_node == null or node != canonical_std_node.?))
            {
                std_shadowed = true;
            }
        } else if (tree.fullFnProto(&p_buf, node)) |proto| {
            var it = proto.iterate(&tree);
            while (it.next()) |param| {
                const nt = param.name_token orelse continue;
                const nm = try ast.identName(s.arena, tree.tokenSlice(nt));
                if (std.mem.eql(u8, nm, "std")) std_shadowed = true;
            }
        }
    }
    const allow_std_builtin = canonical_std_node != null and !std_shadowed;

    // Track `@This()` aliases (`const Self = @This();`) so `@field(Self, ...)`
    // is caught while keeping legitimate `const Self = @This();` allowed.
    var this_aliases: StrMap(void) = .empty;
    var pass: usize = 0;
    while (pass < 8) : (pass += 1) {
        var changed = false;
        for (0..n) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            const vd = tree.fullVarDecl(node) orelse continue;
            const init_n = vd.ast.init_node.unwrap() orelse continue;
            const nm = try ast.identName(
                s.arena,
                tree.tokenSlice(vd.ast.mut_token + 1),
            );
            if (this_aliases.contains(nm)) continue;
            const inner = ast.unwrapValueExpr(&tree, init_n);
            const is_t = isAtThisCall(&tree, inner) or
                (tree.nodeTag(inner) == .identifier and
                    this_aliases.contains(try ast.identName(
                        s.arena,
                        tree.tokenSlice(tree.nodeMainToken(inner)),
                    )));
            if (is_t) {
                try this_aliases.put(s.arena, nm, {});
                changed = true;
            }
        }
        if (!changed) break;
    }

    var b_buf: [2]NodeIdx = undefined;
    for (0..n) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (try isDirectImportBuiltin(s.arena, &tree, node)) {
            if (!ok_import_init[raw_idx] and !ok_fa_lhs[raw_idx]) {
                try s.fail(
                    "forbidden non-canonical @import(\"builtin\") in '{s}'",
                    .{path},
                );
            }
            continue;
        }
        if (has_builtin_binding and
            try isDirectBuiltinIdent(s.arena, &tree, node))
        {
            if (!ok_fa_lhs[raw_idx]) {
                try s.fail(
                    "forbidden non-canonical builtin usage in '{s}'",
                    .{path},
                );
            }
            continue;
        }

        if (tree.builtinCallParams(&b_buf, node)) |params| {
            const bn = tree.tokenSlice(tree.nodeMainToken(node));
            if (std.mem.eql(u8, bn, "@setRuntimeSafety")) {
                if (!isAllowlisted(path, .set_runtime_safety)) {
                    try s.fail(
                        "forbidden @setRuntimeSafety in '{s}'",
                        .{path},
                    );
                }
            } else if (std.mem.eql(u8, bn, "@enumFromInt") or
                std.mem.eql(u8, bn, "@fromBackingInt"))
            {
                if (!isAllowlisted(path, .raw_enum_int)) {
                    try s.fail("forbidden {s} in '{s}'", .{ bn, path });
                }
            } else if (std.mem.eql(u8, bn, "@errorCast")) {
                if (!isAllowlisted(path, .error_cast)) {
                    try s.fail("forbidden @errorCast in '{s}'", .{path});
                }
            } else if (std.mem.eql(u8, bn, "@field") and params.len == 2) {
                const fld_opt = try stringLitValue(s.arena, &tree, params[1]);
                const obj = ast.unwrapValueExpr(&tree, params[0]);
                const is_this_obj = isAtThisCall(&tree, obj) or
                    (tree.nodeTag(obj) == .identifier and
                        this_aliases.contains(try ast.identName(
                            s.arena,
                            tree.tokenSlice(tree.nodeMainToken(obj)),
                        )));
                const on_b = try isDirectBuiltin(s.arena, &tree, obj);
                const on_t = !on_b and
                    try isDirectBuiltinTarget(s.arena, &tree, obj);
                if (has_builtin_binding and fld_opt != null and
                    std.mem.eql(u8, fld_opt.?, "builtin"))
                {
                    try s.fail(
                        "forbidden @field(..., \"builtin\") in '{s}'",
                        .{path},
                    );
                } else if (has_builtin_binding and fld_opt == null) {
                    try s.fail(
                        "forbidden dynamic @field in builtin-importing '{s}'",
                        .{path},
                    );
                } else if (is_this_obj and fld_opt == null) {
                    try s.fail(
                        "forbidden dynamic @field on @This() in '{s}'",
                        .{path},
                    );
                } else if (on_b or on_t) {
                    const fld = fld_opt orelse {
                        try s.fail(
                            "forbidden dynamic @field on builtin in '{s}'",
                            .{path},
                        );
                        continue;
                    };
                    if (on_b and std.mem.eql(u8, fld, "target")) {
                        try s.fail(
                            "forbidden @field(builtin, \"target\") in '{s}'",
                            .{path},
                        );
                    } else if (on_b and std.mem.eql(u8, fld, "mode") and
                        !isAllowlisted(path, .builtin_mode))
                    {
                        try s.fail(
                            "forbidden @field(builtin, \"mode\") in '{s}'",
                            .{path},
                        );
                    } else if (std.mem.eql(u8, fld, "cpu") and
                        !isAllowlisted(path, .builtin_cpu))
                    {
                        try s.fail(
                            "forbidden @field(builtin, \"cpu\") in '{s}'",
                            .{path},
                        );
                    }
                }
            }
            continue;
        }

        if (tree.nodeTag(node) != .field_access) continue;
        const lhs, const field_tok = tree.nodeData(node).node_and_token;
        const field = try ast.identName(s.arena, tree.tokenSlice(field_tok));
        if (has_builtin_binding and std.mem.eql(u8, field, "builtin")) {
            const is_std = allow_std_builtin and
                tree.nodeTag(lhs) == .identifier and
                std.mem.eql(
                    u8,
                    tree.tokenSlice(tree.nodeMainToken(lhs)),
                    "std",
                );
            if (!is_std) {
                try s.fail("forbidden .builtin field access in '{s}'", .{path});
            }
            continue;
        }
        const lhs_is_b = (try isDirectImportBuiltin(s.arena, &tree, lhs)) or
            (has_builtin_binding and
                try isDirectBuiltinIdent(s.arena, &tree, lhs));
        if (lhs_is_b) {
            if (std.mem.eql(u8, field, "target")) {
                if (!ok_fa_lhs[raw_idx]) {
                    try s.fail(
                        "forbidden non-canonical builtin.target in '{s}'",
                        .{path},
                    );
                }
            } else if (std.mem.eql(u8, field, "mode") and
                !isAllowlisted(path, .builtin_mode))
            {
                try s.fail("forbidden builtin.mode branch in '{s}'", .{path});
            } else if (std.mem.eql(u8, field, "cpu") and
                !isAllowlisted(path, .builtin_cpu))
            {
                try s.fail("forbidden builtin.cpu branch in '{s}'", .{path});
            }
        } else if (std.mem.eql(u8, field, "cpu") and
            try isDirectBuiltinTarget(s.arena, &tree, lhs))
        {
            if (!isAllowlisted(path, .builtin_cpu)) {
                try s.fail(
                    "forbidden builtin.target.cpu branch in '{s}'",
                    .{path},
                );
            }
        }
    }
}

test {
    std.testing.refAllDecls(@This());
}
