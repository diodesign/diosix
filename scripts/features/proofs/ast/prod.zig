// Production-file AST scanner for verified feature modules.
//
// Enforces sound verification hygiene across production `.zig` sources owned
// by features with `assurance != .tested`: bans `@setRuntimeSafety`, raw
// `@enumFromInt` / `@fromBackingInt`, narrowing `@errorCast`, and
// `builtin.mode` / `builtin.cpu` / `builtin.target.cpu` branches outside a
// tight, declarative allowlist.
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

fn hasPathSegment(path: []const u8, seg: []const u8) bool {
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

fn isImportBuiltin(tree: *const Ast, node: NodeIdx) bool {
    const inner = ast.unwrapValueExpr(tree, node);
    var b_buf: [2]NodeIdx = undefined;
    const params = tree.builtinCallParams(&b_buf, inner) orelse return false;
    const bn = tree.tokenSlice(tree.nodeMainToken(inner));
    if (!std.mem.eql(u8, bn, "@import") or params.len != 1) return false;
    const arg = ast.unwrapGrouped(tree, params[0]);
    return tree.nodeTag(arg) == .string_literal and std.mem.eql(
        u8,
        tree.tokenSlice(tree.nodeMainToken(arg)),
        "\"builtin\"",
    );
}

fn isBuiltinExpr(
    tree: *const Ast,
    node: NodeIdx,
    aliases: *const StrMap(void),
) bool {
    const inner = ast.unwrapValueExpr(tree, node);
    if (isImportBuiltin(tree, inner)) return true;
    if (tree.nodeTag(inner) != .identifier) return false;
    const name = tree.tokenSlice(tree.nodeMainToken(inner));
    return std.mem.eql(u8, name, "builtin") or aliases.contains(name);
}

fn stringLitValue(tree: *const Ast, node: NodeIdx) ?[]const u8 {
    const inner = ast.unwrapGrouped(tree, node);
    if (tree.nodeTag(inner) != .string_literal) return null;
    const raw = tree.tokenSlice(tree.nodeMainToken(inner));
    if (raw.len < 2 or raw[0] != '"' or raw[raw.len - 1] != '"') return null;
    return raw[1 .. raw.len - 1];
}

fn isBuiltinTargetExpr(
    tree: *const Ast,
    node: NodeIdx,
    builtin_aliases: *const StrMap(void),
    target_aliases: *const StrMap(void),
) bool {
    const inner = ast.unwrapValueExpr(tree, node);
    if (tree.nodeTag(inner) == .identifier) {
        const name = tree.tokenSlice(tree.nodeMainToken(inner));
        return target_aliases.contains(name);
    }
    var b_buf: [2]NodeIdx = undefined;
    if (tree.builtinCallParams(&b_buf, inner)) |params| {
        const bn = tree.tokenSlice(tree.nodeMainToken(inner));
        if (std.mem.eql(u8, bn, "@field") and params.len == 2 and
            isBuiltinExpr(tree, params[0], builtin_aliases))
        {
            if (stringLitValue(tree, params[1])) |fld| {
                return std.mem.eql(u8, fld, "target");
            }
        }
        return false;
    }
    if (tree.nodeTag(inner) != .field_access) return false;
    const lhs, const field_tok = tree.nodeData(inner).node_and_token;
    return isBuiltinExpr(tree, lhs, builtin_aliases) and
        std.mem.eql(u8, tree.tokenSlice(field_tok), "target");
}

/// Scans a verified production `.zig` source for forbidden safety-bypass,
/// unchecked-enum, narrowing-error-cast, or environment-branching constructs.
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

    var builtin_aliases: StrMap(void) = .empty;
    var target_aliases: StrMap(void) = .empty;
    var pass: usize = 0;
    while (pass < 16) : (pass += 1) {
        var changed = false;
        for (0..tree.nodes.len) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            const vd = tree.fullVarDecl(node) orelse continue;
            const init = vd.ast.init_node.unwrap() orelse continue;
            const name = tree.tokenSlice(vd.ast.mut_token + 1);
            if (!builtin_aliases.contains(name) and
                isBuiltinExpr(&tree, init, &builtin_aliases))
            {
                try builtin_aliases.put(s.arena, name, {});
                changed = true;
            } else if (!target_aliases.contains(name) and isBuiltinTargetExpr(
                &tree,
                init,
                &builtin_aliases,
                &target_aliases,
            )) {
                try target_aliases.put(s.arena, name, {});
                changed = true;
            }
        }
        if (!changed) break;
    }

    var b_buf: [2]NodeIdx = undefined;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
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
                const on_b = isBuiltinExpr(&tree, params[0], &builtin_aliases);
                const on_t = !on_b and isBuiltinTargetExpr(
                    &tree,
                    params[0],
                    &builtin_aliases,
                    &target_aliases,
                );
                if (on_b or on_t) {
                    const fld = stringLitValue(&tree, params[1]) orelse {
                        try s.fail(
                            "forbidden dynamic @field on builtin in '{s}'",
                            .{path},
                        );
                        continue;
                    };
                    if (on_b and std.mem.eql(u8, fld, "mode") and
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
        const field = tree.tokenSlice(field_tok);
        if (std.mem.eql(u8, field, "mode") and
            isBuiltinExpr(&tree, lhs, &builtin_aliases))
        {
            if (!isAllowlisted(path, .builtin_mode)) {
                try s.fail("forbidden builtin.mode branch in '{s}'", .{path});
            }
        } else if (std.mem.eql(u8, field, "cpu") and
            isBuiltinExpr(&tree, lhs, &builtin_aliases))
        {
            if (!isAllowlisted(path, .builtin_cpu)) {
                try s.fail("forbidden builtin.cpu branch in '{s}'", .{path});
            }
        } else if (std.mem.eql(u8, field, "cpu") and
            isBuiltinTargetExpr(
                &tree,
                lhs,
                &builtin_aliases,
                &target_aliases,
            ))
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
