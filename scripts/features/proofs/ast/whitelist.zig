// Positive syntactic whitelist for `ziguard`, `@This()`, and `__CPROVER_`.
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

const CPROVER_PREFIX = "__CPROVER_";
const ZIGUARD_SYM_PREFIX = "ziguard_";

fn isForbiddenInternalSym(name: []const u8) bool {
    return std.mem.startsWith(u8, name, CPROVER_PREFIX) or
        std.mem.startsWith(u8, name, ZIGUARD_SYM_PREFIX);
}

fn isImportCall(tree: *const Ast, node: NodeIdx) bool {
    const inner = ast.unwrapValueExpr(tree, node);
    var b_buf: [2]NodeIdx = undefined;
    const params = tree.builtinCallParams(&b_buf, inner) orelse return false;
    return params.len == 1 and
        std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(inner)), "@import");
}

const Span = struct {
    first: Ast.TokenIndex,
    last: Ast.TokenIndex,
};

fn inSpans(spans: []const Span, tok: Ast.TokenIndex) bool {
    for (spans) |sp| {
        if (tok >= sp.first and tok <= sp.last) return true;
    }
    return false;
}

fn isDirectImportZiguard(
    arena: Allocator,
    tree: *const Ast,
    node: NodeIdx,
) !bool {
    var b_buf: [2]NodeIdx = undefined;
    const params = tree.builtinCallParams(&b_buf, node) orelse return false;
    const bn = tree.tokenSlice(tree.nodeMainToken(node));
    if (!std.mem.eql(u8, bn, "@import") or params.len != 1) return false;
    const arg = ast.unwrapGrouped(tree, params[0]);
    if (tree.nodeTag(arg) != .string_literal) return false;
    const val = (try ast.stringLitName(
        arena,
        tree.tokenSlice(tree.nodeMainToken(arg)),
    )) orelse return false;
    return std.mem.eql(u8, val, "ziguard");
}

fn isDirectZiguardIdent(
    arena: Allocator,
    tree: *const Ast,
    node: NodeIdx,
) !bool {
    if (tree.nodeTag(node) != .identifier) return false;
    const name = try ast.identName(
        arena,
        tree.tokenSlice(tree.nodeMainToken(node)),
    );
    return std.mem.eql(u8, name, "ziguard");
}

fn isAtThisCall(tree: *const Ast, node: NodeIdx) bool {
    const inner = ast.unwrapValueExpr(tree, node);
    var b_buf: [2]NodeIdx = undefined;
    const params = tree.builtinCallParams(&b_buf, inner) orelse return false;
    return params.len == 0 and
        std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(inner)), "@This");
}

/// Enforces canonical `ziguard` usage, bans file-root `@This()` and multi-hop
/// dynamic `@field` module lookups, and bans `__CPROVER_` symbols AST-wide.
pub fn checkZiguardWhitelist(
    tree: *const Ast,
    s: Sink,
    path: []const u8,
) !void {
    const n = tree.nodes.len;
    const ok_import_init = try s.arena.alloc(bool, n);
    const ok_fa_lhs = try s.arena.alloc(bool, n);
    const ok_call_fn = try s.arena.alloc(bool, n);
    @memset(ok_import_init, false);
    @memset(ok_fa_lhs, false);
    @memset(ok_call_fn, false);

    var container_spans: std.ArrayList(Span) = .empty;
    var c_buf: [2]NodeIdx = undefined;
    var call_buf: [1]NodeIdx = undefined;
    for (0..n) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (node != .root and tree.fullContainerDecl(&c_buf, node) != null) {
            try container_spans.append(s.arena, .{
                .first = tree.firstToken(node),
                .last = tree.lastToken(node),
            });
        }
        if (tree.nodeTag(node) == .field_access) {
            const lhs, _ = tree.nodeData(node).node_and_token;
            ok_fa_lhs[@backingInt(lhs)] = true;
        }
        if (tree.fullCall(&call_buf, node)) |call| {
            ok_call_fn[@backingInt(call.ast.fn_expr)] = true;
        }
    }

    var mod_aliases: StrMap(void) = .empty;
    var b_buf: [2]NodeIdx = undefined;
    for (tree.rootDecls()) |decl| {
        const vd = tree.fullVarDecl(decl) orelse continue;
        if (tree.tokenTag(vd.ast.mut_token) != .keyword_const) continue;
        const raw_nm = tree.tokenSlice(vd.ast.mut_token + 1);
        const nm = try ast.identName(s.arena, raw_nm);
        const init_n = vd.ast.init_node.unwrap() orelse continue;
        if (vd.visib_token == null and std.mem.eql(u8, raw_nm, "ziguard")) {
            ok_import_init[@backingInt(init_n)] = true;
        }
        const inner = ast.unwrapValueExpr(tree, init_n);
        if (tree.builtinCallParams(&b_buf, inner)) |params| {
            const bn = tree.tokenSlice(tree.nodeMainToken(inner));
            if (std.mem.eql(u8, bn, "@import") and params.len == 1) {
                try mod_aliases.put(s.arena, nm, {});
            }
        }
    }

    // Propagate multi-hop module aliases (`const m2 = m1;`) to fixed point.
    var pass: usize = 0;
    while (pass < 8) : (pass += 1) {
        var changed = false;
        for (0..n) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            const vd = tree.fullVarDecl(node) orelse continue;
            if (tree.tokenTag(vd.ast.mut_token) != .keyword_const) continue;
            const nm = try ast.identName(
                s.arena,
                tree.tokenSlice(vd.ast.mut_token + 1),
            );
            if (mod_aliases.contains(nm)) continue;
            const init_n = vd.ast.init_node.unwrap() orelse continue;
            const inner = ast.unwrapValueExpr(tree, init_n);
            const is_mod = if (tree.builtinCallParams(&b_buf, inner)) |params|
                params.len == 1 and std.mem.eql(
                    u8,
                    tree.tokenSlice(tree.nodeMainToken(inner)),
                    "@import",
                )
            else if (tree.nodeTag(inner) == .identifier)
                mod_aliases.contains(try ast.identName(
                    s.arena,
                    tree.tokenSlice(tree.nodeMainToken(inner)),
                ))
            else
                false;
            if (is_mod) {
                try mod_aliases.put(s.arena, nm, {});
                changed = true;
            }
        }
        if (!changed) break;
    }

    var p_buf: [1]NodeIdx = undefined;
    for (0..n) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.builtinCallParams(&b_buf, node)) |params| {
            const bn = tree.tokenSlice(tree.nodeMainToken(node));
            if (std.mem.eql(u8, bn, "@extern")) {
                try s.fail("forbidden @extern in '{s}'", .{path});
            } else if (std.mem.eql(u8, bn, "@This") and params.len == 0) {
                if (!inSpans(container_spans.items, tree.firstToken(node))) {
                    try s.fail("forbidden file-root @This() in '{s}'", .{path});
                }
            } else if (std.mem.eql(u8, bn, "@field") and params.len == 2) {
                const fld_arg = ast.unwrapGrouped(tree, params[1]);
                const fld_val: ?[]const u8 = if (tree.nodeTag(fld_arg) ==
                    .string_literal)
                    try ast.stringLitName(
                        s.arena,
                        tree.tokenSlice(tree.nodeMainToken(fld_arg)),
                    )
                else
                    null;
                const obj = ast.unwrapValueExpr(tree, params[0]);
                const is_mod_ident = tree.nodeTag(obj) == .identifier and
                    mod_aliases.contains(try ast.identName(
                        s.arena,
                        tree.tokenSlice(tree.nodeMainToken(obj)),
                    ));
                if (fld_val) |fv| {
                    if (std.mem.eql(u8, fv, "ziguard")) {
                        try s.fail(
                            "forbidden @field(..., \"ziguard\") in '{s}'",
                            .{path},
                        );
                    } else if (isForbiddenInternalSym(fv)) {
                        try s.fail(
                            "forbidden @field(..., \"{s}\") in '{s}'",
                            .{ fv, path },
                        );
                    }
                } else if (isAtThisCall(tree, obj) or is_mod_ident or
                    isImportCall(tree, obj))
                {
                    try s.fail(
                        "forbidden dynamic @field on module in '{s}'",
                        .{path},
                    );
                }
            }
        }

        if (tree.fullFnProto(&p_buf, node)) |proto| {
            if (proto.name_token) |nt| {
                const fn_nm = try ast.identName(s.arena, tree.tokenSlice(nt));
                if (isForbiddenInternalSym(fn_nm)) {
                    try s.fail(
                        "forbidden decl '{s}' in '{s}'",
                        .{ fn_nm, path },
                    );
                }
            }
        }

        if (try isDirectImportZiguard(s.arena, tree, node)) {
            if (!ok_import_init[raw_idx] and !ok_fa_lhs[raw_idx]) {
                try s.fail(
                    "forbidden non-canonical @import(\"ziguard\") in '{s}'",
                    .{path},
                );
            }
            continue;
        }
        if (tree.nodeTag(node) == .identifier) {
            const nm = try ast.identName(
                s.arena,
                tree.tokenSlice(tree.nodeMainToken(node)),
            );
            if (isForbiddenInternalSym(nm)) {
                try s.fail(
                    "forbidden identifier '{s}' in '{s}'",
                    .{ nm, path },
                );
                continue;
            }
            if (std.mem.eql(u8, nm, "ziguard") and !ok_fa_lhs[raw_idx]) {
                try s.fail(
                    "forbidden non-canonical ziguard usage in '{s}'",
                    .{path},
                );
            }
            continue;
        }
        if (tree.nodeTag(node) == .field_access) {
            const lhs, const field_tok = tree.nodeData(node).node_and_token;
            const field = try ast.identName(
                s.arena,
                tree.tokenSlice(field_tok),
            );
            if (isForbiddenInternalSym(field)) {
                try s.fail("forbidden field '{s}' in '{s}'", .{ field, path });
                continue;
            }
            if (std.mem.eql(u8, field, "ziguard")) {
                try s.fail("forbidden .ziguard field access in '{s}'", .{path});
                continue;
            }
            if ((try isDirectZiguardIdent(s.arena, tree, lhs)) or
                (try isDirectImportZiguard(s.arena, tree, lhs)))
            {
                if ((std.mem.eql(u8, field, "assume") or
                    std.mem.eql(u8, field, "cover") or
                    std.mem.eql(u8, field, "assert")) and
                    !ok_call_fn[raw_idx])
                {
                    try s.fail(
                        "ziguard.{s} must be called directly in '{s}'",
                        .{ field, path },
                    );
                }
            }
        }
    }
}

test {
    std.testing.refAllDecls(@This());
}
