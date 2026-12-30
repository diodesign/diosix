// Container and function alias resolvers for `pub fn` extraction.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;
const graph = @import("../graph.zig");
pub const fns_scope = @import("scope.zig");

pub const Scope = fns_scope.Scope;
pub const unwrapExpr = fns_scope.unwrapExpr;
pub const isTypeReturnProto = fns_scope.isTypeReturnProto;

fn collectNestedFnSpans(
    arena: Allocator,
    tree: *const Ast,
    first: u32,
    last: u32,
) Allocator.Error![]graph.TokenSpan {
    var spans: std.ArrayList(graph.TokenSpan) = .empty;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.nodeTag(node) != .fn_decl) continue;
        const tok = tree.firstToken(node);
        if (tok >= first and tok <= last) {
            try spans.append(arena, .{
                .first = tok,
                .last = tree.lastToken(node),
            });
        }
    }
    return spans.items;
}

fn blockLabelName(tree: *const Ast, block_node: NodeIdx) ?[]const u8 {
    const lbrace = tree.nodeMainToken(block_node);
    if (tree.isTokenPrecededByTags(lbrace, &.{ .identifier, .colon })) {
        return tree.tokenSlice(lbrace - 2);
    }
    return null;
}

fn collectMatchingBreakValues(
    arena: Allocator,
    tree: *const Ast,
    block_node: NodeIdx,
) Allocator.Error![]NodeIdx {
    const bf = tree.firstToken(block_node);
    const bl = tree.lastToken(block_node);
    const want_label = blockLabelName(tree, block_node);
    const nested_fns = try collectNestedFnSpans(arena, tree, bf, bl);

    var out: std.ArrayList(NodeIdx) = .empty;
    for (0..tree.nodes.len) |raw_idx| {
        const n: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.nodeTag(n) != .@"break") continue;
        const tok = tree.firstToken(n);
        if (tok < bf or tok > bl) continue;
        if (graph.inSpans(nested_fns, tok)) continue;
        const br_label_opt, const br_val =
            tree.nodeData(n).opt_token_and_opt_node;
        const matches = if (want_label) |wl| blk: {
            const bt = br_label_opt.unwrap() orelse break :blk false;
            break :blk std.mem.eql(u8, tree.tokenSlice(bt), wl);
        } else br_label_opt.unwrap() == null;
        if (!matches) continue;
        if (br_val.unwrap()) |v| try out.append(arena, v);
    }
    return out.items;
}

pub fn findReturnedContainers(
    arena: Allocator,
    tree: *const Ast,
    body: NodeIdx,
    parent_scope: *const Scope,
    depth: usize,
) Allocator.Error![]NodeIdx {
    if (depth >= 16) return &.{};
    const b_first = tree.firstToken(body);
    const b_last = tree.lastToken(body);
    const nested_fns = try collectNestedFnSpans(arena, tree, b_first, b_last);

    var child: Scope = .{ .parent = parent_scope };
    try child.populateBlock(arena, tree, body);

    var found: std.ArrayList(NodeIdx) = .empty;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.nodeTag(node) != .@"return") continue;
        const tok = tree.firstToken(node);
        if (tok < b_first or tok > b_last) continue;
        if (graph.inSpans(nested_fns, tok)) continue;
        const val = tree.nodeData(node).opt_node.unwrap() orelse continue;
        try found.appendSlice(
            arena,
            try resolveContainerExpr(arena, tree, val, &child, true, depth + 1),
        );
    }
    return found.items;
}

fn findMemberDeclInit(
    tree: *const Ast,
    container: NodeIdx,
    member_name: []const u8,
) ?NodeIdx {
    var c_buf: [2]NodeIdx = undefined;
    const cd = tree.fullContainerDecl(&c_buf, container) orelse return null;
    for (cd.ast.members) |m| {
        const vd = tree.fullVarDecl(m) orelse continue;
        if (tree.tokenTag(vd.ast.mut_token) != .keyword_const) continue;
        const nm = tree.tokenSlice(vd.ast.mut_token + 1);
        if (std.mem.eql(u8, nm, member_name)) {
            return vd.ast.init_node.unwrap();
        }
    }
    return null;
}

fn findMemberFn(
    tree: *const Ast,
    container: NodeIdx,
    member_name: []const u8,
) ?NodeIdx {
    var c_buf: [2]NodeIdx = undefined;
    var p_buf: [1]NodeIdx = undefined;
    const cd = tree.fullContainerDecl(&c_buf, container) orelse return null;
    for (cd.ast.members) |m| {
        const proto = tree.fullFnProto(&p_buf, m) orelse continue;
        const nm = tree.tokenSlice(proto.name_token orelse continue);
        if (std.mem.eql(u8, nm, member_name)) return m;
    }
    return null;
}

fn containerChildScope(
    arena: Allocator,
    tree: *const Ast,
    container: NodeIdx,
    parent: *const Scope,
) Allocator.Error!Scope {
    var child: Scope = .{ .parent = parent };
    var c_buf: [2]NodeIdx = undefined;
    if (tree.fullContainerDecl(&c_buf, container)) |cd| {
        try child.populate(arena, tree, cd.ast.members);
    }
    return child;
}

pub fn resolveContainerExpr(
    arena: Allocator,
    tree: *const Ast,
    expr: NodeIdx,
    scope: *const Scope,
    allow_pub_ident: bool,
    depth: usize,
) Allocator.Error![]NodeIdx {
    if (depth >= 16) return &.{};
    const inner = unwrapExpr(tree, expr);
    var c_buf: [2]NodeIdx = undefined;
    if (tree.fullContainerDecl(&c_buf, inner) != null) {
        return try arena.dupe(NodeIdx, &.{inner});
    }
    const d = depth + 1;
    if (tree.nodeTag(inner) == .identifier) {
        const nm = tree.tokenSlice(tree.nodeMainToken(inner));
        var out: std.ArrayList(NodeIdx) = .empty;
        try out.appendSlice(arena, scope.lookupPrivContainers(nm));
        if (allow_pub_ident) {
            try out.appendSlice(arena, scope.lookupPubContainers(nm));
        }
        for (scope.lookupConstInits(nm)) |next| {
            const sub = try resolveContainerExpr(
                arena,
                tree,
                next,
                scope,
                allow_pub_ident,
                d,
            );
            try out.appendSlice(arena, sub);
        }
        return out.items;
    }
    if (tree.nodeTag(inner) == .field_access) {
        const lhs, const ftok = tree.nodeData(inner).node_and_token;
        const parents =
            try resolveContainerExpr(arena, tree, lhs, scope, true, d);
        var out: std.ArrayList(NodeIdx) = .empty;
        for (parents) |p| {
            if (findMemberDeclInit(tree, p, tree.tokenSlice(ftok))) |m_init| {
                const child = try containerChildScope(arena, tree, p, scope);
                const sub = try resolveContainerExpr(
                    arena,
                    tree,
                    m_init,
                    &child,
                    true,
                    d,
                );
                try out.appendSlice(arena, sub);
            }
        }
        return out.items;
    }
    if (tree.fullIf(inner)) |if_n| {
        var out: std.ArrayList(NodeIdx) = .empty;
        const ap = allow_pub_ident;
        const tn = try resolveContainerExpr(
            arena,
            tree,
            if_n.ast.then_expr,
            scope,
            ap,
            d,
        );
        try out.appendSlice(arena, tn);
        if (if_n.ast.else_expr.unwrap()) |e_node| {
            const en =
                try resolveContainerExpr(arena, tree, e_node, scope, ap, d);
            try out.appendSlice(arena, en);
        }
        return out.items;
    }
    if (tree.fullSwitch(inner)) |sw| {
        var out: std.ArrayList(NodeIdx) = .empty;
        const ap = allow_pub_ident;
        for (sw.ast.cases) |case_node| {
            const sc = tree.fullSwitchCase(case_node) orelse continue;
            const cn = try resolveContainerExpr(
                arena,
                tree,
                sc.ast.target_expr,
                scope,
                ap,
                d,
            );
            try out.appendSlice(arena, cn);
        }
        return out.items;
    }
    var b_buf: [2]NodeIdx = undefined;
    if (tree.blockStatements(&b_buf, inner) != null) {
        var child: Scope = .{ .parent = scope };
        try child.populateBlock(arena, tree, inner);
        const br_vals = try collectMatchingBreakValues(arena, tree, inner);
        var out: std.ArrayList(NodeIdx) = .empty;
        const ap = allow_pub_ident;
        for (br_vals) |v| {
            const sub =
                try resolveContainerExpr(arena, tree, v, &child, ap, d);
            try out.appendSlice(arena, sub);
        }
        return out.items;
    }
    var call_buf: [1]NodeIdx = undefined;
    if (tree.fullCall(&call_buf, inner)) |call| {
        const fn_u = unwrapExpr(tree, call.ast.fn_expr);
        if (tree.nodeTag(fn_u) == .identifier) {
            const nm = tree.tokenSlice(tree.nodeMainToken(fn_u));
            var out: std.ArrayList(NodeIdx) = .empty;
            for (scope.lookupPrivGenerics(nm)) |g_node| {
                const body = tree.nodeData(g_node).node_and_node[1];
                try out.appendSlice(
                    arena,
                    try findReturnedContainers(arena, tree, body, scope, d),
                );
            }
            return out.items;
        }
    }
    return &.{};
}

pub fn resolveFnAlias(
    arena: Allocator,
    tree: *const Ast,
    expr: NodeIdx,
    scope: *const Scope,
    depth: usize,
) Allocator.Error![]NodeIdx {
    if (depth >= 16) return &.{};
    const inner = unwrapExpr(tree, expr);
    const d = depth + 1;
    if (tree.nodeTag(inner) == .identifier) {
        const nm = tree.tokenSlice(tree.nodeMainToken(inner));
        var out: std.ArrayList(NodeIdx) = .empty;
        try out.appendSlice(arena, scope.lookupFns(nm));
        for (scope.lookupConstInits(nm)) |next| {
            try out.appendSlice(
                arena,
                try resolveFnAlias(arena, tree, next, scope, d),
            );
        }
        return out.items;
    }
    if (tree.nodeTag(inner) == .field_access) {
        const lhs, const ftok = tree.nodeData(inner).node_and_token;
        const field = tree.tokenSlice(ftok);
        const parents =
            try resolveContainerExpr(arena, tree, lhs, scope, true, d);
        var out: std.ArrayList(NodeIdx) = .empty;
        for (parents) |p| {
            if (findMemberFn(tree, p, field)) |fn_node| {
                try out.append(arena, fn_node);
                continue;
            }
            if (findMemberDeclInit(tree, p, field)) |m_init| {
                const child = try containerChildScope(arena, tree, p, scope);
                try out.appendSlice(
                    arena,
                    try resolveFnAlias(arena, tree, m_init, &child, d),
                );
            }
        }
        return out.items;
    }
    if (tree.fullIf(inner)) |if_n| {
        var out: std.ArrayList(NodeIdx) = .empty;
        try out.appendSlice(
            arena,
            try resolveFnAlias(arena, tree, if_n.ast.then_expr, scope, d),
        );
        if (if_n.ast.else_expr.unwrap()) |e| {
            try out.appendSlice(
                arena,
                try resolveFnAlias(arena, tree, e, scope, d),
            );
        }
        return out.items;
    }
    if (tree.fullSwitch(inner)) |sw| {
        var out: std.ArrayList(NodeIdx) = .empty;
        for (sw.ast.cases) |case_node| {
            const sc = tree.fullSwitchCase(case_node) orelse continue;
            const c =
                try resolveFnAlias(arena, tree, sc.ast.target_expr, scope, d);
            try out.appendSlice(arena, c);
        }
        return out.items;
    }
    var b_buf: [2]NodeIdx = undefined;
    if (tree.blockStatements(&b_buf, inner) != null) {
        var child: Scope = .{ .parent = scope };
        try child.populateBlock(arena, tree, inner);
        const br_vals = try collectMatchingBreakValues(arena, tree, inner);
        var out: std.ArrayList(NodeIdx) = .empty;
        for (br_vals) |v| {
            const sub = try resolveFnAlias(arena, tree, v, &child, d);
            try out.appendSlice(arena, sub);
        }
        return out.items;
    }
    return &.{};
}

test {
    std.testing.refAllDecls(@This());
    _ = fns_scope;
}
