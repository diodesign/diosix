// Function-granularity active-declaration span finder for reached prod files.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;
const ast = @import("../../proofs/ast.zig");
const ast_cache = @import("ast_cache.zig");

const StrMap = ast.StrMap;
const TokenSpan = ast_cache.TokenSpan;

const TopDecl = struct {
    name: []const u8,
    node: NodeIdx,
    span: TokenSpan,
    is_container: bool,
};

const ContainerMethod = struct {
    top_idx: usize,
    leaf_name: []const u8,
    span: TokenSpan,
};

fn isContainerInit(tree: *const Ast, decl: NodeIdx) bool {
    var p_buf: [1]NodeIdx = undefined;
    var c_buf: [2]NodeIdx = undefined;
    if (tree.nodeTag(decl) == .fn_decl) {
        const proto = tree.fullFnProto(&p_buf, decl) orelse return false;
        const ret = proto.ast.return_type.unwrap() orelse return false;
        const r_u = ast.unwrapGrouped(tree, ret);
        return tree.nodeTag(r_u) == .identifier and
            std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(r_u)), "type");
    }
    const vd = tree.fullVarDecl(decl) orelse return false;
    const init = vd.ast.init_node.unwrap() orelse return false;
    const inner = ast.unwrapGrouped(tree, init);
    return tree.fullContainerDecl(&c_buf, inner) != null;
}

fn lessThanMethod(_: void, a: ContainerMethod, b: ContainerMethod) bool {
    if (a.span.first != b.span.first) return a.span.first < b.span.first;
    return a.span.last > b.span.last;
}

fn collectMethodsInSpan(
    arena: Allocator,
    tree: *const Ast,
    top_idx: usize,
    top_node: NodeIdx,
    sp: TokenSpan,
    skip_spans: []const TokenSpan,
    out: *std.ArrayList(ContainerMethod),
) !void {
    var raw: std.ArrayList(ContainerMethod) = .empty;
    var p_buf: [1]NodeIdx = undefined;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (node == top_node) continue;
        if (tree.nodeTag(node) != .fn_decl) continue;
        const tok = tree.firstToken(node);
        if (tok < sp.first or tok > sp.last) continue;
        if (ast_cache.inSpans(skip_spans, tok)) continue;
        const proto = tree.fullFnProto(&p_buf, node) orelse continue;
        const name = tree.tokenSlice(proto.name_token orelse continue);
        try raw.append(arena, .{
            .top_idx = top_idx,
            .leaf_name = name,
            .span = .{ .first = tok, .last = tree.lastToken(node) },
        });
    }
    std.mem.sort(ContainerMethod, raw.items, {}, lessThanMethod);
    var max_end: u32 = 0;
    var has_outer = false;
    for (raw.items) |m| {
        if (has_outer and m.span.last <= max_end) continue;
        try out.append(arena, m);
        max_end = m.span.last;
        has_outer = true;
    }
}

const SymHit = struct {
    tok: Ast.TokenIndex,
    sym: []const u8,
};

fn collectAllSymHits(
    arena: Allocator,
    tree: *const Ast,
    skip_spans: []const TokenSpan,
) ![]const SymHit {
    var hits: std.ArrayList(SymHit) = .empty;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        const sym: []const u8 = switch (tree.nodeTag(node)) {
            .identifier => tree.tokenSlice(tree.nodeMainToken(node)),
            .field_access => blk: {
                _, const ftok = tree.nodeData(node).node_and_token;
                break :blk tree.tokenSlice(ftok);
            },
            else => continue,
        };
        const tok = tree.firstToken(node);
        if (ast_cache.inSpans(skip_spans, tok)) continue;
        try hits.append(arena, .{ .tok = tok, .sym = sym });
    }
    return hits.items;
}

fn scanSpanSymbols(
    arena: Allocator,
    hits: []const SymHit,
    sp: TokenSpan,
    exclude_methods: ?[]const TokenSpan,
    active_syms: *StrMap(void),
) !void {
    for (hits) |h| {
        if (h.tok < sp.first or h.tok > sp.last) continue;
        if (exclude_methods) |ex| {
            if (ast_cache.inSpans(ex, h.tok)) continue;
        }
        try active_syms.put(arena, h.sym, {});
    }
}

/// Computes token spans of top-level declarations and container methods
/// actively reachable from `seed_decls` and `caller_syms` inside `tree`.
pub fn computeActiveSpans(
    arena: Allocator,
    tree: *const Ast,
    seed_decls: *const StrMap(void),
    caller_syms: *const StrMap(void),
    skip_spans: []const TokenSpan,
) ![]TokenSpan {
    var tops: std.ArrayList(TopDecl) = .empty;
    var top_by_name: StrMap(usize) = .empty;
    var p_buf: [1]NodeIdx = undefined;

    for (tree.rootDecls()) |decl| {
        const tok = tree.firstToken(decl);
        if (ast_cache.inSpans(skip_spans, tok)) continue;
        const name: []const u8 = if (tree.fullFnProto(&p_buf, decl)) |proto|
            tree.tokenSlice(proto.name_token orelse continue)
        else if (tree.fullVarDecl(decl)) |vd|
            tree.tokenSlice(vd.ast.mut_token + 1)
        else
            continue;
        const idx = tops.items.len;
        try tops.append(arena, .{
            .name = name,
            .node = decl,
            .span = .{ .first = tok, .last = tree.lastToken(decl) },
            .is_container = isContainerInit(tree, decl),
        });
        try top_by_name.put(arena, name, idx);
    }

    var methods: std.ArrayList(ContainerMethod) = .empty;
    for (tops.items, 0..) |td, idx| {
        if (!td.is_container) continue;
        try collectMethodsInSpan(
            arena,
            tree,
            idx,
            td.node,
            td.span,
            skip_spans,
            &methods,
        );
    }

    const sym_hits = try collectAllSymHits(arena, tree, skip_spans);

    const active_top = try arena.alloc(bool, tops.items.len);
    @memset(active_top, false);
    const active_method = try arena.alloc(bool, methods.items.len);
    @memset(active_method, false);

    var body_syms: StrMap(void) = .empty;
    var seed_it = seed_decls.keyIterator();
    while (seed_it.next()) |k| {
        if (top_by_name.get(k.*)) |idx| active_top[idx] = true;
    }

    var method_spans_all: std.ArrayList(TokenSpan) = .empty;
    for (methods.items) |m| try method_spans_all.append(arena, m.span);

    var scanned_top = try arena.alloc(bool, tops.items.len);
    @memset(scanned_top, false);
    var scanned_method = try arena.alloc(bool, methods.items.len);
    @memset(scanned_method, false);

    var changed = true;
    while (changed) {
        changed = false;
        for (tops.items, 0..) |td, idx| {
            if (!active_top[idx] or scanned_top[idx]) continue;
            scanned_top[idx] = true;
            changed = true;
            const ex = if (td.is_container) method_spans_all.items else null;
            try scanSpanSymbols(arena, sym_hits, td.span, ex, &body_syms);
        }
        for (methods.items, 0..) |m, m_idx| {
            if (!active_top[m.top_idx]) continue;
            if (!active_method[m_idx] and
                (caller_syms.contains(m.leaf_name) or
                    body_syms.contains(m.leaf_name)))
            {
                active_method[m_idx] = true;
                changed = true;
            }
            if (active_method[m_idx] and !scanned_method[m_idx]) {
                scanned_method[m_idx] = true;
                changed = true;
                try scanSpanSymbols(arena, sym_hits, m.span, null, &body_syms);
            }
        }
        // Only symbols referenced from active spans inside `cur` activate
        // other top-level declarations; `caller_syms` stays scoped to methods
        // of already-active containers.
        var sym_it = body_syms.keyIterator();
        while (sym_it.next()) |k| {
            if (top_by_name.get(k.*)) |idx| {
                if (!active_top[idx]) {
                    active_top[idx] = true;
                    changed = true;
                }
            }
        }
    }

    var out: std.ArrayList(TokenSpan) = .empty;
    for (tops.items, 0..) |td, idx| {
        if (!active_top[idx]) continue;
        if (!td.is_container) {
            try out.append(arena, td.span);
            continue;
        }
        // Include non-method regions of the container by slicing around
        // inactive methods so only active methods + fields remain active.
        var cur_tok = td.span.first;
        for (methods.items, 0..) |m, m_idx| {
            if (m.top_idx != idx or active_method[m_idx]) continue;
            if (m.span.first > cur_tok) {
                try out.append(arena, .{
                    .first = cur_tok,
                    .last = m.span.first - 1,
                });
            }
            if (m.span.last + 1 > cur_tok) cur_tok = m.span.last + 1;
        }
        if (cur_tok <= td.span.last) {
            try out.append(arena, .{ .first = cur_tok, .last = td.span.last });
        }
    }
    return out.items;
}

test {
    std.testing.refAllDecls(@This());
}
