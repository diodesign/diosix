// Address-stable AST cache, import resolution, and live production wiring.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;
const cov_model = @import("../model.zig");
const proofs = @import("../../proofs.zig");
const ast = @import("../../proofs/ast.zig");

const StrMap = ast.StrMap;
const DepKind = proofs.DepKind;
const LayoutRoots = cov_model.LayoutRoots;

pub const isUnderRoot = proofs.isUnderRoot;

pub const TokenSpan = struct {
    first: Ast.TokenIndex,
    last: Ast.TokenIndex,
};

/// Caches heap-allocated, address-stable Zig ASTs across graph and fn passes.
pub const AstCache = struct {
    gpa: Allocator,
    sources: *const StrMap([:0]const u8),
    trees: StrMap(*Ast) = .empty,

    pub fn init(gpa: Allocator, sources: *const StrMap([:0]const u8)) AstCache {
        return .{ .gpa = gpa, .sources = sources };
    }

    pub fn deinit(self: *AstCache) void {
        var it = self.trees.valueIterator();
        while (it.next()) |tree_ptr| {
            tree_ptr.*.deinit(self.gpa);
            self.gpa.destroy(tree_ptr.*);
        }
        self.trees.deinit(self.gpa);
    }

    pub fn get(self: *AstCache, path: []const u8) !?*const Ast {
        if (self.trees.get(path)) |ptr| {
            return if (ptr.errors.len == 0) ptr else null;
        }
        const entry = self.sources.getEntry(path) orelse return null;
        const ptr = try self.gpa.create(Ast);
        errdefer self.gpa.destroy(ptr);
        ptr.* = try Ast.parse(self.gpa, entry.value_ptr.*, .{ .mode = .zig });
        errdefer ptr.deinit(self.gpa);
        try self.trees.put(self.gpa, entry.key_ptr.*, ptr);
        return if (ptr.errors.len == 0) ptr else null;
    }
};

pub fn collectTestSpans(arena: Allocator, tree: *const Ast) ![]TokenSpan {
    var spans: std.ArrayList(TokenSpan) = .empty;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.nodeTag(node) != .test_decl) continue;
        try spans.append(arena, .{
            .first = tree.firstToken(node),
            .last = tree.lastToken(node),
        });
    }
    return spans.items;
}

pub fn inSpans(spans: []const TokenSpan, tok: Ast.TokenIndex) bool {
    for (spans) |sp| {
        if (tok >= sp.first and tok <= sp.last) return true;
    }
    return false;
}

pub fn importStringLit(tree: *const Ast, node: NodeIdx) ?[]const u8 {
    const inner = ast.unwrapGrouped(tree, node);
    var b_buf: [2]NodeIdx = undefined;
    const params = tree.builtinCallParams(&b_buf, inner) orelse return null;
    const bn = tree.tokenSlice(tree.nodeMainToken(inner));
    if (!std.mem.eql(u8, bn, "@import") or params.len != 1) return null;
    const arg = ast.unwrapGrouped(tree, params[0]);
    if (tree.nodeTag(arg) != .string_literal) return null;
    const raw = tree.tokenSlice(tree.nodeMainToken(arg));
    if (raw.len < 2 or raw[0] != '"' or raw[raw.len - 1] != '"') return null;
    return raw[1 .. raw.len - 1];
}

fn isBareRefExpr(tree: *const Ast, expr: NodeIdx) bool {
    const inner = ast.unwrapValueExpr(tree, expr);
    if (importStringLit(tree, inner) != null) return true;
    return switch (tree.nodeTag(inner)) {
        .identifier => true,
        .field_access => blk: {
            const lhs, _ = tree.nodeData(inner).node_and_token;
            break :blk isBareRefExpr(tree, lhs);
        },
        else => false,
    };
}

/// Collects spans of bare reference discards (`_ = ref;`) containing no calls.
pub fn collectBareDiscardSpans(
    arena: Allocator,
    tree: *const Ast,
    test_spans: []const TokenSpan,
) ![]TokenSpan {
    var spans: std.ArrayList(TokenSpan) = .empty;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.nodeTag(node) != .assign) continue;
        if (inSpans(test_spans, tree.firstToken(node))) continue;
        const lhs, const rhs = tree.nodeData(node).node_and_node;
        const lhs_u = ast.unwrapGrouped(tree, lhs);
        if (tree.nodeTag(lhs_u) != .identifier) continue;
        if (!std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(lhs_u)), "_")) {
            continue;
        }
        if (isBareRefExpr(tree, rhs)) {
            try spans.append(arena, .{
                .first = tree.firstToken(node),
                .last = tree.lastToken(node),
            });
        }
    }
    return spans.items;
}

pub fn depKindRoot(layout: LayoutRoots, kind: DepKind) ?[]const u8 {
    return switch (kind) {
        .hv => layout.verify.hypervisor_verify_root,
        .interface => layout.modules.interface_root,
        .emulation => layout.modules.emulation_root,
        .shim => layout.verify.shim_verify_root,
        .ctl => layout.modules.ctl_root,
        .libdiosix => layout.modules.libdiosix_root,
        .models => layout.verify.models_verify_root,
        .config => null,
    };
}

pub fn hasDep(deps: []const DepKind, kind: DepKind) bool {
    for (deps) |d| {
        if (d == kind) return true;
    }
    return false;
}

fn normalizeRelativeZig(
    arena: Allocator,
    from_file: []const u8,
    rel_spec: []const u8,
) !?[]const u8 {
    if (!std.mem.endsWith(u8, rel_spec, ".zig")) return null;
    var segs: std.ArrayList([]const u8) = .empty;
    if (std.fs.path.dirname(from_file)) |dir| {
        var it = std.mem.tokenizeScalar(u8, dir, '/');
        while (it.next()) |s| try segs.append(arena, s);
    }
    var rel_it = std.mem.tokenizeScalar(u8, rel_spec, '/');
    while (rel_it.next()) |seg| {
        if (std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) {
            if (segs.items.len == 0) return null;
            _ = segs.pop();
            continue;
        }
        try segs.append(arena, seg);
    }
    return try std.mem.join(arena, "/", segs.items);
}

pub fn resolveImportSpec(
    arena: Allocator,
    layout: LayoutRoots,
    proof_deps: ?[]const DepKind,
    is_proof_file: bool,
    from_file: []const u8,
    spec: []const u8,
) !?[]const u8 {
    if (std.mem.endsWith(u8, spec, ".zig")) {
        return normalizeRelativeZig(arena, from_file, spec);
    }
    const kind = std.meta.stringToEnum(DepKind, spec) orelse return null;
    if (is_proof_file) {
        const deps = proof_deps orelse return null;
        if (!hasDep(deps, kind)) return null;
    } else {
        switch (kind) {
            .interface, .emulation, .libdiosix => {},
            else => {
                if (proof_deps) |deps| {
                    if (!hasDep(deps, kind)) return null;
                } else return null;
            },
        }
    }
    const root = depKindRoot(layout, kind) orelse return null;
    return if (root.len > 0) root else null;
}

/// Collects non-test, non-discard identifier and `.field_access` RHS symbols
/// within `active_spans` (or the whole file when `active_spans == null`).
pub fn collectFileSymbols(
    arena: Allocator,
    tree: *const Ast,
    skip_spans: []const TokenSpan,
    active_spans: ?[]const TokenSpan,
) !StrMap(void) {
    // Track local non-alias `var`/`const` names inside functions so local
    // variables never masquerade as external calls to a `pub fn`.
    var fn_spans: std.ArrayList(TokenSpan) = .empty;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.nodeTag(node) != .fn_decl) continue;
        if (inSpans(skip_spans, tree.firstToken(node))) continue;
        const body = tree.nodeData(node).node_and_node[1];
        try fn_spans.append(arena, .{
            .first = tree.firstToken(body),
            .last = tree.lastToken(body),
        });
    }
    var local_vars: StrMap(void) = .empty;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        const tok = tree.firstToken(node);
        if (inSpans(skip_spans, tok)) continue;
        if (!inSpans(fn_spans.items, tok)) continue;
        const vd = tree.fullVarDecl(node) orelse continue;
        const init = vd.ast.init_node.unwrap();
        if (init) |init_n| {
            if (isBareRefExpr(tree, init_n)) continue;
        }
        try local_vars.put(arena, tree.tokenSlice(vd.ast.mut_token + 1), {});
    }

    var syms: StrMap(void) = .empty;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        const tok = tree.firstToken(node);
        if (inSpans(skip_spans, tok)) continue;
        if (active_spans) |as| {
            if (!inSpans(as, tok)) continue;
        }
        switch (tree.nodeTag(node)) {
            .identifier => {
                const s = tree.tokenSlice(tree.nodeMainToken(node));
                if (!local_vars.contains(s)) try syms.put(arena, s, {});
            },
            .field_access => {
                _, const ftok = tree.nodeData(node).node_and_token;
                try syms.put(arena, tree.tokenSlice(ftok), {});
            },
            else => {},
        }
    }
    return syms;
}

fn enumTagName(tree: *const Ast, expr: NodeIdx) ?[]const u8 {
    const inner = ast.unwrapGrouped(tree, expr);
    return switch (tree.nodeTag(inner)) {
        .enum_literal => tree.tokenSlice(tree.nodeMainToken(inner)),
        .field_access => blk: {
            _, const ftok = tree.nodeData(inner).node_and_token;
            break :blk tree.tokenSlice(ftok);
        },
        else => null,
    };
}

fn isNonProdSwitchCase(tree: *const Ast, sc: Ast.full.SwitchCase) bool {
    if (sc.ast.values.len == 0) return false;
    for (sc.ast.values) |val| {
        const name = enumTagName(tree, val) orelse return false;
        if (!std.mem.eql(u8, name, "proof") and
            !std.mem.eql(u8, name, "mock"))
        {
            return false;
        }
    }
    return true;
}

fn unwrapCond(tree: *const Ast, expr: NodeIdx) NodeIdx {
    var cur = expr;
    while (true) {
        switch (tree.nodeTag(cur)) {
            .grouped_expression => cur = tree.nodeData(cur).node_and_token[0],
            .@"comptime" => cur = tree.nodeData(cur).node,
            else => return cur,
        }
    }
}

fn isIsTestExpr(tree: *const Ast, expr: NodeIdx) bool {
    const inner = unwrapCond(tree, expr);
    if (tree.nodeTag(inner) != .field_access) return false;
    _, const ftok = tree.nodeData(inner).node_and_token;
    return std.mem.eql(u8, tree.tokenSlice(ftok), "is_test");
}

fn isBackendExpr(tree: *const Ast, expr: NodeIdx) bool {
    const inner = unwrapCond(tree, expr);
    return switch (tree.nodeTag(inner)) {
        .identifier => std.mem.eql(
            u8,
            tree.tokenSlice(tree.nodeMainToken(inner)),
            "backend",
        ),
        .field_access => blk: {
            _, const ftok = tree.nodeData(inner).node_and_token;
            break :blk std.mem.eql(u8, tree.tokenSlice(ftok), "backend");
        },
        else => false,
    };
}

const GuardKind = enum { none, skip_then, skip_else };

fn classifyIfGuard(tree: *const Ast, cond: NodeIdx) GuardKind {
    const inner = unwrapCond(tree, cond);
    if (isIsTestExpr(tree, inner)) return .skip_then;
    if (tree.nodeTag(inner) == .bool_not) {
        if (isIsTestExpr(tree, tree.nodeData(inner).node)) return .skip_else;
    }
    const tag = tree.nodeTag(inner);
    if (tag != .equal_equal and tag != .bang_equal) return .none;
    const lhs, const rhs = tree.nodeData(inner).node_and_node;
    const other = if (isBackendExpr(tree, lhs))
        rhs
    else if (isBackendExpr(tree, rhs))
        lhs
    else
        return .none;
    const val = enumTagName(tree, other) orelse return .none;
    const is_non_prod =
        std.mem.eql(u8, val, "proof") or std.mem.eql(u8, val, "mock");
    const is_native = std.mem.eql(u8, val, "native");
    if (tag == .equal_equal) {
        if (is_non_prod) return .skip_then;
        if (is_native) return .skip_else;
    } else {
        if (is_native) return .skip_then;
        if (is_non_prod) return .skip_else;
    }
    return .none;
}

/// Computes `.zig` files reachable from production roots outside `test`
/// blocks, test-only private imports, and `.proof`/`.mock`/test branches.
pub fn computeProdReach(
    arena: Allocator,
    cache: *AstCache,
    layout: LayoutRoots,
    tracked_files: []const []const u8,
) !StrMap(void) {
    const fixed_roots = [_][]const u8{
        layout.modules.hypervisor_root,
        layout.modules.emulation_root,
        layout.guest_shim.root_source,
        layout.modules.libdiosix_root,
        layout.modules.libdiosix_c_abi,
        layout.modules.ctl_root,
        layout.modules.interface_root,
        layout.modules.metadata_root,
        layout.features.tool_root,
        layout.verify.preflight_root,
        layout.verify.report_root,
    };

    var reached: StrMap(void) = .empty;
    var worklist: std.ArrayList([]const u8) = .empty;
    for (fixed_roots) |r| {
        if (r.len == 0 or !cache.sources.contains(r)) continue;
        if (!reached.contains(r)) {
            try reached.put(arena, r, {});
            try worklist.append(arena, r);
        }
    }
    for (tracked_files) |tf| {
        if (!std.mem.endsWith(u8, tf, ".zig")) continue;
        if (!cache.sources.contains(tf) or reached.contains(tf)) continue;
        try reached.put(arena, tf, {});
        try worklist.append(arena, tf);
    }

    var head: usize = 0;
    while (head < worklist.items.len) : (head += 1) {
        const cur = worklist.items[head];
        const tree = (try cache.get(cur)) orelse continue;

        var skip_spans: std.ArrayList(TokenSpan) = .empty;
        try skip_spans.appendSlice(arena, try collectTestSpans(arena, tree));
        for (0..tree.nodes.len) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            if (tree.fullSwitchCase(node)) |sc| {
                if (isNonProdSwitchCase(tree, sc)) {
                    try skip_spans.append(arena, .{
                        .first = tree.firstToken(sc.ast.target_expr),
                        .last = tree.lastToken(sc.ast.target_expr),
                    });
                }
            } else if (tree.fullIf(node)) |if_n| {
                switch (classifyIfGuard(tree, if_n.ast.cond_expr)) {
                    .skip_then => try skip_spans.append(arena, .{
                        .first = tree.firstToken(if_n.ast.then_expr),
                        .last = tree.lastToken(if_n.ast.then_expr),
                    }),
                    .skip_else => {
                        if (if_n.ast.else_expr.unwrap()) |e_node| {
                            try skip_spans.append(arena, .{
                                .first = tree.firstToken(e_node),
                                .last = tree.lastToken(e_node),
                            });
                        }
                    },
                    .none => {},
                }
            }
        }

        // Iteratively eliminate private top-level `const` decls unused outside
        // `skip_spans` so chained test-only aliases (`m` -> `f`) drop.
        var pass: usize = 0;
        while (pass < 8) : (pass += 1) {
            var used_idents: StrMap(void) = .empty;
            for (0..tree.nodes.len) |raw_idx| {
                const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
                if (tree.nodeTag(node) != .identifier) continue;
                if (inSpans(skip_spans.items, tree.firstToken(node))) continue;
                try used_idents.put(
                    arena,
                    tree.tokenSlice(tree.nodeMainToken(node)),
                    {},
                );
            }
            var changed = false;
            for (tree.rootDecls()) |decl| {
                const d_tok = tree.firstToken(decl);
                if (inSpans(skip_spans.items, d_tok)) continue;
                const vd = tree.fullVarDecl(decl) orelse continue;
                if (vd.visib_token != null) continue;
                if (tree.tokenTag(vd.ast.mut_token) != .keyword_const) continue;
                const nm = tree.tokenSlice(vd.ast.mut_token + 1);
                if (!used_idents.contains(nm)) {
                    try skip_spans.append(arena, .{
                        .first = d_tok,
                        .last = tree.lastToken(decl),
                    });
                    changed = true;
                }
            }
            if (!changed) break;
        }

        for (0..tree.nodes.len) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            if (inSpans(skip_spans.items, tree.firstToken(node))) continue;
            const spec = importStringLit(tree, node) orelse continue;
            const target = try resolveImportSpec(
                arena,
                layout,
                null,
                false,
                cur,
                spec,
            ) orelse continue;
            if (!cache.sources.contains(target)) continue;
            if (!reached.contains(target)) {
                try reached.put(arena, target, {});
                try worklist.append(arena, target);
            }
        }
    }

    return reached;
}

test {
    std.testing.refAllDecls(@This());
}
