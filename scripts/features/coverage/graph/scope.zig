// Lexically scoped module/symbol alias environment with local-shadow checks.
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

pub const ROOT_SPAN: TokenSpan = .{
    .first = 0,
    .last = std.math.maxInt(u32),
};

pub const DeclRef = struct {
    file: []const u8,
    name: []const u8,
};

pub const BindingVal = union(enum) {
    module: []const u8,
    decl: DeclRef,
    shadow,
};

pub const ScopedBinding = struct {
    scope: TokenSpan,
    val: BindingVal,
};

pub const AliasEnv = struct {
    arena: Allocator,
    scopes: []const TokenSpan = &.{},
    by_name: StrMap(std.ArrayList(ScopedBinding)) = .empty,

    pub fn init(arena: Allocator, tree: *const Ast) Allocator.Error!AliasEnv {
        var scopes: std.ArrayList(TokenSpan) = .empty;
        var c_buf: [2]NodeIdx = undefined;
        var b_buf: [2]NodeIdx = undefined;
        for (0..tree.nodes.len) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            if (node == .root) continue;
            const is_scope = tree.nodeTag(node) == .fn_decl or
                tree.fullContainerDecl(&c_buf, node) != null or
                tree.blockStatements(&b_buf, node) != null;
            if (!is_scope) continue;
            try scopes.append(arena, .{
                .first = tree.firstToken(node),
                .last = tree.lastToken(node),
            });
        }
        return .{ .arena = arena, .scopes = scopes.items };
    }

    pub fn enclosingScope(
        self: *const AliasEnv,
        tok: Ast.TokenIndex,
    ) TokenSpan {
        var best: TokenSpan = ROOT_SPAN;
        var best_len: u32 = std.math.maxInt(u32);
        for (self.scopes) |sp| {
            if (tok >= sp.first and tok <= sp.last) {
                const len = sp.last - sp.first;
                if (len < best_len) {
                    best = sp;
                    best_len = len;
                }
            }
        }
        return best;
    }

    pub fn put(
        self: *AliasEnv,
        name: []const u8,
        scope: TokenSpan,
        val: BindingVal,
    ) Allocator.Error!void {
        const gop = try self.by_name.getOrPut(self.arena, name);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        for (gop.value_ptr.items) |*item| {
            if (item.scope.first == scope.first and
                item.scope.last == scope.last)
            {
                item.val = val;
                return;
            }
        }
        try gop.value_ptr.append(self.arena, .{ .scope = scope, .val = val });
    }

    pub fn hasAt(
        self: *const AliasEnv,
        name: []const u8,
        scope: TokenSpan,
    ) bool {
        const list = self.by_name.get(name) orelse return false;
        for (list.items) |item| {
            if (item.scope.first == scope.first and
                item.scope.last == scope.last) return true;
        }
        return false;
    }

    /// Resolves `name` at `tok` to the innermost enclosing lexical binding,
    /// returning `null` if shadowed by a local variable/parameter or out of
    /// scope.
    pub fn lookup(
        self: *const AliasEnv,
        name: []const u8,
        tok: Ast.TokenIndex,
    ) ?BindingVal {
        const list = self.by_name.get(name) orelse return null;
        var best: ?ScopedBinding = null;
        var best_len: u32 = std.math.maxInt(u32);
        for (list.items) |item| {
            if (tok >= item.scope.first and tok <= item.scope.last) {
                const len = item.scope.last - item.scope.first;
                if (best == null or len < best_len) {
                    best = item;
                    best_len = len;
                }
            }
        }
        const found = best orelse return null;
        return switch (found.val) {
            .shadow => null,
            else => found.val,
        };
    }

    /// Registers function parameters and non-alias local `var`/`const` decls
    /// as lexical shadows so inner variables never inherit outer aliases.
    pub fn addLocalShadows(
        self: *AliasEnv,
        tree: *const Ast,
        skip_spans: []const TokenSpan,
    ) Allocator.Error!void {
        var p_buf: [1]NodeIdx = undefined;
        for (0..tree.nodes.len) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            const tok = tree.firstToken(node);
            if (ast_cache.inSpans(skip_spans, tok)) continue;
            if (tree.nodeTag(node) == .fn_decl) {
                const proto = tree.fullFnProto(&p_buf, node) orelse continue;
                const fn_sp: TokenSpan = .{
                    .first = tok,
                    .last = tree.lastToken(node),
                };
                var it = proto.iterate(tree);
                while (it.next()) |param| {
                    const nt = param.name_token orelse continue;
                    const nm = tree.tokenSlice(nt);
                    if (!self.hasAt(nm, fn_sp)) {
                        try self.put(nm, fn_sp, .shadow);
                    }
                }
                continue;
            }
            const vd = tree.fullVarDecl(node) orelse continue;
            const sp = self.enclosingScope(tok);
            if (sp.first == ROOT_SPAN.first and sp.last == ROOT_SPAN.last) {
                continue;
            }
            const nm = tree.tokenSlice(vd.ast.mut_token + 1);
            if (!self.hasAt(nm, sp)) {
                try self.put(nm, sp, .shadow);
            }
        }
    }
};

test {
    std.testing.refAllDecls(@This());
}
