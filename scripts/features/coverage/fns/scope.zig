// Multi-valued lexical scope for container and function alias extraction.
//
// Preserves all per-name declaration candidates across sibling `if`/`else` and
// `switch` sub-blocks so one branch never overwrites another.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;
const graph = @import("../graph.zig");
const ast = @import("../../proofs/ast.zig");

const StrMap = ast.StrMap;
const NodeListMap = StrMap(std.ArrayList(NodeIdx));

/// Strips surrounding parentheses and `comptime` keywords from an expression.
pub fn unwrapExpr(tree: *const Ast, node: NodeIdx) NodeIdx {
    var cur = node;
    while (true) {
        switch (tree.nodeTag(cur)) {
            .grouped_expression => cur = tree.nodeData(cur).node_and_token[0],
            .@"comptime" => cur = tree.nodeData(cur).node,
            else => return cur,
        }
    }
}

pub fn isTypeReturnProto(tree: *const Ast, proto: Ast.full.FnProto) bool {
    const ret = proto.ast.return_type.unwrap() orelse return false;
    const inner = unwrapExpr(tree, ret);
    return tree.nodeTag(inner) == .identifier and
        std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(inner)), "type");
}

fn appendUnique(
    map: *NodeListMap,
    arena: Allocator,
    name: []const u8,
    node: NodeIdx,
) Allocator.Error!void {
    const gop = try map.getOrPut(arena, name);
    if (!gop.found_existing) gop.value_ptr.* = .empty;
    for (gop.value_ptr.items) |existing| {
        if (existing == node) return;
    }
    try gop.value_ptr.append(arena, node);
}

pub const Scope = struct {
    parent: ?*const Scope = null,
    priv_containers: NodeListMap = .empty,
    pub_containers: NodeListMap = .empty,
    local_fns: NodeListMap = .empty,
    priv_generics: NodeListMap = .empty,
    const_inits: NodeListMap = .empty,

    pub fn populate(
        self: *Scope,
        arena: Allocator,
        tree: *const Ast,
        decls: []const NodeIdx,
    ) Allocator.Error!void {
        var c_buf: [2]NodeIdx = undefined;
        var p_buf: [1]NodeIdx = undefined;
        for (decls) |decl| {
            if (tree.nodeTag(decl) == .test_decl) continue;
            if (tree.fullFnProto(&p_buf, decl)) |proto| {
                const nm = tree.tokenSlice(proto.name_token orelse continue);
                if (tree.nodeTag(decl) == .fn_decl and
                    proto.visib_token == null and
                    isTypeReturnProto(tree, proto))
                {
                    try appendUnique(&self.priv_generics, arena, nm, decl);
                } else {
                    try appendUnique(&self.local_fns, arena, nm, decl);
                }
                continue;
            }
            const vd = tree.fullVarDecl(decl) orelse continue;
            if (tree.tokenTag(vd.ast.mut_token) != .keyword_const) continue;
            const init = vd.ast.init_node.unwrap() orelse continue;
            const inner = unwrapExpr(tree, init);
            const nm = tree.tokenSlice(vd.ast.mut_token + 1);
            if (tree.fullContainerDecl(&c_buf, inner) != null) {
                if (vd.visib_token == null) {
                    try appendUnique(&self.priv_containers, arena, nm, inner);
                } else {
                    try appendUnique(&self.pub_containers, arena, nm, inner);
                }
            } else {
                try appendUnique(&self.const_inits, arena, nm, inner);
            }
        }
    }

    /// Populates `self` with `const` decls from `block_node` and nested
    /// control-flow blocks, excluding declarations inside nested fns/structs.
    pub fn populateBlock(
        self: *Scope,
        arena: Allocator,
        tree: *const Ast,
        block_node: NodeIdx,
    ) Allocator.Error!void {
        const bf = tree.firstToken(block_node);
        const bl = tree.lastToken(block_node);
        var excluded: std.ArrayList(graph.TokenSpan) = .empty;
        var c_buf: [2]NodeIdx = undefined;
        for (0..tree.nodes.len) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            if (node == .root or node == block_node) continue;
            const tok = tree.firstToken(node);
            if (tok < bf or tok > bl) continue;
            if (tree.nodeTag(node) == .fn_decl or
                tree.fullContainerDecl(&c_buf, node) != null)
            {
                try excluded.append(arena, .{
                    .first = tok,
                    .last = tree.lastToken(node),
                });
            }
        }
        var decls: std.ArrayList(NodeIdx) = .empty;
        for (0..tree.nodes.len) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            const tok = tree.firstToken(node);
            if (tok < bf or tok > bl) continue;
            if (graph.inSpans(excluded.items, tok)) continue;
            if (tree.fullVarDecl(node) != null) try decls.append(arena, node);
        }
        try self.populate(arena, tree, decls.items);
    }

    pub fn lookupPrivContainers(
        self: *const Scope,
        nm: []const u8,
    ) []const NodeIdx {
        if (self.priv_containers.get(nm)) |l| return l.items;
        return if (self.parent) |p| p.lookupPrivContainers(nm) else &.{};
    }

    pub fn lookupPubContainers(
        self: *const Scope,
        nm: []const u8,
    ) []const NodeIdx {
        if (self.pub_containers.get(nm)) |l| return l.items;
        return if (self.parent) |p| p.lookupPubContainers(nm) else &.{};
    }

    pub fn lookupFns(self: *const Scope, nm: []const u8) []const NodeIdx {
        if (self.local_fns.get(nm)) |l| return l.items;
        return if (self.parent) |p| p.lookupFns(nm) else &.{};
    }

    pub fn lookupPrivGenerics(
        self: *const Scope,
        nm: []const u8,
    ) []const NodeIdx {
        if (self.priv_generics.get(nm)) |l| return l.items;
        return if (self.parent) |p| p.lookupPrivGenerics(nm) else &.{};
    }

    pub fn lookupConstInits(
        self: *const Scope,
        nm: []const u8,
    ) []const NodeIdx {
        if (self.const_inits.get(nm)) |l| return l.items;
        return if (self.parent) |p| p.lookupConstInits(nm) else &.{};
    }
};

test {
    std.testing.refAllDecls(@This());
}
