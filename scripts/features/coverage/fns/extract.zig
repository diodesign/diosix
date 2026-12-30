// Public function extractor supporting nested containers, `pub extern fn`,
// function aliases, indirect container aliases, and conditional generics.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;
const ast = @import("../../proofs/ast.zig");
pub const resolve = @import("resolve.zig");

const StrMap = ast.StrMap;
const Scope = resolve.Scope;

pub const PubFn = struct {
    qual_name: []const u8,
    leaf_name: []const u8,
    owner_type: ?[]const u8,
    nodes: []const NodeIdx,
    is_extern_proto: bool,
};

pub const ExtractResult = struct {
    pub_fns: []PubFn,
    owner_aliases: StrMap(std.ArrayList([]const u8)),
};

fn recordOwnerAlias(
    arena: Allocator,
    owner_aliases: *StrMap(std.ArrayList([]const u8)),
    owner: []const u8,
    alias: []const u8,
) !void {
    const gop = try owner_aliases.getOrPut(arena, owner);
    if (!gop.found_existing) gop.value_ptr.* = .empty;
    try gop.value_ptr.append(arena, alias);
}

fn walkContainerMembers(
    arena: Allocator,
    tree: *const Ast,
    members: []const NodeIdx,
    prefix: []const u8,
    parent_scope: ?*const Scope,
    visited: *std.AutoHashMapUnmanaged(NodeIdx, void),
    owner_aliases: *StrMap(std.ArrayList([]const u8)),
    out: *std.ArrayList(PubFn),
) !void {
    var scope: Scope = .{ .parent = parent_scope };
    try scope.populate(arena, tree, members);
    var c_buf: [2]NodeIdx = undefined;
    var p_buf: [1]NodeIdx = undefined;

    var call_buf: [1]NodeIdx = undefined;
    for (members) |decl| {
        if (tree.nodeTag(decl) == .test_decl) continue;
        if (tree.fullFnProto(&p_buf, decl)) |proto| {
            if (proto.visib_token == null) continue;
            const fn_name = tree.tokenSlice(proto.name_token orelse continue);
            const qual = if (prefix.len == 0)
                fn_name
            else
                try arena.print("{s}.{s}", .{ prefix, fn_name });
            const is_extern_proto = tree.nodeTag(decl) != .fn_decl;
            if (!is_extern_proto and resolve.isTypeReturnProto(tree, proto)) {
                const body = tree.nodeData(decl).node_and_node[1];
                const containers = try resolve.findReturnedContainers(
                    arena,
                    tree,
                    body,
                    &scope,
                    0,
                );
                if (containers.len > 0) {
                    for (containers) |cn| {
                        if (visited.contains(cn)) continue;
                        try visited.put(arena, cn, {});
                        const cd =
                            tree.fullContainerDecl(&c_buf, cn) orelse continue;
                        try walkContainerMembers(
                            arena,
                            tree,
                            cd.ast.members,
                            qual,
                            &scope,
                            visited,
                            owner_aliases,
                            out,
                        );
                    }
                    continue;
                }
            }
            try out.append(arena, .{
                .qual_name = qual,
                .leaf_name = fn_name,
                .owner_type = if (prefix.len == 0) null else prefix,
                .nodes = try arena.dupe(NodeIdx, &.{decl}),
                .is_extern_proto = is_extern_proto,
            });
            continue;
        }

        const vd = tree.fullVarDecl(decl) orelse continue;
        if (vd.visib_token == null) continue;
        if (tree.tokenTag(vd.ast.mut_token) != .keyword_const) continue;
        const name = tree.tokenSlice(vd.ast.mut_token + 1);
        const init = vd.ast.init_node.unwrap() orelse continue;
        const inner = resolve.unwrapExpr(tree, init);
        const qual = if (prefix.len == 0)
            name
        else
            try arena.print("{s}.{s}", .{ prefix, name });

        if (tree.fullCall(&call_buf, inner)) |call| {
            const fn_u = resolve.unwrapExpr(tree, call.ast.fn_expr);
            if (tree.nodeTag(fn_u) == .identifier) {
                const callee = tree.tokenSlice(tree.nodeMainToken(fn_u));
                try recordOwnerAlias(arena, owner_aliases, callee, name);
            }
        } else if (tree.nodeTag(inner) == .identifier) {
            const target = tree.tokenSlice(tree.nodeMainToken(inner));
            try recordOwnerAlias(arena, owner_aliases, target, name);
        }

        const fn_nodes =
            try resolve.resolveFnAlias(arena, tree, inner, &scope, 0);
        if (fn_nodes.len > 0) {
            var any_extern = false;
            for (fn_nodes) |fn_n| {
                if (tree.nodeTag(fn_n) != .fn_decl) any_extern = true;
            }
            try out.append(arena, .{
                .qual_name = qual,
                .leaf_name = name,
                .owner_type = if (prefix.len == 0) null else prefix,
                .nodes = fn_nodes,
                .is_extern_proto = any_extern,
            });
            continue;
        }

        const containers = try resolve.resolveContainerExpr(
            arena,
            tree,
            inner,
            &scope,
            false,
            0,
        );
        for (containers) |cn| {
            if (visited.contains(cn)) continue;
            try visited.put(arena, cn, {});
            const cd = tree.fullContainerDecl(&c_buf, cn) orelse continue;
            try walkContainerMembers(
                arena,
                tree,
                cd.ast.members,
                qual,
                &scope,
                visited,
                owner_aliases,
                out,
            );
        }
    }
}

/// Merges duplicate `qual_name` entries from multi-branch containers by
/// unioning `nodes` and OR'ing `is_extern_proto`.
fn mergePubFns(arena: Allocator, raw: []const PubFn) ![]PubFn {
    var merged: std.ArrayList(PubFn) = .empty;
    var by_qual: StrMap(usize) = .empty;
    for (raw) |pf| {
        if (by_qual.get(pf.qual_name)) |idx| {
            var cur = &merged.items[idx];
            cur.is_extern_proto = cur.is_extern_proto or pf.is_extern_proto;
            var nodes_list: std.ArrayList(NodeIdx) = .empty;
            try nodes_list.appendSlice(arena, cur.nodes);
            for (pf.nodes) |n| {
                var exists = false;
                for (nodes_list.items) |en| {
                    if (en == n) {
                        exists = true;
                        break;
                    }
                }
                if (!exists) try nodes_list.append(arena, n);
            }
            cur.nodes = nodes_list.items;
        } else {
            try by_qual.put(arena, pf.qual_name, merged.items.len);
            try merged.append(arena, pf);
        }
    }
    return merged.items;
}

/// Extracts all public functions and container type aliases outside `test`.
pub fn extractPubFns(arena: Allocator, tree: *const Ast) !ExtractResult {
    var out: std.ArrayList(PubFn) = .empty;
    var visited: std.AutoHashMapUnmanaged(NodeIdx, void) = .empty;
    var owner_aliases: StrMap(std.ArrayList([]const u8)) = .empty;
    try walkContainerMembers(
        arena,
        tree,
        tree.rootDecls(),
        "",
        null,
        &visited,
        &owner_aliases,
        &out,
    );
    return .{
        .pub_fns = try mergePubFns(arena, out.items),
        .owner_aliases = owner_aliases,
    };
}

test {
    std.testing.refAllDecls(@This());
    _ = resolve;
}
