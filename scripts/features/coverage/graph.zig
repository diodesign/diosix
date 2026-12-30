// Selective proof-to-production reachability facade and worklist driver.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;
const cov_model = @import("model.zig");
const proofs = @import("../proofs.zig");
const ast = @import("../proofs/ast.zig");
pub const ast_cache = @import("graph/ast_cache.zig");
pub const resolve = @import("graph/resolve.zig");
pub const active = @import("graph/active.zig");

const StrMap = ast.StrMap;
const ProofEntry = proofs.ProofEntry;
const LayoutRoots = cov_model.LayoutRoots;

pub const AstCache = ast_cache.AstCache;
pub const TokenSpan = ast_cache.TokenSpan;
pub const collectTestSpans = ast_cache.collectTestSpans;
pub const inSpans = ast_cache.inSpans;
pub const isUnderRoot = ast_cache.isUnderRoot;
pub const computeProdReach = ast_cache.computeProdReach;

pub const ProofReachResult = struct {
    reached: StrMap(void),
    ext_refs: StrMap(StrMap(void)),
};

const ReachState = struct {
    arena: Allocator,
    proofs_root: []const u8,
    reached: StrMap(void) = .empty,
    whole_file: StrMap(void) = .empty,
    active_decls: StrMap(StrMap(void)) = .empty,
    caller_syms: StrMap(StrMap(void)) = .empty,
    worklist: std.ArrayList([]const u8) = .empty,
    in_queue: StrMap(void) = .empty,
    proof_files: std.ArrayList([]const u8) = .empty,
    direct_callers: StrMap(StrMap(void)) = .empty,
    file_active_spans: StrMap([]const TokenSpan) = .empty,
    file_skip_spans: StrMap([]const TokenSpan) = .empty,

    fn enqueue(self: *ReachState, target: []const u8) !void {
        if (self.in_queue.contains(target)) return;
        try self.in_queue.put(self.arena, target, {});
        try self.worklist.append(self.arena, target);
    }

    fn recordEdge(
        self: *ReachState,
        from_opt: ?[]const u8,
        target: []const u8,
        from_syms: ?*const StrMap(void),
    ) !bool {
        var added_syms = false;
        if (from_opt) |from| {
            if (!std.mem.eql(u8, from, target)) {
                const gop =
                    try self.direct_callers.getOrPut(self.arena, target);
                if (!gop.found_existing) gop.value_ptr.* = .empty;
                try gop.value_ptr.put(self.arena, from, {});
            }
        }
        if (from_syms) |fs| {
            const cgop = try self.caller_syms.getOrPut(self.arena, target);
            if (!cgop.found_existing) cgop.value_ptr.* = .empty;
            var it = fs.keyIterator();
            while (it.next()) |k| {
                if (!cgop.value_ptr.contains(k.*)) {
                    try cgop.value_ptr.put(self.arena, k.*, {});
                    added_syms = true;
                }
            }
        }
        return added_syms;
    }

    fn markDecl(
        self: *ReachState,
        from_opt: ?[]const u8,
        target: []const u8,
        decl_name: ?[]const u8,
        from_syms: ?*const StrMap(void),
    ) !void {
        const syms_grew = try self.recordEdge(from_opt, target, from_syms);
        const is_new = !self.reached.contains(target);
        if (is_new) {
            try self.reached.put(self.arena, target, {});
            if (isUnderRoot(self.proofs_root, target)) {
                try self.proof_files.append(self.arena, target);
            }
        }

        var state_grew = is_new or syms_grew;
        if (decl_name) |dn| {
            const dgop = try self.active_decls.getOrPut(self.arena, target);
            if (!dgop.found_existing) dgop.value_ptr.* = .empty;
            if (!dgop.value_ptr.contains(dn)) {
                try dgop.value_ptr.put(self.arena, dn, {});
                state_grew = true;
            }
        } else {
            if (!self.whole_file.contains(target)) {
                try self.whole_file.put(self.arena, target, {});
                state_grew = true;
            }
        }
        if (state_grew) try self.enqueue(target);
    }
};

fn buildScopedEnvAndSkips(
    arena: Allocator,
    tree: *const Ast,
    resolver: *resolve.Resolver,
    layout: LayoutRoots,
    proof_deps: []const proofs.DepKind,
    is_pf: bool,
    cur: []const u8,
    base_skip: []const TokenSpan,
    all_skip: *std.ArrayList(TokenSpan),
) !resolve.AliasEnv {
    var env = try resolve.AliasEnv.init(arena, tree);

    // Seed `comptime <dep>: type` parameters in proof model files scoped to
    // their enclosing function declaration.
    if (is_pf) {
        var p_buf: [1]NodeIdx = undefined;
        for (0..tree.nodes.len) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            if (tree.nodeTag(node) != .fn_decl) continue;
            const tok = tree.firstToken(node);
            if (inSpans(base_skip, tok)) continue;
            const proto = tree.fullFnProto(&p_buf, node) orelse continue;
            const fn_sp: TokenSpan = .{
                .first = tok,
                .last = tree.lastToken(node),
            };
            var it = proto.iterate(tree);
            while (it.next()) |param| {
                const nt = param.name_token orelse continue;
                const pname = tree.tokenSlice(nt);
                const dk = std.meta.stringToEnum(proofs.DepKind, pname) orelse
                    continue;
                if (!ast_cache.hasDep(proof_deps, dk)) continue;
                if (ast_cache.depKindRoot(layout, dk)) |r| {
                    if (r.len > 0) {
                        try env.put(pname, fn_sp, .{ .module = r });
                    }
                }
            }
        }
    }

    const ConstDecl = struct {
        node: NodeIdx,
        tok: Ast.TokenIndex,
        nm: []const u8,
        init: NodeIdx,
        sp: TokenSpan,
    };
    var const_decls: std.ArrayList(ConstDecl) = .empty;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        const tok = tree.firstToken(node);
        if (inSpans(base_skip, tok)) continue;
        const vd = tree.fullVarDecl(node) orelse continue;
        if (tree.tokenTag(vd.ast.mut_token) != .keyword_const) continue;
        const init = vd.ast.init_node.unwrap() orelse continue;
        try const_decls.append(arena, .{
            .node = node,
            .tok = tok,
            .nm = tree.tokenSlice(vd.ast.mut_token + 1),
            .init = init,
            .sp = env.enclosingScope(tok),
        });
    }

    var pass: usize = 0;
    while (pass < 16) : (pass += 1) {
        var changed = false;
        for (const_decls.items) |cd| {
            if (env.hasAt(cd.nm, cd.sp)) continue;
            switch (try resolver.evalModExpr(
                tree,
                cd.init,
                &env,
                cd.tok,
                is_pf,
                cur,
            )) {
                .module => |m| {
                    try env.put(cd.nm, cd.sp, .{ .module = m });
                    changed = true;
                },
                .decl_in => |d| {
                    try env.put(cd.nm, cd.sp, .{ .decl = d });
                    changed = true;
                },
                .not_found => {},
            }
        }
        if (!changed) break;
    }

    // Register local parameters and non-alias variables as lexical shadows.
    try env.addLocalShadows(tree, base_skip);

    // Skip ALL `const` alias declarations (both private and `pub`, both
    // top-level and container-nested) so unused aliases never mark reach.
    try all_skip.appendSlice(arena, base_skip);
    for (const_decls.items) |cd| {
        switch (try resolver.evalModExpr(
            tree,
            cd.init,
            &env,
            cd.tok,
            is_pf,
            cur,
        )) {
            .module, .decl_in => try all_skip.append(arena, .{
                .first = cd.tok,
                .last = tree.lastToken(cd.node),
            }),
            .not_found => {},
        }
    }
    return env;
}

/// Computes the selective set of production files reachable from `proof` and
/// the external symbol references seen by each reached production file.
pub fn computeProofReach(
    arena: Allocator,
    cache: *AstCache,
    layout: LayoutRoots,
    proofs_root: []const u8,
    proof: ProofEntry,
) !ProofReachResult {
    var resolver: resolve.Resolver = .{
        .arena = arena,
        .cache = cache,
        .layout = layout,
        .proofs_root = proofs_root,
        .proof_deps = proof.imports,
    };

    var st: ReachState = .{ .arena = arena, .proofs_root = proofs_root };
    try st.markDecl(null, proof.root, null, null);

    var head: usize = 0;
    while (head < st.worklist.items.len) : (head += 1) {
        const cur = st.worklist.items[head];
        _ = st.in_queue.remove(cur);
        const tree = (try cache.get(cur)) orelse continue;
        const test_spans = try collectTestSpans(arena, tree);
        const discard_spans =
            try ast_cache.collectBareDiscardSpans(arena, tree, test_spans);
        var base_skip: std.ArrayList(TokenSpan) = .empty;
        try base_skip.appendSlice(arena, test_spans);
        try base_skip.appendSlice(arena, discard_spans);

        const is_pf = std.mem.eql(u8, cur, proof.root) or
            isUnderRoot(proofs_root, cur);

        var all_skip: std.ArrayList(TokenSpan) = .empty;
        const env = try buildScopedEnvAndSkips(
            arena,
            tree,
            &resolver,
            layout,
            proof.imports,
            is_pf,
            cur,
            base_skip.items,
            &all_skip,
        );

        const active_spans_opt: ?[]const TokenSpan =
            if (is_pf or st.whole_file.contains(cur))
                null
            else blk: {
                const empty_map: StrMap(void) = .empty;
                const seeds = st.active_decls.getPtr(cur) orelse &empty_map;
                const csyms = st.caller_syms.getPtr(cur) orelse &empty_map;
                break :blk try active.computeActiveSpans(
                    arena,
                    tree,
                    seeds,
                    csyms,
                    all_skip.items,
                );
            };
        if (active_spans_opt) |asp| {
            try st.file_active_spans.put(arena, cur, asp);
        } else {
            _ = st.file_active_spans.remove(cur);
        }
        try st.file_skip_spans.put(arena, cur, all_skip.items);

        const cur_syms = try ast_cache.collectFileSymbols(
            arena,
            tree,
            all_skip.items,
            active_spans_opt,
        );

        const fa_lhs = try arena.alloc(bool, tree.nodes.len);
        @memset(fa_lhs, false);
        for (0..tree.nodes.len) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            if (tree.nodeTag(node) == .field_access) {
                const lhs, _ = tree.nodeData(node).node_and_token;
                fa_lhs[@backingInt(ast.unwrapGrouped(tree, lhs))] = true;
            }
        }

        for (0..tree.nodes.len) |raw_idx| {
            const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
            const tok = tree.firstToken(node);
            if (inSpans(all_skip.items, tok)) continue;
            if (active_spans_opt) |asp| {
                if (!inSpans(asp, tok)) continue;
            }
            switch (tree.nodeTag(node)) {
                .field_access => {
                    switch (try resolver.evalModExpr(
                        tree,
                        node,
                        &env,
                        tok,
                        is_pf,
                        cur,
                    )) {
                        .decl_in => |d| try st.markDecl(
                            cur,
                            d.file,
                            d.name,
                            &cur_syms,
                        ),
                        .module => |m| {
                            if (!fa_lhs[raw_idx] and
                                (try resolver.isStructFile(m)))
                            {
                                try st.markDecl(cur, m, null, &cur_syms);
                            }
                        },
                        .not_found => {},
                    }
                },
                .identifier => {
                    const id = tree.tokenSlice(tree.nodeMainToken(node));
                    const val = env.lookup(id, tok) orelse continue;
                    switch (val) {
                        .decl => |d| try st.markDecl(
                            cur,
                            d.file,
                            d.name,
                            &cur_syms,
                        ),
                        .module => |m| {
                            if (!fa_lhs[raw_idx] and
                                (try resolver.isStructFile(m)))
                            {
                                try st.markDecl(cur, m, null, &cur_syms);
                            }
                        },
                        .shadow => {},
                    }
                },
                else => {},
            }
        }
    }

    var sym_cache: StrMap(StrMap(void)) = .empty;
    var proof_syms: StrMap(void) = .empty;
    for (st.proof_files.items) |pf| {
        const tree = (try cache.get(pf)) orelse continue;
        const sk = st.file_skip_spans.get(pf) orelse &.{};
        const syms = try ast_cache.collectFileSymbols(arena, tree, sk, null);
        try sym_cache.put(arena, pf, syms);
        var it = syms.keyIterator();
        while (it.next()) |k| try proof_syms.put(arena, k.*, {});
    }

    var ext_refs: StrMap(StrMap(void)) = .empty;
    var r_it = st.reached.keyIterator();
    while (r_it.next()) |p_ptr| {
        const p = p_ptr.*;
        if (isUnderRoot(proofs_root, p)) continue;
        var refs: StrMap(void) = .empty;
        var ps_it = proof_syms.keyIterator();
        while (ps_it.next()) |k| try refs.put(arena, k.*, {});
        if (st.active_decls.getPtr(p)) |ad| {
            var ad_it = ad.keyIterator();
            while (ad_it.next()) |k| try refs.put(arena, k.*, {});
        }

        if (st.direct_callers.getPtr(p)) |callers| {
            var c_it = callers.keyIterator();
            while (c_it.next()) |q_ptr| {
                const q = q_ptr.*;
                if (std.mem.eql(u8, q, p)) continue;
                const q_syms = if (sym_cache.get(q)) |cached| cached else blk: {
                    const qt = (try cache.get(q)) orelse continue;
                    const qsk = st.file_skip_spans.get(q) orelse &.{};
                    const qact = st.file_active_spans.get(q);
                    const s =
                        try ast_cache.collectFileSymbols(arena, qt, qsk, qact);
                    try sym_cache.put(arena, q, s);
                    break :blk s;
                };
                var qi = q_syms.keyIterator();
                while (qi.next()) |k| try refs.put(arena, k.*, {});
            }
        }
        try ext_refs.put(arena, p, refs);
    }

    return .{ .reached = st.reached, .ext_refs = ext_refs };
}

test {
    std.testing.refAllDecls(@This());
    _ = ast_cache;
    _ = resolve;
    _ = active;
}
