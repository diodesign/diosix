// Function-level coverage accounting and container-qualified call verifier.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;
const cov_model = @import("model.zig");
const graph = @import("graph.zig");
const ast = @import("../proofs/ast.zig");
pub const extract = @import("fns/extract.zig");

const StrMap = ast.StrMap;
const Sink = ast.Sink;
const FileEntry = cov_model.FileEntry;
const FnCounts = cov_model.FnCounts;

pub const PubFn = extract.PubFn;
pub const extractPubFns = extract.extractPubFns;

const FnBody = struct {
    body_first: Ast.TokenIndex,
    body_last: Ast.TokenIndex,
    owner_type: ?[]const u8,
};

fn enclosingFnBody(bodies: []const FnBody, tok: Ast.TokenIndex) ?usize {
    var best: ?usize = null;
    var best_len: u32 = std.math.maxInt(u32);
    for (bodies, 0..) |b, idx| {
        if (tok >= b.body_first and tok <= b.body_last) {
            const len = b.body_last - b.body_first;
            if (best == null or len < best_len) {
                best = idx;
                best_len = len;
            }
        }
    }
    return best;
}

fn ownerMatchesRefs(
    owner_type: []const u8,
    owner_aliases: *const StrMap(std.ArrayList([]const u8)),
    refs: *const StrMap(void),
) bool {
    var seg_it = std.mem.tokenizeScalar(u8, owner_type, '.');
    while (seg_it.next()) |seg| {
        if (refs.contains(seg)) return true;
        if (owner_aliases.get(seg)) |aliases| {
            for (aliases.items) |al| {
                if (refs.contains(al)) return true;
            }
        }
    }
    return false;
}

/// Validates function-level accounting and static proof reachability for a
/// single `.proved_*` Zig production file.
pub fn verifyProvedFile(
    arena: Allocator,
    tree: *const Ast,
    entry: FileEntry,
    ext_refs: *const StrMap(void),
    boundary_ids: *const StrMap(void),
    s: Sink,
) !FnCounts {
    const ex = try extract.extractPubFns(arena, tree);
    const pub_fns = ex.pub_fns;

    if (entry.pure_types) {
        if (pub_fns.len > 0) {
            try s.fail(
                "file '{s}' marked pure_types has {d} pub fn(s)",
                .{ entry.path, pub_fns.len },
            );
        }
        if (entry.covered_fns.len != 0 or entry.deferred_fns.len != 0 or
            entry.boundary_fns.len != 0)
        {
            try s.fail(
                "pure_types file '{s}' must have empty *_fns lists",
                .{entry.path},
            );
        }
        return .{ .pure_type_files = 1 };
    }

    if (entry.covered_fns.len == 0) {
        try s.fail(
            "proved file '{s}' must list covered_fns or set pure_types = true",
            .{entry.path},
        );
    }

    var by_qual: StrMap(usize) = .empty;
    var owner_by_node: std.AutoHashMapUnmanaged(NodeIdx, ?[]const u8) = .empty;
    for (pub_fns, 0..) |pf, idx| {
        try by_qual.put(arena, pf.qual_name, idx);
        for (pf.nodes) |n| {
            if (!owner_by_node.contains(n)) {
                try owner_by_node.put(arena, n, pf.owner_type);
            }
        }
    }

    var assigned: StrMap([]const u8) = .empty;
    for (entry.covered_fns) |name| {
        const pf_idx = by_qual.get(name) orelse {
            try s.fail(
                "phantom covered_fn '{s}' in '{s}'",
                .{ name, entry.path },
            );
            continue;
        };
        if (pub_fns[pf_idx].is_extern_proto) {
            try s.fail(
                "extern fn '{s}' in '{s}' belongs in boundary_fns/deferred_fns",
                .{ name, entry.path },
            );
        }
        if (assigned.get(name)) |prev| {
            try s.fail(
                "fn '{s}' in '{s}' duplicated in covered_fns and {s}",
                .{ name, entry.path, prev },
            );
            continue;
        }
        try assigned.put(arena, name, "covered_fns");
    }

    for (entry.deferred_fns) |note| {
        if (!by_qual.contains(note.name)) {
            try s.fail(
                "phantom deferred_fn '{s}' in '{s}'",
                .{ note.name, entry.path },
            );
            continue;
        }
        if (std.mem.trim(u8, note.reason, " \t\r\n").len == 0) {
            try s.fail(
                "deferred_fn '{s}' in '{s}' has empty reason",
                .{ note.name, entry.path },
            );
        }
        if (assigned.get(note.name)) |prev| {
            try s.fail(
                "fn '{s}' in '{s}' duplicated in deferred_fns and {s}",
                .{ note.name, entry.path, prev },
            );
            continue;
        }
        try assigned.put(arena, note.name, "deferred_fns");
    }

    for (entry.boundary_fns) |bf| {
        if (!by_qual.contains(bf.name)) {
            try s.fail(
                "phantom boundary_fn '{s}' in '{s}'",
                .{ bf.name, entry.path },
            );
            continue;
        }
        if (!boundary_ids.contains(bf.boundary_id)) {
            try s.fail(
                "boundary_fn '{s}' in '{s}' uses unknown boundary '{s}'",
                .{ bf.name, entry.path, bf.boundary_id },
            );
        }
        if (assigned.get(bf.name)) |prev| {
            try s.fail(
                "fn '{s}' in '{s}' duplicated in boundary_fns and {s}",
                .{ bf.name, entry.path, prev },
            );
            continue;
        }
        try assigned.put(arena, bf.name, "boundary_fns");
    }

    for (pub_fns) |pf| {
        if (!assigned.contains(pf.qual_name)) {
            try s.fail(
                "proved file '{s}' omits pub fn '{s}'",
                .{ entry.path, pf.qual_name },
            );
        }
    }

    // Build intra-file call graph across all functions outside `test` blocks.
    const test_spans = try graph.collectTestSpans(arena, tree);
    var bodies: std.ArrayList(FnBody) = .empty;
    var by_leaf: StrMap(std.ArrayList(usize)) = .empty;
    var by_node: std.AutoHashMapUnmanaged(NodeIdx, usize) = .empty;
    var p_buf: [1]NodeIdx = undefined;

    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.nodeTag(node) != .fn_decl) continue;
        if (graph.inSpans(test_spans, tree.firstToken(node))) continue;
        const proto = tree.fullFnProto(&p_buf, node) orelse continue;
        const leaf = tree.tokenSlice(proto.name_token orelse continue);
        const body = tree.nodeData(node).node_and_node[1];
        const idx = bodies.items.len;
        try bodies.append(arena, .{
            .body_first = tree.firstToken(body),
            .body_last = tree.lastToken(body),
            .owner_type = owner_by_node.get(node) orelse null,
        });
        try by_node.put(arena, node, idx);
        const gop = try by_leaf.getOrPut(arena, leaf);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(arena, idx);
    }

    // Register public function alias names in `by_leaf` so intra-file calls
    // through an alias (`chosen()`) propagate to all target bodies.
    for (pub_fns) |pf| {
        for (pf.nodes) |n| {
            const fn_idx = by_node.get(n) orelse continue;
            const gop = try by_leaf.getOrPut(arena, pf.leaf_name);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(arena, fn_idx);
        }
    }

    // Collect top-level var/const symbol references in one pass over AST nodes
    // so methods invoked on a module-level state struct resolve owners.
    const GlobalSpan = struct {
        nm: []const u8,
        df: Ast.TokenIndex,
        dl: Ast.TokenIndex,
        syms: StrMap(void) = .empty,
    };
    var globals: std.ArrayList(GlobalSpan) = .empty;
    for (tree.rootDecls()) |decl| {
        const vd = tree.fullVarDecl(decl) orelse continue;
        try globals.append(arena, .{
            .nm = tree.tokenSlice(vd.ast.mut_token + 1),
            .df = tree.firstToken(decl),
            .dl = tree.lastToken(decl),
        });
    }

    const body_refs = try arena.alloc(StrMap(void), bodies.items.len);
    for (body_refs) |*m| m.* = .empty;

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
        for (globals.items) |*g| {
            if (tok >= g.df and tok <= g.dl) {
                try g.syms.put(arena, sym, {});
            }
        }
        if (graph.inSpans(test_spans, tok)) continue;
        const owner = enclosingFnBody(bodies.items, tok) orelse continue;
        try body_refs[owner].put(arena, sym, {});
    }

    var global_syms: StrMap(StrMap(void)) = .empty;
    for (globals.items) |g| try global_syms.put(arena, g.nm, g.syms);

    for (body_refs) |*br| {
        var extra: std.ArrayList([]const u8) = .empty;
        var rit = br.keyIterator();
        while (rit.next()) |sym_ptr| {
            if (global_syms.getPtr(sym_ptr.*)) |gs| {
                var git = gs.keyIterator();
                while (git.next()) |k| try extra.append(arena, k.*);
            }
        }
        for (extra.items) |k| try br.put(arena, k, {});
    }

    const reached = try arena.alloc(bool, bodies.items.len);
    @memset(reached, false);
    var queue: std.ArrayList(usize) = .empty;

    for (entry.covered_fns) |name| {
        const pf_idx = by_qual.get(name) orelse continue;
        const pf = pub_fns[pf_idx];
        if (pf.is_extern_proto) continue;
        if (!ext_refs.contains(pf.leaf_name)) continue;
        if (pf.owner_type) |ot| {
            if (!ownerMatchesRefs(ot, &ex.owner_aliases, ext_refs)) continue;
        }
        for (pf.nodes) |n| {
            const fn_idx = by_node.get(n) orelse continue;
            if (!reached[fn_idx]) {
                reached[fn_idx] = true;
                try queue.append(arena, fn_idx);
            }
        }
    }

    var head: usize = 0;
    while (head < queue.items.len) : (head += 1) {
        const u = queue.items[head];
        const u_owner = bodies.items[u].owner_type;
        var rit = body_refs[u].keyIterator();
        while (rit.next()) |sym_ptr| {
            const targets = by_leaf.get(sym_ptr.*) orelse continue;
            for (targets.items) |v| {
                if (reached[v]) continue;
                if (bodies.items[v].owner_type) |v_owner| {
                    const same_owner = u_owner != null and
                        std.mem.eql(u8, u_owner.?, v_owner);
                    if (!same_owner and !ownerMatchesRefs(
                        v_owner,
                        &ex.owner_aliases,
                        &body_refs[u],
                    )) continue;
                }
                reached[v] = true;
                try queue.append(arena, v);
            }
        }
    }

    for (entry.covered_fns) |name| {
        const pf_idx = by_qual.get(name) orelse continue;
        const pf = pub_fns[pf_idx];
        if (pf.is_extern_proto) continue;
        var any_reached = false;
        for (pf.nodes) |n| {
            const fn_idx = by_node.get(n) orelse continue;
            if (reached[fn_idx]) any_reached = true;
        }
        if (!any_reached) {
            try s.fail(
                "covered_fn '{s}' in '{s}' is not referenced by claimed proofs",
                .{ name, entry.path },
            );
        }
    }

    return .{
        .covered = entry.covered_fns.len,
        .deferred = entry.deferred_fns.len,
        .boundary = entry.boundary_fns.len,
    };
}

test {
    std.testing.refAllDecls(@This());
    _ = extract;
}
