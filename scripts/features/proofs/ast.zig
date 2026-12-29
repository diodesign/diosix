// AST scanner for proof harnesses, anti-vacuity, and anti-bypass checks.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;

pub const flow = @import("ast/flow.zig");
pub const prod = @import("ast/prod.zig");

pub const ErrList = std.ArrayList([]const u8);
pub const StrMap = std.StringHashMapUnmanaged;

const PROOF_PREFIX = "proof_";
const CPROVER_PREFIX = "__CPROVER_";

pub const Sink = struct {
    arena: Allocator,
    errs: *ErrList,

    pub fn fail(self: Sink, comptime fmt: []const u8, args: anytype) !void {
        try self.errs.append(self.arena, try self.arena.print(fmt, args));
    }
};

pub const FileScan = struct {
    harnesses: StrMap(void) = .empty,
    has_panic_hook: bool = false,
};

pub fn unwrapGrouped(tree: *const Ast, node: NodeIdx) NodeIdx {
    var cur = node;
    while (tree.nodeTag(cur) == .grouped_expression) {
        cur = tree.nodeData(cur).node_and_token[0];
    }
    return cur;
}

pub fn unwrapValueExpr(tree: *const Ast, node: NodeIdx) NodeIdx {
    var cur = node;
    while (true) {
        switch (tree.nodeTag(cur)) {
            .grouped_expression => cur = tree.nodeData(cur).node_and_token[0],
            .address_of, .deref => cur = tree.nodeData(cur).node,
            else => return cur,
        }
    }
}

fn isIdent(tree: *const Ast, node: NodeIdx, want: []const u8) bool {
    const inner = unwrapGrouped(tree, node);
    return tree.nodeTag(inner) == .identifier and
        std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(inner)), want);
}

fn isImportZiguard(tree: *const Ast, node: NodeIdx) bool {
    const inner = unwrapValueExpr(tree, node);
    var b_buf: [2]NodeIdx = undefined;
    const params = tree.builtinCallParams(&b_buf, inner) orelse return false;
    const bn = tree.tokenSlice(tree.nodeMainToken(inner));
    if (!std.mem.eql(u8, bn, "@import") or params.len != 1) return false;
    const arg = unwrapGrouped(tree, params[0]);
    return tree.nodeTag(arg) == .string_literal and std.mem.eql(
        u8,
        tree.tokenSlice(tree.nodeMainToken(arg)),
        "\"ziguard\"",
    );
}

fn isZiguardExpr(t: *const Ast, n: NodeIdx) bool {
    const inner = unwrapValueExpr(t, n);
    return (t.nodeTag(inner) == .identifier and
        std.mem.eql(u8, t.tokenSlice(t.nodeMainToken(inner)), "ziguard")) or
        isImportZiguard(t, inner);
}

fn isZiguardField(t: *const Ast, n: NodeIdx) bool {
    const inner = unwrapValueExpr(t, n);
    if (t.nodeTag(inner) == .field_access) {
        const lhs, _ = t.nodeData(inner).node_and_token;
        return isZiguardExpr(t, lhs);
    }
    var b_buf: [2]NodeIdx = undefined;
    if (t.builtinCallParams(&b_buf, inner)) |params| {
        const bn = t.tokenSlice(t.nodeMainToken(inner));
        return std.mem.eql(u8, bn, "@field") and params.len == 2 and
            isZiguardExpr(t, params[0]);
    }
    return false;
}

fn isField(t: *const Ast, n: NodeIdx, l: []const u8, r: []const u8) bool {
    const inner = unwrapValueExpr(t, n);
    if (t.nodeTag(inner) != .field_access) return false;
    const lhs, const field_tok = t.nodeData(inner).node_and_token;
    const lhs_ok = if (std.mem.eql(u8, l, "ziguard"))
        isZiguardExpr(t, lhs)
    else
        isIdent(t, lhs, l);
    return lhs_ok and std.mem.eql(u8, t.tokenSlice(field_tok), r);
}

fn isExportedProofProto(tree: *const Ast, proto: Ast.full.FnProto) bool {
    if (proto.visib_token == null) return false;
    const ext = proto.extern_export_inline_token orelse return false;
    if (tree.tokenTag(ext) != .keyword_export) return false;
    if (proto.ast.params.len != 0) return false;
    const name = tree.tokenSlice(proto.name_token orelse return false);
    return std.mem.startsWith(u8, name, PROOF_PREFIX) and
        name.len > PROOF_PREFIX.len;
}

fn checkVarDeclAlias(
    tree: *const Ast,
    s: Sink,
    path: []const u8,
    vd: Ast.full.VarDecl,
) !void {
    const name = tree.tokenSlice(vd.ast.mut_token + 1);
    const init = vd.ast.init_node.unwrap() orelse return;
    const init_u = unwrapValueExpr(tree, init);
    if (isIdent(tree, init_u, "ziguard")) {
        try s.fail("forbidden ziguard alias '{s}' in '{s}'", .{ name, path });
        return;
    }
    if (isField(tree, init_u, "ziguard", "cover") or
        isField(tree, init_u, "ziguard", "assume") or
        isField(tree, init_u, "ziguard", "assert"))
    {
        try s.fail(
            "forbidden ziguard helper alias '{s}' in '{s}'",
            .{ name, path },
        );
        return;
    }
    if (isImportZiguard(tree, init_u) and !std.mem.eql(u8, name, "ziguard")) {
        try s.fail(
            "forbidden @import(\"ziguard\") alias '{s}' in '{s}'",
            .{ name, path },
        );
    }
}

fn checkCproverCall(
    tree: *const Ast,
    s: Sink,
    path: []const u8,
    fn_expr: NodeIdx,
) !void {
    const inner = unwrapValueExpr(tree, fn_expr);
    const name = switch (tree.nodeTag(inner)) {
        .identifier => tree.tokenSlice(tree.nodeMainToken(inner)),
        .field_access => blk: {
            _, const field_tok = tree.nodeData(inner).node_and_token;
            break :blk tree.tokenSlice(field_tok);
        },
        else => return,
    };
    if (std.mem.startsWith(u8, name, CPROVER_PREFIX)) {
        try s.fail("forbidden call '{s}' in '{s}'", .{ name, path });
    }
}

fn hasValidInvPrefix(raw_lit: []const u8) bool {
    if (raw_lit.len < 16 or raw_lit[0] != '"' or
        raw_lit[raw_lit.len - 1] != '"') return false;
    const s = raw_lit[1 .. raw_lit.len - 1];
    if (!std.mem.startsWith(u8, s, "INV-")) return false;
    var i: usize = 4;
    while (i < s.len and i < 8 and s[i] >= 'A' and s[i] <= 'Z') : (i += 1) {}
    const sub_len = i - 4;
    if (sub_len < 3 or sub_len > 4) return false;
    if (i + 6 >= s.len or s[i] != '-') return false;
    const d = s[i + 1 .. i + 4];
    if (!std.ascii.isDigit(d[0]) or !std.ascii.isDigit(d[1]) or
        !std.ascii.isDigit(d[2])) return false;
    return s[i + 4] == ':' and s[i + 5] == ' ';
}

fn checkAssertInvPrefix(
    tree: *const Ast,
    s: Sink,
    path: []const u8,
    is_model: bool,
    call: Ast.full.Call,
) !void {
    if (is_model) return;
    if (call.ast.params.len != 2) {
        try s.fail("ziguard.assert must take 2 args in '{s}'", .{path});
        return;
    }
    const arg = unwrapGrouped(tree, call.ast.params[1]);
    if (tree.nodeTag(arg) != .string_literal or
        !hasValidInvPrefix(tree.tokenSlice(tree.nodeMainToken(arg))))
    {
        try s.fail(
            "ziguard.assert missing INV-XXX-NNN: prefix in '{s}'",
            .{path},
        );
    }
}

fn extractCalleeName(tree: *const Ast, expr: NodeIdx) ?[]const u8 {
    const inner = unwrapValueExpr(tree, expr);
    return switch (tree.nodeTag(inner)) {
        .identifier => tree.tokenSlice(tree.nodeMainToken(inner)),
        .field_access => blk: {
            _, const field_tok = tree.nodeData(inner).node_and_token;
            break :blk tree.tokenSlice(field_tok);
        },
        else => null,
    };
}

const FnAlias = struct {
    scope_fn: ?usize,
    from: []const u8,
    to: []const u8,
};

fn recordCallTargets(
    arena: Allocator,
    tracker: *flow.FlowTracker,
    aliases: []const FnAlias,
    tok: Ast.TokenIndex,
    raw_name: []const u8,
) !void {
    try tracker.recordHelperCall(arena, tok, raw_name);
    const caller = tracker.enclosingFn(tok);
    var visited: StrMap(void) = .empty;
    var queue: std.ArrayList([]const u8) = .empty;
    try visited.put(arena, raw_name, {});
    try queue.append(arena, raw_name);
    var head: usize = 0;
    while (head < queue.items.len and queue.items.len < 64) : (head += 1) {
        const cur = queue.items[head];
        for (aliases) |al| {
            if (al.scope_fn != null and al.scope_fn != caller) continue;
            if (!std.mem.eql(u8, al.from, cur)) continue;
            if (visited.contains(al.to)) continue;
            try visited.put(arena, al.to, {});
            try queue.append(arena, al.to);
            try tracker.recordHelperCall(arena, tok, al.to);
        }
    }
}

/// Scans a single proof `.zig` source for exported harnesses and policy traps.
pub fn scanProofAst(
    gpa: Allocator,
    s: Sink,
    path: []const u8,
    is_model: bool,
    source: [:0]const u8,
) !FileScan {
    var res: FileScan = .{};
    var tree = try Ast.parse(gpa, source, .{ .mode = .zig });
    defer tree.deinit(gpa);
    if (tree.errors.len > 0) {
        try s.fail("syntax error in '{s}'", .{path});
        return res;
    }

    var tracker: flow.FlowTracker = .{};
    var p_buf: [1]NodeIdx = undefined;
    for (tree.rootDecls()) |decl| {
        if (tree.nodeTag(decl) == .fn_decl) {
            const proto = tree.fullFnProto(&p_buf, decl) orelse continue;
            const raw = tree.tokenSlice(proto.name_token orelse continue);
            const name = try s.arena.dupe(u8, raw);
            if (isExportedProofProto(&tree, proto)) {
                try res.harnesses.put(s.arena, name, {});
            }
            continue;
        }
        const vd = tree.fullVarDecl(decl) orelse continue;
        if (vd.visib_token == null or
            tree.tokenTag(vd.ast.mut_token) != .keyword_const or
            !std.mem.eql(u8, tree.tokenSlice(vd.ast.mut_token + 1), "panic"))
            continue;
        const init = vd.ast.init_node.unwrap() orelse continue;
        if (isField(&tree, init, "ziguard", "panic")) res.has_panic_hook = true;
    }

    // Register every function (top-level AND nested containers) in tracker.
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.nodeTag(node) != .fn_decl) continue;
        const proto = tree.fullFnProto(&p_buf, node) orelse continue;
        const raw = tree.tokenSlice(proto.name_token orelse continue);
        const name = try s.arena.dupe(u8, raw);
        const body = tree.nodeData(node).node_and_node[1];
        try tracker.addFn(
            s.arena,
            name,
            tree.firstToken(body),
            tree.lastToken(body),
        );
    }

    // Collect scoped function aliases (`const f = helper;` / `const f = C.h;`)
    // without overwriting across functions or clobbering direct helper calls.
    var fn_aliases: std.ArrayList(FnAlias) = .empty;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        const vd = tree.fullVarDecl(node) orelse continue;
        const init = vd.ast.init_node.unwrap() orelse continue;
        const alias_name = tree.tokenSlice(vd.ast.mut_token + 1);
        if (extractCalleeName(&tree, init)) |target_name| {
            if (!std.mem.eql(u8, alias_name, target_name)) {
                try fn_aliases.append(s.arena, .{
                    .scope_fn = tracker.enclosingFn(vd.ast.mut_token),
                    .from = alias_name,
                    .to = target_name,
                });
            }
        }
    }

    var b_buf: [2]NodeIdx = undefined;
    var c_buf: [1]NodeIdx = undefined;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        const tag = tree.nodeTag(node);
        if (tree.fullWhile(node) != null or tree.fullFor(node) != null) {
            try tracker.recordLoop(
                s.arena,
                tree.firstToken(node),
                tree.lastToken(node),
            );
        } else if (tag == .@"defer" or tag == .@"errdefer") {
            try tracker.recordDefer(
                s.arena,
                tree.firstToken(node),
                tree.lastToken(node),
            );
        }
        if (tree.builtinCallParams(&b_buf, node)) |params| {
            const bn = tree.tokenSlice(tree.nodeMainToken(node));
            if (std.mem.eql(u8, bn, "@setRuntimeSafety")) {
                try s.fail("forbidden @setRuntimeSafety in '{s}'", .{path});
            } else if (std.mem.eql(u8, bn, "@field") and params.len == 2 and
                isZiguardExpr(&tree, params[0]))
            {
                try s.fail("forbidden @field on ziguard in '{s}'", .{path});
            } else if (std.mem.eql(u8, bn, "@call") and params.len >= 2) {
                const fn_arg = params[1];
                try checkCproverCall(&tree, s, path, fn_arg);
                const tok = tree.nodeMainToken(node);
                if (isZiguardField(&tree, fn_arg)) {
                    try s.fail("forbidden @call to ziguard in '{s}'", .{path});
                } else if (extractCalleeName(&tree, fn_arg)) |raw_c| {
                    try recordCallTargets(
                        s.arena,
                        &tracker,
                        fn_aliases.items,
                        tok,
                        raw_c,
                    );
                }
            }
            continue;
        }
        if (tree.fullVarDecl(node)) |vd| {
            try checkVarDeclAlias(&tree, s, path, vd);
            continue;
        }
        if (tag != .fn_decl) {
            if (tree.fullFnProto(&p_buf, node)) |proto| {
                if (proto.name_token) |nt| {
                    const fn_name = tree.tokenSlice(nt);
                    if (std.mem.startsWith(u8, fn_name, CPROVER_PREFIX)) {
                        try s.fail(
                            "forbidden decl '{s}' in '{s}'",
                            .{ fn_name, path },
                        );
                    }
                }
                continue;
            }
        }
        const call = tree.fullCall(&c_buf, node) orelse continue;
        try checkCproverCall(&tree, s, path, call.ast.fn_expr);

        if (isField(&tree, call.ast.fn_expr, "ziguard", "assert")) {
            try checkAssertInvPrefix(&tree, s, path, is_model, call);
            continue;
        }
        const is_cov = isField(&tree, call.ast.fn_expr, "ziguard", "cover");
        const is_asm = !is_cov and
            isField(&tree, call.ast.fn_expr, "ziguard", "assume");
        const tok = call.ast.lparen;
        if (!is_cov and !is_asm) {
            if (extractCalleeName(&tree, call.ast.fn_expr)) |raw_c| {
                try recordCallTargets(
                    s.arena,
                    &tracker,
                    fn_aliases.items,
                    tok,
                    raw_c,
                );
            }
            continue;
        }

        if (is_cov and call.ast.params.len == 1 and
            isIdent(&tree, call.ast.params[0], "true"))
            try s.fail("forbidden ziguard.cover(true) in '{s}'", .{path});
        if (is_asm and call.ast.params.len == 1 and
            isIdent(&tree, call.ast.params[0], "false"))
            try s.fail("forbidden ziguard.assume(false) in '{s}'", .{path});

        try tracker.recordDirect(s.arena, tok, is_cov);
    }

    try tracker.verifyOrder(s, path);
    return res;
}

test {
    std.testing.refAllDecls(@This());
    _ = flow;
    _ = prod;
    _ = @import("ast/tests.zig");
}
