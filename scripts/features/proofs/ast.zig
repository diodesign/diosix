// AST scanner for proof harnesses, anti-vacuity, and anti-bypass checks.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;

pub const assume = @import("ast/assume.zig");
pub const flow = @import("ast/flow.zig");
pub const prod = @import("ast/prod.zig");
pub const whitelist = @import("ast/whitelist.zig");

pub const AssumeCounts = assume.AssumeCounts;

pub const ErrList = std.ArrayList([]const u8);
pub const StrMap = std.StringHashMapUnmanaged;

const PROOF_PREFIX = "proof_";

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
    assume_counts: AssumeCounts = .{},
};

/// Returns the unescaped text of a Zig identifier token (`foo` or `@"foo"`).
pub fn identName(
    arena: Allocator,
    raw: []const u8,
) Allocator.Error![]const u8 {
    if (raw.len >= 3 and raw[0] == '@' and raw[1] == '"') {
        const inner = raw[2 .. raw.len - 1];
        if (std.mem.indexOfScalar(u8, inner, '\\') == null) return inner;
        return std.zig.string_literal.parseAlloc(arena, raw[1..]) catch |err|
            switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidLiteral => raw,
            };
    }
    return raw;
}

/// Returns the unescaped text of a Zig string literal token (`"..."`).
pub fn stringLitName(
    arena: Allocator,
    raw: []const u8,
) Allocator.Error!?[]const u8 {
    if (raw.len < 2 or raw[0] != '"' or raw[raw.len - 1] != '"') return null;
    const inner = raw[1 .. raw.len - 1];
    if (std.mem.indexOfScalar(u8, inner, '\\') == null) return inner;
    return std.zig.string_literal.parseAlloc(arena, raw) catch |err|
        switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidLiteral => null,
        };
}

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
            .address_of, .deref, .@"comptime" => cur = tree.nodeData(cur).node,
            else => return cur,
        }
    }
}

fn isIdent(
    arena: Allocator,
    tree: *const Ast,
    node: NodeIdx,
    want: []const u8,
) !bool {
    var inner = node;
    while (true) {
        switch (tree.nodeTag(inner)) {
            .grouped_expression => {
                inner = tree.nodeData(inner).node_and_token[0];
            },
            .@"comptime" => inner = tree.nodeData(inner).node,
            else => break,
        }
    }
    if (tree.nodeTag(inner) != .identifier) return false;
    const nm = try identName(arena, tree.tokenSlice(tree.nodeMainToken(inner)));
    return std.mem.eql(u8, nm, want);
}

fn isImportZiguard(arena: Allocator, tree: *const Ast, node: NodeIdx) !bool {
    const inner = unwrapValueExpr(tree, node);
    var b_buf: [2]NodeIdx = undefined;
    const params = tree.builtinCallParams(&b_buf, inner) orelse return false;
    const bn = tree.tokenSlice(tree.nodeMainToken(inner));
    if (!std.mem.eql(u8, bn, "@import") or params.len != 1) return false;
    const arg = unwrapGrouped(tree, params[0]);
    if (tree.nodeTag(arg) != .string_literal) return false;
    const val = (try stringLitName(
        arena,
        tree.tokenSlice(tree.nodeMainToken(arg)),
    )) orelse return false;
    return std.mem.eql(u8, val, "ziguard");
}

fn isZiguardExpr(a: Allocator, t: *const Ast, n: NodeIdx) !bool {
    const inner = unwrapValueExpr(t, n);
    if (t.nodeTag(inner) == .identifier) {
        const nm = try identName(a, t.tokenSlice(t.nodeMainToken(inner)));
        if (std.mem.eql(u8, nm, "ziguard")) return true;
    }
    return isImportZiguard(a, t, inner);
}

fn isZiguardField(a: Allocator, t: *const Ast, n: NodeIdx) !bool {
    const inner = unwrapValueExpr(t, n);
    if (t.nodeTag(inner) == .field_access) {
        const lhs, _ = t.nodeData(inner).node_and_token;
        return isZiguardExpr(a, t, lhs);
    }
    var b_buf: [2]NodeIdx = undefined;
    if (t.builtinCallParams(&b_buf, inner)) |params| {
        const bn = t.tokenSlice(t.nodeMainToken(inner));
        return std.mem.eql(u8, bn, "@field") and params.len == 2 and
            try isZiguardExpr(a, t, params[0]);
    }
    return false;
}

fn isField(
    a: Allocator,
    t: *const Ast,
    n: NodeIdx,
    l: []const u8,
    r: []const u8,
) !bool {
    const inner = unwrapValueExpr(t, n);
    if (t.nodeTag(inner) != .field_access) return false;
    const lhs, const field_tok = t.nodeData(inner).node_and_token;
    const lhs_ok = if (std.mem.eql(u8, l, "ziguard"))
        try isZiguardExpr(a, t, lhs)
    else
        try isIdent(a, t, lhs, l);
    const fld = try identName(a, t.tokenSlice(field_tok));
    return lhs_ok and std.mem.eql(u8, fld, r);
}

fn isExportedProofProto(
    arena: Allocator,
    tree: *const Ast,
    proto: Ast.full.FnProto,
) !bool {
    if (proto.visib_token == null) return false;
    const ext = proto.extern_export_inline_token orelse return false;
    if (tree.tokenTag(ext) != .keyword_export) return false;
    if (proto.ast.params.len != 0) return false;
    const raw = tree.tokenSlice(proto.name_token orelse return false);
    const name = try identName(arena, raw);
    return std.mem.startsWith(u8, name, PROOF_PREFIX) and
        name.len > PROOF_PREFIX.len;
}

fn checkVarDeclAlias(
    tree: *const Ast,
    s: Sink,
    path: []const u8,
    vd: Ast.full.VarDecl,
) !void {
    const name = try identName(s.arena, tree.tokenSlice(vd.ast.mut_token + 1));
    const init = vd.ast.init_node.unwrap() orelse return;
    const init_u = unwrapValueExpr(tree, init);
    if (try isIdent(s.arena, tree, init_u, "ziguard")) {
        try s.fail("forbidden ziguard alias '{s}' in '{s}'", .{ name, path });
        return;
    }
    if ((try isField(s.arena, tree, init_u, "ziguard", "cover")) or
        (try isField(s.arena, tree, init_u, "ziguard", "assume")) or
        (try isField(s.arena, tree, init_u, "ziguard", "assert")))
    {
        try s.fail(
            "forbidden ziguard helper alias '{s}' in '{s}'",
            .{ name, path },
        );
        return;
    }
    if ((try isImportZiguard(s.arena, tree, init_u)) and
        !std.mem.eql(u8, name, "ziguard"))
    {
        try s.fail(
            "forbidden @import(\"ziguard\") alias '{s}' in '{s}'",
            .{ name, path },
        );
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

fn extractCalleeName(
    arena: Allocator,
    tree: *const Ast,
    expr: NodeIdx,
) !?[]const u8 {
    const inner = unwrapValueExpr(tree, expr);
    const raw = switch (tree.nodeTag(inner)) {
        .identifier => tree.tokenSlice(tree.nodeMainToken(inner)),
        .field_access => blk: {
            _, const field_tok = tree.nodeData(inner).node_and_token;
            break :blk tree.tokenSlice(field_tok);
        },
        else => return null,
    };
    return try identName(arena, raw);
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
    enforce_assume_tags: bool,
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
    var used_tag_lines: std.AutoHashMapUnmanaged(usize, void) = .empty;
    try whitelist.checkZiguardWhitelist(&tree, s, path);
    var p_buf: [1]NodeIdx = undefined;
    for (tree.rootDecls()) |decl| {
        if (tree.nodeTag(decl) == .fn_decl) {
            const proto = tree.fullFnProto(&p_buf, decl) orelse continue;
            const raw = tree.tokenSlice(proto.name_token orelse continue);
            const name = try s.arena.dupe(u8, try identName(s.arena, raw));
            if (try isExportedProofProto(s.arena, &tree, proto)) {
                try res.harnesses.put(s.arena, name, {});
            }
            continue;
        }
        const vd = tree.fullVarDecl(decl) orelse continue;
        const vd_nm =
            try identName(s.arena, tree.tokenSlice(vd.ast.mut_token + 1));
        if (vd.visib_token == null or
            tree.tokenTag(vd.ast.mut_token) != .keyword_const or
            !std.mem.eql(u8, vd_nm, "panic"))
            continue;
        const init = vd.ast.init_node.unwrap() orelse continue;
        if (try isField(s.arena, &tree, init, "ziguard", "panic")) {
            res.has_panic_hook = true;
        }
    }

    // Register every function (top-level AND nested containers) in tracker.
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.nodeTag(node) != .fn_decl) continue;
        const proto = tree.fullFnProto(&p_buf, node) orelse continue;
        const raw = tree.tokenSlice(proto.name_token orelse continue);
        const name = try s.arena.dupe(u8, try identName(s.arena, raw));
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
        const alias_name =
            try identName(s.arena, tree.tokenSlice(vd.ast.mut_token + 1));
        if (try extractCalleeName(s.arena, &tree, init)) |target_name| {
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
                try isZiguardExpr(s.arena, &tree, params[0]))
            {
                try s.fail("forbidden @field on ziguard in '{s}'", .{path});
            } else if (std.mem.eql(u8, bn, "@call") and params.len >= 2) {
                const fn_arg = params[1];
                const tok = tree.nodeMainToken(node);
                if (try isZiguardField(s.arena, &tree, fn_arg)) {
                    try s.fail("forbidden @call to ziguard in '{s}'", .{path});
                } else if (try extractCalleeName(s.arena, &tree, fn_arg)) |rc| {
                    try recordCallTargets(
                        s.arena,
                        &tracker,
                        fn_aliases.items,
                        tok,
                        rc,
                    );
                }
            }
            continue;
        }
        if (tree.fullVarDecl(node)) |vd| {
            try checkVarDeclAlias(&tree, s, path, vd);
            continue;
        }
        const call = tree.fullCall(&c_buf, node) orelse continue;

        if (try isField(
            s.arena,
            &tree,
            call.ast.fn_expr,
            "ziguard",
            "assert",
        )) {
            try checkAssertInvPrefix(&tree, s, path, is_model, call);
            continue;
        }
        const is_cov =
            try isField(s.arena, &tree, call.ast.fn_expr, "ziguard", "cover");
        const is_asm = !is_cov and
            try isField(s.arena, &tree, call.ast.fn_expr, "ziguard", "assume");
        const tok = call.ast.lparen;
        if (!is_cov and !is_asm) {
            if (try extractCalleeName(s.arena, &tree, call.ast.fn_expr)) |rc| {
                try recordCallTargets(
                    s.arena,
                    &tracker,
                    fn_aliases.items,
                    tok,
                    rc,
                );
            }
            continue;
        }

        if (is_cov and call.ast.params.len == 1 and
            try isIdent(s.arena, &tree, call.ast.params[0], "true"))
            try s.fail("forbidden ziguard.cover(true) in '{s}'", .{path});
        if (is_asm and call.ast.params.len == 1 and
            try isIdent(s.arena, &tree, call.ast.params[0], "false"))
            try s.fail("forbidden ziguard.assume(false) in '{s}'", .{path});
        if (is_asm) {
            try assume.checkAssumeTag(
                &tree,
                node,
                s,
                path,
                enforce_assume_tags,
                &used_tag_lines,
                &res.assume_counts,
            );
        }

        try tracker.recordDirect(s.arena, tok, is_cov);
    }

    try tracker.verifyOrder(s, path);
    return res;
}

test {
    std.testing.refAllDecls(@This());
    _ = assume;
    _ = flow;
    _ = prod;
    _ = whitelist;
    _ = @import("ast/tests.zig");
}
