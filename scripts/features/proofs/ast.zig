// AST scanner for proof harnesses, anti-vacuity, and anti-bypass checks.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const NodeIdx = Ast.Node.Index;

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

const ProofBodySpan = struct {
    name: []const u8,
    first_tok: Ast.TokenIndex,
    last_tok: Ast.TokenIndex,
    min_cover: ?Ast.TokenIndex = null,
    max_assume: ?Ast.TokenIndex = null,
};

pub const FileScan = struct {
    harnesses: StrMap(void) = .empty,
    has_panic_hook: bool = false,
};

fn unwrapGrouped(tree: *const Ast, node: NodeIdx) NodeIdx {
    var cur = node;
    while (tree.nodeTag(cur) == .grouped_expression) {
        cur = tree.nodeData(cur).node_and_token[0];
    }
    return cur;
}

fn unwrapValueExpr(tree: *const Ast, node: NodeIdx) NodeIdx {
    var cur = node;
    while (true) {
        switch (tree.nodeTag(cur)) {
            .grouped_expression => cur = tree.nodeData(cur).node_and_token[0],
            .address_of => cur = tree.nodeData(cur).node,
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
    const inner = unwrapGrouped(tree, node);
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

fn isField(t: *const Ast, n: NodeIdx, l: []const u8, r: []const u8) bool {
    const inner = unwrapGrouped(t, n);
    if (t.nodeTag(inner) != .field_access) return false;
    const lhs, const field_tok = t.nodeData(inner).node_and_token;
    const lhs_u = unwrapGrouped(t, lhs);
    const lhs_ok = (t.nodeTag(lhs_u) == .identifier and
        std.mem.eql(u8, t.tokenSlice(t.nodeMainToken(lhs_u)), l)) or
        (std.mem.eql(u8, l, "ziguard") and isImportZiguard(t, lhs_u));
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
    const inner = unwrapGrouped(tree, fn_expr);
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

    var bodies: std.ArrayList(ProofBodySpan) = .empty;
    var p_buf: [1]NodeIdx = undefined;
    for (tree.rootDecls()) |decl| {
        if (tree.nodeTag(decl) == .fn_decl) {
            const proto = tree.fullFnProto(&p_buf, decl) orelse continue;
            if (!isExportedProofProto(&tree, proto)) continue;
            const raw = tree.tokenSlice(proto.name_token.?);
            const name = try s.arena.dupe(u8, raw);
            try res.harnesses.put(s.arena, name, {});
            const body = tree.nodeData(decl).node_and_node[1];
            try bodies.append(s.arena, .{
                .name = name,
                .first_tok = tree.firstToken(body),
                .last_tok = tree.lastToken(body),
            });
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

    var b_buf: [2]NodeIdx = undefined;
    var c_buf: [1]NodeIdx = undefined;
    for (0..tree.nodes.len) |raw_idx| {
        const node: NodeIdx = @fromBackingInt(@intCast(raw_idx));
        if (tree.builtinCallParams(&b_buf, node)) |_| {
            const bn = tree.tokenSlice(tree.nodeMainToken(node));
            if (std.mem.eql(u8, bn, "@setRuntimeSafety")) {
                try s.fail("forbidden @setRuntimeSafety in '{s}'", .{path});
            }
            continue;
        }
        if (tree.fullVarDecl(node)) |vd| {
            try checkVarDeclAlias(&tree, s, path, vd);
            continue;
        }
        if (tree.nodeTag(node) != .fn_decl) {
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
        if (!is_cov and !is_asm) continue;

        if (is_cov and call.ast.params.len == 1 and
            isIdent(&tree, call.ast.params[0], "true"))
            try s.fail("forbidden ziguard.cover(true) in '{s}'", .{path});
        if (is_asm and call.ast.params.len == 1 and
            isIdent(&tree, call.ast.params[0], "false"))
            try s.fail("forbidden ziguard.assume(false) in '{s}'", .{path});

        const tok = call.ast.lparen;
        for (bodies.items) |*b| {
            if (tok < b.first_tok or tok > b.last_tok) continue;
            if (is_cov) {
                b.min_cover = if (b.min_cover) |p| @min(p, tok) else tok;
            } else b.max_assume = if (b.max_assume) |p| @max(p, tok) else tok;
        }
    }

    for (bodies.items) |b| {
        if (b.min_cover != null and b.max_assume != null and
            b.max_assume.? > b.min_cover.?)
            try s.fail("'{s}' in '{s}' assumes after cover", .{ b.name, path });
    }
    return res;
}

fn runScan(arena: Allocator, src: [:0]const u8) !struct {
    scan: FileScan,
    errs: [][]const u8,
} {
    var errs: ErrList = .empty;
    const s: Sink = .{ .arena = arena, .errs = &errs };
    const scan = try scanProofAst(
        std.testing.allocator,
        s,
        "proofs/t.zig",
        false,
        src,
    );
    return .{ .scan = scan, .errs = errs.items };
}

test "ast: accepts canonical ziguard import and panic hook" {
    std.testing.refAllDecls(@This());
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const res = try runScan(arena_state.allocator(),
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_ok() void {
        \\    const x = ziguard.any(u8);
        \\    ziguard.assume(x < 10);
        \\    ziguard.cover(x == 5);
        \\}
    );
    try std.testing.expectEqual(@as(usize, 0), res.errs.len);
    try std.testing.expect(res.scan.has_panic_hook);
    try std.testing.expect(res.scan.harnesses.contains("proof_ok"));
}

test "ast: rejects all setRuntimeSafety, grouped bypasses, aliases, CPROVER" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const cases = [_][:0]const u8{
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_a() void { @setRuntimeSafety(!true); }
        ,
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_a() void {
        \\    const off = false;
        \\    @setRuntimeSafety(off);
        \\}
        ,
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_a() void { (ziguard).cover(true); }
        ,
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_a() void { (ziguard).assume(false); }
        ,
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    (ziguard).cover(x == 0);
        \\    (ziguard).assume(x < 10);
        \\}
        ,
        \\const ziguard = @import("ziguard");
        \\const zg = ziguard;
        \\pub export fn proof_a() void { _ = zg; }
        ,
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_a() void {
        \\    const cov = ziguard.cover;
        \\    cov(true);
        \\}
        ,
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_a() void {
        \\    const a = ziguard.assume;
        \\    a(false);
        \\}
        ,
        \\const zg = @import("ziguard");
        \\pub export fn proof_a() void { _ = zg; }
        ,
        \\extern fn __CPROVER_assume(cond: c_int) void;
        \\pub export fn proof_a() void { __CPROVER_assume(0); }
        ,
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_a() void { c.__CPROVER_assert(1, "x"); }
        ,
    };
    for (cases) |src| {
        const res = try runScan(arena, src);
        try std.testing.expect(res.errs.len >= 1);
    }
}

test "ast: enforces INV-XXX-NNN: literal prefix on ziguard.assert" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ok_res = try runScan(arena,
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_inv() void {
        \\    const x = ziguard.any(u8);
        \\    ziguard.assert(x == x, "INV-ABI-001: reflexive");
        \\    ziguard.assert(x == x, "INV-SHIM-002: four-letter sub");
        \\    ziguard.cover(x == 0);
        \\}
    );
    try std.testing.expectEqual(@as(usize, 0), ok_res.errs.len);

    const bad_cases = [_][:0]const u8{
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_b() void { ziguard.assert(true, "missing id"); }
        ,
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_b() void {
        \\    ziguard.assert(true, "INV-AB-001: short sub");
        \\}
        ,
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_b() void {
        \\    ziguard.assert(true, "INV-ABC-001: ");
        \\}
        ,
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_b() void {
        \\    const a = ziguard.assert;
        \\    a(true, "bypassed");
        \\}
        ,
        \\const ziguard = @import("ziguard");
        \\pub export fn proof_b() void {
        \\    const msg = "INV-ABI-001: non-literal";
        \\    ziguard.assert(true, msg);
        \\}
        ,
    };
    for (bad_cases) |src| {
        const res = try runScan(arena, src);
        try std.testing.expect(res.errs.len >= 1);
    }
}
