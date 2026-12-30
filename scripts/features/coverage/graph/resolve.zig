// Selective barrel export and multi-hop member-access resolver for Zig proofs.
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
const ast_cache = @import("ast_cache.zig");
pub const scope = @import("scope.zig");

const StrMap = ast.StrMap;
const DepKind = proofs.DepKind;
const LayoutRoots = cov_model.LayoutRoots;
const AstCache = ast_cache.AstCache;
const TokenSpan = ast_cache.TokenSpan;
pub const DeclRef = scope.DeclRef;
pub const AliasEnv = scope.AliasEnv;

pub const MemberChain = struct {
    file: []const u8,
    segments: []const []const u8,
};

pub const AliasTarget = union(enum) {
    module: []const u8,
    member: MemberChain,
};

pub const MemberResolution = union(enum) {
    module: []const u8,
    decl_in: DeclRef,
    not_found,
};

const ExportTarget = union(enum) {
    module: []const u8,
    member: MemberChain,
    real_decl,
};

const ModuleExports = struct {
    has_struct_fields: bool,
    exports: StrMap(ExportTarget),
};

fn appendSegment(
    arena: Allocator,
    base: []const []const u8,
    seg: []const u8,
) ![]const []const u8 {
    const out = try arena.alloc([]const u8, base.len + 1);
    @memcpy(out[0..base.len], base);
    out[base.len] = seg;
    return out;
}

fn evalRootAliasInit(
    arena: Allocator,
    tree: *const Ast,
    expr: NodeIdx,
    aliases: *const StrMap(AliasTarget),
    layout: LayoutRoots,
    proof_deps: ?[]const DepKind,
    is_proof_file: bool,
    file_path: []const u8,
) !?AliasTarget {
    const inner = ast.unwrapValueExpr(tree, expr);
    if (ast_cache.importStringLit(tree, inner)) |spec| {
        const res = try ast_cache.resolveImportSpec(
            arena,
            layout,
            proof_deps,
            is_proof_file,
            file_path,
            spec,
        ) orelse return null;
        return .{ .module = res };
    }
    if (tree.nodeTag(inner) == .identifier) {
        const ident = tree.tokenSlice(tree.nodeMainToken(inner));
        return aliases.get(ident);
    }
    if (tree.nodeTag(inner) == .field_access) {
        const lhs, const field_tok = tree.nodeData(inner).node_and_token;
        const field = tree.tokenSlice(field_tok);
        const lhs_t = try evalRootAliasInit(
            arena,
            tree,
            lhs,
            aliases,
            layout,
            proof_deps,
            is_proof_file,
            file_path,
        ) orelse return null;
        return switch (lhs_t) {
            .module => |f| .{
                .member = .{
                    .file = f,
                    .segments = try appendSegment(arena, &.{}, field),
                },
            },
            .member => |ch| .{
                .member = .{
                    .file = ch.file,
                    .segments = try appendSegment(arena, ch.segments, field),
                },
            },
        };
    }
    return null;
}

fn buildRootAliases(
    arena: Allocator,
    tree: *const Ast,
    test_spans: []const TokenSpan,
    layout: LayoutRoots,
    proof_deps: ?[]const DepKind,
    is_proof_file: bool,
    file_path: []const u8,
) !StrMap(AliasTarget) {
    var aliases: StrMap(AliasTarget) = .empty;
    var pass: usize = 0;
    while (pass < 16) : (pass += 1) {
        var changed = false;
        for (tree.rootDecls()) |node| {
            if (ast_cache.inSpans(test_spans, tree.firstToken(node))) continue;
            const vd = tree.fullVarDecl(node) orelse continue;
            if (tree.tokenTag(vd.ast.mut_token) != .keyword_const) continue;
            const name = tree.tokenSlice(vd.ast.mut_token + 1);
            if (aliases.contains(name)) continue;
            const init = vd.ast.init_node.unwrap() orelse continue;
            const target = try evalRootAliasInit(
                arena,
                tree,
                init,
                &aliases,
                layout,
                proof_deps,
                is_proof_file,
                file_path,
            ) orelse continue;
            try aliases.put(arena, name, target);
            changed = true;
        }
        if (!changed) break;
    }
    return aliases;
}

pub const Resolver = struct {
    arena: Allocator,
    cache: *AstCache,
    layout: LayoutRoots,
    proofs_root: []const u8,
    proof_deps: []const DepKind,
    exports_cache: StrMap(ModuleExports) = .empty,

    fn getExports(self: *Resolver, file: []const u8) !?ModuleExports {
        if (self.exports_cache.get(file)) |ex| return ex;
        const tree = (try self.cache.get(file)) orelse return null;
        const test_spans = try ast_cache.collectTestSpans(self.arena, tree);
        const is_pf = ast_cache.isUnderRoot(self.proofs_root, file);
        const aliases = try buildRootAliases(
            self.arena,
            tree,
            test_spans,
            self.layout,
            self.proof_deps,
            is_pf,
            file,
        );

        var exports: StrMap(ExportTarget) = .empty;
        var has_struct_fields = false;
        var p_buf: [1]NodeIdx = undefined;

        for (tree.rootDecls()) |decl| {
            const tag = tree.nodeTag(decl);
            if (tag == .test_decl) continue;
            if (tag == .container_field or tag == .container_field_init or
                tag == .container_field_align)
            {
                has_struct_fields = true;
                continue;
            }
            if (tree.fullFnProto(&p_buf, decl)) |proto| {
                if (proto.visib_token == null) continue;
                const name = tree.tokenSlice(proto.name_token orelse continue);
                try exports.put(self.arena, name, .real_decl);
                continue;
            }
            const vd = tree.fullVarDecl(decl) orelse continue;
            const name = tree.tokenSlice(vd.ast.mut_token + 1);
            const is_const =
                tree.tokenTag(vd.ast.mut_token) == .keyword_const;
            const is_pub = vd.visib_token != null;
            if (is_const) {
                if (aliases.get(name)) |al| {
                    if (is_pub) {
                        switch (al) {
                            .module => |m| try exports.put(
                                self.arena,
                                name,
                                .{ .module = m },
                            ),
                            .member => |ch| try exports.put(
                                self.arena,
                                name,
                                .{ .member = ch },
                            ),
                        }
                    }
                    continue;
                }
                if (!is_pub) {
                    if (vd.ast.init_node.unwrap()) |init_n| {
                        if (ast_cache.importStringLit(tree, init_n) != null) {
                            continue;
                        }
                    }
                }
            }
            if (is_pub) try exports.put(self.arena, name, .real_decl);
        }

        const res: ModuleExports = .{
            .has_struct_fields = has_struct_fields,
            .exports = exports,
        };
        try self.exports_cache.put(self.arena, file, res);
        return res;
    }

    pub fn resolveChain(
        self: *Resolver,
        file: []const u8,
        segments: []const []const u8,
        depth: usize,
    ) Allocator.Error!MemberResolution {
        if (depth >= 16) return .not_found;
        var cur_file = file;
        for (segments) |seg| {
            switch (try self.resolveMember(cur_file, seg, depth + 1)) {
                .module => |next_file| cur_file = next_file,
                .decl_in => |d| return .{ .decl_in = d },
                .not_found => return .not_found,
            }
        }
        return .{ .module = cur_file };
    }

    pub fn resolveMember(
        self: *Resolver,
        file: []const u8,
        member: []const u8,
        depth: usize,
    ) Allocator.Error!MemberResolution {
        if (depth >= 16) return .not_found;
        const ex = (try self.getExports(file)) orelse return .not_found;
        const entry = ex.exports.get(member) orelse return .not_found;
        return switch (entry) {
            .module => |target| .{ .module = target },
            .member => |ch| self.resolveChain(ch.file, ch.segments, depth + 1),
            .real_decl => .{ .decl_in = .{ .file = file, .name = member } },
        };
    }

    pub fn evalModExpr(
        self: *Resolver,
        tree: *const Ast,
        expr: NodeIdx,
        env: *const AliasEnv,
        at_tok: Ast.TokenIndex,
        is_pf: bool,
        cur_file: []const u8,
    ) Allocator.Error!MemberResolution {
        const inner = ast.unwrapValueExpr(tree, expr);
        if (ast_cache.importStringLit(tree, inner)) |spec| {
            const p = try ast_cache.resolveImportSpec(
                self.arena,
                self.layout,
                self.proof_deps,
                is_pf,
                cur_file,
                spec,
            ) orelse return .not_found;
            return .{ .module = p };
        }
        if (tree.nodeTag(inner) == .identifier) {
            const id = tree.tokenSlice(tree.nodeMainToken(inner));
            const val = env.lookup(id, at_tok) orelse return .not_found;
            return switch (val) {
                .module => |p| .{ .module = p },
                .decl => |d| .{ .decl_in = d },
                .shadow => .not_found,
            };
        }
        if (tree.nodeTag(inner) == .field_access) {
            const lhs, const ftok = tree.nodeData(inner).node_and_token;
            const lhs_res = try self.evalModExpr(
                tree,
                lhs,
                env,
                at_tok,
                is_pf,
                cur_file,
            );
            return switch (lhs_res) {
                .module => |m| self.resolveMember(m, tree.tokenSlice(ftok), 0),
                .decl_in => |d| .{ .decl_in = d },
                .not_found => .not_found,
            };
        }
        return .not_found;
    }

    pub fn isStructFile(self: *Resolver, file: []const u8) !bool {
        if (std.mem.eql(u8, file, self.layout.verify.hypervisor_verify_root) or
            std.mem.eql(u8, file, self.layout.verify.shim_verify_root) or
            std.mem.eql(u8, file, self.layout.verify.models_verify_root) or
            std.mem.eql(u8, file, self.layout.modules.ctl_root) or
            std.mem.eql(u8, file, self.layout.modules.interface_root) or
            std.mem.eql(u8, file, self.layout.modules.emulation_root) or
            std.mem.eql(u8, file, self.layout.modules.libdiosix_root))
        {
            return false;
        }
        const ex = (try self.getExports(file)) orelse return false;
        return ex.has_struct_fields;
    }
};

test {
    std.testing.refAllDecls(@This());
    _ = scope;
}
