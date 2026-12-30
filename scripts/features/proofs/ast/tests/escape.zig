// Escape-hatch regression tests for ziguard, builtin, and __CPROVER_ scanners.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const ast = @import("../../ast.zig");
const prod = @import("../prod.zig");

fn scanProof(arena: Allocator, src: [:0]const u8) ![][]const u8 {
    var errs: ast.ErrList = .empty;
    const s: ast.Sink = .{ .arena = arena, .errs = &errs };
    _ = try ast.scanProofAst(
        std.testing.allocator,
        s,
        "proofs/esc.zig",
        false,
        true,
        src,
    );
    return errs.items;
}

fn scanProd(arena: Allocator, src: [:0]const u8) ![][]const u8 {
    var errs: ast.ErrList = .empty;
    const s: ast.Sink = .{ .arena = arena, .errs = &errs };
    try prod.scanProductionAst(
        std.testing.allocator,
        s,
        "hypervisor/core/esc.zig",
        src,
    );
    return errs.items;
}

test "ast: blocks pub/nested ziguard, @This().ziguard, and escaped literals" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = std.testing;

    const bad_proofs = [_][:0]const u8{
        // `pub const ziguard` violates private top-level whitelist.
        \\pub const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void { ziguard.cover(ziguard.any(bool)); }
        ,
        // Nested struct `const ziguard` violates top-level whitelist.
        \\const S = struct {
        \\    const ziguard = @import("ziguard");
        \\};
        \\pub export fn proof_a() void { S.ziguard.cover(true); }
        ,
        // `@This().ziguard` field access bypass.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void { @This().ziguard.cover(true); }
        ,
        // `@field(@This(), "ziguard")` and dynamic `@field(@This(), k)`.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    @field(@This(), "ziguard").cover(true);
        \\}
        ,
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const k = "ziguard";
        \\    @field(@This(), k).cover(true);
        \\}
        ,
        // Escaped `@import("zig\x75ard")` and `@"zig\x75ard"` / `@"c\x6fver"`.
        \\const @"zig\x75ard" = @import("zig\x75ard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    @"zig\x75ard".@"c\x6fver"(true);
        \\}
        ,
        // Escaped `__CPROVER_` extern decl, value alias, and `@field`.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\extern fn @"__CPROVER_\x61ssume"(c_int) void;
        \\pub export fn proof_a() void { @"__CPROVER_\x61ssume"(0); }
        ,
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const f = c.__CPROVER_assume;
        \\    f(0);
        \\}
        ,
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    @field(c, "__CPROVER_assume")(0);
        \\}
        ,
        // File-root `@This()` alias / helper / block bypasses.
        \\const ziguard = @import("ziguard");
        \\const Self = @This();
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const k = "ziguard";
        \\    @field(Self, k).cover(true);
        \\}
        ,
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\fn sneak(comptime T: type) void { _ = T; }
        \\pub export fn proof_a() void { sneak(@This()); }
        ,
        // Multi-hop module alias dynamic `@field`.
        \\const ziguard = @import("ziguard");
        \\const m1 = @import("std");
        \\const m2 = m1;
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const k = "debug";
        \\    _ = @field(m2, k);
        \\    ziguard.cover(ziguard.any(bool));
        \\}
        ,
        // `@extern`, `ziguard_*` symbols, and dynamic `@field(@import)`.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const f = @extern(*const fn (c_int) void, .{ .name = "x" });
        \\    f(0);
        \\}
        ,
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\extern fn ziguard_assert(bool) void;
        \\pub export fn proof_a() void { ziguard_assert(true); }
        ,
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const k = "debug";
        \\    _ = @field(@import("std"), k);
        \\    ziguard.cover(ziguard.any(bool));
        \\}
        ,
        // Escaped helper call assume-after-cover and `comptime true`/`false`.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\fn helper(x: u8) void {
        \\    // ASSUME(bound): cap x.
        \\    ziguard.assume(x < 10);
        \\}
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    ziguard.cover(x == 1);
        \\    @"helper"(x);
        \\}
        ,
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    // ASSUME(bound): vacuous.
        \\    ziguard.assume(comptime false);
        \\    ziguard.cover(comptime true);
        \\}
        ,
    };
    for (bad_proofs) |src| {
        try t.expect((try scanProof(arena, src)).len >= 1);
    }

    // Escaped `pub export fn @"proof_hidden"()` is extracted cleanly.
    const hidden_src =
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\const Nested = struct { const Self = @This(); x: u8 = 0 };
        \\pub export fn @"proof_hidden"() void {
        \\    var n: Nested = .{};
        \\    n.x = ziguard.any(u8);
        \\    ziguard.cover(n.x == 1);
        \\}
    ;
    var h_errs: ast.ErrList = .empty;
    const h_scan = try ast.scanProofAst(
        std.testing.allocator,
        .{ .arena = arena, .errs = &h_errs },
        "proofs/esc.zig",
        false,
        true,
        hidden_src,
    );
    try t.expectEqual(@as(usize, 0), h_errs.items.len);
    try t.expect(h_scan.harnesses.contains("proof_hidden"));

    // Legitimate `@field(sbi.DIOSIX, name)` on non-module struct still passes.
    const ok_field =
        \\const ziguard = @import("ziguard");
        \\const sbi = @import("interface").sbi;
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_ok() void {
        \\    const name = "TERMINATE";
        \\    const fid: usize = @field(sbi.DIOSIX, name);
        \\    ziguard.cover(fid == 0);
        \\}
    ;
    try t.expectEqual(@as(usize, 0), (try scanProof(arena, ok_field)).len);

    // Legitimate prod uses: `const Self = @This();`, `std.builtin`, `is_test`.
    const ok_prod =
        \\const std = @import("std");
        \\const builtin = @import("builtin");
        \\const Self = @This();
        \\const Order = std.builtin.AtomicOrder;
        \\pub fn ok() bool {
        \\    _ = Self;
        \\    _ = Order.acquire;
        \\    return @import("builtin").is_test or builtin.is_test;
        \\}
    ;
    try t.expectEqual(@as(usize, 0), (try scanProd(arena, ok_prod)).len);

    // Production scanner catches non-canonical `builtin`, `@This()` escapes,
    // `(comptime builtin).mode`, and escaped literals.
    const bad_prods = [_][:0]const u8{
        \\const builtin = @import("builtin");
        \\pub fn f() bool { return (comptime builtin).mode == .debug; }
        ,
        \\const b = @import("bui\x6ctin");
        \\pub fn f() bool { return b.@"m\x6fde" == .debug; }
        ,
        \\const builtin = @import("builtin");
        \\pub fn f() bool { return @field(builtin, "\x6dode") == .debug; }
        ,
        \\pub fn f() bool {
        \\    const b = blk: { break :blk @import("builtin"); };
        \\    return b.mode == .debug;
        \\}
        ,
        \\pub fn f() bool {
        \\    const b = if (true) @import("builtin") else void;
        \\    return b.mode == .debug;
        \\}
        ,
        \\const builtin = @import("builtin");
        \\pub fn f() bool {
        \\    const t = builtin.target;
        \\    return t.cpu.arch == .riscv64;
        \\}
        ,
        \\const builtin = @import("builtin");
        \\const Self = @This();
        \\pub fn f() bool { return Self.builtin.mode == .debug; }
        ,
        \\const builtin = @import("builtin");
        \\const Self = @This();
        \\pub fn f() bool {
        \\    const k = "builtin";
        \\    return @field(Self, k).mode == .debug;
        \\}
        ,
        \\const builtin = @import("builtin");
        \\const std = @This();
        \\pub fn f() bool { return std.builtin.mode == .debug; }
        ,
        \\const builtin = @import("builtin");
        \\fn selfMod() type { return @This(); }
        \\pub fn f() bool {
        \\    const k = "builtin";
        \\    return @field(selfMod(), k).mode == .debug;
        \\}
        ,
    };
    for (bad_prods) |src| {
        try t.expect((try scanProd(arena, src)).len >= 1);
    }
}
