// Unit tests for proof-file and verified production-file AST scanners.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const ast = @import("../ast.zig");
const prod = @import("prod.zig");

const ScanResult = struct {
    scan: ast.FileScan,
    errs: [][]const u8,
};

fn runScanOpts(
    arena: Allocator,
    is_model: bool,
    src: [:0]const u8,
) !ScanResult {
    var errs: ast.ErrList = .empty;
    const s: ast.Sink = .{ .arena = arena, .errs = &errs };
    const scan = try ast.scanProofAst(
        std.testing.allocator,
        s,
        if (is_model) "proofs/models/m.zig" else "proofs/t.zig",
        is_model,
        src,
    );
    return .{ .scan = scan, .errs = errs.items };
}

fn runScan(arena: Allocator, src: [:0]const u8) !ScanResult {
    return runScanOpts(arena, false, src);
}

fn expectBadBody(arena: Allocator, body: []const u8) !void {
    const src = try std.fmt.allocPrintSentinel(
        arena,
        "const ziguard = @import(\"ziguard\");\n" ++
            "pub export fn proof_a() void {{ {s} }}\n",
        .{body},
        0,
    );
    try std.testing.expect((try runScan(arena, src)).errs.len >= 1);
}

fn runProdScan(
    arena: Allocator,
    path: []const u8,
    src: [:0]const u8,
) ![][]const u8 {
    var errs: ast.ErrList = .empty;
    const s: ast.Sink = .{ .arena = arena, .errs = &errs };
    try prod.scanProductionAst(std.testing.allocator, s, path, src);
    return errs.items;
}

test "ast: accepts canonical ziguard import and panic hook" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const res = try runScan(arena_state.allocator(),
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_ok() void {
        \\    const x = ziguard.any(u8);
        \\    // ASSUME(bound): cap x below 10.
        \\    ziguard.assume(x < 10);
        \\    ziguard.cover(x == 5);
        \\}
    );
    try std.testing.expectEqual(@as(usize, 0), res.errs.len);
    try std.testing.expect(res.scan.has_panic_hook);
    try std.testing.expect(res.scan.harnesses.contains("proof_ok"));
}

test "ast: rejects bypasses via @field, &/.*, @call, aliases, and CPROVER" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const bodies = [_][]const u8{
        "@setRuntimeSafety(!true);",
        "const o = false; @setRuntimeSafety(o);",
        "(ziguard).cover(true);",
        "(ziguard).assume(false);",
        "const x = ziguard.any(u8); (ziguard).cover(x == 0); " ++
            "(ziguard).assume(x < 10);",
        "const c = ziguard.cover; c(true);",
        "const a = ziguard.assume; a(false);",
        "@call(.auto, ziguard.assert, .{ true, \"x\" });",
        "@call(.auto, ziguard.cover, .{true});",
        "@call(.auto, @field(ziguard, \"assume\"), .{false});",
        "@field(ziguard, \"cover\")(true);",
        "const c = @field(ziguard, \"cover\"); c(true);",
        "(&ziguard.cover)(true);",
        "const x = ziguard.any(u8); (&ziguard.cover)(x == 1); " ++
            "(&ziguard.assume)(x < 10);",
        "c.__CPROVER_assert(1, \"x\");",
        "(&c.__CPROVER_assert)(1, \"x\");",
        "@call(.auto, &c.__CPROVER_assert, .{ 1, \"x\" });",
        "var f = ziguard.assume; f(false);",
        "(.{ziguard.assume})[0](false);",
        "const z = blk: { break :blk ziguard; }; z.cover(true);",
    };
    for (bodies) |b| try expectBadBody(arena, b);

    const raw_cases = [_][:0]const u8{
        "const ziguard = @import(\"ziguard\");\n" ++
            "const zg = ziguard;\npub export fn proof_a() void { _ = zg; }\n",
        "const zg = @import(\"ziguard\");\n" ++
            "pub export fn proof_a() void { _ = zg; }\n",
        "const ziguard = @import(\"ziguard\");\n" ++
            "fn pass(comptime z: type) void { z.cover(true); }\n" ++
            "pub export fn proof_a() void { pass(ziguard); }\n",
        "extern fn __CPROVER_assume(cond: c_int) void;\n" ++
            "pub export fn proof_a() void { __CPROVER_assume(0); }\n",
    };
    for (raw_cases) |src| {
        try std.testing.expect((try runScan(arena, src)).errs.len >= 1);
    }
}

test "ast: scoped fn_aliases never clobber across harnesses or direct calls" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Repro A: local `const h = y;` in proof_b must not clobber proof_a's `h`.
    const repro_a =
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\fn constrain(x: u8) void {
        \\    // ASSUME(bound): Test bound.
        \\    ziguard.assume(x < 10);
        \\}
        \\pub export fn proof_a() void {
        \\    const h = constrain;
        \\    const x = ziguard.any(u8);
        \\    ziguard.cover(x == 1);
        \\    h(x);
        \\}
        \\pub export fn proof_b() void {
        \\    const y: u8 = 1;
        \\    const h = y;
        \\    ziguard.cover(h == 1);
        \\}
    ;
    const res_a = try runScan(arena, repro_a);
    try std.testing.expectEqual(@as(usize, 1), res_a.errs.len);
    try std.testing.expect(
        std.mem.indexOf(u8, res_a.errs[0], "assumes after cover") != null,
    );

    // Repro B: local `const constrain = x;` must not erase direct H.constrain.
    const repro_b =
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\const H = struct {
        \\    fn constrain(x: u8) void {
        \\        // ASSUME(bound): Test bound.
        \\        ziguard.assume(x < 10);
        \\    }
        \\};
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    ziguard.cover(x == 1);
        \\    H.constrain(x);
        \\}
        \\pub export fn proof_b() void {
        \\    const x = ziguard.any(u8);
        \\    const constrain = x;
        \\    ziguard.cover(constrain == 1);
        \\}
    ;
    const res_b = try runScan(arena, repro_b);
    try std.testing.expectEqual(@as(usize, 1), res_b.errs.len);
    try std.testing.expect(
        std.mem.indexOf(u8, res_b.errs[0], "assumes after cover") != null,
    );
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

    const bad_bodies = [_][]const u8{
        "ziguard.assert(true, \"missing id\");",
        "ziguard.assert(true, \"INV-AB-001: short sub\");",
        "ziguard.assert(true, \"INV-ABC-001: \");",
        "const a = ziguard.assert; a(true, \"bypassed\");",
        "const msg = \"INV-ABI-001: non-literal\"; ziguard.assert(true, msg);",
    };
    for (bad_bodies) |b| try expectBadBody(arena, b);
}

test "prod: path filtering excludes proofs, tests, mocks, and backends" {
    const t = std.testing;
    try t.expect(
        prod.isVerifiedProdZigFile("proofs", "hypervisor/core/vm.zig"),
    );
    const excluded = [_][]const u8{
        "proofs/a.zig",
        "hypervisor/core/tests.zig",
        "a/tests/sec.zig",
        "hypervisor/core/hal/mock.zig",
        "hypervisor/core/hal/proof.zig",
        "hypervisor/core/physmem/window/proof/bytes.zig",
        "hypervisor/core/hal/native.zig",
        "hypervisor/core/README.md",
    };
    for (excluded) |p| try t.expect(!prod.isVerifiedProdZigFile("proofs", p));
}

test "prod: rejects banned constructs, &builtin.target, and honors allowlist" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const clean =
        \\const std = @import("std");
        \\const builtin = @import("builtin");
        \\pub const Kind = enum(u8) { a = 0, b = 1 };
        \\pub fn parse(raw: u8) ?Kind {
        \\    if (builtin.is_test) return .a;
        \\    return std.enums.fromInt(Kind, raw);
        \\}
    ;
    try std.testing.expectEqual(
        @as(usize, 0),
        (try runProdScan(arena, "hypervisor/core/ok.zig", clean)).len,
    );

    const bad_cases = [_][:0]const u8{
        \\pub fn f() void { @setRuntimeSafety(false); }
        ,
        \\pub fn f() void { @setRuntimeSafety(true); }
        ,
        \\const E = enum(u8) { a = 0 };
        \\pub fn f(x: u8) E { return @enumFromInt(x); }
        ,
        \\const E = enum(u8) { a = 0 };
        \\pub fn f(x: u8) E { return @fromBackingInt(x); }
        ,
        \\pub fn f(e: anyerror) error{A} { return @errorCast(e); }
        ,
        \\const builtin = @import("builtin");
        \\pub fn f() bool { return builtin.mode == .debug; }
        ,
        \\const builtin = @import("builtin");
        \\pub fn f() bool { return builtin.cpu.arch == .riscv64; }
        ,
        \\const builtin = @import("builtin");
        \\pub fn f() bool { return builtin.target.cpu.arch == .riscv64; }
        ,
        \\const builtin = @import("builtin");
        \\pub fn f() bool { return (&builtin.target).cpu.arch == .riscv64; }
        ,
        \\const builtin = @import("builtin");
        \\pub fn f() bool {
        \\    const t = &builtin.target;
        \\    return t.cpu.arch == .riscv64;
        \\}
        ,
        \\const builtin = @import("builtin");
        \\pub fn f() bool {
        \\    return @field(&builtin.target, "cpu").arch == .riscv64;
        \\}
        ,
        \\const b = @import("builtin");
        \\pub fn f() bool { return b.mode == .debug; }
        ,
        \\const a = b;
        \\const b = @import("builtin");
        \\pub fn f() bool { return a.mode == .debug; }
        ,
        \\const builtin = @import("builtin");
        \\pub fn f() bool { return @field(builtin, "mode") == .debug; }
        ,
        \\const builtin = @import("builtin");
        \\pub fn f() bool {
        \\    return @field(@field(builtin, "target"), "cpu").arch == .riscv64;
        \\}
        ,
        \\const builtin = @import("builtin");
        \\pub fn f() bool {
        \\    return @import("builtin").target.cpu.arch == .riscv64;
        \\}
        ,
    };
    for (bad_cases) |src| {
        const errs = try runProdScan(arena, "hypervisor/core/bad.zig", src);
        try std.testing.expect(errs.len >= 1);
    }

    // Allowlisted raw_enum_int passes in broker.zig; @errorCast still fails.
    const broker = "tools/diosix-ctl/src/agent/broker.zig";
    const sig0 =
        \\const E = enum(u8) { zero = 0 };
        \\pub fn f() E { return @fromBackingInt(@intCast(0)); }
    ;
    const t = std.testing;
    const sig0_errs = try runProdScan(arena, broker, sig0);
    try t.expectEqual(@as(usize, 0), sig0_errs.len);
    const ecast = "pub fn f(e: anyerror) error{A} { return @errorCast(e); }\n";
    const ecast_errs = try runProdScan(arena, broker, ecast);
    try t.expectEqual(@as(usize, 1), ecast_errs.len);

    // Allowlisted builtin_cpu passes in sbi/info.zig; builtin.mode fails!
    const sbi = "hypervisor/core/sbi/info.zig";
    const rv_src =
        \\const builtin = @import("builtin");
        \\pub fn isRv() bool { return builtin.target.cpu.arch == .riscv64; }
    ;
    const mode_src =
        \\const b = @import("builtin");
        \\pub fn f() bool { return b.mode == .debug; }
    ;
    try t.expectEqual(@as(usize, 0), (try runProdScan(arena, sbi, rv_src)).len);
    const mode_errs = try runProdScan(arena, sbi, mode_src);
    try t.expectEqual(@as(usize, 1), mode_errs.len);
}

test "ast: enforces ASSUME(precondition|bound|model) tags on all proofs" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = std.testing;

    const valid_src =
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_tags() void {
        \\    const x = ziguard.any(u8);
        \\    // ASSUME(precondition): caller ensures x is nonzero.
        \\    ziguard.assume(x > 0);
        \\    // ASSUME(bound): cap x at 16 so CBMC loop unwinds cleanly
        \\    // within the Tier-1 memory budget.
        \\    ziguard.assume(x <= 16);
        \\    // ASSUME(model): symbolic HAL returns aligned value.
        \\    ziguard.assume((x & 1) == 0);
        \\    ziguard.cover(x == 4);
        \\}
    ;
    const ok = try runScanOpts(arena, false, valid_src);
    try t.expectEqual(@as(usize, 0), ok.errs.len);
    try t.expectEqual(@as(usize, 1), ok.scan.assume_counts.precondition);
    try t.expectEqual(@as(usize, 1), ok.scan.assume_counts.bound);
    try t.expectEqual(@as(usize, 1), ok.scan.assume_counts.model);
    try t.expectEqual(@as(usize, 3), ok.scan.assume_counts.total());

    // Model files (`is_model = true`) must also be enforced and counted.
    const model_ok = try runScanOpts(arena, true,
        \\const ziguard = @import("ziguard");
        \\pub fn step(x: u8) void {
        \\    // ASSUME(model): actor is enabled before stepping.
        \\    ziguard.assume(x < 4);
        \\}
    );
    try t.expectEqual(@as(usize, 0), model_ok.errs.len);
    try t.expectEqual(@as(usize, 1), model_ok.scan.assume_counts.model);

    const model_bad = try runScanOpts(arena, true,
        \\const ziguard = @import("ziguard");
        \\pub fn step(x: u8) void {
        \\    ziguard.assume(x < 4);
        \\}
    );
    try t.expectEqual(@as(usize, 1), model_bad.errs.len);

    const bad_cases = [_][:0]const u8{
        // Missing tag entirely.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    ziguard.assume(x < 10);
        \\    ziguard.cover(x == 1);
        \\}
        ,
        // Blank-line gap between tag and call.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    // ASSUME(bound): cap x at 10.
        \\
        \\    ziguard.assume(x < 10);
        \\    ziguard.cover(x == 1);
        \\}
        ,
        // Consecutive assumes where second lacks its own tag.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    // ASSUME(bound): cap x at 10.
        \\    ziguard.assume(x < 10);
        \\    ziguard.assume(x > 0);
        \\    ziguard.cover(x == 1);
        \\}
        ,
        // Empty whitespace-only description.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    // ASSUME(bound):   
        \\    ziguard.assume(x < 10);
        \\    ziguard.cover(x == 1);
        \\}
        ,
        // Invalid category.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    // ASSUME(other): unknown category.
        \\    ziguard.assume(x < 10);
        \\    ziguard.cover(x == 1);
        \\}
        ,
        // Multiple tags in the same contiguous comment block.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    // ASSUME(precondition): first tag.
        \\    // ASSUME(bound): second tag.
        \\    ziguard.assume(x < 10);
        \\    ziguard.cover(x == 1);
        \\}
        ,
        // Doc comment (`///`) must not satisfy ASSUME tag requirement.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    /// ASSUME(bound): doc comment should not count.
        \\    ziguard.assume(x < 10);
        \\    ziguard.cover(x == 1);
        \\}
        ,
        // Same-line multiple assumes sharing one comment.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    // ASSUME(bound): cap x.
        \\    _ = .{ ziguard.assume(x < 10), ziguard.assume(x > 0) };
        \\    ziguard.cover(x == 1);
        \\}
        ,
        // Inline `if (c) ziguard.assume(a) else ziguard.assume(b)`.
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\pub export fn proof_a() void {
        \\    const x = ziguard.any(u8);
        \\    // ASSUME(bound): cap x.
        \\    if (x > 2) ziguard.assume(x < 10) else ziguard.assume(x > 0);
        \\    ziguard.cover(x == 1);
        \\}
        ,
    };
    for (bad_cases) |src| {
        const res = try runScanOpts(arena, false, src);
        try t.expect(res.errs.len >= 1);
    }
}

test {
    _ = @import("tests/escape.zig");
}
