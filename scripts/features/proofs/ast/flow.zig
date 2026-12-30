// Intra-file helper call-graph analysis for assume-after-cover detection.
//
// Tracks every function in a proof file, propagates direct and
// transitive `ziguard.cover` / `ziguard.assume` effects across same-file
// helper calls, and rejects any function (harness or helper) that assumes
// after covering directly, via helpers, across loop iterations, or in defer.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ast = std.zig.Ast;
const ast = @import("../ast.zig");

const Sink = ast.Sink;
const StrMap = ast.StrMap;

pub const FnSpan = struct {
    name: []const u8,
    first_tok: Ast.TokenIndex,
    last_tok: Ast.TokenIndex,
    calls_cover: bool = false,
    calls_assume: bool = false,
    same_name_next: ?usize = null,
};

pub const TokenSpan = struct {
    caller: usize,
    first_tok: Ast.TokenIndex,
    last_tok: Ast.TokenIndex,
};

pub const CallKind = union(enum) {
    direct_cover,
    direct_assume,
    helper: usize,
};

pub const CallEvent = struct {
    caller: usize,
    tok: Ast.TokenIndex,
    kind: CallKind,
};

pub const FlowTracker = struct {
    funcs: std.ArrayList(FnSpan) = .empty,
    by_name: StrMap(usize) = .empty,
    events: std.ArrayList(CallEvent) = .empty,
    loops: std.ArrayList(TokenSpan) = .empty,
    defers: std.ArrayList(TokenSpan) = .empty,

    pub fn addFn(
        self: *FlowTracker,
        arena: Allocator,
        name: []const u8,
        first_tok: Ast.TokenIndex,
        last_tok: Ast.TokenIndex,
    ) !void {
        const idx = self.funcs.items.len;
        const prev = self.by_name.get(name);
        try self.funcs.append(arena, .{
            .name = name,
            .first_tok = first_tok,
            .last_tok = last_tok,
            .same_name_next = prev,
        });
        try self.by_name.put(arena, name, idx);
    }

    pub fn enclosingFn(self: *const FlowTracker, tok: Ast.TokenIndex) ?usize {
        var best: ?usize = null;
        var best_len: u32 = std.math.maxInt(u32);
        for (self.funcs.items, 0..) |f, idx| {
            if (tok >= f.first_tok and tok <= f.last_tok) {
                const span_len = f.last_tok - f.first_tok;
                if (best == null or span_len < best_len) {
                    best = idx;
                    best_len = span_len;
                }
            }
        }
        return best;
    }

    pub fn recordLoop(
        self: *FlowTracker,
        arena: Allocator,
        first_tok: Ast.TokenIndex,
        last_tok: Ast.TokenIndex,
    ) !void {
        const caller = self.enclosingFn(first_tok) orelse return;
        try self.loops.append(arena, .{
            .caller = caller,
            .first_tok = first_tok,
            .last_tok = last_tok,
        });
    }

    pub fn recordDefer(
        self: *FlowTracker,
        arena: Allocator,
        first_tok: Ast.TokenIndex,
        last_tok: Ast.TokenIndex,
    ) !void {
        const caller = self.enclosingFn(first_tok) orelse return;
        try self.defers.append(arena, .{
            .caller = caller,
            .first_tok = first_tok,
            .last_tok = last_tok,
        });
    }

    pub fn recordDirect(
        self: *FlowTracker,
        arena: Allocator,
        tok: Ast.TokenIndex,
        is_cover: bool,
    ) !void {
        const caller = self.enclosingFn(tok) orelse return;
        if (is_cover) {
            self.funcs.items[caller].calls_cover = true;
            try self.events.append(arena, .{
                .caller = caller,
                .tok = tok,
                .kind = .direct_cover,
            });
        } else {
            self.funcs.items[caller].calls_assume = true;
            try self.events.append(arena, .{
                .caller = caller,
                .tok = tok,
                .kind = .direct_assume,
            });
        }
    }

    pub fn recordHelperCall(
        self: *FlowTracker,
        arena: Allocator,
        tok: Ast.TokenIndex,
        callee_name: []const u8,
    ) !void {
        const caller = self.enclosingFn(tok) orelse return;
        var cur = self.by_name.get(callee_name);
        while (cur) |callee| {
            try self.events.append(arena, .{
                .caller = caller,
                .tok = tok,
                .kind = .{ .helper = callee },
            });
            cur = self.funcs.items[callee].same_name_next;
        }
    }

    fn eventFlags(self: *const FlowTracker, ev: CallEvent) struct {
        cover: bool,
        assume: bool,
    } {
        return switch (ev.kind) {
            .direct_cover => .{ .cover = true, .assume = false },
            .direct_assume => .{ .cover = false, .assume = true },
            .helper => |c| .{
                .cover = self.funcs.items[c].calls_cover,
                .assume = self.funcs.items[c].calls_assume,
            },
        };
    }

    /// Propagates cover/assume effects to a bounded fixed point and reports
    /// every function that performs an assume after a cover (including across
    /// loop iterations).
    pub fn verifyOrder(
        self: *FlowTracker,
        s: Sink,
        path: []const u8,
    ) !void {
        const n = self.funcs.items.len;
        var iter: usize = 0;
        while (iter < n) : (iter += 1) {
            var changed = false;
            for (self.events.items) |ev| {
                const callee_idx = switch (ev.kind) {
                    .helper => |idx| idx,
                    else => continue,
                };
                const callee = self.funcs.items[callee_idx];
                const caller = &self.funcs.items[ev.caller];
                if (callee.calls_cover and !caller.calls_cover) {
                    caller.calls_cover = true;
                    changed = true;
                }
                if (callee.calls_assume and !caller.calls_assume) {
                    caller.calls_assume = true;
                    changed = true;
                }
            }
            if (!changed) break;
        }

        for (self.funcs.items, 0..) |f, fn_idx| {
            var min_cover: ?Ast.TokenIndex = null;
            var max_assume: ?Ast.TokenIndex = null;
            for (self.events.items) |ev| {
                if (ev.caller != fn_idx) continue;
                const fl = self.eventFlags(ev);
                if (fl.cover) {
                    min_cover = if (min_cover) |p| @min(p, ev.tok) else ev.tok;
                }
                if (fl.assume) {
                    max_assume = if (max_assume) |p|
                        @max(p, ev.tok)
                    else
                        ev.tok;
                }
            }
            if (min_cover != null and max_assume != null and
                max_assume.? > min_cover.?)
            {
                try s.fail(
                    "'{s}' in '{s}' assumes after cover",
                    .{ f.name, path },
                );
            }
        }

        for (self.loops.items) |lp| {
            var loop_cover = false;
            var loop_assume = false;
            for (self.events.items) |ev| {
                if (ev.caller != lp.caller) continue;
                if (ev.tok < lp.first_tok or ev.tok > lp.last_tok) continue;
                const fl = self.eventFlags(ev);
                if (fl.cover) loop_cover = true;
                if (fl.assume) loop_assume = true;
            }
            if (loop_cover and loop_assume) {
                try s.fail(
                    "'{s}' in '{s}' combines assume and cover inside loop",
                    .{ self.funcs.items[lp.caller].name, path },
                );
            }
        }

        for (self.defers.items) |df| {
            const f = self.funcs.items[df.caller];
            if (!f.calls_cover and !std.mem.startsWith(u8, f.name, "proof_")) {
                continue;
            }
            var defer_assume = false;
            for (self.events.items) |ev| {
                if (ev.caller != df.caller) continue;
                if (ev.tok < df.first_tok or ev.tok > df.last_tok) continue;
                if (self.eventFlags(ev).assume) {
                    defer_assume = true;
                    break;
                }
            }
            if (defer_assume) {
                try s.fail(
                    "'{s}' in '{s}' assumes inside defer/errdefer",
                    .{ f.name, path },
                );
            }
        }
    }
};

fn scanForTest(arena: Allocator, src: [:0]const u8) ![][]const u8 {
    var errs: ast.ErrList = .empty;
    const s: Sink = .{ .arena = arena, .errs = &errs };
    _ = try ast.scanProofAst(
        std.testing.allocator,
        s,
        "proofs/helper_test.zig",
        false,
        src,
    );
    return errs.items;
}

test "flow: legal assume-helper before cover passes" {
    std.testing.refAllDecls(@This());
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const errs = try scanForTest(arena,
        \\const ziguard = @import("ziguard");
        \\pub const panic = ziguard.panic;
        \\fn constrain(x: u8) void {
        \\    // ASSUME(bound): cap x below 10.
        \\    ziguard.assume(x < 10);
        \\}
        \\fn constrainWrap(x: u8) void { constrain(x); }
        \\fn witness(x: u8) void { ziguard.cover(x == 5); }
        \\pub export fn proof_ok() void {
        \\    const x = ziguard.any(u8);
        \\    constrainWrap(x);
        \\    witness(x);
        \\}
    );
    try std.testing.expectEqual(@as(usize, 0), errs.len);
}

test "flow: rejects helper assume-after-cover and transitive traps" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const Case = struct {
        src: [:0]const u8,
        want: []const u8,
    };
    const bad_cases = [_]Case{
        .{
            // Direct assume-after-cover inside helper function itself.
            .want = "assumes after cover",
            .src =
            \\const ziguard = @import("ziguard");
            \\pub const panic = ziguard.panic;
            \\fn badHelper(x: u8) void {
            \\    ziguard.cover(x == 1);
            \\    // ASSUME(bound): Test bound.
            \\    ziguard.assume(x < 10);
            \\}
            \\pub export fn proof_a() void { badHelper(ziguard.any(u8)); }
            ,
        },
        .{
            // Harness calls assuming helper after direct ziguard.cover.
            .want = "assumes after cover",
            .src =
            \\const ziguard = @import("ziguard");
            \\pub const panic = ziguard.panic;
            \\fn constrain(x: u8) void {
            \\    // ASSUME(bound): Test bound.
            \\    ziguard.assume(x < 10);
            \\}
            \\pub export fn proof_a() void {
            \\    const x = ziguard.any(u8);
            \\    ziguard.cover(x == 1);
            \\    constrain(x);
            \\}
            ,
        },
        .{
            // Harness calls transitive assuming helper after covering helper.
            .want = "assumes after cover",
            .src =
            \\const ziguard = @import("ziguard");
            \\pub const panic = ziguard.panic;
            \\fn innerAssume(x: u8) void {
            \\    // ASSUME(bound): Test bound.
            \\    ziguard.assume(x < 10);
            \\}
            \\fn outerAssume(x: u8) void { innerAssume(x); }
            \\fn innerCover(x: u8) void { ziguard.cover(x == 1); }
            \\fn outerCover(x: u8) void { innerCover(x); }
            \\pub export fn proof_a() void {
            \\    const x = ziguard.any(u8);
            \\    outerCover(x);
            \\    (outerAssume)(x);
            \\}
            ,
        },
        .{
            // Helper calls assuming helper after covering helper.
            .want = "assumes after cover",
            .src =
            \\const ziguard = @import("ziguard");
            \\pub const panic = ziguard.panic;
            \\fn doAssume(x: u8) void {
            \\    // ASSUME(bound): Test bound.
            \\    ziguard.assume(x < 10);
            \\}
            \\fn doCover(x: u8) void { ziguard.cover(x == 1); }
            \\fn combo(x: u8) void {
            \\    doCover(x);
            \\    doAssume(x);
            \\}
            \\pub export fn proof_a() void { combo(ziguard.any(u8)); }
            ,
        },
        .{
            // Nested struct container helper assumes after cover.
            .want = "assumes after cover",
            .src =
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
            ,
        },
        .{
            // Local function alias and @call assume-after-cover bypasses.
            .want = "assumes after cover",
            .src =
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
            \\    @call(.auto, h, .{x});
            \\}
            ,
        },
        .{
            // Loop combining assume before cover.
            .want = "combines assume and cover inside loop",
            .src =
            \\const ziguard = @import("ziguard");
            \\pub const panic = ziguard.panic;
            \\pub export fn proof_a() void {
            \\    for (0..2) |_| {
            \\        const x = ziguard.any(u8);
            \\        // ASSUME(bound): Test bound.
            \\        ziguard.assume(x < 10);
            \\        ziguard.cover(x == 1);
            \\    }
            \\}
            ,
        },
        .{
            // Direct assume inside defer runs after cover at scope exit.
            .want = "assumes inside defer/errdefer",
            .src =
            \\const ziguard = @import("ziguard");
            \\pub const panic = ziguard.panic;
            \\pub export fn proof_a() void {
            \\    const x = ziguard.any(u8);
            \\    defer {
            \\        // ASSUME(bound): Test bound.
            \\        ziguard.assume(x < 10);
            \\    }
            \\    ziguard.cover(x == 1);
            \\}
            ,
        },
        .{
            // Transitive assuming helper inside defer runs after cover.
            .want = "assumes inside defer/errdefer",
            .src =
            \\const ziguard = @import("ziguard");
            \\pub const panic = ziguard.panic;
            \\fn helper(x: u8) void {
            \\    // ASSUME(bound): Test bound.
            \\    ziguard.assume(x < 10);
            \\}
            \\pub export fn proof_a() void {
            \\    const x = ziguard.any(u8);
            \\    defer helper(x);
            \\    ziguard.cover(x == 1);
            \\}
            ,
        },
        .{
            // Direct assume inside errdefer with cover.
            .want = "assumes inside defer/errdefer",
            .src =
            \\const ziguard = @import("ziguard");
            \\pub const panic = ziguard.panic;
            \\fn inner(x: u8) !void {
            \\    errdefer {
            \\        // ASSUME(bound): Test bound.
            \\        ziguard.assume(x < 10);
            \\    }
            \\    ziguard.cover(x == 1);
            \\}
            \\pub export fn proof_a() void { inner(ziguard.any(u8)) catch {}; }
            ,
        },
    };
    for (bad_cases) |tc| {
        const errs = try scanForTest(arena, tc.src);
        try std.testing.expectEqual(@as(usize, 1), errs.len);
        try std.testing.expect(std.mem.indexOf(u8, errs[0], tc.want) != null);
    }
}
