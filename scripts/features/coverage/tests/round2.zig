// Round 2 hardening tests: whole-file upgrade, multi-hop barrel chains,
// unused-alias/caller_syms isolation, container member fn aliases, and
// comptime/chained prod-reach guards.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const cov = @import("../../coverage.zig");
const proofs = @import("../../proofs.zig");

const StrMap = proofs.ast.StrMap;

fn testLayout() cov.LayoutRoots {
    return .{
        .modules = .{
            .hypervisor_root = "hypervisor/main.zig",
            .interface_root = "hypervisor/interface/lib.zig",
            .emulation_root = "hypervisor/emulation/mod.zig",
            .metadata_root = "hypervisor/core/metadata.zig",
            .libdiosix_root = "tools/libdiosix/src/lib.zig",
            .libdiosix_c_abi = "tools/libdiosix/src/c_abi.zig",
            .ctl_root = "tools/diosix-ctl/src/main.zig",
        },
        .guest_shim = .{
            .root_source = "tools/guest-shim/src/main.zig",
        },
        .verify = .{
            .hypervisor_verify_root = "hypervisor/verify.zig",
            .shim_verify_root = "tools/guest-shim/src/verify.zig",
            .models_verify_root = "proofs/models/mod.zig",
        },
    };
}

test "round2: whole-file upgrade clears stale active spans" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = std.testing;
    const layout = testLayout();

    var sources: StrMap([:0]const u8) = .empty;
    try sources.put(arena, "hypervisor/verify.zig",
        \\pub const s = @import("core/s.zig");
        \\pub const caller = @import("core/caller.zig");
    );
    try sources.put(arena, "hypervisor/core/helper.zig",
        \\pub fn doInit() u32 { return 7; }
    );
    try sources.put(arena, "hypervisor/core/s.zig",
        \\const helper = @import("helper.zig");
        \\pub const CONST: u32 = 1;
        \\x: u32 = 0,
        \\pub fn init() @This() { return .{ .x = helper.doInit() }; }
    );
    try sources.put(arena, "hypervisor/core/caller.zig",
        \\const S = @import("s.zig");
        \\pub fn make() u32 {
        \\    const v: S = S.init();
        \\    return v.x;
        \\}
    );
    try sources.put(arena, "proofs/up.zig",
        \\const s = @import("hv").s;
        \\const caller = @import("hv").caller;
        \\pub export fn proof_up() void {
        \\    _ = s.CONST + caller.make();
        \\}
    );

    var cache = cov.graph.AstCache.init(gpa, &sources);
    defer cache.deinit();
    const res = try cov.graph.computeProofReach(
        arena,
        &cache,
        layout,
        "proofs",
        .{
            .id = "p-up",
            .feature_id = "f",
            .tier = .fast,
            .root = "proofs/up.zig",
            .imports = &.{.hv},
            .input_dirs = &.{"proofs"},
            .expected_harnesses = &.{"proof_up"},
        },
    );
    try t.expect(res.reached.contains("hypervisor/core/helper.zig"));
    const hrefs = res.ext_refs.get("hypervisor/core/helper.zig").?;
    try t.expect(hrefs.contains("doInit"));
}

test "round2: multi-hop chains, unused-alias skip, and caller_syms isolation" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = std.testing;
    const layout = testLayout();

    var sources: StrMap([:0]const u8) = .empty;
    try sources.put(arena, "hypervisor/interface/lib.zig",
        \\pub const sbi = @import("sbi.zig");
    );
    try sources.put(arena, "hypervisor/interface/sbi.zig",
        \\pub const governance = @import("sbi/governance.zig");
        \\pub const other = @import("sbi/other.zig");
    );
    try sources.put(arena, "hypervisor/interface/sbi/governance.zig",
        \\pub fn pack() u64 { return 1; }
    );
    try sources.put(arena, "hypervisor/interface/sbi/other.zig",
        \\pub fn skipMe() u64 { return 2; }
    );
    try sources.put(arena, "tools/diosix-ctl/src/main.zig",
        \\pub const dns = @import("dns.zig");
        \\pub fn main() void {}
    );
    try sources.put(arena, "tools/diosix-ctl/src/dns.zig",
        \\pub const policy = @import("dns/policy.zig");
        \\pub fn cmdDns() void {}
    );
    try sources.put(arena, "tools/diosix-ctl/src/dns/policy.zig",
        \\const secret = @import("secret.zig");
        \\pub fn check() bool { return true; }
        \\pub fn myRenamed() bool { return true; }
        \\pub fn uncalledTop() void { _ = secret.leak(); }
        \\pub const Box = struct {
        \\    pub fn dormant() void {
        \\        const Nested = struct { pub fn inner() void {} };
        \\        Nested.inner();
        \\    }
        \\};
    );
    try sources.put(arena, "tools/diosix-ctl/src/dns/secret.zig",
        \\pub fn leak() u32 { return 9; }
    );
    try sources.put(arena, "proofs/hops.zig",
        \\const gov = @import("interface").sbi.governance;
        \\const pol = @import("ctl").dns.policy;
        \\const renamed = pol.myRenamed;
        \\const unused_ptr = &pol.uncalledTop;
        \\const hop1 = pol.uncalledTop;
        \\const hop2 = hop1;
        \\const BoxAlias = pol.Box;
        \\const unused_dormant = BoxAlias.dormant;
        \\const unused_nested = pol.Box.dormant;
        \\fn uncalledTop() void {}
        \\pub export fn proof_hops() void {
        \\    uncalledTop();
        \\    _ = gov.pack();
        \\    _ = pol.check();
        \\    _ = renamed();
        \\}
    );

    var cache = cov.graph.AstCache.init(gpa, &sources);
    defer cache.deinit();
    const res = try cov.graph.computeProofReach(
        arena,
        &cache,
        layout,
        "proofs",
        .{
            .id = "p-hops",
            .feature_id = "f",
            .tier = .fast,
            .root = "proofs/hops.zig",
            .imports = &.{ .interface, .ctl },
            .input_dirs = &.{"proofs"},
            .expected_harnesses = &.{"proof_hops"},
        },
    );
    // Multi-hop chains reach targets without falsely reaching barrels/siblings.
    try t.expect(
        res.reached.contains("hypervisor/interface/sbi/governance.zig"),
    );
    try t.expect(!res.reached.contains("hypervisor/interface/lib.zig"));
    try t.expect(!res.reached.contains("hypervisor/interface/sbi.zig"));
    try t.expect(!res.reached.contains("hypervisor/interface/sbi/other.zig"));
    try t.expect(res.reached.contains("tools/diosix-ctl/src/dns/policy.zig"));
    try t.expect(!res.reached.contains("tools/diosix-ctl/src/main.zig"));
    try t.expect(!res.reached.contains("tools/diosix-ctl/src/dns.zig"));
    // `caller_syms` ("uncalledTop") did NOT activate policy.zig's uncalledTop.
    try t.expect(!res.reached.contains("tools/diosix-ctl/src/dns/secret.zig"));

    const pol_refs = res.ext_refs.get("tools/diosix-ctl/src/dns/policy.zig").?;
    // Renamed alias used by proof IS credited via active_decls union.
    try t.expect(pol_refs.contains("myRenamed"));
    // Unused nested alias is skipped and NOT credited.
    try t.expect(!pol_refs.contains("dormant"));
}

test "round2: member fn aliases, block/if containers, and comptime guards" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = std.testing;
    const layout = testLayout();

    const src =
        \\const Impl = struct {
        \\    fn hidden() u32 { return 1; }
        \\    pub const pub_alias = hidden;
        \\};
        \\pub const exported = Impl.hidden;
        \\pub const chained = Impl.pub_alias;
        \\const Holder = struct {
        \\    const Priv = struct { pub fn innerFn() void {} };
        \\    pub const Exposed = Priv;
        \\};
        \\pub const OutHolder = Holder.Exposed;
        \\fn privA() u32 { return 1; }
        \\fn privB() u32 { return 2; }
        \\pub const chosen = if (true) privA else privB;
        \\pub const BlkS = blk: {
        \\    const LocalS = struct {
        \\        pub fn fromBlk() void {
        \\            const Ignored = struct { pub fn bad() void {} };
        \\            _ = inner: { break :inner Ignored; };
        \\        }
        \\    };
        \\    break :blk LocalS;
        \\};
        \\pub const CondS = if (true)
        \\    struct { pub fn fromThen() void {} }
        \\else
        \\    struct { pub fn fromElse() void {} };
    ;
    var tree = try std.zig.Ast.parse(gpa, src, .{ .mode = .zig });
    defer tree.deinit(gpa);
    const ex = try cov.fns.extractPubFns(arena, &tree);
    var names: StrMap(void) = .empty;
    for (ex.pub_fns) |pf| try names.put(arena, pf.qual_name, {});
    try t.expect(names.contains("exported"));
    try t.expect(names.contains("chained"));
    try t.expect(names.contains("OutHolder.innerFn"));
    try t.expect(names.contains("chosen"));
    try t.expect(names.contains("BlkS.fromBlk"));
    try t.expect(!names.contains("BlkS.bad"));
    try t.expect(names.contains("CondS.fromThen"));
    try t.expect(names.contains("CondS.fromElse"));

    var sources: StrMap([:0]const u8) = .empty;
    try sources.put(arena, "hypervisor/main.zig",
        \\const builtin = @import("builtin");
        \\const hal = struct {
        \\    pub const backend: enum { native, proof } = .native;
        \\};
        \\const ch_mod = @import("core/chained_dead.zig");
        \\const ch_fn = ch_mod.run;
        \\pub fn entry() void {
        \\    if (comptime builtin.is_test) _ = @import("core/ct_test.zig");
        \\    if (comptime hal.backend == .proof) {
        \\        _ = @import("core/ct_proof.zig");
        \\    }
        \\    if (comptime !builtin.is_test) _ = @import("core/ct_live.zig")
        \\    else _ = @import("core/ct_else.zig");
        \\}
        \\test { ch_fn(); }
    );
    try sources.put(arena, "hypervisor/core/ct_live.zig", "pub const X = 1;\n");
    try sources.put(arena, "hypervisor/core/ct_test.zig", "pub const X = 1;\n");
    try sources.put(
        arena,
        "hypervisor/core/ct_proof.zig",
        "pub const X = 1;\n",
    );
    try sources.put(arena, "hypervisor/core/ct_else.zig", "pub const X = 1;\n");
    try sources.put(
        arena,
        "hypervisor/core/chained_dead.zig",
        "pub fn run() void {}\n",
    );

    var cache = cov.graph.AstCache.init(gpa, &sources);
    defer cache.deinit();
    const pr = try cov.graph.computeProdReach(arena, &cache, layout, &.{});
    try t.expect(pr.contains("hypervisor/core/ct_live.zig"));
    try t.expect(!pr.contains("hypervisor/core/ct_test.zig"));
    try t.expect(!pr.contains("hypervisor/core/ct_proof.zig"));
    try t.expect(!pr.contains("hypervisor/core/ct_else.zig"));
    try t.expect(!pr.contains("hypervisor/core/chained_dead.zig"));
}

test "round4: lexical alias scoping, recursive generics, and branch merging" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = std.testing;
    const layout = testLayout();

    // 1. Lexical scoping prevents inactive container aliases from leaking into
    // unrelated active functions or proof harnesses with same variable name.
    var sources: StrMap([:0]const u8) = .empty;
    try sources.put(arena, "tools/libdiosix/src/lib.zig",
        \\const gov = @import("gov.zig");
        \\pub fn checkIoctlRc(seal: usize) bool { return seal == 0; }
        \\pub const Client = struct {
        \\    pub const seal = gov.seal;
        \\    pub fn open() void { gov.seal(); }
        \\};
    );
    try sources.put(arena, "tools/libdiosix/src/gov.zig",
        \\pub fn seal() void {}
    );
    try sources.put(arena, "proofs/lex.zig",
        \\const lib = @import("libdiosix");
        \\const Unused = struct {
        \\    const x = lib.Client.seal;
        \\};
        \\pub export fn proof_lex() void {
        \\    const x: usize = 0;
        \\    _ = lib.checkIoctlRc(x);
        \\}
    );
    var cache = cov.graph.AstCache.init(gpa, &sources);
    defer cache.deinit();
    const res = try cov.graph.computeProofReach(
        arena,
        &cache,
        layout,
        "proofs",
        .{
            .id = "p-lex",
            .feature_id = "f",
            .tier = .fast,
            .root = "proofs/lex.zig",
            .imports = &.{.libdiosix},
            .input_dirs = &.{"proofs"},
            .expected_harnesses = &.{"proof_lex"},
        },
    );
    try t.expect(res.reached.contains("tools/libdiosix/src/lib.zig"));
    try t.expect(!res.reached.contains("tools/libdiosix/src/gov.zig"));

    // 2. Recursive private generic terminates cleanly; `Holder.Alias` -> `pub`
    // target resolves; comptime + nested control-flow block decls resolve;
    // multi-branch `extern` + Zig `pub fn` merge preserves `is_extern_proto`.
    const fn_src =
        \\fn Rec(comptime n: usize) type {
        \\    if (n == 0) return struct { pub fn base() void {} };
        \\    return Rec(n - 1);
        \\}
        \\pub const RecT = comptime Rec(3);
        \\const Holder = struct {
        \\    pub const Target = struct { pub fn secret() u32 { return 1; } };
        \\    pub const Alias = Target;
        \\};
        \\pub const OutAlias = Holder.Alias;
        \\pub fn NestedIfGen(comptime c: bool) type {
        \\    if (c) {
        \\        const Local = struct { pub fn innerOk() void {} };
        \\        return Local;
        \\    }
        \\    return struct {};
        \\}
        \\pub fn MixedExtern(comptime c: bool) type {
        \\    return if (c)
        \\        struct { pub extern fn op() void; }
        \\    else
        \\        struct { pub fn op() void {} };
        \\}
    ;
    var tree = try std.zig.Ast.parse(gpa, fn_src, .{ .mode = .zig });
    defer tree.deinit(gpa);
    const ex = try cov.fns.extractPubFns(arena, &tree);
    var names: StrMap(bool) = .empty;
    for (ex.pub_fns) |pf| {
        try names.put(arena, pf.qual_name, pf.is_extern_proto);
    }
    try t.expect(names.contains("RecT.base"));
    try t.expect(names.contains("OutAlias.secret"));
    try t.expect(names.contains("NestedIfGen.innerOk"));
    try t.expectEqual(true, names.get("MixedExtern.op").?);

    // 3. Sibling if/else blocks declaring the same local name never overwrite
    // each other (for both returned containers and extern/Zig fn aliases).
    const sib_src =
        \\extern fn hw_op() void;
        \\fn fallback_op() void {}
        \\pub fn SelectImpl(comptime fast: bool) type {
        \\    if (fast) {
        \\        const Impl = struct { pub fn runFast() void {} };
        \\        return Impl;
        \\    } else {
        \\        const Impl = struct { pub fn runSlow() void {} };
        \\        return Impl;
        \\    }
        \\}
        \\pub const pickOp = blk: {
        \\    if (true) {
        \\        const f = hw_op;
        \\        break :blk f;
        \\    } else {
        \\        const f = fallback_op;
        \\        break :blk f;
        \\    }
        \\};
    ;
    var sib_tree = try std.zig.Ast.parse(gpa, sib_src, .{ .mode = .zig });
    defer sib_tree.deinit(gpa);
    const sib_ex = try cov.fns.extractPubFns(arena, &sib_tree);
    var sib_names: StrMap(bool) = .empty;
    for (sib_ex.pub_fns) |pf| {
        try sib_names.put(arena, pf.qual_name, pf.is_extern_proto);
    }
    try t.expect(sib_names.contains("SelectImpl.runFast"));
    try t.expect(sib_names.contains("SelectImpl.runSlow"));
    try t.expectEqual(true, sib_names.get("pickOp").?);

    // `pickOp` must be rejected in `covered_fns` because one branch is extern.
    var ext_refs: StrMap(void) = .empty;
    try ext_refs.put(arena, "pickOp", {});
    try ext_refs.put(arena, "SelectImpl", {});
    try ext_refs.put(arena, "runFast", {});
    try ext_refs.put(arena, "runSlow", {});
    var bounds: StrMap(void) = .empty;
    var errs: proofs.ast.ErrList = .empty;
    _ = try cov.fns.verifyProvedFile(arena, &sib_tree, .{
        .path = "sib.zig",
        .disposition = .proved_bounded,
        .proof_ids = &.{"p"},
        .covered_fns = &.{
            "SelectImpl.runFast",
            "SelectImpl.runSlow",
            "pickOp",
        },
    }, &ext_refs, &bounds, .{ .arena = arena, .errs = &errs });
    try t.expectEqual(@as(usize, 1), errs.items.len);
}
