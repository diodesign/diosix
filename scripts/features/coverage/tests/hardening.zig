// Hardening regression tests for AstCache stability, selective/fn-granular
// reach, container-qualified `covered_fns`, Zig 0.17 `pub fn` forms, and
// production-reach / allowlist traps.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const cov = @import("../../coverage.zig");
const feat_model = @import("../../model.zig");
const proofs = @import("../../proofs.zig");

const StrMap = proofs.ast.StrMap;
const AssumeCounts = proofs.ast.AssumeCounts;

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

test "hardening: AstCache survives >= 16-file rehash without UAF or leaks" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const layout = testLayout();

    var sources: StrMap([:0]const u8) = .empty;
    const count: usize = 20;
    for (0..count) |i| {
        const path = try arena.print("hypervisor/c/m{d}.zig", .{i});
        const src: [:0]const u8 = if (i + 1 < count)
            try std.fmt.allocPrintSentinel(
                arena,
                "const next = @import(\"m{d}.zig\");\n" ++
                    "pub fn f() u32 {{ return next.f() + 1; }}\n",
                .{i + 1},
                0,
            )
        else
            "pub fn f() u32 { return 1; }\n";
        try sources.put(arena, path, src);
    }
    try sources.put(
        arena,
        "hypervisor/verify.zig",
        "pub const m0 = @import(\"c/m0.zig\");\n",
    );
    try sources.put(
        arena,
        "proofs/chain.zig",
        "const m0 = @import(\"hv\").m0;\n" ++
            "pub export fn proof_c() void { _ = m0.f(); }\n",
    );

    var cache = cov.graph.AstCache.init(gpa, &sources);
    defer cache.deinit();
    const res = try cov.graph.computeProofReach(
        arena,
        &cache,
        layout,
        "proofs",
        .{
            .id = "p-chain",
            .feature_id = "f",
            .tier = .fast,
            .root = "proofs/chain.zig",
            .imports = &.{.hv},
            .input_dirs = &.{"proofs"},
            .expected_harnesses = &.{"proof_c"},
        },
    );
    try std.testing.expect(res.reached.contains("hypervisor/c/m0.zig"));
    try std.testing.expect(res.reached.contains("hypervisor/c/m19.zig"));
}

test "hardening: ignores unused aliases, discards, barrels, and uncalled fns" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = std.testing;
    const layout = testLayout();

    var sources: StrMap([:0]const u8) = .empty;
    try sources.put(arena, "hypervisor/emulation/mod.zig",
        \\const std = @import("std");
        \\pub const Engine = @import("engine.zig").Engine;
        \\pub const ExitReason = Engine.ExitReason;
        \\pub const other = @import("other.zig");
    );
    try sources.put(arena, "hypervisor/emulation/engine.zig",
        \\pub const Engine = struct {
        \\    pub const ExitReason = enum { halt };
        \\    pub fn step() void {}
        \\};
    );
    try sources.put(arena, "hypervisor/emulation/other.zig",
        \\pub fn never() u32 { return 1; }
    );
    try sources.put(arena, "tools/libdiosix/src/lib.zig",
        \\const gov = @import("gov.zig");
        \\pub fn checkIoctlRc(rc: usize) bool { return rc == 0; }
        \\pub const Client = struct {
        \\    pub const seal = gov.seal;
        \\    pub fn open() void { gov.seal(); }
        \\};
    );
    try sources.put(arena, "tools/libdiosix/src/gov.zig",
        \\pub fn seal() void {}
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
        \\pub fn check() bool { return true; }
    );
    try sources.put(arena, "proofs/models/mod.zig",
        \\pub fn Wrap(comptime ctl: type) type {
        \\    _ = ctl;
        \\    return struct { pub fn noop() void {} };
        \\}
    );
    try sources.put(arena, "proofs/abi.zig",
        \\const lib = @import("libdiosix");
        \\const ctl = @import("ctl");
        \\const emu = @import("emulation");
        \\const W = @import("models").Wrap(ctl);
        \\const unused_dns = ctl.dns;
        \\const unused_pol = unused_dns.policy;
        \\const unused_exit = emu.ExitReason;
        \\pub export fn proof_abi() void {
        \\    _ = emu.other.never;
        \\    _ = unused_pol.check;
        \\    W.noop();
        \\    _ = lib.checkIoctlRc(0);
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
            .id = "p-abi",
            .feature_id = "f",
            .tier = .fast,
            .root = "proofs/abi.zig",
            .imports = &.{ .libdiosix, .ctl, .emulation, .models },
            .input_dirs = &.{"proofs"},
            .expected_harnesses = &.{"proof_abi"},
        },
    );
    try t.expect(res.reached.contains("tools/libdiosix/src/lib.zig"));
    try t.expect(!res.reached.contains("tools/libdiosix/src/gov.zig"));
    try t.expect(!res.reached.contains("tools/diosix-ctl/src/main.zig"));
    try t.expect(!res.reached.contains("tools/diosix-ctl/src/dns.zig"));
    try t.expect(!res.reached.contains("tools/diosix-ctl/src/dns/policy.zig"));
    try t.expect(!res.reached.contains("hypervisor/emulation/mod.zig"));
    try t.expect(!res.reached.contains("hypervisor/emulation/engine.zig"));
    try t.expect(!res.reached.contains("hypervisor/emulation/other.zig"));
}

test "hardening: container-qualified fns, extern/alias/generic forms, cycles" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = std.testing;

    // 1. StructA.init must NOT falsely credit StructB.init.
    const q_src =
        \\pub fn EventQueueCap(comptime cap: usize) type {
        \\    return struct {
        \\        n: usize = cap,
        \\        pub fn init(self: *@This()) void { self.reset(); }
        \\        pub fn reset(self: *@This()) void { self.n = 0; }
        \\    };
        \\}
        \\pub const EventQueue = EventQueueCap(4);
        \\pub fn PacketQueueCap(comptime cap: usize) type {
        \\    return struct {
        \\        n: usize = cap,
        \\        pub fn init(self: *@This()) void { self.reset(); }
        \\        pub fn reset(self: *@This()) void { self.n = 0; }
        \\    };
        \\}
    ;
    var q_tree = try std.zig.Ast.parse(gpa, q_src, .{ .mode = .zig });
    defer q_tree.deinit(gpa);
    var ext_refs: StrMap(void) = .empty;
    try ext_refs.put(arena, "EventQueue", {});
    try ext_refs.put(arena, "init", {});
    var bounds: StrMap(void) = .empty;
    try bounds.put(arena, "B1", {});

    var ok_errs: proofs.ast.ErrList = .empty;
    _ = try cov.fns.verifyProvedFile(arena, &q_tree, .{
        .path = "queues.zig",
        .disposition = .proved_bounded,
        .proof_ids = &.{"p"},
        .covered_fns = &.{ "EventQueueCap.init", "EventQueueCap.reset" },
        .deferred_fns = &.{
            .{ .name = "PacketQueueCap.init", .reason = "Pending." },
            .{ .name = "PacketQueueCap.reset", .reason = "Pending." },
        },
    }, &ext_refs, &bounds, .{ .arena = arena, .errs = &ok_errs });
    try t.expectEqual(@as(usize, 0), ok_errs.items.len);

    var bad_errs: proofs.ast.ErrList = .empty;
    _ = try cov.fns.verifyProvedFile(arena, &q_tree, .{
        .path = "queues.zig",
        .disposition = .proved_bounded,
        .proof_ids = &.{"p"},
        .covered_fns = &.{
            "EventQueueCap.init",
            "EventQueueCap.reset",
            "PacketQueueCap.init",
            "PacketQueueCap.reset",
        },
    }, &ext_refs, &bounds, .{ .arena = arena, .errs = &bad_errs });
    try t.expectEqual(@as(usize, 2), bad_errs.items.len);

    // 2. Extern fn, fn alias, multi-hop/outer/member/priv-generic containers,
    // conditional generic returns, and cycle termination.
    const forms_src =
        \\const CycA = CycB;
        \\const CycB = CycA;
        \\pub const CycOut = CycA;
        \\pub extern fn hw_run() void;
        \\fn privImpl() u32 { return 1; }
        \\const midAlias = privImpl;
        \\pub const current = midAlias;
        \\const A = struct { pub fn fromA() u32 { return 1; } };
        \\const B = A;
        \\pub const C = B;
        \\pub const NS = struct {
        \\    const OuterRef = struct { pub fn fromOuter() u32 { return 2; } };
        \\    pub const Exposed = OuterRef;
        \\};
        \\const Holder = struct {
        \\    pub const Inner = struct {
        \\        pub fn fromMember() u32 { return 3; }
        \\    };
        \\};
        \\pub const MemExposed = Holder.Inner;
        \\fn MakePriv(comptime T: type) type {
        \\    return struct { pub fn fromMake(x: T) T { return x; } };
        \\}
        \\pub const Made = MakePriv(u32);
        \\pub fn CondGen(comptime flag: bool) type {
        \\    return if (flag)
        \\        struct { pub fn branchThen() void {} }
        \\    else
        \\        blk: { break :blk struct { pub fn branchElse() void {} }; };
        \\}
    ;
    var f_tree = try std.zig.Ast.parse(gpa, forms_src, .{ .mode = .zig });
    defer f_tree.deinit(gpa);
    const extracted = try cov.fns.extractPubFns(arena, &f_tree);
    var names: StrMap(void) = .empty;
    for (extracted.pub_fns) |pf| try names.put(arena, pf.qual_name, {});
    try t.expect(names.contains("hw_run"));
    try t.expect(names.contains("current"));
    try t.expect(names.contains("C.fromA"));
    try t.expect(names.contains("NS.Exposed.fromOuter"));
    try t.expect(names.contains("MemExposed.fromMember"));
    try t.expect(names.contains("Made.fromMake"));
    try t.expect(names.contains("CondGen.branchThen"));
    try t.expect(names.contains("CondGen.branchElse"));

    // Body-less `pub extern fn` must be rejected in `covered_fns`.
    var ext_errs: proofs.ast.ErrList = .empty;
    var all_refs: StrMap(void) = .empty;
    try all_refs.put(arena, "hw_run", {});
    try all_refs.put(arena, "current", {});
    _ = try cov.fns.verifyProvedFile(arena, &f_tree, .{
        .path = "forms.zig",
        .disposition = .proved_bounded,
        .proof_ids = &.{"p"},
        .covered_fns = &.{ "hw_run", "current" },
    }, &all_refs, &bounds, .{ .arena = arena, .errs = &ext_errs });
    try t.expect(ext_errs.items.len >= 1);
}

test "hardening: computeProdReach guards, non-Zig proved, support_allowlist" {
    const gpa = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const t = std.testing;
    const layout = testLayout();

    var sources: StrMap([:0]const u8) = .empty;
    try sources.put(arena, "hypervisor/main.zig",
        \\const builtin = @import("builtin");
        \\const Backend = enum { native, mock, proof };
        \\const backend: Backend = .native;
        \\const dead_mem = @import("core/dead_mem.zig").deadFn;
        \\const sw = switch (backend) {
        \\    Backend.native => @import("core/live.zig"),
        \\    Backend.proof, Backend.mock => @import("core/sw_dead.zig"),
        \\};
        \\pub fn entry() void {
        \\    _ = sw.ok();
        \\    if (builtin.is_test) _ = @import("core/if_test.zig");
        \\    if (!builtin.is_test) _ = @import("core/if_live.zig")
        \\    else _ = @import("core/if_else_dead.zig");
        \\    if (backend == .proof) _ = @import("core/if_proof.zig");
        \\}
        \\test { _ = dead_mem(); }
    );
    try sources.put(
        arena,
        "hypervisor/core/live.zig",
        "pub fn ok() u32 { return 1; }\n",
    );
    try sources.put(arena, "hypervisor/core/if_live.zig", "pub const X = 1;\n");
    try sources.put(
        arena,
        "hypervisor/core/dead_mem.zig",
        "pub fn deadFn() void {}\n",
    );
    try sources.put(arena, "hypervisor/core/sw_dead.zig", "pub const X = 1;\n");
    try sources.put(arena, "hypervisor/core/if_test.zig", "pub const X = 1;\n");
    try sources.put(
        arena,
        "hypervisor/core/if_else_dead.zig",
        "pub const X = 1;\n",
    );
    try sources.put(
        arena,
        "hypervisor/core/if_proof.zig",
        "pub const X = 1;\n",
    );
    try sources.put(arena, "build.zig", "pub const B = 1;\n");

    var cache = cov.graph.AstCache.init(gpa, &sources);
    defer cache.deinit();
    const pr = try cov.graph.computeProdReach(
        arena,
        &cache,
        layout,
        &.{"build.zig"},
    );
    try t.expect(pr.contains("build.zig"));
    try t.expect(pr.contains("hypervisor/core/live.zig"));
    try t.expect(pr.contains("hypervisor/core/if_live.zig"));
    try t.expect(!pr.contains("hypervisor/core/dead_mem.zig"));
    try t.expect(!pr.contains("hypervisor/core/sw_dead.zig"));
    try t.expect(!pr.contains("hypervisor/core/if_test.zig"));
    try t.expect(!pr.contains("hypervisor/core/if_else_dead.zig"));
    try t.expect(!pr.contains("hypervisor/core/if_proof.zig"));

    // Non-Zig `.proved_*` and prod-wired `.zig` in `support_allowlist` fail.
    const manifest: feat_model.FeatureManifest = .{
        .roots = &.{"f"},
        .tracked_dirs = &.{},
        .tracked_files = &.{"build.zig"},
        .matrix_path = "docs/support-matrix.md",
        .checked_docs = &.{},
        .features = &.{.{
            .id = "f",
            .name = "F",
            .layer = .m_mode,
            .status = .active,
            .assurance = .bounded_proof,
            .files = &.{
                "hypervisor/main.zig",
                "hypervisor/core/live.zig",
                "driver/mod.c",
                "proofs/p.zig",
            },
            .summary = "F.",
            .docs = &.{"docs/r.md"},
        }},
    };
    const pm: proofs.ProofsManifest = .{
        .min_cbmc_version = "6.8.0",
        .proofs = &.{.{
            .id = "p1",
            .feature_id = "f",
            .tier = .fast,
            .root = "proofs/p.zig",
            .imports = &.{.hv},
            .input_dirs = &.{"proofs"},
            .expected_harnesses = &.{"proof_p"},
        }},
    };
    var docs: StrMap([]const feat_model.DocHeading) = .empty;
    var empty_a: StrMap(AssumeCounts) = .empty;
    const cm: cov.CoverageManifest = .{
        .report_path = "docs/verification-coverage.md",
        .support_allowlist = &.{"hypervisor/core/live.zig"},
        .files = &.{
            .{
                .path = "hypervisor/main.zig",
                .disposition = .deferred_provable,
                .stage = .stage2_zig_depth,
                .priority = .p0_tcb,
                .reason = "Pending.",
            },
            .{
                .path = "hypervisor/core/live.zig",
                .disposition = .deferred_provable,
                .stage = .stage2_zig_depth,
                .priority = .p0_tcb,
                .reason = "Pending.",
            },
            .{
                .path = "driver/mod.c",
                .disposition = .proved_bounded,
                .proof_ids = &.{"p1"},
                .pure_types = true,
            },
            .{
                .path = "proofs/p.zig",
                .disposition = .proof_harness,
            },
        },
    };
    const res = try cov.verify.verifyCoverageModel(
        gpa,
        arena,
        manifest,
        pm,
        layout,
        cm,
        &sources,
        &docs,
        &empty_a,
    );
    // Rejects prod-wired `.zig` in allowlist + non-Zig proved + pure_types.
    try t.expect(res.errors.len >= 3);
}
