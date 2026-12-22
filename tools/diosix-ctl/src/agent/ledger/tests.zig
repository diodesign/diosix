// Regression Tests for Ledger Budget Conservation & Concurrency (DSX-060/099).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const ledger = @import("../ledger.zig");

test "agent/ledger/tests: DSX-060 resetChildQuota rolls spent into parent" {
    const t = std.testing;
    const alloc = t.allocator;
    const p = ".zig-cache/test-dsx060-ledger.json";
    const lp = ".zig-cache/test-dsx060-ledger.json.lock";
    _ = linux.unlink(p);
    _ = linux.unlink(lp);
    defer {
        _ = linux.unlink(p);
        _ = linux.unlink(lp);
    }

    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();
    cfg.root_token_budget = 1000;
    cfg.root_cost_budget_micros = 20_000;

    // Grant 100% of root budget to CID 2 and settle full usage.
    _ = try ledger.grantChildQuota(alloc, null, &cfg, false, 2, .{
        .tokens = .{ .value = 1000 },
        .cost_micros = .{ .value = 20_000 },
        .max_thinking = .low,
    }, p);
    const res = try ledger.reserveInferenceAt(
        alloc,
        null,
        &cfg,
        false,
        2,
        .low,
        100,
        900,
        100,
        p,
    );
    _ = try ledger.settleInferenceWithCost(
        alloc,
        &cfg,
        res,
        100,
        900,
        20_000,
        p,
    );

    // Resetting CID 2 on restart must roll spent tokens/USD into parent spend.
    ledger.resetChildQuota(alloc, 2, p);
    const root_view = try ledger.queryQuotaView(
        alloc,
        null,
        &cfg,
        false,
        common.CID_PARENT,
        p,
    );
    try t.expectEqual(@as(u64, 1000), root_view.used_tokens);
    try t.expectEqual(@as(u64, 20_000), root_view.used_cost_micros);
    try t.expectEqual(@as(u64, 0), root_view.remaining_tokens);

    try t.expectError(error.QuotaExceeded, ledger.grantChildQuota(
        alloc,
        null,
        &cfg,
        false,
        2,
        .{ .tokens = .{ .value = 1 } },
        p,
    ));
    try t.expectError(error.QuotaExceeded, ledger.grantChildQuota(
        alloc,
        null,
        &cfg,
        false,
        3,
        .{ .cost_micros = .{ .value = 1 } },
        p,
    ));
}

test "agent/ledger/tests: DSX-099 reservation IDs & lowered node ceiling" {
    const t = std.testing;
    const alloc = t.allocator;
    const p = ".zig-cache/test-dsx099-ledger.json";
    const lp = ".zig-cache/test-dsx099-ledger.json.lock";
    _ = linux.unlink(p);
    _ = linux.unlink(lp);
    defer {
        _ = linux.unlink(p);
        _ = linux.unlink(lp);
    }

    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();
    cfg.root_token_budget = 5000;
    cfg.root_cost_budget_micros = 100_000;

    _ = try ledger.grantChildQuota(alloc, null, &cfg, false, 2, .{
        .tokens = .{ .value = 2000 },
        .cost_micros = .{ .value = 50_000 },
        .max_thinking = .low,
        .rpm_limit = 10,
    }, p);

    // Request 1 starts at t=100 (expires t=400); Request 2 at t=200 (exp 500).
    const r1 = try ledger.reserveInferenceAt(
        alloc,
        null,
        &cfg,
        false,
        2,
        .low,
        100,
        200,
        100,
        p,
    );
    const r2 = try ledger.reserveInferenceAt(
        alloc,
        null,
        &cfg,
        false,
        2,
        .low,
        100,
        400,
        200,
        p,
    );
    try t.expect(r1.reserve_id != r2.reserve_id);

    // At t=450 (>400, <=500), Request 3 expires ONLY r1, keeping r2 (500 tok).
    const r3 = try ledger.reserveInferenceAt(
        alloc,
        null,
        &cfg,
        false,
        2,
        .low,
        50,
        50,
        450,
        p,
    );
    // Late settlement of expired r1 must NOT subtract from r2 or r3 reserved!
    _ = try ledger.settleInferenceWithCost(alloc, &cfg, r1, 100, 150, null, p);
    const v = try ledger.queryQuotaView(alloc, null, &cfg, false, 2, p);
    try t.expectEqual(@as(u64, 600), v.reserved_tokens); // r2 (500) + r3 (100)
    try t.expectEqual(@as(u64, 250), v.used_tokens);
    ledger.abortInference(alloc, r2, p);
    ledger.abortInference(alloc, r3, p);

    // Lowered parent self_max_tokens must immediately cap child reserves.
    {
        var ml = try ledger.store.readManagedLedger(alloc, p);
        defer ml.deinit(alloc);
        ml.state.self_max_tokens = 300;
        try ledger.store.writeManagedLedger(alloc, &ml, p);
    }
    try t.expectError(error.QuotaExceeded, ledger.reserveInferenceAt(
        alloc,
        null,
        &cfg,
        false,
        2,
        .low,
        50,
        50,
        300,
        p,
    ));
}
