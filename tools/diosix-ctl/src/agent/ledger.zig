// Conserved Token, Micro-USD Cost, Thinking Tier, and Rate Enforcement.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../api.zig");
const cfg_mod = @import("config.zig");
const common = @import("../common.zig");
pub const grant = @import("ledger/grant.zig");
pub const store = @import("ledger/store.zig");

const ThinkingLevel = cfg_mod.ThinkingLevel;
pub const ChildQuotaEntry = store.ChildQuotaEntry;
pub const LedgerState = store.LedgerState;
pub const Reservation = store.Reservation;
pub const UsageSummary = store.UsageSummary;
pub const QuotaView = store.QuotaView;
pub const ParsedAmount = store.ParsedAmount;
pub const ChildGrantReq = store.ChildGrantReq;
pub const ManagedLedger = store.ManagedLedger;
pub const nowUnixSec = store.nowUnixSec;
pub const parseTokenAmount = store.parseTokenAmount;
pub const parseUsdToMicros = store.parseUsdToMicros;
pub const resetChildQuota = store.resetChildQuota;
pub const queryQuotaView = store.queryQuotaView;
pub const queryLocalQuotaHttp = store.queryLocalQuotaHttp;

pub const resolveTier = store.parse.resolveTier;
const checkAndBumpWindow = store.parse.checkAndBumpWindow;

pub fn reserveInference(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    has_parent: bool,
    caller_cid: usize,
    req_thinking: ?ThinkingLevel,
    est_in_tok: u64,
    max_out_tok: u32,
    custom_path: ?[]const u8,
) !Reservation {
    return reserveInferenceAt(
        allocator,
        client,
        cfg,
        has_parent,
        caller_cid,
        req_thinking,
        est_in_tok,
        max_out_tok,
        nowUnixSec(),
        custom_path,
    );
}

pub fn reserveInferenceAt(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    has_parent: bool,
    caller_cid: usize,
    req_thinking: ?ThinkingLevel,
    est_in_tok: u64,
    max_out_tok: u32,
    now_sec: i64,
    custom_path: ?[]const u8,
) !Reservation {
    var lk = try store.acquireLock(allocator, custom_path);
    defer lk.release();
    var ml = try store.readManagedLedger(allocator, custom_path);
    defer ml.deinit(allocator);
    try store.syncNodeCeiling(allocator, &ml, client, cfg, has_parent);

    ml.recoverStale(now_sec);

    const res_tok = est_in_tok +| @as(u64, max_out_tok);
    const node_max_lvl =
        cfg_mod.parseThinkingLevel(ml.state.self_max_thinking) orelse .low;
    const zero_cost_prov = (cfg.resolved_provider == .local);

    if (caller_cid == common.CID_PARENT) {
        const eff_lvl = try resolveTier(
            req_thinking,
            node_max_lvl,
            cfg.default_thinking,
        );
        const child_tok_only = has_parent and
            ml.state.self_max_tokens > 0 and
            ml.state.self_max_cost_micros == 0;
        const res_cost = if (child_tok_only)
            0
        else
            cfg.computeCostMicros(eff_lvl, est_in_tok, max_out_tok);
        const kids = ml.sumOtherChildren(0);
        const used_tok = ml.state.self_used_tokens +|
            ml.state.self_reserved_tokens +| kids.tok;
        const used_cost = ml.state.self_used_cost_micros +|
            ml.state.self_reserved_cost_micros +| kids.cost;
        const cost_over = !zero_cost_prov and !child_tok_only and
            (ml.state.self_max_cost_micros == 0 or
                used_cost +| res_cost > ml.state.self_max_cost_micros);
        if (ml.state.self_max_tokens == 0 or
            used_tok +| res_tok > ml.state.self_max_tokens or cost_over)
        {
            return error.QuotaExceeded;
        }
        try checkAndBumpWindow(
            &ml.state.window_min,
            &ml.state.window_reqs,
            &ml.state.window_tokens,
            now_sec,
            ml.state.rpm_limit,
            ml.state.tpm_limit,
            res_tok,
        );
        const rid = try ml.addInflight(
            allocator,
            common.CID_PARENT,
            res_tok,
            res_cost,
            now_sec +| store.STALE_RESERVE_SEC,
        );
        ml.state.last_reserve_sec = now_sec;
        try store.writeManagedLedger(allocator, &ml, custom_path);
        return .{
            .caller_cid = caller_cid,
            .thinking = eff_lvl,
            .reserved_tokens = res_tok,
            .reserved_cost_micros = res_cost,
            .window_min = ml.state.window_min,
            .global_window_min = ml.state.window_min,
            .reserve_id = rid,
        };
    }

    const c = ml.findChildMut(caller_cid) orelse return error.QuotaExceeded;
    if (c.max_tokens == 0 or (!zero_cost_prov and c.max_cost_micros == 0)) {
        return error.QuotaExceeded;
    }

    const c_max_lvl = cfg_mod.parseThinkingLevel(c.max_thinking) orelse .low;
    const bound_lvl: ThinkingLevel = @fromBackingInt(@intCast(
        @min(@backingInt(c_max_lvl), @backingInt(node_max_lvl)),
    ));
    const eff_lvl = try resolveTier(
        req_thinking,
        bound_lvl,
        cfg.default_thinking,
    );
    const res_cost = cfg.computeCostMicros(eff_lvl, est_in_tok, max_out_tok);
    const child_cost_over = !zero_cost_prov and
        (c.used_cost_micros +| c.reserved_cost_micros +| res_cost >
            c.max_cost_micros);
    // DSX-099: also enforce node self_max_* ceilings on active child reserves.
    const tot = ml.sumAllSpend();
    const child_tok_only = has_parent and
        ml.state.self_max_tokens > 0 and
        ml.state.self_max_cost_micros == 0;
    const node_cost_over = !zero_cost_prov and !child_tok_only and
        (ml.state.self_max_cost_micros == 0 or
            tot.cost +| res_cost > ml.state.self_max_cost_micros);
    if (c.used_tokens +| c.reserved_tokens +| res_tok > c.max_tokens or
        child_cost_over or ml.state.self_max_tokens == 0 or
        tot.tok +| res_tok > ml.state.self_max_tokens or node_cost_over)
    {
        return error.QuotaExceeded;
    }
    try checkAndBumpWindow(
        &c.window_min,
        &c.window_reqs,
        &c.window_tokens,
        now_sec,
        c.rpm_limit,
        c.tpm_limit,
        res_tok,
    );
    try checkAndBumpWindow(
        &ml.state.window_min,
        &ml.state.window_reqs,
        &ml.state.window_tokens,
        now_sec,
        ml.state.rpm_limit,
        ml.state.tpm_limit,
        res_tok,
    );
    c.last_reserve_sec = now_sec;
    const rid = try ml.addInflight(
        allocator,
        caller_cid,
        res_tok,
        res_cost,
        now_sec +| store.STALE_RESERVE_SEC,
    );
    try store.writeManagedLedger(allocator, &ml, custom_path);
    return .{
        .caller_cid = caller_cid,
        .thinking = eff_lvl,
        .reserved_tokens = res_tok,
        .reserved_cost_micros = res_cost,
        .window_min = c.window_min,
        .global_window_min = ml.state.window_min,
        .reserve_id = rid,
    };
}

pub fn settleInferenceWithCost(
    allocator: std.mem.Allocator,
    cfg: *const cfg_mod.AgentConfig,
    res: Reservation,
    actual_in_tok: u64,
    actual_out_tok: u64,
    actual_cost_micros_opt: ?u64,
    custom_path: ?[]const u8,
) !UsageSummary {
    var lk = try store.acquireLock(allocator, custom_path);
    defer lk.release();
    var ml = try store.readManagedLedger(allocator, custom_path);
    defer ml.deinit(allocator);

    const actual_tok = actual_in_tok +| actual_out_tok;
    const actual_cost = if (cfg.resolved_provider == .local)
        0
    else
        (actual_cost_micros_opt orelse cfg.computeCostMicros(
            res.thinking,
            actual_in_tok,
            actual_out_tok,
        ));

    if (res.caller_cid == common.CID_PARENT) {
        if (res.reserve_id != 0) {
            _ = ml.releaseInflight(common.CID_PARENT, res.reserve_id);
        } else {
            ml.state.self_reserved_tokens -|= res.reserved_tokens;
            ml.state.self_reserved_cost_micros -|= res.reserved_cost_micros;
        }
        ml.state.self_used_tokens +|= actual_tok;
        ml.state.self_used_cost_micros +|= actual_cost;
        if (ml.state.window_min == res.global_window_min and
            res.reserved_tokens > actual_tok)
        {
            ml.state.window_tokens -|= (res.reserved_tokens - actual_tok);
        }
        try store.writeManagedLedger(allocator, &ml, custom_path);
        const kids = ml.sumOtherChildren(0);
        return .{
            .input_tokens = actual_in_tok,
            .output_tokens = actual_out_tok,
            .total_tokens = actual_tok,
            .cost_micros_usd = actual_cost,
            .remaining_tokens = ml.state.self_max_tokens -|
                (ml.state.self_used_tokens +| ml.state.self_reserved_tokens +|
                    kids.tok),
            .remaining_cost_micros_usd = ml.state.self_max_cost_micros -|
                (ml.state.self_used_cost_micros +|
                    ml.state.self_reserved_cost_micros +| kids.cost),
        };
    }

    if (res.reserve_id != 0) {
        _ = ml.releaseInflight(res.caller_cid, res.reserve_id);
    } else if (ml.findChildMut(res.caller_cid)) |c0| {
        c0.reserved_tokens -|= res.reserved_tokens;
        c0.reserved_cost_micros -|= res.reserved_cost_micros;
    }
    const c = ml.findChildMut(res.caller_cid) orelse
        return error.ChildNotFound;
    c.used_tokens +|= actual_tok;
    c.used_cost_micros +|= actual_cost;
    if (c.window_min == res.window_min and res.reserved_tokens > actual_tok) {
        c.window_tokens -|= (res.reserved_tokens - actual_tok);
    }
    if (ml.state.window_min == res.global_window_min and
        res.reserved_tokens > actual_tok)
    {
        ml.state.window_tokens -|= (res.reserved_tokens - actual_tok);
    }
    try store.writeManagedLedger(allocator, &ml, custom_path);
    return .{
        .input_tokens = actual_in_tok,
        .output_tokens = actual_out_tok,
        .total_tokens = actual_tok,
        .cost_micros_usd = actual_cost,
        .remaining_tokens = c.max_tokens -|
            (c.used_tokens +| c.reserved_tokens),
        .remaining_cost_micros_usd = c.max_cost_micros -|
            (c.used_cost_micros +| c.reserved_cost_micros),
    };
}

pub fn settleInference(
    allocator: std.mem.Allocator,
    cfg: *const cfg_mod.AgentConfig,
    res: Reservation,
    actual_in_tok: u64,
    actual_out_tok: u64,
    custom_path: ?[]const u8,
) !UsageSummary {
    return settleInferenceWithCost(
        allocator,
        cfg,
        res,
        actual_in_tok,
        actual_out_tok,
        null,
        custom_path,
    );
}

pub fn abortInference(
    allocator: std.mem.Allocator,
    res: Reservation,
    custom_path: ?[]const u8,
) void {
    var lk = store.acquireLock(allocator, custom_path) catch return;
    defer lk.release();
    var ml = store.readManagedLedger(allocator, custom_path) catch return;
    defer ml.deinit(allocator);
    if (res.reserve_id != 0) {
        _ = ml.releaseInflight(res.caller_cid, res.reserve_id);
    } else if (res.caller_cid == common.CID_PARENT) {
        ml.state.self_reserved_tokens -|= res.reserved_tokens;
        ml.state.self_reserved_cost_micros -|= res.reserved_cost_micros;
    } else if (ml.findChildMut(res.caller_cid)) |c| {
        c.reserved_tokens -|= res.reserved_tokens;
        c.reserved_cost_micros -|= res.reserved_cost_micros;
    }
    store.writeManagedLedger(allocator, &ml, custom_path) catch {};
}

pub const grantChildQuota = grant.grantChildQuota;

test "agent/ledger: conservation, zero default, reserve and settle" {
    _ = grant;
    _ = store;
    _ = @import("ledger/tests.zig");
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const alloc = t.allocator;

    const path = ".zig-cache/test-gw-ledger.json";
    const lock_path = ".zig-cache/test-gw-ledger.json.lock";
    var pz: [common.MAX_PATH_LEN]u8 = undefined;
    var lzp: [common.MAX_PATH_LEN]u8 = undefined;
    const pzs = common.toPathZ(path, &pz).?;
    const lzps = common.toPathZ(lock_path, &lzp).?;
    _ = linux.unlink(pzs.ptr);
    defer _ = linux.unlink(pzs.ptr);
    defer _ = linux.unlink(lzps.ptr);

    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();
    cfg.root_token_budget = 5000;
    cfg.root_cost_budget_micros = 100_000;

    try t.expectError(error.QuotaExceeded, reserveInferenceAt(
        alloc,
        null,
        &cfg,
        false,
        2,
        .low,
        10,
        100,
        50,
        path,
    ));
    const granted = try grantChildQuota(alloc, null, &cfg, false, 2, .{
        .tokens = .{ .value = 4096 },
        .cost_micros = .{ .value = 50_000 },
        .max_thinking = .low,
        .rpm_limit = 1,
    }, path);
    try t.expectEqualStrings("low", granted.max_thinking);
    const granted2 = try grantChildQuota(alloc, null, &cfg, false, 2, .{
        .tokens = .{ .is_delta = true, .value = 0 },
    }, path);
    try t.expectEqualStrings("low", granted2.max_thinking);
    try t.expectError(error.QuotaExceeded, grantChildQuota(
        alloc,
        null,
        &cfg,
        false,
        3,
        .{ .tokens = .{ .value = 1000 }, .cost_micros = .{ .value = 10_000 } },
        path,
    ));
    try t.expectError(error.ThinkingTierDenied, reserveInferenceAt(
        alloc,
        null,
        &cfg,
        false,
        2,
        .high,
        10,
        100,
        59,
        path,
    ));
    // Test elapsed 60s RPM window across :00 minute boundary (59 -> 61 -> 119).
    const res = try reserveInferenceAt(
        alloc,
        null,
        &cfg,
        false,
        2,
        .low,
        10,
        100,
        59,
        path,
    );
    try t.expectError(error.RateLimited, reserveInferenceAt(
        alloc,
        null,
        &cfg,
        false,
        2,
        .low,
        10,
        100,
        61,
        path,
    ));
    const sum = try settleInference(alloc, &cfg, res, 12, 20, path);
    try t.expectEqual(@as(u64, 32), sum.total_tokens);
    try t.expect(sum.cost_micros_usd > 0);
    try t.expectEqual(@as(u64, 4064), sum.remaining_tokens);

    const res2 = try reserveInferenceAt(
        alloc,
        null,
        &cfg,
        false,
        2,
        null,
        10,
        50,
        119,
        path,
    );
    abortInference(alloc, res2, path);
    const view = try queryQuotaView(alloc, null, &cfg, false, 2, path);
    try t.expectEqual(@as(u64, 0), view.reserved_tokens);
    try t.expectEqual(@as(u64, 32), view.used_tokens);

    // Token-only grant on OpenRouter is rejected; allowed on .local ($0 cost).
    const lpath = ".zig-cache/test-local-ledger.json";
    const llpath = ".zig-cache/test-local-ledger.json.lock";
    var lpz: [common.MAX_PATH_LEN]u8 = undefined;
    var llzp: [common.MAX_PATH_LEN]u8 = undefined;
    const lpzs = common.toPathZ(lpath, &lpz).?;
    const llzps = common.toPathZ(llpath, &llzp).?;
    _ = linux.unlink(lpzs.ptr);
    defer _ = linux.unlink(lpzs.ptr);
    defer _ = linux.unlink(llzps.ptr);

    var lcfg = cfg_mod.AgentConfig.initDefaults();
    defer lcfg.deinit();
    lcfg.resolved_provider = .local;
    lcfg.root_token_budget = 2000;
    lcfg.root_cost_budget_micros = 50_000;
    _ = try grantChildQuota(alloc, null, &lcfg, false, 2, .{
        .tokens = .{ .value = 500 },
    }, lpath);
    lcfg.resolved_provider = .openrouter;
    try t.expectError(error.QuotaExceeded, reserveInferenceAt(
        alloc,
        null,
        &lcfg,
        false,
        2,
        .low,
        10,
        50,
        200,
        lpath,
    ));
    lcfg.resolved_provider = .local;
    const lres = try reserveInferenceAt(
        alloc,
        null,
        &lcfg,
        false,
        2,
        .low,
        10,
        50,
        201,
        lpath,
    );
    const lsum = try settleInference(alloc, &lcfg, lres, 15, 25, lpath);
    try t.expectEqual(@as(u64, 40), lsum.total_tokens);
    try t.expectEqual(@as(u64, 0), lsum.cost_micros_usd);
    try t.expectEqual(@as(u64, 460), lsum.remaining_tokens);
}
