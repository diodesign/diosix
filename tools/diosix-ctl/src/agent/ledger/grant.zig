// Child VM Token, Micro-USD, Thinking Tier, and Rate Quota Delegation.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const api = @import("../../api.zig");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const manifest = @import("../../manifest.zig");
const store = @import("store.zig");

const ThinkingLevel = cfg_mod.ThinkingLevel;
pub const ChildQuotaEntry = store.ChildQuotaEntry;
pub const ChildGrantReq = store.ChildGrantReq;

pub const ExistingAllocation = struct {
    max_tokens: u64 = 0,
    max_cost_micros: u64 = 0,
};

/// Reads a child VM's current token and cost allocations from the ledger.
pub fn readChildAllocation(
    allocator: std.mem.Allocator,
    target_cid: usize,
    custom_path: ?[]const u8,
) !ExistingAllocation {
    if (target_cid < common.CID_FIRST_CHILD) return error.InvalidChildCid;
    var lk = try store.acquireLock(allocator, custom_path);
    defer lk.release();
    var ml = try store.readManagedLedger(allocator, custom_path);
    defer ml.deinit(allocator);
    if (ml.findChild(target_cid)) |ex| {
        return .{
            .max_tokens = ex.max_tokens,
            .max_cost_micros = ex.max_cost_micros,
        };
    }
    return .{};
}

/// Delegates or updates conserved LLM token/USD quotas for a direct child VM.
pub fn grantChildQuota(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    has_parent: bool,
    target_cid: usize,
    req: ChildGrantReq,
    custom_path: ?[]const u8,
) !ChildQuotaEntry {
    return grantChildQuotaWithCaps(
        allocator,
        client,
        cfg,
        has_parent,
        target_cid,
        req,
        null,
        null,
        custom_path,
    );
}

/// Delegates quotas while optionally enforcing per-child share caps atomically
/// under the ledger lock (preventing concurrent `+` delta cap bypasses).
pub fn grantChildQuotaWithCaps(
    allocator: std.mem.Allocator,
    client: ?*api.DiosixClient,
    cfg: *const cfg_mod.AgentConfig,
    has_parent: bool,
    target_cid: usize,
    req: ChildGrantReq,
    max_tokens_cap: ?u64,
    max_cost_cap: ?u64,
    custom_path: ?[]const u8,
) !ChildQuotaEntry {
    if (target_cid < common.CID_FIRST_CHILD) return error.InvalidChildCid;
    var lk = try store.acquireLock(allocator, custom_path);
    defer lk.release();
    var ml = try store.readManagedLedger(allocator, custom_path);
    defer ml.deinit(allocator);
    try store.syncNodeCeiling(allocator, &ml, client, cfg, has_parent);

    const node_lvl =
        cfg_mod.parseThinkingLevel(ml.state.self_max_thinking) orelse .low;
    if (req.max_thinking) |mt| {
        if (@backingInt(mt) > @backingInt(node_lvl)) {
            return error.ThinkingTierDenied;
        }
    }

    const other = ml.sumOtherChildren(target_cid);
    const avail_tok = ml.state.self_max_tokens -|
        (ml.state.self_used_tokens +| ml.state.self_reserved_tokens +|
            other.tok);
    const avail_cost = ml.state.self_max_cost_micros -|
        (ml.state.self_used_cost_micros +|
            ml.state.self_reserved_cost_micros +| other.cost);

    const entry: *ChildQuotaEntry = if (ml.findChildMut(target_cid)) |ex|
        ex
    else blk: {
        try ml.children_list.append(allocator, .{ .cid = target_cid });
        break :blk &ml.children_list.items[ml.children_list.items.len - 1];
    };

    const new_tok = if (req.tokens) |t|
        (if (t.is_delta) entry.max_tokens +| t.value else t.value)
    else
        entry.max_tokens;
    const new_cost = if (req.cost_micros) |c|
        (if (c.is_delta) entry.max_cost_micros +| c.value else c.value)
    else
        entry.max_cost_micros;

    if (max_tokens_cap) |cap| {
        if (req.tokens != null and new_tok > cap) return error.ShareCapExceeded;
    }
    if (max_cost_cap) |cap| {
        if (req.cost_micros != null and new_cost > cap) {
            return error.ShareCapExceeded;
        }
    }
    if (new_tok > avail_tok or new_cost > avail_cost) {
        return error.QuotaExceeded;
    }
    if (new_tok < entry.used_tokens +| entry.reserved_tokens or
        new_cost < entry.used_cost_micros +| entry.reserved_cost_micros)
    {
        return error.QuotaBelowUsed;
    }

    entry.max_tokens = new_tok;
    entry.max_cost_micros = new_cost;
    if (req.max_thinking) |mt| {
        entry.max_thinking = @tagName(mt);
    } else {
        const cur_lvl =
            cfg_mod.parseThinkingLevel(entry.max_thinking) orelse .low;
        const eff: ThinkingLevel = if (@backingInt(cur_lvl) >
            @backingInt(node_lvl))
            node_lvl
        else
            cur_lvl;
        entry.max_thinking = @tagName(eff);
    }
    if (req.rpm_limit) |r| {
        if (r == 0) return error.InvalidRateLimit;
        entry.rpm_limit = if (ml.state.rpm_limit > 0)
            @min(r, ml.state.rpm_limit)
        else
            r;
    }
    if (req.tpm_limit) |t| {
        if (t == 0) return error.InvalidRateLimit;
        entry.tpm_limit = if (ml.state.tpm_limit > 0)
            @min(t, ml.state.tpm_limit)
        else
            t;
    }

    try store.writeManagedLedger(allocator, &ml, custom_path);
    return entry.*;
}

/// Writes child quota headers into the child's hypervisor manifest, returning
/// any error (callers on locked Stewards may ignore `PermissionDenied`).
pub fn updateManifestQuotaHeaders(
    allocator: std.mem.Allocator,
    client: *api.DiosixClient,
    target_cid: usize,
    entry: ChildQuotaEntry,
) !void {
    const tok_s = try allocator.print("{d}", .{entry.max_tokens});
    defer allocator.free(tok_s);
    const cost_s = try allocator.print("{d}", .{entry.max_cost_micros});
    defer allocator.free(cost_s);
    const rpm_s = try allocator.print("{d}", .{entry.rpm_limit});
    defer allocator.free(rpm_s);
    const tpm_s = try allocator.print("{d}", .{entry.tpm_limit});
    defer allocator.free(tpm_s);

    try manifest.upsertManifestHeaders(allocator, client, target_cid, &.{
        .{ .prefix = "# diosix-llm-max-tokens:", .value = tok_s },
        .{ .prefix = "# diosix-llm-max-cost-micros:", .value = cost_s },
        .{
            .prefix = "# diosix-llm-max-thinking:",
            .value = entry.max_thinking,
        },
        .{ .prefix = "# diosix-llm-rpm:", .value = rpm_s },
        .{ .prefix = "# diosix-llm-tpm:", .value = tpm_s },
    });
}

test "agent/ledger/grant: conservation and ceiling validation" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const path = ".zig-cache/test-grant-ledger.json";
    const lock_path = ".zig-cache/test-grant-ledger.json.lock";
    var pz: [common.MAX_PATH_LEN]u8 = undefined;
    var lz: [common.MAX_PATH_LEN]u8 = undefined;
    const pzs = common.toPathZ(path, &pz).?;
    const lzs = common.toPathZ(lock_path, &lz).?;
    _ = linux.unlink(pzs.ptr);
    defer _ = linux.unlink(pzs.ptr);
    defer _ = linux.unlink(lzs.ptr);

    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();
    cfg.root_token_budget = 2000;
    cfg.root_cost_budget_micros = 10_000;
    const ok = try grantChildQuota(
        t.allocator,
        null,
        &cfg,
        false,
        2,
        .{ .tokens = .{ .value = 1500 } },
        path,
    );
    try t.expectEqual(@as(u64, 1500), ok.max_tokens);
    try t.expectEqual(@as(u64, 0), ok.max_cost_micros);
    try t.expectError(error.QuotaExceeded, grantChildQuota(
        t.allocator,
        null,
        &cfg,
        false,
        3,
        .{ .tokens = .{ .value = 600 } },
        path,
    ));
    // DSX-099: reject 0 rpm or 0 tpm rate limits.
    try t.expectError(error.InvalidRateLimit, grantChildQuota(
        t.allocator,
        null,
        &cfg,
        false,
        2,
        .{ .rpm_limit = 0 },
        path,
    ));
    try t.expectError(error.InvalidRateLimit, grantChildQuota(
        t.allocator,
        null,
        &cfg,
        false,
        2,
        .{ .tpm_limit = 0 },
        path,
    ));
}
