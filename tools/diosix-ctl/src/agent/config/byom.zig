// OpenRouter Key Catalog Discovery, Tier Remapping & Cost Caching (BYOM).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const cfg_mod = @import("../config.zig");
pub const cache = @import("byom/cache.zig");

pub const MAX_CATALOG_BYTES: usize = 2 * 1024 * 1024;
pub const TIER_KEYS = [4][]const u8{ "minimal", "low", "medium", "high" };
const TIER_LVLS = [4]cfg_mod.ThinkingLevel{ .minimal, .low, .medium, .high };
const setBuf = common.setFixedBuf;

pub const keyFingerprintHex = cache.keyFingerprintHex;
pub const cacheFingerprintHex = cache.cacheFingerprintHex;
pub const applyCachedModels = cache.applyCachedModels;
pub const readCachedCatalogSummary = cache.readCachedCatalogSummary;

pub const CatalogEntry = struct {
    id: []const u8 = "",
    in_micros_1k: u64 = 0,
    out_micros_1k: u64 = 0,
    has_reasoning: bool = false,
};

pub const ProbeSummary = struct {
    allowed_count: usize = 0,
    remapped_count: usize = 0,
    tier_models: [4][128]u8 = @splat(@splat(0)),
    tier_lens: [4]usize = @splat(0),
    tier_reasons: [4]cfg_mod.ModelReason = @splat(.default_tier),
    tier_replaced: [4][128]u8 = @splat(@splat(0)),
    tier_replaced_lens: [4]usize = @splat(0),
    preview_buf: [1024]u8 = @splat(0),
    preview_len: usize = 0,
    verified_override_buf: [128]u8 = @splat(0),
    verified_override_len: usize = 0,

    pub fn model(self: *const ProbeSummary, i: usize) []const u8 {
        return if (i < 4) self.tier_models[i][0..self.tier_lens[i]] else "";
    }

    pub fn replaced(self: *const ProbeSummary, i: usize) []const u8 {
        return if (i < 4)
            self.tier_replaced[i][0..self.tier_replaced_lens[i]]
        else
            "";
    }

    pub fn preview(self: *const ProbeSummary) []const u8 {
        return self.preview_buf[0..self.preview_len];
    }

    pub fn verifiedOverride(self: *const ProbeSummary) []const u8 {
        return self.verified_override_buf[0..self.verified_override_len];
    }
};

/// Returns true for OpenRouter meta/preset routes exempt from allowlist match.
pub fn isAutoOrPreset(model_id: []const u8) bool {
    return std.mem.eql(u8, model_id, "openrouter/auto") or
        std.mem.startsWith(u8, model_id, "@preset/");
}

/// Converts OpenRouter per-token USD string to micro-USD per 1k tokens.
pub fn parsePerTokenUsdToMicros1k(raw: []const u8) u64 {
    const t = common.trimWhitespace(raw);
    if (t.len == 0 or t[0] == '-') return 0;
    const dot = std.mem.indexOfScalar(u8, t, '.');
    const int_s = if (dot) |d| t[0..d] else t;
    const frac_s = if (dot) |d| t[d + 1 ..] else "";
    var whole: u64 = 0;
    for (int_s) |c| {
        if (c < '0' or c > '9') return 0;
        whole = (whole *| 10) +| (c - '0');
    }
    var frac_val: u64 = 0;
    var digits: usize = 0;
    var extra_nz = false;
    for (frac_s) |c| {
        if (c < '0' or c > '9') return 0;
        if (digits < 9) {
            frac_val = frac_val * 10 + (c - '0');
            digits += 1;
        } else if (c != '0') extra_nz = true;
    }
    while (digits < 9) : (digits += 1) frac_val *= 10;
    const scaled = (whole *| 1_000_000_000) +| frac_val;
    return if (extra_nz) scaled +| 1 else scaled;
}

fn parseCatalogEntriesAlloc(
    a: std.mem.Allocator,
    json_bytes: []const u8,
) ![]CatalogEntry {
    const Pricing = struct {
        prompt: []const u8 = "0",
        completion: []const u8 = "0",
    };
    const Item = struct {
        id: []const u8 = "",
        pricing: Pricing = .{},
        supported_parameters: []const []const u8 = &.{},
    };
    const Resp = struct { data: []const Item = &.{} };
    const p = try std.json.parseFromSlice(Resp, a, json_bytes, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
    defer p.deinit();

    var list: std.ArrayList(CatalogEntry) = .empty;
    errdefer freeCatalogEntries(a, list.items);
    for (p.value.data) |item| {
        if (item.id.len == 0 or item.id.len >= 128) continue;
        if (!common.isSafeTomlBasicStr(item.id)) continue;
        var has_r = false;
        for (item.supported_parameters) |sp| {
            if (std.mem.eql(u8, sp, "reasoning") or
                std.mem.eql(u8, sp, "include_reasoning")) has_r = true;
        }
        const id_d = try a.dupe(u8, item.id);
        errdefer a.free(id_d);
        try list.append(a, .{
            .id = id_d,
            .in_micros_1k = parsePerTokenUsdToMicros1k(item.pricing.prompt),
            .out_micros_1k = parsePerTokenUsdToMicros1k(
                item.pricing.completion,
            ),
            .has_reasoning = has_r,
        });
    }
    return list.toOwnedSlice(a);
}

fn freeCatalogEntries(a: std.mem.Allocator, items: []CatalogEntry) void {
    for (items) |it| a.free(it.id);
    if (items.len > 0) a.free(items);
}

fn findEntry(entries: []const CatalogEntry, id: []const u8) ?CatalogEntry {
    for (entries) |e| if (std.mem.eql(u8, e.id, id)) return e;
    return null;
}

fn lessEntryCost(_: void, a: CatalogEntry, b: CatalogEntry) bool {
    const ca = a.in_micros_1k +| a.out_micros_1k;
    const cb = b.in_micros_1k +| b.out_micros_1k;
    return if (ca != cb) ca < cb else std.mem.lessThan(u8, a.id, b.id);
}

fn applyEntryToTier(
    tier: *cfg_mod.TierSpec,
    old_name: []const u8,
    e: CatalogEntry,
    reason: cfg_mod.ModelReason,
    is_local: bool,
) void {
    if (!std.mem.eql(u8, old_name, e.id)) {
        setBuf(&tier.replaced_buf, &tier.replaced_len, old_name);
    }
    setBuf(&tier.model_buf, &tier.model_len, e.id);
    if (is_local) {
        tier.in_micros_1k = e.in_micros_1k;
        tier.out_micros_1k = e.out_micros_1k;
    } else {
        if (e.in_micros_1k > 0) tier.in_micros_1k = e.in_micros_1k;
        if (e.out_micros_1k > 0) tier.out_micros_1k = e.out_micros_1k;
    }
    tier.reason = reason;
}

pub fn fillSummaryFromCfg(
    sum: *ProbeSummary,
    cfg: *const cfg_mod.AgentConfig,
) void {
    sum.remapped_count = 0;
    for (TIER_LVLS, 0..) |lvl, idx| {
        setBuf(&sum.tier_models[idx], &sum.tier_lens[idx], cfg.tierModel(lvl));
        sum.tier_reasons[idx] = cfg.tierReason(lvl);
        const rep = cfg.tiers[idx].replacedModel();
        if (rep.len > 0) {
            setBuf(&sum.tier_replaced[idx], &sum.tier_replaced_lens[idx], rep);
            sum.remapped_count += 1;
        }
    }
}

/// Remaps `cfg` tiers against `entries` when defaults are disallowed.
pub fn resolveCatalogTiers(
    a: std.mem.Allocator,
    cfg: *cfg_mod.AgentConfig,
    entries: []const CatalogEntry,
) ProbeSummary {
    const is_local = cfg.resolved_provider == .local;
    var sum = ProbeSummary{ .allowed_count = entries.len };
    for (entries, 0..) |e, idx| {
        if (idx >= 32) break;
        const sep: usize = @intFromBool(sum.preview_len > 0);
        if (sum.preview_len + sep + e.id.len >= sum.preview_buf.len) break;
        if (sep == 1) {
            sum.preview_buf[sum.preview_len] = ',';
            sum.preview_len += 1;
        }
        @memcpy(sum.preview_buf[sum.preview_len..][0..e.id.len], e.id);
        sum.preview_len += e.id.len;
    }
    if (entries.len == 0) return sum;

    var global_rep: [128]u8 = @splat(0);
    var global_rep_len: usize = 0;
    if (cfg.model_len > 0) {
        const cur_m = cfg.model();
        const matched = findEntry(entries, cur_m);
        if (is_local or isAutoOrPreset(cur_m) or matched != null) {
            setBuf(
                &sum.verified_override_buf,
                &sum.verified_override_len,
                cur_m,
            );
            for (0..4) |idx| {
                const t = &cfg.tiers[idx];
                if (is_local) {
                    t.in_micros_1k = if (matched) |e| e.in_micros_1k else 0;
                    t.out_micros_1k = if (matched) |e| e.out_micros_1k else 0;
                } else if (matched) |e| {
                    if (e.in_micros_1k > 0) t.in_micros_1k = e.in_micros_1k;
                    if (e.out_micros_1k > 0) t.out_micros_1k = e.out_micros_1k;
                }
                setBuf(&sum.tier_models[idx], &sum.tier_lens[idx], cur_m);
                sum.tier_reasons[idx] = .single_model_override;
            }
            return sum;
        }
        setBuf(&global_rep, &global_rep_len, cur_m);
        cfg.model_len = 0;
    }

    if (entries.len == 1) {
        for (0..4) |idx| {
            const old = if (global_rep_len > 0)
                global_rep[0..global_rep_len]
            else
                cfg.tiers[idx].model();
            applyEntryToTier(
                &cfg.tiers[idx],
                old,
                entries[0],
                .key_single_allowed,
                is_local,
            );
        }
    } else {
        remapMultiEntryTiers(
            a,
            cfg,
            entries,
            global_rep[0..global_rep_len],
            is_local,
        );
    }
    fillSummaryFromCfg(&sum, cfg);
    return sum;
}

fn remapMultiEntryTiers(
    a: std.mem.Allocator,
    cfg: *cfg_mod.AgentConfig,
    entries: []const CatalogEntry,
    global_rep: []const u8,
    is_local: bool,
) void {
    var any_paid = false;
    for (entries) |e| if (e.in_micros_1k +| e.out_micros_1k > 0) {
        any_paid = true;
    };
    var paid_list: std.ArrayList(CatalogEntry) = .empty;
    defer paid_list.deinit(a);
    var rsn_list: std.ArrayList(CatalogEntry) = .empty;
    defer rsn_list.deinit(a);
    for (entries) |e| if (!any_paid or e.in_micros_1k +| e.out_micros_1k > 0) {
        paid_list.append(a, e) catch break;
    };
    const raw_pool = if (paid_list.items.len > 0) paid_list.items else entries;
    const sorted = a.dupe(CatalogEntry, raw_pool) catch null;
    defer if (sorted) |s| a.free(s);
    const pool_s = if (sorted) |s| blk: {
        std.mem.sort(CatalogEntry, s, {}, lessEntryCost);
        break :blk s;
    } else raw_pool;
    for (pool_s) |e| if (e.has_reasoning) rsn_list.append(a, e) catch break;

    for (0..4) |idx| {
        const cur = cfg.tiers[idx].model();
        if (isAutoOrPreset(cur)) continue;
        if (findEntry(entries, cur)) |e| {
            const t = &cfg.tiers[idx];
            if (is_local) {
                t.in_micros_1k = e.in_micros_1k;
                t.out_micros_1k = e.out_micros_1k;
            } else {
                if (e.in_micros_1k > 0) t.in_micros_1k = e.in_micros_1k;
                if (e.out_micros_1k > 0) t.out_micros_1k = e.out_micros_1k;
            }
            continue;
        }
        const pool = if (idx > 0 and rsn_list.items.len > 0)
            rsn_list.items
        else
            pool_s;
        const pick_i: usize = switch (idx) {
            0 => 0,
            1 => pool.len / 3,
            2 => (pool.len * 2) / 3,
            else => pool.len - 1,
        };
        const old = if (global_rep.len > 0) global_rep else cur;
        applyEntryToTier(
            &cfg.tiers[idx],
            old,
            pool[pick_i],
            .key_allowlist_remapped,
            is_local,
        );
    }
}

/// Applies fetched catalog JSON bytes to `cfg` and updates cache.
pub fn applyProbeCatalogJson(
    a: std.mem.Allocator,
    cfg: *cfg_mod.AgentConfig,
    raw_json: []const u8,
    cache_path: []const u8,
) !ProbeSummary {
    const entries = try parseCatalogEntriesAlloc(a, raw_json);
    defer freeCatalogEntries(a, entries);
    if (entries.len == 0) return error.EmptyCatalog;
    const sum = resolveCatalogTiers(a, cfg, entries);
    try cache.writeCacheForConfig(a, cfg, &sum, cache_path);
    return sum;
}

test "agent/config/byom: parses pricing, remaps key allowlists, and caches" {
    _ = cache;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    try t.expectEqual(@as(u64, 1500), parsePerTokenUsdToMicros1k("0.0000015"));
    try t.expectEqual(@as(u64, 825), parsePerTokenUsdToMicros1k("0.000000825"));
    try t.expectEqual(@as(u64, 1), parsePerTokenUsdToMicros1k("0.0000000005"));
    try t.expectEqual(@as(u64, 0), parsePerTokenUsdToMicros1k("-1"));

    const json_no_gemini =
        \\{"data":[{"id":"openai/gpt-5-nano","pricing":{"prompt":
        \\"0.0000005","completion":"0.000002"},"supported_parameters":[]},
        \\{"id":"anthropic/claude-3.5-haiku","pricing":{"prompt":
        \\"0.0000008","completion":"0.000004"},"supported_parameters":
        \\["reasoning"]},{"id":"anthropic/claude-sonnet-4","pricing":
        \\{"prompt":"0.000003","completion":"0.000015"},
        \\"supported_parameters":["reasoning"]}]}
    ;
    var cfg = cfg_mod.AgentConfig.initDefaults();
    defer cfg.deinit();
    cfg.resolved_provider = .openrouter;
    setBuf(&cfg.api_key_buf, &cfg.api_key_len, "sk-or-byom-test");
    const cp = ".zig-cache/test-resolved-models.toml";
    var cz: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(cp, &cz)) |z| _ = linux.unlink(z.ptr);
    defer if (common.toPathZ(cp, &cz)) |z| {
        _ = linux.unlink(z.ptr);
    };

    const sum = try applyProbeCatalogJson(
        t.allocator,
        &cfg,
        json_no_gemini,
        cp,
    );
    try t.expectEqual(@as(usize, 3), sum.allowed_count);
    try t.expectEqual(@as(usize, 4), sum.remapped_count);
    try t.expectEqualStrings("openai/gpt-5-nano", cfg.tierModel(.minimal));
    try t.expectEqualStrings("anthropic/claude-sonnet-4", cfg.tierModel(.high));
    try t.expectEqual(
        cfg_mod.ModelReason.key_allowlist_remapped,
        cfg.tierReason(.low),
    );

    var cfg_reloaded = cfg_mod.AgentConfig.initDefaults();
    defer cfg_reloaded.deinit();
    cfg_reloaded.resolved_provider = .openrouter;
    setBuf(
        &cfg_reloaded.api_key_buf,
        &cfg_reloaded.api_key_len,
        "sk-or-byom-test",
    );
    applyCachedModels(&cfg_reloaded, cp);
    try t.expectEqualStrings(
        "anthropic/claude-sonnet-4",
        cfg_reloaded.tierModel(.high),
    );

    // Local /v1/models JSON without pricing zeroes tier prices and caches.
    var cfg_local = cfg_mod.AgentConfig.initDefaults();
    defer cfg_local.deinit();
    cfg_local.resolved_provider = .local;
    setBuf(
        &cfg_local.endpoint_buf,
        &cfg_local.endpoint_len,
        "http://10.0.2.2:11434/v1/chat/completions",
    );
    const local_json =
        \\{"object":"list","data":[{"id":"qwen3:8b"},
        \\{"id":"deepseek-r1:14b"}]}
    ;
    const lp = ".zig-cache/test-local-models.toml";
    var lz: [common.MAX_PATH_LEN]u8 = undefined;
    if (common.toPathZ(lp, &lz)) |z| _ = linux.unlink(z.ptr);
    defer if (common.toPathZ(lp, &lz)) |z| {
        _ = linux.unlink(z.ptr);
    };
    const lsum = try applyProbeCatalogJson(
        t.allocator,
        &cfg_local,
        local_json,
        lp,
    );
    try t.expectEqual(@as(usize, 2), lsum.allowed_count);
    try t.expectEqual(@as(u64, 0), cfg_local.tiers[0].in_micros_1k);
    try t.expectEqual(@as(u64, 0), cfg_local.tiers[3].out_micros_1k);
    try t.expectEqualStrings("deepseek-r1:14b", cfg_local.tierModel(.low));
    try t.expectEqualStrings("qwen3:8b", cfg_local.tierModel(.high));

    var cfg_local_re = cfg_mod.AgentConfig.initDefaults();
    defer cfg_local_re.deinit();
    cfg_local_re.resolved_provider = .local;
    setBuf(
        &cfg_local_re.endpoint_buf,
        &cfg_local_re.endpoint_len,
        "http://10.0.2.2:11434/v1/chat/completions",
    );
    applyCachedModels(&cfg_local_re, lp);
    try t.expectEqualStrings("qwen3:8b", cfg_local_re.tierModel(.high));

    // Explicit MODEL override past the 32-entry preview survives cache reload.
    var big_cat: std.ArrayList(u8) = .empty;
    defer big_cat.deinit(t.allocator);
    try big_cat.appendSlice(t.allocator, "{\"data\":[");
    for (0..40) |idx| {
        if (idx > 0) try big_cat.append(t.allocator, ',');
        try big_cat.print(
            t.allocator,
            "{{\"id\":\"v/m-{d:0>2}\",\"pricing\":" ++
                "{{\"prompt\":\"0.000001\",\"completion\":\"0.000002\"}}}}",
            .{idx},
        );
    }
    try big_cat.appendSlice(t.allocator, "]}");
    var cfg_ov = cfg_mod.AgentConfig.initDefaults();
    defer cfg_ov.deinit();
    cfg_ov.resolved_provider = .openrouter;
    setBuf(&cfg_ov.api_key_buf, &cfg_ov.api_key_len, "sk-or-big");
    setBuf(&cfg_ov.model_buf, &cfg_ov.model_len, "v/m-38");
    const bp = ".zig-cache/test-big-models.toml";
    defer _ = linux.unlink(bp);
    _ = try applyProbeCatalogJson(t.allocator, &cfg_ov, big_cat.items, bp);
    var cfg_ov_re = cfg_mod.AgentConfig.initDefaults();
    defer cfg_ov_re.deinit();
    cfg_ov_re.resolved_provider = .openrouter;
    setBuf(&cfg_ov_re.api_key_buf, &cfg_ov_re.api_key_len, "sk-or-big");
    setBuf(&cfg_ov_re.model_buf, &cfg_ov_re.model_len, "v/m-38");
    applyCachedModels(&cfg_ov_re, bp);
    try t.expectEqualStrings("v/m-38", cfg_ov_re.model());
}
