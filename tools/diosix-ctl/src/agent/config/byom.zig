// OpenRouter Key Catalog Discovery, Tier Remapping & Cost Caching (BYOM).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const cfg_mod = @import("../config.zig");

pub const MAX_CATALOG_BYTES: usize = 2 * 1024 * 1024;
pub const TIER_KEYS = [4][]const u8{ "minimal", "low", "medium", "high" };
const TIER_LVLS = [4]cfg_mod.ThinkingLevel{ .minimal, .low, .medium, .high };
const setBuf = common.setFixedBuf;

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
};

/// Returns the first 16 hex chars of SHA-256(`api_key`) for cache keying.
pub fn keyFingerprintHex(api_key: []const u8) [16]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(api_key, &digest, .{});
    defer std.crypto.secureZero(u8, &digest);
    var hex: [16]u8 = undefined;
    _ = common.bytesToHex(digest[0..8], &hex);
    return hex;
}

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
) void {
    if (!std.mem.eql(u8, old_name, e.id)) {
        setBuf(&tier.replaced_buf, &tier.replaced_len, old_name);
    }
    setBuf(&tier.model_buf, &tier.model_len, e.id);
    if (e.in_micros_1k > 0) tier.in_micros_1k = e.in_micros_1k;
    if (e.out_micros_1k > 0) tier.out_micros_1k = e.out_micros_1k;
    tier.reason = reason;
}

fn fillSummaryFromCfg(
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
        if (isAutoOrPreset(cur_m) or matched != null) {
            for (0..4) |idx| {
                const t = &cfg.tiers[idx];
                if (matched) |e| {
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
            );
        }
    } else remapMultiEntryTiers(a, cfg, entries, global_rep[0..global_rep_len]);
    fillSummaryFromCfg(&sum, cfg);
    return sum;
}

fn remapMultiEntryTiers(
    a: std.mem.Allocator,
    cfg: *cfg_mod.AgentConfig,
    entries: []const CatalogEntry,
    global_rep: []const u8,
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
            if (e.in_micros_1k > 0) t.in_micros_1k = e.in_micros_1k;
            if (e.out_micros_1k > 0) t.out_micros_1k = e.out_micros_1k;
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
        );
    }
}

/// Persists `cache_path` (keyed by API key fingerprint).
pub fn writeCache(
    a: std.mem.Allocator,
    api_key: []const u8,
    cfg: *const cfg_mod.AgentConfig,
    sum: *const ProbeSummary,
    cache_path: []const u8,
) !void {
    const fp = keyFingerprintHex(api_key);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(a);
    try out.print(
        a,
        "key_fp = \"{s}\"\nallowed_count = {d}\n",
        .{ &fp, sum.allowed_count },
    );
    try out.print(a, "allowed_models = \"{s}\"\n", .{sum.preview()});
    for (0..4) |idx| {
        const k = TIER_KEYS[idx];
        const t = cfg.tiers[idx];
        try out.print(
            a,
            "{s}_model = \"{s}\"\n{s}_in_micros_1k = {d}\n" ++
                "{s}_out_micros_1k = {d}\n{s}_reason = \"{s}\"\n" ++
                "{s}_replaced = \"{s}\"\n",
            .{
                k, t.model(),          k, t.in_micros_1k,    k, t.out_micros_1k,
                k, @tagName(t.reason), k, t.replacedModel(),
            },
        );
    }
    net_http.ensureParentDir(cache_path);
    try common.writeFile(cache_path, out.items);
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
    try writeCache(a, cfg.apiKey(), cfg, &sum, cache_path);
    return sum;
}

fn containsCsvModel(csv: []const u8, needle: []const u8) bool {
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |item| {
        if (std.mem.eql(u8, common.trimWhitespace(item), needle)) return true;
    }
    return false;
}

const ParsedCache = struct {
    fp_ok: bool = false,
    sum: ProbeSummary = .{},
    tiers: [4]cfg_mod.TierSpec,
    tier_seen: [4]bool = @splat(false),
};

fn readCacheEntries(
    cache_path: []const u8,
    cfg: *const cfg_mod.AgentConfig,
) ParsedCache {
    var pc = ParsedCache{ .tiers = cfg.tiers };
    const raw = common.readBinaryFile(cache_path, 32 * 1024) catch return pc;
    defer common.unmapBinaryFile(raw);
    const want_fp = keyFingerprintHex(cfg.apiKey());
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (line.len == 0 or line[0] == '#') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const k = common.trimWhitespace(line[0..eq]);
        const v = common.unquoteToml(line[eq + 1 ..]);
        if (std.mem.eql(u8, k, "key_fp")) {
            pc.fp_ok = std.mem.eql(u8, v, &want_fp);
            if (!pc.fp_ok) return pc;
        } else if (!pc.fp_ok) {
            continue;
        } else if (std.mem.eql(u8, k, "allowed_count")) {
            pc.sum.allowed_count = std.fmt.parseInt(usize, v, 10) catch 0;
        } else if (std.mem.eql(u8, k, "allowed_models")) {
            setBuf(&pc.sum.preview_buf, &pc.sum.preview_len, v);
        } else for (TIER_KEYS, 0..) |tk, idx| {
            if (!std.mem.startsWith(u8, k, tk) or k.len <= tk.len + 1 or
                k[tk.len] != '_') continue;
            const sub = k[tk.len + 1 ..];
            var t = &pc.tiers[idx];
            if (std.mem.eql(u8, sub, "model") and v.len > 0) {
                setBuf(&t.model_buf, &t.model_len, v);
                pc.tier_seen[idx] = true;
            } else if (std.mem.eql(u8, sub, "in_micros_1k")) {
                t.in_micros_1k = std.fmt.parseInt(u64, v, 10) catch
                    t.in_micros_1k;
            } else if (std.mem.eql(u8, sub, "out_micros_1k")) {
                t.out_micros_1k = std.fmt.parseInt(u64, v, 10) catch
                    t.out_micros_1k;
            } else if (std.mem.eql(u8, sub, "reason")) {
                const mr = std.meta.stringToEnum(cfg_mod.ModelReason, v);
                if (mr) |r| t.reason = r;
            } else if (std.mem.eql(u8, sub, "replaced") and v.len > 0) {
                setBuf(&t.replaced_buf, &t.replaced_len, v);
            }
        }
    }
    return pc;
}

/// Applies cached BYOM tier assignments to `cfg` when `key_fp` matches.
pub fn applyCachedModels(
    cfg: *cfg_mod.AgentConfig,
    cache_path: []const u8,
) void {
    const pc = readCacheEntries(cache_path, cfg);
    if (!pc.fp_ok) return;
    if (cfg.model_len > 0) {
        const cm = cfg.model();
        const keep = isAutoOrPreset(cm) or
            (pc.sum.preview_len > 0 and containsCsvModel(pc.sum.preview(), cm));
        if (!keep) cfg.model_len = 0;
    }
    for (0..4) |idx| if (pc.tier_seen[idx]) {
        cfg.tiers[idx] = pc.tiers[idx];
    };
}

/// Builds a `ProbeSummary` view combining live `cfg` tiers with cached count.
pub fn readCachedCatalogSummary(
    cache_path: []const u8,
    cfg: *const cfg_mod.AgentConfig,
) ProbeSummary {
    const pc = readCacheEntries(cache_path, cfg);
    var sum = if (pc.fp_ok) pc.sum else ProbeSummary{};
    fillSummaryFromCfg(&sum, cfg);
    return sum;
}

test "agent/config/byom: parses pricing, remaps key allowlists, and caches" {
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
}
