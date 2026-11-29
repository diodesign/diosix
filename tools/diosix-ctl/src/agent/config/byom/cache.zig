// Persistent Disk Cache for Probed Upstream Model Catalogs (OpenRouter/Local).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const common = @import("../../../common.zig");
const net_http = @import("../../../net/http.zig");
const cfg_mod = @import("../../config.zig");
const byom = @import("../byom.zig");

const setBuf = common.setFixedBuf;

/// Returns the first 16 hex chars of SHA-256(`api_key`) for cache keying.
pub fn keyFingerprintHex(api_key: []const u8) [16]u8 {
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(api_key, &digest, .{});
    defer std.crypto.secureZero(u8, &digest);
    var hex: [16]u8 = undefined;
    _ = common.bytesToHex(digest[0..8], &hex);
    return hex;
}

/// Computes cache fingerprint across OpenRouter API keys or local endpoints.
pub fn cacheFingerprintHex(cfg: *const cfg_mod.AgentConfig) [16]u8 {
    if (cfg.resolved_provider == .openrouter) {
        return keyFingerprintHex(cfg.apiKey());
    }
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update(@tagName(cfg.resolved_provider));
    h.update(":");
    h.update(cfg.endpoint());
    h.update(":");
    h.update(cfg.apiKey());
    var digest: [32]u8 = undefined;
    h.final(&digest);
    defer std.crypto.secureZero(u8, &digest);
    var hex: [16]u8 = undefined;
    _ = common.bytesToHex(digest[0..8], &hex);
    return hex;
}

fn containsCsvModel(csv: []const u8, needle: []const u8) bool {
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |item| {
        if (std.mem.eql(u8, common.trimWhitespace(item), needle)) return true;
    }
    return false;
}

/// Persists `cache_path` (keyed by API key or endpoint fingerprint).
pub fn writeCacheForConfig(
    a: std.mem.Allocator,
    cfg: *const cfg_mod.AgentConfig,
    sum: *const byom.ProbeSummary,
    cache_path: []const u8,
) !void {
    const fp = cacheFingerprintHex(cfg);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(a);
    try out.print(
        a,
        "key_fp = \"{s}\"\nallowed_count = {d}\n",
        .{ &fp, sum.allowed_count },
    );
    try out.print(a, "allowed_models = \"{s}\"\n", .{sum.preview()});
    for (0..4) |idx| {
        const k = byom.TIER_KEYS[idx];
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

/// Persists `cache_path` (legacy API-key-only wrapper).
pub fn writeCache(
    a: std.mem.Allocator,
    api_key: []const u8,
    cfg: *const cfg_mod.AgentConfig,
    sum: *const byom.ProbeSummary,
    cache_path: []const u8,
) !void {
    if (cfg.resolved_provider == .openrouter or api_key.len > 0) {
        var copy = cfg.*;
        if (!std.mem.eql(u8, copy.apiKey(), api_key)) {
            setBuf(&copy.api_key_buf, &copy.api_key_len, api_key);
        }
        return writeCacheForConfig(a, &copy, sum, cache_path);
    }
    return writeCacheForConfig(a, cfg, sum, cache_path);
}

const ParsedCache = struct {
    fp_ok: bool = false,
    sum: byom.ProbeSummary = .{},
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
    const want_fp = cacheFingerprintHex(cfg);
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
        } else for (byom.TIER_KEYS, 0..) |tk, idx| {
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

/// Applies cached BYOM tier assignments to `cfg` when fingerprint matches.
pub fn applyCachedModels(
    cfg: *cfg_mod.AgentConfig,
    cache_path: []const u8,
) void {
    const pc = readCacheEntries(cache_path, cfg);
    if (!pc.fp_ok) return;
    if (cfg.resolved_provider == .openrouter and cfg.model_len > 0) {
        const cm = cfg.model();
        const keep = byom.isAutoOrPreset(cm) or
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
) byom.ProbeSummary {
    const pc = readCacheEntries(cache_path, cfg);
    var sum = if (pc.fp_ok) pc.sum else byom.ProbeSummary{};
    byom.fillSummaryFromCfg(&sum, cfg);
    return sum;
}

test "agent/config/byom/cache: distinguishes local endpoints safely" {
    const t = std.testing;
    std.testing.refAllDecls(@This());
    var c1 = cfg_mod.AgentConfig.initDefaults();
    defer c1.deinit();
    c1.resolved_provider = .local;
    setBuf(&c1.endpoint_buf, &c1.endpoint_len, "http://10.0.2.2:11434/v1");

    var c2 = cfg_mod.AgentConfig.initDefaults();
    defer c2.deinit();
    c2.resolved_provider = .local;
    setBuf(&c2.endpoint_buf, &c2.endpoint_len, "http://127.0.0.1:8080/v1");

    const f1 = cacheFingerprintHex(&c1);
    const f2 = cacheFingerprintHex(&c2);
    try t.expect(!std.mem.eql(u8, &f1, &f2));

    var c3 = cfg_mod.AgentConfig.initDefaults();
    defer c3.deinit();
    c3.resolved_provider = .openrouter;
    setBuf(&c3.api_key_buf, &c3.api_key_len, "sk-or-abc");
    try t.expectEqualSlices(
        u8,
        &keyFingerprintHex("sk-or-abc"),
        &cacheFingerprintHex(&c3),
    );
    _ = linux.getpid();
}
