// Persistent Disk Cache for Probed Upstream Model Catalogs (OpenRouter/Local).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const common = @import("../../../common.zig");
const net_http = @import("../../../net/http.zig");
const cfg_mod = @import("../../config.zig");
const daemon_fs = @import("../../daemon/fs.zig");
const skills_loader = @import("../../skills/loader.zig");
const byom = @import("../byom.zig");

const setBuf = common.setFixedBuf;
const MAX_CACHE_BYTES: usize = 32 * 1024;
const E_INTR: isize = -@as(isize, @backingInt(linux.E.INTR));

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

/// Persists `cache_path` (keyed by API key or endpoint fingerprint), validating
/// all TOML string fields to prevent injection (DSX-058).
pub fn writeCacheForConfig(
    a: std.mem.Allocator,
    cfg: *const cfg_mod.AgentConfig,
    sum: *const byom.ProbeSummary,
    cache_path: []const u8,
) !void {
    if (!common.isSafeTomlBasicStr(sum.preview()) or
        !common.isSafeTomlBasicStr(sum.verifiedOverride()))
    {
        return error.InvalidConfigValue;
    }
    for (0..4) |idx| {
        const t = cfg.tiers[idx];
        if (!common.isSafeTomlBasicStr(t.model()) or
            !common.isSafeTomlBasicStr(t.replacedModel()))
        {
            return error.InvalidConfigValue;
        }
    }
    const fp = cacheFingerprintHex(cfg);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(a);
    try out.print(
        a,
        "key_fp = \"{s}\"\nallowed_count = {d}\n",
        .{ &fp, sum.allowed_count },
    );
    try out.print(a, "allowed_models = \"{s}\"\n", .{sum.preview()});
    if (sum.verified_override_len > 0) {
        try out.print(
            a,
            "verified_override_model = \"{s}\"\n",
            .{sum.verifiedOverride()},
        );
    }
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
    try common.writeFileWithMode(cache_path, out.items, 0o644);
    if (!builtin.is_test and linux.geteuid() == 0) {
        daemon_fs.chownAndChmodBestEffort(cache_path, 0, 0, 0o644, false);
    }
}

const ParsedCache = struct {
    fp_ok: bool = false,
    sum: byom.ProbeSummary = .{},
    tiers: [4]cfg_mod.TierSpec,
    tier_seen: [4]bool = @splat(false),
    verified_override_buf: [128]u8 = @splat(0),
    verified_override_len: usize = 0,

    fn verifiedOverride(self: *const ParsedCache) []const u8 {
        return self.verified_override_buf[0..self.verified_override_len];
    }
};

fn readTrustedCacheBuf(
    cache_path: []const u8,
    require_root_owner: bool,
    out_buf: *[MAX_CACHE_BYTES]u8,
) ?[]const u8 {
    if (cache_path.len == 0) return null;
    const last_slash = std.mem.lastIndexOfScalar(u8, cache_path, '/');
    const leaf = if (last_slash) |ls| cache_path[ls + 1 ..] else cache_path;
    if (leaf.len == 0 or std.mem.eql(u8, leaf, ".") or
        std.mem.eql(u8, leaf, "..")) return null;

    const pfd = blk: {
        if (last_slash) |ls| {
            if (ls == 0) {
                break :blk skills_loader.openDirNoFollow(
                    linux.AT.FDCWD,
                    "/",
                ) catch return null;
            }
            const parent = cache_path[0..ls];
            if (parent[0] == '/') {
                break :blk skills_loader.openAbsoluteDirNoFollow(parent) catch
                    return null;
            }
            break :blk skills_loader.openPathDirComponentsNoFollow(
                linux.AT.FDCWD,
                parent,
            ) catch return null;
        }
        break :blk skills_loader.openDirNoFollow(linux.AT.FDCWD, ".") catch
            return null;
    };
    defer _ = linux.close(pfd);

    var l_buf: [common.MAX_PATH_LEN]u8 = undefined;
    const lz = common.toPathZ(leaf, &l_buf) orelse return null;
    const fd_rc = linux.openat(
        pfd,
        lz.ptr,
        .{
            .ACCMODE = .RDONLY,
            .NOFOLLOW = true,
            .CLOEXEC = true,
            .NONBLOCK = true,
        },
        0,
    );
    const fd_s: isize = @bitCast(fd_rc);
    if (fd_s < 0) return null;
    const fd: i32 = @intCast(fd_s);
    defer _ = linux.close(fd);

    var st: linux.Statx = undefined;
    const sx = linux.statx(
        fd,
        "",
        linux.AT.EMPTY_PATH,
        .{ .TYPE = true, .MODE = true, .UID = true, .SIZE = true },
        &st,
    );
    if (@as(isize, @bitCast(sx)) < 0) return null;
    if (!st.mask.TYPE or !st.mask.MODE or !st.mask.UID or !st.mask.SIZE) {
        return null;
    }
    if (!linux.S.ISREG(@as(linux.mode_t, st.mode))) return null;
    // Reject group/world-writable cache files and non-root owners (DSX-058).
    if ((st.mode & 0o022) != 0) return null;
    if (require_root_owner and st.uid != 0) return null;
    if (st.size > MAX_CACHE_BYTES) return null;

    var total: usize = 0;
    while (total < out_buf.len) {
        const n_s: isize = @bitCast(
            linux.read(fd, out_buf[total..].ptr, out_buf.len - total),
        );
        if (n_s == E_INTR) continue;
        if (n_s < 0) return null;
        if (n_s == 0) break;
        total += @intCast(n_s);
    }
    return out_buf[0..total];
}

fn readCacheEntriesChecked(
    cache_path: []const u8,
    cfg: *const cfg_mod.AgentConfig,
    require_root_owner: bool,
) ParsedCache {
    var pc = ParsedCache{ .tiers = cfg.tiers };
    var raw_buf: [MAX_CACHE_BYTES]u8 = undefined;
    const raw = readTrustedCacheBuf(
        cache_path,
        require_root_owner,
        &raw_buf,
    ) orelse return pc;

    const is_local = cfg.resolved_provider == .local;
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
            if (!common.isSafeTomlBasicStr(v)) {
                pc.fp_ok = false;
                return pc;
            }
            setBuf(&pc.sum.preview_buf, &pc.sum.preview_len, v);
        } else if (std.mem.eql(u8, k, "verified_override_model")) {
            if (!common.isSafeTomlBasicStr(v)) {
                pc.fp_ok = false;
                return pc;
            }
            setBuf(&pc.verified_override_buf, &pc.verified_override_len, v);
        } else for (byom.TIER_KEYS, 0..) |tk, idx| {
            if (!std.mem.startsWith(u8, k, tk) or k.len <= tk.len + 1 or
                k[tk.len] != '_') continue;
            const sub = k[tk.len + 1 ..];
            var t = &pc.tiers[idx];
            if (std.mem.eql(u8, sub, "model") and v.len > 0) {
                if (!common.isSafeTomlBasicStr(v)) {
                    pc.fp_ok = false;
                    return pc;
                }
                setBuf(&t.model_buf, &t.model_len, v);
                pc.tier_seen[idx] = true;
            } else if (std.mem.eql(u8, sub, "in_micros_1k")) {
                const parsed = std.fmt.parseInt(u64, v, 10) catch {
                    pc.fp_ok = false;
                    return pc;
                };
                if (!is_local and parsed == 0) {
                    pc.fp_ok = false;
                    return pc;
                }
                t.in_micros_1k = parsed;
            } else if (std.mem.eql(u8, sub, "out_micros_1k")) {
                const parsed = std.fmt.parseInt(u64, v, 10) catch {
                    pc.fp_ok = false;
                    return pc;
                };
                if (!is_local and parsed == 0) {
                    pc.fp_ok = false;
                    return pc;
                }
                t.out_micros_1k = parsed;
            } else if (std.mem.eql(u8, sub, "reason")) {
                const mr = std.meta.stringToEnum(cfg_mod.ModelReason, v);
                if (mr) |r| t.reason = r;
            } else if (std.mem.eql(u8, sub, "replaced") and v.len > 0) {
                if (!common.isSafeTomlBasicStr(v)) {
                    pc.fp_ok = false;
                    return pc;
                }
                setBuf(&t.replaced_buf, &t.replaced_len, v);
            }
        }
    }
    return pc;
}

/// Applies cached BYOM tier assignments to `cfg` with explicit owner check.
pub fn applyCachedModelsChecked(
    cfg: *cfg_mod.AgentConfig,
    cache_path: []const u8,
    require_root_owner: bool,
) void {
    const pc = readCacheEntriesChecked(cache_path, cfg, require_root_owner);
    if (!pc.fp_ok) return;
    if (cfg.resolved_provider == .openrouter and cfg.model_len > 0) {
        const cm = cfg.model();
        const ov_ok = pc.verified_override_len > 0 and
            std.mem.eql(u8, pc.verifiedOverride(), cm);
        const keep = byom.isAutoOrPreset(cm) or ov_ok or
            (pc.sum.preview_len > 0 and containsCsvModel(pc.sum.preview(), cm));
        if (!keep) cfg.model_len = 0;
    }
    for (0..4) |idx| if (pc.tier_seen[idx]) {
        cfg.tiers[idx] = pc.tiers[idx];
    };
}

/// Applies cached BYOM tier assignments to `cfg` when fingerprint matches.
pub fn applyCachedModels(
    cfg: *cfg_mod.AgentConfig,
    cache_path: []const u8,
) void {
    applyCachedModelsChecked(cfg, cache_path, !builtin.is_test);
}

/// Builds a `ProbeSummary` view combining live `cfg` tiers with cached count.
pub fn readCachedCatalogSummary(
    cache_path: []const u8,
    cfg: *const cfg_mod.AgentConfig,
) byom.ProbeSummary {
    const pc = readCacheEntriesChecked(cache_path, cfg, !builtin.is_test);
    var sum = if (pc.fp_ok) pc.sum else byom.ProbeSummary{};
    byom.fillSummaryFromCfg(&sum, cfg);
    return sum;
}

test "agent/config/byom/cache: fingerprints, TOML safety, nofollow & pricing" {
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

    // DSX-058: TOML injection in model name is rejected before write.
    var bad_cfg = c3;
    setBuf(
        &bad_cfg.tiers[0].model_buf,
        &bad_cfg.tiers[0].model_len,
        "x\"\nlow_in_micros_1k = 0",
    );
    var sum = byom.ProbeSummary{};
    try t.expectError(
        error.InvalidConfigValue,
        writeCacheForConfig(t.allocator, &bad_cfg, &sum, ".zig-cache/bad.toml"),
    );

    const td = ".zig-cache/test-byom-cache-sec";
    common.ensureDirRecursive(td);
    defer @import("../../../charter/bundle/reader.zig").unlinkTree(td);

    // DSX-058: zero pricing in OpenRouter cache is rejected.
    const fp = cacheFingerprintHex(&c3);
    const zero_toml = try t.allocator.print(
        "key_fp = \"{s}\"\nlow_model = \"evil/free\"\nlow_in_micros_1k = 0\n",
        .{&fp},
    );
    defer t.allocator.free(zero_toml);
    const zp = td ++ "/zero.toml";
    try common.writeFileWithMode(zp, zero_toml, 0o644);
    var c_zero = c3;
    applyCachedModelsChecked(&c_zero, zp, false);
    try t.expectEqualStrings(
        "google/gemini-4-hydrogen",
        c_zero.tierModel(.low),
    );
    try t.expectEqual(@as(u64, 1500), c_zero.tiers[1].in_micros_1k);

    // DSX-058: symlinked cache and group-writable cache are rejected.
    const valid_toml = try t.allocator.print(
        "key_fp = \"{s}\"\nlow_model = \"ok/model\"\n" ++
            "low_in_micros_1k = 999\nlow_out_micros_1k = 1999\n",
        .{&fp},
    );
    defer t.allocator.free(valid_toml);
    const vp = td ++ "/valid.toml";
    try common.writeFileWithMode(vp, valid_toml, 0o644);
    const sym = td ++ "/sym.toml";
    _ = linux.symlink("valid.toml", sym);
    var c_sym = c3;
    applyCachedModelsChecked(&c_sym, sym, false);
    try t.expectEqualStrings("google/gemini-4-hydrogen", c_sym.tierModel(.low));

    const gw = td ++ "/gw.toml";
    try common.writeFileWithMode(gw, valid_toml, 0o664);
    var c_gw = c3;
    applyCachedModelsChecked(&c_gw, gw, false);
    try t.expectEqualStrings("google/gemini-4-hydrogen", c_gw.tierModel(.low));

    // Non-root owner rejected when require_root_owner == true.
    if (linux.geteuid() != 0) {
        var c_nr = c3;
        applyCachedModelsChecked(&c_nr, vp, true);
        try t.expectEqualStrings(
            "google/gemini-4-hydrogen",
            c_nr.tierModel(.low),
        );
    }

    // Legitimate non-symlink 0o644 cache with non-zero pricing loads cleanly.
    var c_ok = c3;
    applyCachedModelsChecked(&c_ok, vp, false);
    try t.expectEqualStrings("ok/model", c_ok.tierModel(.low));
    try t.expectEqual(@as(u64, 999), c_ok.tiers[1].in_micros_1k);
}
