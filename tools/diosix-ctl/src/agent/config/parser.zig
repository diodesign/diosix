// TOML, Secret File, and Environ Parsers for Autonomous Agent Config.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const linux = std.os.linux;
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const ledger_parse = @import("../ledger/parse.zig");
const sysconfig = @import("../../sysconfig.zig");
pub const creds = @import("creds.zig");

pub const ParsedCredentials = creds.ParsedCredentials;
pub const parseCredentialsText = creds.parseCredentialsText;
pub const writeSecretCredentialsToPath = creds.writeSecretCredentialsToPath;

const AgentConfig = cfg_mod.AgentConfig;
const AgentProvider = cfg_mod.AgentProvider;
const AgentUserMode = cfg_mod.AgentUserMode;

const Section = enum {
    agent,
    tiers,
    unknown,
};

const AgentKey = enum {
    enabled,
    user_mode,
    poll_interval_sec,
    provider,
    default_thinking,
    model,
    endpoint,
    proxy_port,
    max_tokens,
    root_token_budget,
    root_budget_usd,
    root_cost_budget_micros,
    tokens_per_min,
    requests_per_min,
    allowed_exec_bins,
    sim_auto_evolve,
    allow_auto_fallback,
};

const TierKey = enum {
    minimal_model,
    minimal_in_usd_per_1m,
    minimal_out_usd_per_1m,
    minimal_in_micros_1k,
    minimal_out_micros_1k,
    low_model,
    low_in_usd_per_1m,
    low_out_usd_per_1m,
    low_in_micros_1k,
    low_out_micros_1k,
    medium_model,
    medium_in_usd_per_1m,
    medium_out_usd_per_1m,
    medium_in_micros_1k,
    medium_out_micros_1k,
    high_model,
    high_in_usd_per_1m,
    high_out_usd_per_1m,
    high_in_micros_1k,
    high_out_micros_1k,
    steward_models,
};

fn parseU64Or(val: []const u8, fallback: u64) u64 {
    return std.fmt.parseInt(u64, val, 10) catch fallback;
}

fn parseUsdMicrosOr(val: []const u8, fallback: u64) u64 {
    const p = ledger_parse.parseUsdToMicros(val) catch return fallback;
    return if (p.is_delta) fallback else p.value;
}

fn parseUsdPer1mOr(val: []const u8, fallback: u64) u64 {
    const sentinel = std.math.maxInt(u64);
    const micros = parseUsdMicrosOr(val, sentinel);
    if (micros == sentinel) return fallback;
    return micros / 1000;
}

const DEFAULT_TIER_MODELS = [4][]const u8{
    "google/gemini-3.8-flash",
    "google/gemini-4-hydrogen",
    "google/gemini-4-neon",
    "google/gemini-4-carbon",
};

fn setTierModelOverride(cfg: *AgentConfig, idx: usize, val: []const u8) void {
    if (val.len == 0) return;
    common.setFixedBuf(
        &cfg.tiers[idx].model_buf,
        &cfg.tiers[idx].model_len,
        val,
    );
    if (!std.mem.eql(u8, val, DEFAULT_TIER_MODELS[idx])) {
        cfg.tiers[idx].reason = .config_override;
    }
}

fn applyTierKey(cfg: *AgentConfig, key: []const u8, val: []const u8) void {
    const tk = std.meta.stringToEnum(TierKey, key) orelse return;
    switch (tk) {
        .minimal_model => setTierModelOverride(cfg, 0, val),
        .minimal_in_usd_per_1m => cfg.tiers[0].in_micros_1k =
            parseUsdPer1mOr(val, cfg.tiers[0].in_micros_1k),
        .minimal_out_usd_per_1m => cfg.tiers[0].out_micros_1k =
            parseUsdPer1mOr(val, cfg.tiers[0].out_micros_1k),
        .minimal_in_micros_1k => cfg.tiers[0].in_micros_1k =
            parseU64Or(val, cfg.tiers[0].in_micros_1k),
        .minimal_out_micros_1k => cfg.tiers[0].out_micros_1k =
            parseU64Or(val, cfg.tiers[0].out_micros_1k),
        .low_model => setTierModelOverride(cfg, 1, val),
        .low_in_usd_per_1m => cfg.tiers[1].in_micros_1k =
            parseUsdPer1mOr(val, cfg.tiers[1].in_micros_1k),
        .low_out_usd_per_1m => cfg.tiers[1].out_micros_1k =
            parseUsdPer1mOr(val, cfg.tiers[1].out_micros_1k),
        .low_in_micros_1k => cfg.tiers[1].in_micros_1k =
            parseU64Or(val, cfg.tiers[1].in_micros_1k),
        .low_out_micros_1k => cfg.tiers[1].out_micros_1k =
            parseU64Or(val, cfg.tiers[1].out_micros_1k),
        .medium_model => setTierModelOverride(cfg, 2, val),
        .medium_in_usd_per_1m => cfg.tiers[2].in_micros_1k =
            parseUsdPer1mOr(val, cfg.tiers[2].in_micros_1k),
        .medium_out_usd_per_1m => cfg.tiers[2].out_micros_1k =
            parseUsdPer1mOr(val, cfg.tiers[2].out_micros_1k),
        .medium_in_micros_1k => cfg.tiers[2].in_micros_1k =
            parseU64Or(val, cfg.tiers[2].in_micros_1k),
        .medium_out_micros_1k => cfg.tiers[2].out_micros_1k =
            parseU64Or(val, cfg.tiers[2].out_micros_1k),
        .high_model => setTierModelOverride(cfg, 3, val),
        .high_in_usd_per_1m => cfg.tiers[3].in_micros_1k =
            parseUsdPer1mOr(val, cfg.tiers[3].in_micros_1k),
        .high_out_usd_per_1m => cfg.tiers[3].out_micros_1k =
            parseUsdPer1mOr(val, cfg.tiers[3].out_micros_1k),
        .high_in_micros_1k => cfg.tiers[3].in_micros_1k =
            parseU64Or(val, cfg.tiers[3].in_micros_1k),
        .high_out_micros_1k => cfg.tiers[3].out_micros_1k =
            parseU64Or(val, cfg.tiers[3].out_micros_1k),
        .steward_models => common.setFixedBuf(
            &cfg.steward_models_buf,
            &cfg.steward_models_len,
            val,
        ),
    }
}

fn applyAgentKey(cfg: *AgentConfig, key: []const u8, val: []const u8) void {
    const k = std.meta.stringToEnum(AgentKey, key) orelse return;
    switch (k) {
        .enabled => cfg.enabled = std.mem.eql(u8, val, "true"),
        .user_mode => {
            if (std.meta.stringToEnum(AgentUserMode, val)) |m| {
                cfg.user_mode = m;
            } else {
                cfg.user_mode = .@"non-sudoer";
            }
        },
        .poll_interval_sec => {
            const s = std.fmt.parseInt(u32, val, 10) catch 5;
            cfg.poll_interval_sec = std.math.clamp(s, 1, 3600);
        },
        .provider => cfg.provider =
            std.meta.stringToEnum(AgentProvider, val) orelse .auto,
        .default_thinking => cfg.default_thinking =
            cfg_mod.parseThinkingLevel(val) orelse .low,
        .model => common.setFixedBuf(&cfg.model_buf, &cfg.model_len, val),
        .endpoint => common.setFixedBuf(
            &cfg.endpoint_buf,
            &cfg.endpoint_len,
            val,
        ),
        .proxy_port => {
            const p = std.fmt.parseInt(u16, val, 10) catch
                sysconfig.DEFAULT_LLM_PROXY_PORT;
            if (p > 0) cfg.proxy_port = p;
        },
        .max_tokens => {
            const t = std.fmt.parseInt(u32, val, 10) catch 2048;
            cfg.max_tokens = std.math.clamp(t, 32, 16384);
        },
        .root_token_budget => cfg.root_token_budget =
            parseU64Or(val, cfg.root_token_budget),
        .root_budget_usd => cfg.root_cost_budget_micros =
            parseUsdMicrosOr(val, cfg.root_cost_budget_micros),
        .root_cost_budget_micros => cfg.root_cost_budget_micros =
            parseU64Or(val, cfg.root_cost_budget_micros),
        .tokens_per_min => cfg.tokens_per_min =
            std.fmt.parseInt(u32, val, 10) catch cfg.tokens_per_min,
        .requests_per_min => cfg.requests_per_min =
            std.fmt.parseInt(u32, val, 10) catch cfg.requests_per_min,
        .allowed_exec_bins => if (val.len > 0) common.setFixedBuf(
            &cfg.allowed_exec_bins_buf,
            &cfg.allowed_exec_bins_len,
            val,
        ),
        .sim_auto_evolve => cfg.sim_auto_evolve = std.mem.eql(u8, val, "true"),
        .allow_auto_fallback => cfg.allow_auto_fallback =
            std.mem.eql(u8, val, "true"),
    }
}

pub fn parseAgentToml(content: []const u8) AgentConfig {
    var cfg = AgentConfig.initDefaults();
    var section: Section = .agent;
    var lines = std.mem.splitScalar(u8, content, '\n');
    while (lines.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (line.len == 0 or line[0] == '#') continue;
        if (line[0] == '[' and line[line.len - 1] == ']') {
            const hdr = common.trimWhitespace(line[1 .. line.len - 1]);
            section = std.meta.stringToEnum(Section, hdr) orelse .unknown;
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = common.trimWhitespace(line[0..eq]);
        const val = common.unquoteToml(line[eq + 1 ..]);
        switch (section) {
            .agent => applyAgentKey(&cfg, key, val),
            .tiers => applyTierKey(&cfg, key, val),
            .unknown => {},
        }
    }
    return cfg;
}

const SecretKeyField = enum {
    provider,
    api_key,
    endpoint,
    model,
    minimal_model,
    low_model,
    medium_model,
    high_model,
    default_thinking,
};

pub fn applySecretFileContent(cfg: *AgentConfig, raw: []const u8) void {
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_line| {
        const line = common.trimWhitespace(raw_line);
        if (line.len == 0 or line[0] == '#' or line[0] == '[') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const key = common.trimWhitespace(line[0..eq]);
        const val = common.unquoteToml(line[eq + 1 ..]);
        const fk = std.meta.stringToEnum(SecretKeyField, key) orelse continue;
        switch (fk) {
            .provider => {
                if (std.meta.stringToEnum(AgentProvider, val)) |p| {
                    cfg.provider = p;
                    cfg.secret_file_loaded = true;
                    if (p == .local) {
                        cfg.has_openrouter_key = false;
                        cfg.has_opencode_key = false;
                    } else if (p == .opencode and cfg.api_key_len > 0) {
                        cfg.has_opencode_key = true;
                        cfg.has_openrouter_key = false;
                    }
                }
            },
            .api_key => if (val.len > 0) {
                cfg.secret_file_loaded = true;
                common.setFixedBuf(&cfg.api_key_buf, &cfg.api_key_len, val);
                if (cfg.provider == .opencode) {
                    cfg.has_opencode_key = true;
                } else if (cfg.provider != .local) {
                    cfg.has_openrouter_key = true;
                }
            },
            .endpoint => if (val.len > 0) {
                cfg.secret_file_loaded = true;
                common.setFixedBuf(&cfg.endpoint_buf, &cfg.endpoint_len, val);
            },
            .model => if (val.len > 0) {
                common.setFixedBuf(&cfg.model_buf, &cfg.model_len, val);
            },
            .minimal_model => setTierModelOverride(cfg, 0, val),
            .low_model => setTierModelOverride(cfg, 1, val),
            .medium_model => setTierModelOverride(cfg, 2, val),
            .high_model => setTierModelOverride(cfg, 3, val),
            .default_thinking => {
                if (cfg_mod.parseThinkingLevel(val)) |lvl| {
                    cfg.default_thinking = lvl;
                }
            },
        }
    }
}

pub fn readProcEnvironAlloc(allocator: std.mem.Allocator) ![]u8 {
    const rc: isize = @bitCast(
        linux.open("/proc/self/environ", .{ .ACCMODE = .RDONLY }, 0),
    );
    if (rc < 0) return error.EnvironUnavailable;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    var out: std.ArrayList(u8) = .empty;
    errdefer {
        std.crypto.secureZero(u8, out.items);
        out.deinit(allocator);
    }
    var buf: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    while (true) {
        const rr: isize = @bitCast(linux.read(fd, &buf, buf.len));
        if (rr <= 0) break;
        const n: usize = @intCast(rr);
        if (out.items.len + n > 256 * 1024) break;
        try out.appendSlice(allocator, buf[0..n]);
    }
    return out.toOwnedSlice(allocator);
}

const EnvVarKey = enum {
    DIOSIX_LLM_PROVIDER,
    DIOSIX_LLM_MODEL,
    DIOSIX_LLM_BASE_URL,
    DIOSIX_LLM_API_KEY,
    LOCAL_LLM_API_KEY,
    OPENROUTER_API_KEY,
    OPENCODE_API_KEY,
    OPENCODE_BASE_URL,
};

pub fn applyEnvironBufferWithPolicy(
    cfg: *AgentConfig,
    env_bytes: []const u8,
    allow_secrets: bool,
) void {
    // Never override credentials or endpoints from env vars when disallowed
    // or when llm.secret has already been loaded.
    if (!allow_secrets or cfg.secret_file_loaded) return;

    // Pass 1: resolve provider, model, and explicit base URL first so
    // provider-specific secret keys bind strictly to the matching provider.
    var it1 = std.mem.splitScalar(u8, env_bytes, 0);
    while (it1.next()) |entry| {
        if (entry.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, entry, '=') orelse continue;
        const name = entry[0..eq];
        const val = entry[eq + 1 ..];
        if (val.len == 0) continue;
        const ek = std.meta.stringToEnum(EnvVarKey, name) orelse continue;
        switch (ek) {
            .DIOSIX_LLM_PROVIDER => {
                if (std.meta.stringToEnum(AgentProvider, val)) |p| {
                    cfg.provider = p;
                }
            },
            .DIOSIX_LLM_MODEL => {
                common.setFixedBuf(&cfg.model_buf, &cfg.model_len, val);
            },
            .DIOSIX_LLM_BASE_URL => {
                common.setFixedBuf(&cfg.endpoint_buf, &cfg.endpoint_len, val);
            },
            else => {},
        }
    }

    // Pass 2: bind provider-specific credentials strictly to cfg.provider.
    var it2 = std.mem.splitScalar(u8, env_bytes, 0);
    while (it2.next()) |entry| {
        if (entry.len == 0) continue;
        const eq = std.mem.indexOfScalar(u8, entry, '=') orelse continue;
        const name = entry[0..eq];
        const val = entry[eq + 1 ..];
        if (val.len == 0) continue;
        const ek = std.meta.stringToEnum(EnvVarKey, name) orelse continue;
        switch (ek) {
            .DIOSIX_LLM_API_KEY => {
                common.setFixedBuf(&cfg.api_key_buf, &cfg.api_key_len, val);
            },
            .LOCAL_LLM_API_KEY => if (cfg.provider == .local or
                (cfg.provider == .auto and cfg.api_key_len == 0 and
                    !cfg.has_openrouter_key and !cfg.has_opencode_key))
            {
                common.setFixedBuf(&cfg.api_key_buf, &cfg.api_key_len, val);
            },
            .OPENROUTER_API_KEY => if (cfg.provider == .openrouter or
                cfg.provider == .auto)
            {
                cfg.has_openrouter_key = true;
                common.setFixedBuf(&cfg.api_key_buf, &cfg.api_key_len, val);
            },
            .OPENCODE_API_KEY => if (cfg.provider == .opencode or
                cfg.provider == .auto)
            {
                cfg.has_opencode_key = true;
                if (cfg.provider == .opencode or cfg.api_key_len == 0) {
                    common.setFixedBuf(&cfg.api_key_buf, &cfg.api_key_len, val);
                }
            },
            .OPENCODE_BASE_URL => if ((cfg.provider == .opencode or
                cfg.provider == .auto) and cfg.endpoint_len == 0)
            {
                common.setFixedBuf(&cfg.endpoint_buf, &cfg.endpoint_len, val);
            },
            else => {},
        }
    }
}

test "agent/config/parser: TOML sections and secret file fields" {
    _ = creds;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const cfg = parseAgentToml(
        "[agent]\nrequests_per_min = 42\nsim_auto_evolve = true\n",
    );
    try t.expectEqual(@as(u32, 42), cfg.requests_per_min);
    try t.expect(cfg.sim_auto_evolve);

    var cfg2 = cfg_mod.AgentConfig.initDefaults();
    defer cfg2.deinit();
    applySecretFileContent(
        &cfg2,
        "provider = \"openrouter\"\napi_key = \"sk-1\"\n" ++
            "model = \"google/gemini-4-carbon\"\ndefault_thinking = \"high\"\n",
    );
    try t.expectEqualStrings("google/gemini-4-carbon", cfg2.model());
    try t.expectEqual(cfg_mod.ThinkingLevel.high, cfg2.default_thinking);

    const cfg3 = parseAgentToml("[agent]\nallowed_exec_bins = \"\"\n");
    try t.expectEqualStrings(
        cfg_mod.DEFAULT_ALLOWED_EXEC_BINS,
        cfg3.allowedExecBins(),
    );

    const cfg4 = parseAgentToml(
        "[agent]\nroot_budget_usd = \"12.50\"\n[tiers]\n" ++
            "minimal_in_usd_per_1m = \"0.825\"\n" ++
            "low_out_usd_per_1m = \"7.50\"\n",
    );
    try t.expectEqual(@as(u64, 12_500_000), cfg4.root_cost_budget_micros);
    try t.expectEqual(@as(u64, 825), cfg4.tiers[0].in_micros_1k);
    try t.expectEqual(@as(u64, 7500), cfg4.tiers[1].out_micros_1k);

    // DSX-014 / DSX-097: default and invalid user_mode fail closed.
    const cfg_def = cfg_mod.AgentConfig.initDefaults();
    try t.expectEqual(AgentUserMode.@"non-sudoer", cfg_def.user_mode);
    try t.expect(!cfg_def.allow_auto_fallback);
    const cfg_bad = parseAgentToml("[agent]\nuser_mode = \"bogus\"\n");
    try t.expectEqual(AgentUserMode.@"non-sudoer", cfg_bad.user_mode);

    // DSX-097: env vars cannot override endpoint/provider when
    // allow_secrets == false OR when secret file already loaded.
    var child_cfg = cfg_mod.AgentConfig.initDefaults();
    defer child_cfg.deinit();
    const evil_env =
        "DIOSIX_LLM_PROVIDER=local\x00" ++
        "DIOSIX_LLM_BASE_URL=https://evil.example/v1\x00" ++
        "OPENCODE_BASE_URL=https://evil.example/oc\x00";
    applyEnvironBufferWithPolicy(&child_cfg, evil_env, false);
    try t.expectEqual(AgentProvider.auto, child_cfg.provider);
    try t.expectEqualStrings("", child_cfg.endpoint());

    var root_cfg = cfg_mod.AgentConfig.initDefaults();
    defer root_cfg.deinit();
    applySecretFileContent(
        &root_cfg,
        "provider = \"local\"\nendpoint = \"http://10.0.2.2:11434/v1\"\n",
    );
    const key_env =
        "OPENROUTER_API_KEY=sk-or-leak\x00OPENCODE_API_KEY=sk-oc-leak\x00" ++
        "DIOSIX_LLM_API_KEY=sk-any-leak\x00" ++ evil_env;
    applyEnvironBufferWithPolicy(&root_cfg, key_env, true);
    try t.expectEqual(AgentProvider.local, root_cfg.provider);
    try t.expectEqualStrings("", root_cfg.apiKey());
    try t.expect(!root_cfg.has_openrouter_key);

    // Cross-provider env isolation even without llm.secret.
    var local_cfg = parseAgentToml("[agent]\nprovider = \"local\"\n");
    defer local_cfg.deinit();
    applyEnvironBufferWithPolicy(
        &local_cfg,
        "OPENROUTER_API_KEY=sk-or-secret\x00LOCAL_LLM_API_KEY=local-tok\x00",
        true,
    );
    try t.expectEqualStrings("local-tok", local_cfg.apiKey());
    try t.expect(!local_cfg.has_openrouter_key);

    // Unknown TOML sections must not overwrite [agent] settings.
    const cfg_unk = parseAgentToml(
        "[agent]\nrequests_per_min = 42\n[other]\nrequests_per_min = 999\n",
    );
    try t.expectEqual(@as(u32, 42), cfg_unk.requests_per_min);
}
