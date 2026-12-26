// Autonomous Agent Configuration Types, Tier Rates & Provider Resolver.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const common = @import("../common.zig");
const sysconfig = @import("../sysconfig.zig");
const trusted_file = @import("broker/trusted_file.zig");
pub const byom = @import("config/byom.zig");
pub const parser = @import("config/parser.zig");

pub const parseAgentToml = parser.parseAgentToml;
pub const ParsedCredentials = parser.ParsedCredentials;
pub const parseCredentialsText = parser.parseCredentialsText;
pub const applySecretFileContent = parser.applySecretFileContent;
pub const writeSecretCredentialsToPath = parser.writeSecretCredentialsToPath;
pub const applyEnvironBufferWithPolicy = parser.applyEnvironBufferWithPolicy;

pub const AgentProvider = enum {
    auto,
    policy,
    parent,
    openrouter,
    opencode,
    local,
};

pub const ThinkingLevel = enum(u8) {
    minimal = 0,
    low = 1,
    medium = 2,
    high = 3,
};

pub const AgentUserMode = enum {
    off,
    root,
    sudoer,
    @"non-sudoer",
};

pub const DEFAULT_OPENROUTER_URL =
    "https://openrouter.ai/api/v1/chat/completions";
pub const DEFAULT_OPENCODE_URL =
    "https://api.opencode.ai/v1/chat/completions";
pub const DEFAULT_PARENT_INFER_URL =
    "http://diosix-parent:8081/v1/infer";
pub const DEFAULT_LOCAL_LLM_URL =
    "http://10.0.2.2:11434/v1/chat/completions";
pub const DEFAULT_ALLOWED_EXEC_BINS =
    "/usr/sbin/dsx,/usr/bin/dsx,/usr/sbin/diosix-ctl";

pub const ModelReason = enum {
    default_tier,
    config_override,
    single_model_override,
    key_single_allowed,
    key_allowlist_remapped,
    steward_rotation,
    auto_router_fallback,
    parent_gateway,
    offline_policy,

    pub fn label(self: ModelReason) []const u8 {
        return switch (self) {
            .default_tier => "default tier",
            .config_override => "configured tier override",
            .single_model_override => "MODEL override",
            .key_single_allowed => "only model allowed by API key",
            .key_allowlist_remapped => "remapped to key allowlist",
            .steward_rotation => "steward diversity rotation",
            .auto_router_fallback => "openrouter/auto fallback",
            .parent_gateway => "delegated to parent :8081",
            .offline_policy => "offline deterministic policy",
        };
    }
};

pub const TierSpec = struct {
    model_buf: [128]u8 = @splat(0),
    model_len: usize = 0,
    in_micros_1k: u64 = 1500,
    out_micros_1k: u64 = 7500,
    reason: ModelReason = .default_tier,
    replaced_buf: [128]u8 = @splat(0),
    replaced_len: usize = 0,

    pub fn model(self: *const TierSpec) []const u8 {
        if (self.model_len == 0) return "google/gemini-4-hydrogen";
        return self.model_buf[0..self.model_len];
    }

    pub fn replacedModel(self: *const TierSpec) []const u8 {
        return self.replaced_buf[0..self.replaced_len];
    }
};

fn initTierSpec(m: []const u8, in_u: u64, out_u: u64) TierSpec {
    var spec = TierSpec{ .in_micros_1k = in_u, .out_micros_1k = out_u };
    common.setFixedBuf(&spec.model_buf, &spec.model_len, m);
    return spec;
}

pub const AgentConfig = struct {
    enabled: bool = false,
    user_mode: AgentUserMode = .@"non-sudoer",
    poll_interval_sec: u32 = 5,
    provider: AgentProvider = .auto,
    resolved_provider: AgentProvider = .policy,
    default_thinking: ThinkingLevel = .low,
    model_buf: [128]u8 = @splat(0),
    model_len: usize = 0,
    endpoint_buf: [256]u8 = @splat(0),
    endpoint_len: usize = 0,
    api_key_buf: [256]u8 = @splat(0),
    api_key_len: usize = 0,
    proxy_port: u16 = sysconfig.DEFAULT_LLM_PROXY_PORT,
    max_tokens: u32 = 4096,
    root_token_budget: u64 = 10_000_000,
    root_cost_budget_micros: u64 = 50_000_000,
    tokens_per_min: u32 = 120_000,
    requests_per_min: u32 = 60,
    tiers: [4]TierSpec = .{
        initTierSpec("google/gemini-3.8-flash", 825, 4125),
        initTierSpec("google/gemini-4-hydrogen", 1500, 7500),
        initTierSpec("google/gemini-4-neon", 3000, 15000),
        initTierSpec("google/gemini-4-carbon", 2000, 10000),
    },
    allowed_exec_bins_buf: [512]u8 = @splat(0),
    allowed_exec_bins_len: usize = 0,
    steward_models_buf: [512]u8 = @splat(0),
    steward_models_len: usize = 0,
    has_openrouter_key: bool = false,
    has_opencode_key: bool = false,
    sim_auto_evolve: bool = false,
    allow_auto_fallback: bool = false,
    secret_file_loaded: bool = false,

    pub fn initDefaults() AgentConfig {
        return .{};
    }

    pub fn deinit(self: *AgentConfig) void {
        std.crypto.secureZero(u8, &self.api_key_buf);
        self.api_key_len = 0;
    }

    pub fn model(self: *const AgentConfig) []const u8 {
        if (self.model_len > 0) return self.model_buf[0..self.model_len];
        return self.tiers[@backingInt(self.default_thinking)].model();
    }

    pub fn tierModel(self: *const AgentConfig, lvl: ThinkingLevel) []const u8 {
        if (self.model_len > 0) return self.model_buf[0..self.model_len];
        return self.tiers[@backingInt(lvl)].model();
    }

    pub fn tierReason(
        self: *const AgentConfig,
        lvl: ThinkingLevel,
    ) ModelReason {
        if (self.resolved_provider == .policy) return .offline_policy;
        if (self.resolved_provider == .parent) return .parent_gateway;
        const t = self.tiers[@backingInt(lvl)];
        if (self.model_len > 0) {
            if (t.reason == .key_allowlist_remapped or
                t.reason == .key_single_allowed) return t.reason;
            return .single_model_override;
        }
        return t.reason;
    }

    pub fn tierSpec(self: *const AgentConfig, lvl: ThinkingLevel) TierSpec {
        var spec = self.tiers[@backingInt(lvl)];
        if (self.model_len > 0) {
            const override = self.model_buf[0..self.model_len];
            var matched: ?TierSpec = null;
            for (self.tiers) |t| {
                if (std.mem.eql(u8, t.model(), override)) {
                    matched = t;
                    break;
                }
            }
            var fb_in: u64 = 0;
            var fb_out: u64 = 0;
            if (matched) |ref| {
                fb_in = ref.in_micros_1k;
                fb_out = ref.out_micros_1k;
            } else {
                for (self.tiers) |t_spec| {
                    fb_in = @max(fb_in, t_spec.in_micros_1k);
                    fb_out = @max(fb_out, t_spec.out_micros_1k);
                }
            }
            spec.in_micros_1k = @max(spec.in_micros_1k, fb_in);
            spec.out_micros_1k = @max(spec.out_micros_1k, fb_out);
            common.setFixedBuf(&spec.model_buf, &spec.model_len, override);
        }
        return spec;
    }

    pub fn computeCostMicros(
        self: *const AgentConfig,
        lvl: ThinkingLevel,
        in_tok: u64,
        out_tok: u64,
    ) u64 {
        if (self.resolved_provider == .local) return 0;
        const spec = self.tierSpec(lvl);
        const in_cost = if (in_tok == 0 or spec.in_micros_1k == 0)
            0
        else
            ((in_tok *| spec.in_micros_1k) +| 999) / 1000;
        const out_cost = if (out_tok == 0 or spec.out_micros_1k == 0)
            0
        else
            ((out_tok *| spec.out_micros_1k) +| 999) / 1000;
        return in_cost +| out_cost;
    }

    pub fn endpoint(self: *const AgentConfig) []const u8 {
        return self.endpoint_buf[0..self.endpoint_len];
    }

    pub fn apiKey(self: *const AgentConfig) []const u8 {
        return self.api_key_buf[0..self.api_key_len];
    }

    pub fn allowedExecBins(self: *const AgentConfig) []const u8 {
        if (self.allowed_exec_bins_len > 0) {
            return self.allowed_exec_bins_buf[0..self.allowed_exec_bins_len];
        }
        return DEFAULT_ALLOWED_EXEC_BINS;
    }

    pub fn isExecBinAllowed(self: *const AgentConfig, prog: []const u8) bool {
        var it = std.mem.splitScalar(u8, self.allowedExecBins(), ',');
        while (it.next()) |raw| {
            const item = common.trimWhitespace(raw);
            if (item.len > 0 and std.mem.eql(u8, item, prog)) return true;
        }
        return false;
    }

    pub fn stewardModels(self: *const AgentConfig) []const u8 {
        return self.steward_models_buf[0..self.steward_models_len];
    }
};

pub fn parseThinkingLevel(str: []const u8) ?ThinkingLevel {
    return std.meta.stringToEnum(ThinkingLevel, common.trimWhitespace(str));
}

pub fn resolveProvider(cfg: *AgentConfig, has_parent: bool) void {
    const eff: AgentProvider = switch (cfg.provider) {
        .auto => blk: {
            if (has_parent) break :blk .parent;
            if (cfg.has_openrouter_key) break :blk .openrouter;
            if (cfg.has_opencode_key) break :blk .opencode;
            if (cfg.endpoint_len > 0) break :blk .local;
            break :blk .policy;
        },
        else => |explicit| explicit,
    };
    cfg.resolved_provider = eff;
    if (cfg.endpoint_len == 0) {
        const def_ep: []const u8 = switch (eff) {
            .openrouter => DEFAULT_OPENROUTER_URL,
            .opencode => DEFAULT_OPENCODE_URL,
            .parent => DEFAULT_PARENT_INFER_URL,
            .local => DEFAULT_LOCAL_LLM_URL,
            .policy, .auto => "",
        };
        if (def_ep.len > 0) {
            common.setFixedBuf(&cfg.endpoint_buf, &cfg.endpoint_len, def_ep);
        }
    }
}

pub fn loadBaseAgentConfig(
    allocator: std.mem.Allocator,
    has_parent: bool,
) AgentConfig {
    var cfg = blk: {
        const raw = common.readBinaryFile(
            sysconfig.DEFAULT_AGENT_CONFIG_PATH,
            common.MAX_MANIFEST_SIZE,
        ) catch break :blk AgentConfig.initDefaults();
        defer common.unmapBinaryFile(raw);
        break :blk parseAgentToml(raw);
    };
    if (!has_parent) {
        if (common.readBinaryFile(sysconfig.LLM_SECRET_KEY_PATH, 4096)) |sr| {
            defer {
                if (sr.len > 0) std.crypto.secureZero(u8, sr);
                common.unmapBinaryFile(sr);
            }
            applySecretFileContent(&cfg, sr);
        } else |_| {}
    }
    if (parser.readProcEnvironAlloc(allocator)) |env_buf| {
        defer {
            std.crypto.secureZero(u8, env_buf);
            allocator.free(env_buf);
        }
        applyEnvironBufferWithPolicy(&cfg, env_buf, !has_parent);
    } else |_| {}
    resolveProvider(&cfg, has_parent);
    return cfg;
}

/// Loads `/etc/diosix/agent.toml` via root-owned open and resolves provider
/// metadata without ever opening `llm.secret` or scraping env secrets.
pub fn loadAgentConfigNoSecretsAtPath(
    path: []const u8,
    has_parent: bool,
    require_root: bool,
) AgentConfig {
    const alloc = std.heap.page_allocator;
    var cfg = blk: {
        const raw = trusted_file.readRootOwnedAlloc(
            alloc,
            path,
            common.MAX_MANIFEST_SIZE,
            require_root,
        ) catch break :blk AgentConfig.initDefaults();
        defer alloc.free(raw);
        break :blk parseAgentToml(raw);
    };
    resolveProvider(&cfg, has_parent);
    return cfg;
}

pub fn loadAgentConfigNoSecrets(has_parent: bool) AgentConfig {
    return loadAgentConfigNoSecretsAtPath(
        sysconfig.DEFAULT_AGENT_CONFIG_PATH,
        has_parent,
        !builtin.is_test,
    );
}

pub fn loadAgentConfig(
    allocator: std.mem.Allocator,
    has_parent: bool,
) AgentConfig {
    var cfg = loadBaseAgentConfig(allocator, has_parent);
    if (!has_parent and (cfg.resolved_provider == .openrouter or
        cfg.resolved_provider == .local))
    {
        byom.applyCachedModels(&cfg, sysconfig.AGENT_MODELS_CACHE_PATH);
    }
    return cfg;
}

test "agent/config: parses tiers, secret files, and cost math" {
    _ = byom;
    _ = parser;
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const toml =
        \\[agent]
        \\enabled = true
        \\user_mode = "non-sudoer"
        \\default_thinking = "medium"
        \\[tiers]
        \\low_model = "test/mini"
        \\low_in_micros_1k = 200
        \\low_out_micros_1k = 800
    ;
    var cfg = parseAgentToml(toml);
    defer cfg.deinit();
    try t.expectEqual(AgentUserMode.@"non-sudoer", cfg.user_mode);
    try t.expectEqual(ThinkingLevel.medium, cfg.default_thinking);
    try t.expectEqual(@as(u64, 1), cfg.computeCostMicros(.low, 1, 0));
    try t.expectEqual(@as(u64, 0), cfg.computeCostMicros(.low, 0, 0));
    try t.expectEqual(@as(u64, 1000), cfg.computeCostMicros(.low, 1000, 1000));

    resolveProvider(&cfg, true);
    try t.expectEqual(AgentProvider.parent, cfg.resolved_provider);
    try t.expectEqualStrings(DEFAULT_PARENT_INFER_URL, cfg.endpoint());

    var cfg2 = parseAgentToml(toml);
    defer cfg2.deinit();
    applySecretFileContent(
        &cfg2,
        "provider = \"openrouter\"\napi_key = \"sk\"\n",
    );
    resolveProvider(&cfg2, false);
    try t.expectEqual(AgentProvider.openrouter, cfg2.resolved_provider);
    try t.expectEqualStrings("sk", cfg2.apiKey());

    common.setFixedBuf(
        &cfg.model_buf,
        &cfg.model_len,
        "google/gemini-4-carbon",
    );
    const ov = cfg.tierSpec(.minimal);
    try t.expectEqual(@as(u64, 2000), ov.in_micros_1k);
    common.setFixedBuf(&cfg.model_buf, &cfg.model_len, "custom/unknown");
    const cu = cfg.tierSpec(.low);
    try t.expectEqual(@as(u64, 3000), cu.in_micros_1k);

    var cfg_local = AgentConfig.initDefaults();
    defer cfg_local.deinit();
    cfg_local.provider = .local;
    resolveProvider(&cfg_local, false);
    try t.expectEqual(AgentProvider.local, cfg_local.resolved_provider);
    try t.expectEqualStrings(DEFAULT_LOCAL_LLM_URL, cfg_local.endpoint());
    const lc = cfg_local.computeCostMicros(.high, 5000, 1000);
    try t.expectEqual(@as(u64, 0), lc);

    // GAP-102: loadAgentConfigNoSecrets never loads llm.secret or env keys.
    const td = ".zig-cache/test-agent-cfg-nosec";
    common.ensureDirRecursive(td);
    defer @import("../charter/bundle/reader.zig").unlinkTree(td);
    const cfg_p = td ++ "/agent.toml";
    try common.writeFileWithMode(
        cfg_p,
        "[agent]\nroot_token_budget = 424242\nuser_mode = \"non-sudoer\"\n",
        0o644,
    );
    var ns = loadAgentConfigNoSecretsAtPath(cfg_p, false, false);
    defer ns.deinit();
    try t.expectEqual(@as(u64, 424242), ns.root_token_budget);
    try t.expect(!ns.has_openrouter_key);
    try t.expect(!ns.has_opencode_key);
    try t.expect(!ns.secret_file_loaded);
    try t.expectEqualStrings("", ns.apiKey());
}
