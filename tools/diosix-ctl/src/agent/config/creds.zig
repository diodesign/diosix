// Credential Discovery/Input File Parser & Root Gateway Secret Serializer.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const cfg_mod = @import("../config.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");

const AgentProvider = cfg_mod.AgentProvider;

pub const ParsedCredentials = struct {
    provider: ?AgentProvider = null,
    api_key_buf: [256]u8 = @splat(0),
    api_key_len: usize = 0,
    endpoint_buf: [256]u8 = @splat(0),
    endpoint_len: usize = 0,
    model_buf: [128]u8 = @splat(0),
    model_len: usize = 0,
    tier_models_buf: [4][128]u8 = .{
        @splat(0),
        @splat(0),
        @splat(0),
        @splat(0),
    },
    tier_models_len: [4]usize = .{ 0, 0, 0, 0 },
    default_thinking: ?cfg_mod.ThinkingLevel = null,

    pub fn deinit(self: *ParsedCredentials) void {
        std.crypto.secureZero(u8, &self.api_key_buf);
        self.api_key_len = 0;
    }

    pub fn apiKey(self: *const ParsedCredentials) []const u8 {
        return self.api_key_buf[0..self.api_key_len];
    }

    pub fn endpoint(self: *const ParsedCredentials) []const u8 {
        return self.endpoint_buf[0..self.endpoint_len];
    }

    pub fn model(self: *const ParsedCredentials) []const u8 {
        return self.model_buf[0..self.model_len];
    }

    pub fn tierModel(self: *const ParsedCredentials, idx: usize) []const u8 {
        if (idx >= 4) return "";
        return self.tier_models_buf[idx][0..self.tier_models_len[idx]];
    }
};

const CredKey = enum {
    provider,
    PROVIDER,
    DIOSIX_LLM_PROVIDER,
    api_key,
    API_KEY,
    DIOSIX_API_KEY,
    DIOSIX_LLM_API_KEY,
    diosix_llm_api_key,
    LOCAL_LLM_API_KEY,
    local_llm_api_key,
    OPENROUTER_API_KEY,
    openrouter_api_key,
    OPENCODE_API_KEY,
    opencode_api_key,
    endpoint,
    ENDPOINT,
    base_url,
    BASE_URL,
    DIOSIX_LLM_BASE_URL,
    OPENCODE_BASE_URL,
    model,
    MODEL,
    DIOSIX_LLM_MODEL,
    minimal_model,
    MINIMAL_MODEL,
    DIOSIX_MINIMAL_MODEL,
    low_model,
    LOW_MODEL,
    DIOSIX_LOW_MODEL,
    medium_model,
    MEDIUM_MODEL,
    DIOSIX_MEDIUM_MODEL,
    high_model,
    HIGH_MODEL,
    DIOSIX_HIGH_MODEL,
    default_thinking,
    thinking,
    THINKING,
    DIOSIX_LLM_THINKING,
};

/// Parses `.diosixrc`, TOML, `.env` (`export KEY=VAL`), or a plain single-line
/// raw key string into `ParsedCredentials`.
pub fn parseCredentialsText(raw: []const u8) ParsedCredentials {
    var out = ParsedCredentials{};
    var saw_kv = false;
    var single_raw: ?[]const u8 = null;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_line| {
        var line = common.trimWhitespace(raw_line);
        if (line.len == 0 or line[0] == '#' or line[0] == '[') continue;
        if (std.mem.startsWith(u8, line, "export ")) {
            line = common.trimWhitespace(line["export ".len..]);
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse {
            if (!saw_kv and single_raw == null) single_raw = line;
            continue;
        };
        saw_kv = true;
        const key = common.trimWhitespace(line[0..eq]);
        const val = common.unquoteToml(line[eq + 1 ..]);
        const ck = std.meta.stringToEnum(CredKey, key) orelse continue;
        switch (ck) {
            .provider, .PROVIDER, .DIOSIX_LLM_PROVIDER => {
                if (std.meta.stringToEnum(AgentProvider, val)) |p| {
                    out.provider = p;
                }
            },
            .api_key,
            .API_KEY,
            .DIOSIX_API_KEY,
            .DIOSIX_LLM_API_KEY,
            .diosix_llm_api_key,
            .LOCAL_LLM_API_KEY,
            .local_llm_api_key,
            => if (val.len > 0) {
                common.setFixedBuf(&out.api_key_buf, &out.api_key_len, val);
            },
            .OPENROUTER_API_KEY, .openrouter_api_key => if (val.len > 0) {
                if (out.provider == null) out.provider = .openrouter;
                common.setFixedBuf(&out.api_key_buf, &out.api_key_len, val);
            },
            .OPENCODE_API_KEY, .opencode_api_key => if (val.len > 0) {
                if (out.provider == null) out.provider = .opencode;
                if (out.api_key_len == 0) {
                    common.setFixedBuf(
                        &out.api_key_buf,
                        &out.api_key_len,
                        val,
                    );
                }
            },
            .endpoint,
            .ENDPOINT,
            .base_url,
            .BASE_URL,
            .DIOSIX_LLM_BASE_URL,
            .OPENCODE_BASE_URL,
            => if (val.len > 0) {
                common.setFixedBuf(
                    &out.endpoint_buf,
                    &out.endpoint_len,
                    val,
                );
            },
            .model, .MODEL, .DIOSIX_LLM_MODEL => if (val.len > 0) {
                common.setFixedBuf(&out.model_buf, &out.model_len, val);
            },
            .minimal_model, .MINIMAL_MODEL, .DIOSIX_MINIMAL_MODEL => {
                if (val.len > 0) common.setFixedBuf(
                    &out.tier_models_buf[0],
                    &out.tier_models_len[0],
                    val,
                );
            },
            .low_model, .LOW_MODEL, .DIOSIX_LOW_MODEL => if (val.len > 0) {
                common.setFixedBuf(
                    &out.tier_models_buf[1],
                    &out.tier_models_len[1],
                    val,
                );
            },
            .medium_model, .MEDIUM_MODEL, .DIOSIX_MEDIUM_MODEL => {
                if (val.len > 0) common.setFixedBuf(
                    &out.tier_models_buf[2],
                    &out.tier_models_len[2],
                    val,
                );
            },
            .high_model, .HIGH_MODEL, .DIOSIX_HIGH_MODEL => if (val.len > 0) {
                common.setFixedBuf(
                    &out.tier_models_buf[3],
                    &out.tier_models_len[3],
                    val,
                );
            },
            .default_thinking,
            .thinking,
            .THINKING,
            .DIOSIX_LLM_THINKING,
            => {
                if (cfg_mod.parseThinkingLevel(val)) |lvl| {
                    out.default_thinking = lvl;
                }
            },
        }
    }
    if (!saw_kv) {
        if (single_raw) |rk| {
            const unq = common.unquoteToml(rk);
            if (unq.len > 0) {
                common.setFixedBuf(&out.api_key_buf, &out.api_key_len, unq);
                if (out.provider == null and
                    std.mem.startsWith(u8, unq, "sk-or-"))
                {
                    out.provider = .openrouter;
                }
            }
        }
    }
    if (out.provider == null and out.api_key_len == 0 and
        out.endpoint_len > 0)
    {
        out.provider = .local;
    }
    return out;
}

const TIER_SECRET_KEYS = [4][]const u8{
    "minimal_model",
    "low_model",
    "medium_model",
    "high_model",
};

pub fn formatSecretCredentialsAlloc(
    allocator: std.mem.Allocator,
    provider: AgentProvider,
    api_key: []const u8,
    endpoint_opt: ?[]const u8,
    model_opt: ?[]const u8,
    thinking_opt: ?cfg_mod.ThinkingLevel,
    tier_models: [4][]const u8,
) ![]u8 {
    const ep = endpoint_opt orelse "";
    const mdl = model_opt orelse "";
    if (!common.isSafeTomlBasicStr(api_key) or
        !common.isSafeTomlBasicStr(ep) or
        !common.isSafeTomlBasicStr(mdl))
    {
        return error.InvalidConfigValue;
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer {
        std.crypto.secureZero(u8, out.items);
        out.deinit(allocator);
    }
    try out.print(
        allocator,
        "provider = \"{s}\"\napi_key = \"{s}\"\n" ++
            "endpoint = \"{s}\"\nmodel = \"{s}\"\n",
        .{ @tagName(provider), api_key, ep, mdl },
    );
    if (thinking_opt) |th| {
        try out.print(
            allocator,
            "default_thinking = \"{s}\"\n",
            .{@tagName(th)},
        );
    }
    for (tier_models, 0..) |tm, idx| {
        if (tm.len == 0) continue;
        if (!common.isSafeTomlBasicStr(tm)) return error.InvalidConfigValue;
        try out.print(
            allocator,
            "{s} = \"{s}\"\n",
            .{ TIER_SECRET_KEYS[idx], tm },
        );
    }
    return out.toOwnedSlice(allocator);
}

pub fn formatSecretKeyFileAlloc(
    allocator: std.mem.Allocator,
    provider: AgentProvider,
    api_key: []const u8,
    endpoint_opt: ?[]const u8,
    model_opt: ?[]const u8,
    thinking_opt: ?cfg_mod.ThinkingLevel,
) ![]u8 {
    return formatSecretCredentialsAlloc(
        allocator,
        provider,
        api_key,
        endpoint_opt,
        model_opt,
        thinking_opt,
        .{ "", "", "", "" },
    );
}

pub fn writeSecretFullCredentialsToPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    provider: AgentProvider,
    api_key: []const u8,
    endpoint_opt: ?[]const u8,
    model_opt: ?[]const u8,
    thinking_opt: ?cfg_mod.ThinkingLevel,
    tier_models: [4][]const u8,
) !void {
    net_http.ensureParentDir(path);
    const content = try formatSecretCredentialsAlloc(
        allocator,
        provider,
        api_key,
        endpoint_opt,
        model_opt,
        thinking_opt,
        tier_models,
    );
    defer {
        std.crypto.secureZero(u8, content);
        allocator.free(content);
    }
    try common.writePrivateFile(path, content);
}

pub fn writeSecretCredentialsToPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    provider: AgentProvider,
    api_key: []const u8,
    endpoint_opt: ?[]const u8,
    model_opt: ?[]const u8,
    thinking_opt: ?cfg_mod.ThinkingLevel,
) !void {
    try writeSecretFullCredentialsToPath(
        allocator,
        path,
        provider,
        api_key,
        endpoint_opt,
        model_opt,
        thinking_opt,
        .{ "", "", "", "" },
    );
}

pub fn writeSecretKeyFile(
    allocator: std.mem.Allocator,
    provider: AgentProvider,
    api_key: []const u8,
    endpoint_opt: ?[]const u8,
) !void {
    try writeSecretCredentialsToPath(
        allocator,
        sysconfig.LLM_SECRET_KEY_PATH,
        provider,
        api_key,
        endpoint_opt,
        null,
        null,
    );
}

test "agent/config/creds: parses .diosixrc, raw keys, and formats TOML" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var rc = parseCredentialsText(
        \\# Diosix credentials
        \\export OPENROUTER_API_KEY="sk-or-test-123"
        \\MODEL=google/gemini-3.8-flash
        \\THINKING=medium
    );
    defer rc.deinit();
    try t.expectEqual(AgentProvider.openrouter, rc.provider.?);
    try t.expectEqualStrings("sk-or-test-123", rc.apiKey());
    try t.expectEqualStrings("google/gemini-3.8-flash", rc.model());
    try t.expectEqual(cfg_mod.ThinkingLevel.medium, rc.default_thinking.?);

    var raw_key = parseCredentialsText("sk-or-raw-only\n");
    defer raw_key.deinit();
    try t.expectEqual(AgentProvider.openrouter, raw_key.provider.?);
    try t.expectEqualStrings("sk-or-raw-only", raw_key.apiKey());

    const toml = try formatSecretKeyFileAlloc(
        t.allocator,
        .openrouter,
        "sk-1",
        "http://127.0.0.1:8080/v1/chat/completions",
        "google/gemini-4-carbon",
        .high,
    );
    defer t.allocator.free(toml);
    try t.expect(
        std.mem.indexOf(
            u8,
            toml,
            "model = \"google/gemini-4-carbon\"",
        ) != null,
    );
    try t.expect(
        std.mem.indexOf(u8, toml, "default_thinking = \"high\"") != null,
    );

    var local_rc = parseCredentialsText(
        "DIOSIX_LLM_BASE_URL=http://10.0.2.2:11434/v1/chat/completions\n" ++
            "DIOSIX_LLM_MODEL=qwen3:8b\n",
    );
    defer local_rc.deinit();
    try t.expectEqual(AgentProvider.local, local_rc.provider.?);
    try t.expectEqualStrings("", local_rc.apiKey());
    try t.expectEqualStrings("qwen3:8b", local_rc.model());

    var local_auth_rc = parseCredentialsText(
        "DIOSIX_LLM_PROVIDER=local\nDIOSIX_LLM_API_KEY=tok-42\n",
    );
    defer local_auth_rc.deinit();
    try t.expectEqual(AgentProvider.local, local_auth_rc.provider.?);
    try t.expectEqualStrings("tok-42", local_auth_rc.apiKey());
}
