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
};

const CredKey = enum {
    provider,
    PROVIDER,
    DIOSIX_LLM_PROVIDER,
    api_key,
    API_KEY,
    DIOSIX_API_KEY,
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
            .api_key, .API_KEY, .DIOSIX_API_KEY => if (val.len > 0) {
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
    return out;
}

pub fn formatSecretKeyFileAlloc(
    allocator: std.mem.Allocator,
    provider: AgentProvider,
    api_key: []const u8,
    endpoint_opt: ?[]const u8,
    model_opt: ?[]const u8,
    thinking_opt: ?cfg_mod.ThinkingLevel,
) ![]u8 {
    const ep = endpoint_opt orelse "";
    const mdl = model_opt orelse "";
    if (!common.isSafeTomlBasicStr(api_key) or
        !common.isSafeTomlBasicStr(ep) or
        !common.isSafeTomlBasicStr(mdl))
    {
        return error.InvalidConfigValue;
    }
    if (thinking_opt) |th| {
        return allocator.print(
            "provider = \"{s}\"\napi_key = \"{s}\"\n" ++
                "endpoint = \"{s}\"\nmodel = \"{s}\"\n" ++
                "default_thinking = \"{s}\"\n",
            .{ @tagName(provider), api_key, ep, mdl, @tagName(th) },
        );
    }
    return allocator.print(
        "provider = \"{s}\"\napi_key = \"{s}\"\n" ++
            "endpoint = \"{s}\"\nmodel = \"{s}\"\n",
        .{ @tagName(provider), api_key, ep, mdl },
    );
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
    net_http.ensureParentDir(path);
    const content = try formatSecretKeyFileAlloc(
        allocator,
        provider,
        api_key,
        endpoint_opt,
        model_opt,
        thinking_opt,
    );
    defer {
        std.crypto.secureZero(u8, content);
        allocator.free(content);
    }
    try common.writePrivateFile(path, content);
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
        \\MODEL=openai/gpt-4o-mini
        \\THINKING=medium
    );
    defer rc.deinit();
    try t.expectEqual(AgentProvider.openrouter, rc.provider.?);
    try t.expectEqualStrings("sk-or-test-123", rc.apiKey());
    try t.expectEqualStrings("openai/gpt-4o-mini", rc.model());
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
        "openai/o3",
        .high,
    );
    defer t.allocator.free(toml);
    try t.expect(std.mem.indexOf(u8, toml, "model = \"openai/o3\"") != null);
    try t.expect(
        std.mem.indexOf(u8, toml, "default_thinking = \"high\"") != null,
    );
}
