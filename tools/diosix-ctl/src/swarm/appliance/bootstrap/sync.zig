// Declarative `[llm]` -> `/etc/diosix/agent.toml` Merger with TOML Hygiene
// (DSX-119).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../../../common.zig");
const sysconfig = @import("../../../sysconfig.zig");
const spec = @import("../spec.zig");

const AgentKeyEnum = enum {
    enabled,
    user_mode,
    poll_interval_sec,
    provider,
    default_thinking,
    endpoint,
    model,
    root_token_budget,
    root_budget_usd,
};

fn writeAgentKeyVal(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    llm: *const spec.ApplianceLlmPolicy,
    k: AgentKeyEnum,
) !void {
    switch (k) {
        .enabled => try out.appendSlice(allocator, "enabled = true\n"),
        .user_mode => try out.print(
            allocator,
            "user_mode = \"{s}\"\n",
            .{@tagName(llm.user_mode)},
        ),
        .poll_interval_sec => try out.print(
            allocator,
            "poll_interval_sec = {d}\n",
            .{llm.poll_interval_sec},
        ),
        .provider => try out.print(
            allocator,
            "provider = \"{s}\"\n",
            .{@tagName(llm.provider)},
        ),
        .default_thinking => try out.print(
            allocator,
            "default_thinking = \"{s}\"\n",
            .{@tagName(llm.default_thinking)},
        ),
        .endpoint => if (llm.endpoint_len > 0) {
            if (!common.isSafeTomlBasicStr(llm.endpoint())) {
                return error.InvalidSwarmConfigValue;
            }
            try out.print(
                allocator,
                "endpoint = \"{s}\"\n",
                .{llm.endpoint()},
            );
        },
        .model => if (llm.model_len > 0) {
            if (!common.isSafeTomlBasicStr(llm.model())) {
                return error.InvalidSwarmConfigValue;
            }
            try out.print(allocator, "model = \"{s}\"\n", .{llm.model()});
        },
        .root_token_budget => if (llm.daily_tokens > 0) {
            try out.print(
                allocator,
                "root_token_budget = {d}\n",
                .{llm.daily_tokens},
            );
        },
        .root_budget_usd => if (llm.daily_budget_micros > 0) {
            var b: [24]u8 = undefined;
            const c = @max(@as(u64, 10_000), llm.daily_budget_micros);
            const u = std.fmt.bufPrint(&b, "{d}.{d:0>2}", .{
                c / 1_000_000, (c % 1_000_000) / 10_000,
            }) catch return;
            try out.print(allocator, "root_budget_usd = \"{s}\"\n", .{u});
        },
    }
}

fn appendUnseenAgentKeys(
    allocator: std.mem.Allocator,
    out: *std.ArrayList(u8),
    llm: *const spec.ApplianceLlmPolicy,
    seen: *[9]bool,
) !void {
    inline for (@typeInfo(AgentKeyEnum).@"enum".field_values) |v| {
        if (!seen[v]) {
            if (std.enums.fromInt(AgentKeyEnum, v)) |k| {
                try writeAgentKeyVal(allocator, out, llm, k);
            }
            seen[v] = true;
        }
    }
}

/// Merges `[llm]` settings from `swarm.toml` into `agent.toml` `[agent]`.
pub fn formatSyncedAgentTomlAlloc(
    allocator: std.mem.Allocator,
    existing: []const u8,
    llm: *const spec.ApplianceLlmPolicy,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);

    var seen: [9]bool = @splat(false);
    var in_agent = false;
    var has_agent = false;
    var lines = std.mem.splitScalar(u8, existing, '\n');

    while (lines.next()) |raw_l| {
        const trim = common.trimWhitespace(raw_l);
        if (trim.len > 1 and trim[0] == '[' and trim[trim.len - 1] == ']') {
            if (in_agent) {
                try appendUnseenAgentKeys(allocator, &out, llm, &seen);
            }
            const hdr = common.trimWhitespace(trim[1 .. trim.len - 1]);
            in_agent = std.mem.eql(u8, hdr, "agent");
            if (in_agent) has_agent = true;
            try out.appendSlice(allocator, raw_l);
            try out.append(allocator, '\n');
            continue;
        }
        if (in_agent and trim.len > 0 and trim[0] != '#') {
            if (std.mem.indexOfScalar(u8, trim, '=')) |eq| {
                const key = common.trimWhitespace(trim[0..eq]);
                if (std.meta.stringToEnum(AgentKeyEnum, key)) |ek| {
                    const idx = @backingInt(ek);
                    seen[idx] = true;
                    const skip = (ek == .endpoint and llm.endpoint_len == 0) or
                        (ek == .model and llm.model_len == 0) or
                        (ek == .root_token_budget and llm.daily_tokens == 0) or
                        (ek == .root_budget_usd and
                            llm.daily_budget_micros == 0);
                    if (!skip) {
                        try writeAgentKeyVal(allocator, &out, llm, ek);
                        continue;
                    }
                }
            }
        }
        try out.appendSlice(allocator, raw_l);
        try out.append(allocator, '\n');
    }

    if (!has_agent) try out.appendSlice(allocator, "[agent]\n");
    if (in_agent or !has_agent) {
        try appendUnseenAgentKeys(allocator, &out, llm, &seen);
    }
    return out.toOwnedSlice(allocator);
}

pub fn syncAgentTomlOnDisk(
    allocator: std.mem.Allocator,
    llm: *const spec.ApplianceLlmPolicy,
) !void {
    const existing = common.readBinaryFile(
        sysconfig.DEFAULT_AGENT_CONFIG_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch null;
    defer if (existing) |e| common.unmapBinaryFile(e);
    const updated = try formatSyncedAgentTomlAlloc(
        allocator,
        existing orelse "",
        llm,
    );
    defer allocator.free(updated);
    common.ensureParentDir(sysconfig.DEFAULT_AGENT_CONFIG_PATH);
    try common.writeFileWithMode(
        sysconfig.DEFAULT_AGENT_CONFIG_PATH,
        updated,
        0o644,
    );
}

test "swarm/appliance/bootstrap/sync: DSX-119 rejects TOML injection" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const base =
        \\[agent]
        \\enabled = false
        \\provider = "auto"
        \\endpoint = ""
        \\[tiers]
        \\low_model = "google/gemini-4-hydrogen"
    ;
    var llm = spec.ApplianceLlmPolicy{
        .provider = .local,
        .default_thinking = .medium,
        .poll_interval_sec = 7,
    };
    common.setFixedBuf(
        &llm.endpoint_buf,
        &llm.endpoint_len,
        "http://10.0.2.2:18080/v1/chat/completions",
    );
    const merged = try formatSyncedAgentTomlAlloc(t.allocator, base, &llm);
    defer t.allocator.free(merged);
    try t.expect(std.mem.indexOf(u8, merged, "enabled = true") != null);
    try t.expect(std.mem.indexOf(u8, merged, "provider = \"local\"") != null);
    try t.expect(
        std.mem.indexOf(u8, merged, "http://10.0.2.2:18080") != null,
    );
    try t.expect(std.mem.indexOf(u8, merged, "low_model") != null);

    var bad_llm = spec.ApplianceLlmPolicy{};
    common.setFixedBuf(
        &bad_llm.model_buf,
        &bad_llm.model_len,
        "ok\"\nuser_mode = \"root",
    );
    try t.expectError(
        error.InvalidSwarmConfigValue,
        formatSyncedAgentTomlAlloc(t.allocator, base, &bad_llm),
    );
}
