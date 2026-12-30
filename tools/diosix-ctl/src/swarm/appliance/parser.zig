// TOML Parser for Declarative Swarm Appliance Manifests (`swarm.toml`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../api.zig");
const models_validate = @import("../../agent/admin/models/validate.zig");
const agent_cfg = @import("../../agent/config.zig");
const ledger = @import("../../agent/ledger.zig");
const common = @import("../../common.zig");
const pkg_policy = @import("../../pkg/policy.zig");
const spec = @import("spec.zig");

const Section = enum { none, swarm, quotas, llm, steward };
const HeaderName = enum { swarm, quotas, llm };
const SwarmKey = enum {
    name,
    version,
    description,
    root_prompt,
    root_startup,
    hostname,
    expose_ports,
};
const QuotasKey = enum {
    steward_ram_pool_pct,
    workload_ram_pool_pct,
    retained_root_pcpu_pct,
    steward_token_share_pct,
    workload_token_share_pct,
    default_unit_tokens,
    default_unit_budget_usd,
};
const LlmKey = enum {
    provider,
    default_thinking,
    endpoint,
    model,
    daily_tokens,
    daily_budget_usd,
    poll_interval_sec,
    user_mode,
};
const StewardKey = enum {
    id,
    prompt,
    skills,
    startup,
    packages,
    min_ram_mb,
    max_ram_mb,
    vcpus,
    allow_wan_egress,
    agent_mode,
};

pub fn isBlockedExposePort(p: u16) bool {
    if (p < 1024) return true;
    // DSX-107: block QEMU GDB/SSH, tripwire decoys, internal staging, and
    // Diosix control-plane ports (pkg, llm-proxy, dns, board, swarm).
    return switch (p) {
        1234, 2222, 6379, 8080, 8081, 8099, 8484, 8485, 8486 => true,
        else => false,
    };
}

pub fn isValidExposePortsCsv(val: []const u8) bool {
    const trimmed = common.trimWhitespace(val);
    if (trimmed.len == 0) return true;
    var count: usize = 0;
    var it = std.mem.splitScalar(u8, trimmed, ',');
    while (it.next()) |raw| {
        const tok = common.trimWhitespace(raw);
        if (tok.len == 0) return false;
        const p = std.fmt.parseInt(u16, tok, 10) catch return false;
        if (isBlockedExposePort(p)) return false;
        count += 1;
        if (count > 16) return false;
    }
    return true;
}

fn parseBoolStr(val: []const u8) !bool {
    if (std.mem.eql(u8, val, "true")) return true;
    if (std.mem.eql(u8, val, "false")) return false;
    return error.InvalidSwarmConfigValue;
}

fn applySwarmKey(
    cfg: *spec.SwarmApplianceConfig,
    key: []const u8,
    val: []const u8,
) !void {
    const k = std.meta.stringToEnum(SwarmKey, key) orelse
        return error.UnknownSwarmConfigKey;
    switch (k) {
        .name => {
            if (!spec.isValidSwarmSlug(val)) return error.InvalidSwarmName;
            try spec.copyBounded(&cfg.name_buf, &cfg.name_len, val);
        },
        .version => try spec.copyBounded(
            &cfg.version_buf,
            &cfg.version_len,
            val,
        ),
        .description => try spec.copyBounded(
            &cfg.description_buf,
            &cfg.description_len,
            val,
        ),
        .root_prompt => try spec.copySafeRelPath(
            &cfg.root_prompt_buf,
            &cfg.root_prompt_len,
            val,
        ),
        .root_startup => try spec.copySafeRelPath(
            &cfg.root_startup_buf,
            &cfg.root_startup_len,
            val,
        ),
        .hostname => {
            if (!common.isValidVmIdentifier(val)) {
                return error.InvalidSwarmHostname;
            }
            try spec.copyBounded(&cfg.hostname_buf, &cfg.hostname_len, val);
        },
        .expose_ports => {
            if (!isValidExposePortsCsv(val)) {
                return error.InvalidExposePorts;
            }
            try spec.copyBounded(
                &cfg.expose_ports_buf,
                &cfg.expose_ports_len,
                val,
            );
        },
    }
}

fn applyQuotasKey(
    q: *spec.ApplianceQuotasPolicy,
    key: []const u8,
    val: []const u8,
) !void {
    const k = std.meta.stringToEnum(QuotasKey, key) orelse
        return error.UnknownSwarmConfigKey;
    switch (k) {
        .steward_ram_pool_pct => q.steward_ram_pool_pct =
            try std.fmt.parseInt(u8, val, 10),
        .workload_ram_pool_pct => q.workload_ram_pool_pct =
            try std.fmt.parseInt(u8, val, 10),
        .retained_root_pcpu_pct => q.retained_root_pcpu_pct =
            try std.fmt.parseInt(u8, val, 10),
        .steward_token_share_pct => q.steward_token_share_pct =
            try std.fmt.parseInt(u8, val, 10),
        .workload_token_share_pct => q.workload_token_share_pct =
            try std.fmt.parseInt(u8, val, 10),
        .default_unit_tokens => {
            const p = try ledger.parseTokenAmount(val);
            q.default_unit_tokens = p.value;
        },
        .default_unit_budget_usd => {
            const p = try ledger.parseUsdToMicros(val);
            q.default_unit_budget_micros = p.value;
        },
    }
}

fn applyLlmKey(
    llm: *spec.ApplianceLlmPolicy,
    key: []const u8,
    val: []const u8,
) !void {
    const k = std.meta.stringToEnum(LlmKey, key) orelse
        return error.UnknownSwarmConfigKey;
    switch (k) {
        .provider => llm.provider = std.meta.stringToEnum(
            agent_cfg.AgentProvider,
            val,
        ) orelse return error.InvalidSwarmConfigValue,
        .default_thinking => llm.default_thinking =
            agent_cfg.parseThinkingLevel(val) orelse
            return error.InvalidSwarmConfigValue,
        .endpoint => try spec.copyBounded(
            &llm.endpoint_buf,
            &llm.endpoint_len,
            val,
        ),
        .model => try spec.copyBounded(&llm.model_buf, &llm.model_len, val),
        .daily_tokens => {
            const p = try ledger.parseTokenAmount(val);
            llm.daily_tokens = p.value;
        },
        .daily_budget_usd => {
            const p = try ledger.parseUsdToMicros(val);
            llm.daily_budget_micros = p.value;
        },
        .poll_interval_sec => llm.poll_interval_sec = std.math.clamp(
            try std.fmt.parseInt(u32, val, 10),
            1,
            3600,
        ),
        .user_mode => llm.user_mode = std.meta.stringToEnum(
            agent_cfg.AgentUserMode,
            val,
        ) orelse return error.InvalidSwarmConfigValue,
    }
}

fn applyStewardKey(
    st: *spec.StewardSpec,
    key: []const u8,
    val: []const u8,
) !void {
    const k = std.meta.stringToEnum(StewardKey, key) orelse
        return error.UnknownSwarmConfigKey;
    switch (k) {
        .id => {
            if (!common.isValidVmIdentifier(val) or
                std.mem.eql(u8, val, "root"))
            {
                return error.InvalidStewardId;
            }
            try spec.copyBounded(&st.id_buf, &st.id_len, val);
        },
        .prompt => try spec.copySafeRelPath(
            &st.prompt_buf,
            &st.prompt_len,
            val,
        ),
        .skills => try spec.copyBounded(&st.skills_buf, &st.skills_len, val),
        .startup => try spec.copySafeRelPath(
            &st.startup_buf,
            &st.startup_len,
            val,
        ),
        .packages => {
            if (val.len > 0 and !pkg_policy.isValidPkgListCsv(val, false)) {
                return error.InvalidStewardPackages;
            }
            try spec.copyBounded(&st.packages_buf, &st.packages_len, val);
        },
        .min_ram_mb => st.min_ram_mb = try std.fmt.parseInt(u32, val, 10),
        .max_ram_mb => st.max_ram_mb = try std.fmt.parseInt(u32, val, 10),
        .vcpus => st.vcpus = try std.fmt.parseInt(u16, val, 10),
        .allow_wan_egress => st.allow_wan_egress = try parseBoolStr(val),
        .agent_mode => st.agent_mode = std.meta.stringToEnum(
            agent_cfg.AgentUserMode,
            val,
        ) orelse return error.InvalidSwarmConfigValue,
    }
}

/// Parses and validates a declarative `swarm.toml` manifest into `out`.
pub fn parseSwarmTomlInto(
    raw: []const u8,
    out: *spec.SwarmApplianceConfig,
) !void {
    out.* = .{};
    var section: Section = .none;
    var active_st_idx: ?usize = null;

    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(
            u8,
            common.stripTomlComment(raw_line),
            " \t\r",
        );
        if (line.len == 0) continue;
        if (std.mem.eql(u8, line, "[[stewards]]")) {
            if (out.steward_count >= spec.MAX_APPLIANCE_STEWARDS) {
                return error.TooManyApplianceStewards;
            }
            active_st_idx = out.steward_count;
            out.stewards[out.steward_count] = .{};
            out.steward_count += 1;
            section = .steward;
            continue;
        }
        if (line.len > 1 and line[0] == '[' and line[line.len - 1] == ']') {
            const hdr = std.mem.trim(u8, line[1 .. line.len - 1], " \t");
            const h = std.meta.stringToEnum(HeaderName, hdr) orelse
                return error.UnknownSwarmSection;
            section = switch (h) {
                .swarm => .swarm,
                .quotas => .quotas,
                .llm => .llm,
            };
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse
            return error.InvalidSwarmSyntax;
        const key = std.mem.trim(u8, line[0..eq], " \t");
        const val = common.unquoteToml(
            std.mem.trim(u8, line[eq + 1 ..], " \t"),
        );
        switch (section) {
            .none => return error.MisplacedSwarmKey,
            .swarm => try applySwarmKey(out, key, val),
            .quotas => try applyQuotasKey(&out.quotas, key, val),
            .llm => try applyLlmKey(&out.llm, key, val),
            .steward => try applyStewardKey(
                &out.stewards[active_st_idx.?],
                key,
                val,
            ),
        }
    }

    if (out.name_len == 0) return error.MissingSwarmName;
    if (out.llm.endpoint_len > 0) {
        // DSX-107: validate [llm].endpoint scheme and SSRF constraints.
        models_validate.validateEndpointUrl(
            out.llm.provider,
            out.llm.endpoint(),
            out.llm.provider == .local,
        ) catch return error.InvalidSwarmConfigValue;
    }
    if (out.quotas.steward_ram_pool_pct +|
        out.quotas.workload_ram_pool_pct > 95 or
        out.quotas.retained_root_pcpu_pct < 5 or
        out.quotas.retained_root_pcpu_pct > 80 or
        out.quotas.steward_token_share_pct +|
            out.quotas.workload_token_share_pct > 95)
    {
        return error.InvalidSwarmQuotaPolicy;
    }

    for (out.stewards[0..out.steward_count], 0..) |*st, idx| {
        if (st.id_len == 0) return error.MissingStewardId;
        if (st.min_ram_mb < 128 or st.max_ram_mb < st.min_ram_mb) {
            return error.InvalidStewardRamBounds;
        }
        if (st.vcpus == 0 or st.vcpus > api.MAX_GUEST_VCPUS) {
            return error.InvalidStewardVcpus;
        }
        if (st.startup_len > 0) {
            var exp_buf: [128]u8 = undefined;
            const exp = std.fmt.bufPrint(
                &exp_buf,
                "startup/stewards/{s}.sh",
                .{st.id()},
            ) catch return error.InvalidStewardStartupPath;
            if (!std.mem.eql(u8, st.startup(), exp)) {
                return error.InvalidStewardStartupPath;
            }
        }
        for (out.stewards[0..idx]) |*prev| {
            if (std.mem.eql(u8, prev.id(), st.id())) {
                return error.DuplicateStewardId;
            }
        }
    }
}

test "swarm/appliance/parser: rejects duplicate steward ids & bad quotas" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const cfg = try t.allocator.create(spec.SwarmApplianceConfig);
    defer t.allocator.destroy(cfg);
    try t.expectError(
        error.DuplicateStewardId,
        parseSwarmTomlInto(
            "[swarm]\nname=\"d\"\n[[stewards]]\nid=\"s1\"\n" ++
                "[[stewards]]\nid=\"s1\"\n",
            cfg,
        ),
    );
    try t.expectError(
        error.InvalidSwarmQuotaPolicy,
        parseSwarmTomlInto(
            "[swarm]\nname=\"d\"\n[quotas]\nsteward_ram_pool_pct=60\n" ++
                "workload_ram_pool_pct=50\n",
            cfg,
        ),
    );
    try parseSwarmTomlInto(
        "[swarm]\nname=\"d\"\nexpose_ports=\"8088, 9090\"\n",
        cfg,
    );
    try t.expectEqualStrings(
        "8088, 9090",
        cfg.expose_ports_buf[0..cfg.expose_ports_len],
    );
    // [[stewards]].startup must match canonical startup/stewards/<id>.sh.
    try t.expectError(
        error.InvalidStewardStartupPath,
        parseSwarmTomlInto(
            "[swarm]\nname=\"d\"\n[[stewards]]\nid=\"s1\"\n" ++
                "startup=\"startup/custom.sh\"\n",
            cfg,
        ),
    );
    try t.expectError(
        error.InvalidExposePorts,
        parseSwarmTomlInto("[swarm]\nname=\"d\"\nexpose_ports=\"8080\"\n", cfg),
    );
    try t.expectError(
        error.InvalidExposePorts,
        parseSwarmTomlInto("[swarm]\nname=\"d\"\nexpose_ports=\"80\"\n", cfg),
    );
    // DSX-107: block privileged, GDB, decoy, and internal control ports.
    const bad_ports = [_][]const u8{
        "22", "53", "1234", "2222", "6379", "8081", "8485", "8486",
    };
    for (bad_ports) |bp| {
        const doc = try std.fmt.allocPrint(
            t.allocator,
            "[swarm]\nname=\"d\"\nexpose_ports=\"{s}\"\n",
            .{bp},
        );
        defer t.allocator.free(doc);
        try t.expectError(
            error.InvalidExposePorts,
            parseSwarmTomlInto(doc, cfg),
        );
    }
    // DSX-107: block plaintext cloud & IMDS SSRF endpoints in [llm].
    try t.expectError(
        error.InvalidSwarmConfigValue,
        parseSwarmTomlInto(
            "[swarm]\nname=\"d\"\n[llm]\nprovider=\"openrouter\"\n" ++
                "endpoint=\"http://169.254.169.254/latest\"\n",
            cfg,
        ),
    );
    try t.expectError(
        error.InvalidSwarmConfigValue,
        parseSwarmTomlInto(
            "[swarm]\nname=\"d\"\n[llm]\nprovider=\"local\"\n" ++
                "endpoint=\"http://169.254.169.254/latest\"\n",
            cfg,
        ),
    );
}
