// Declarative Swarm Appliance Schema (`swarm.toml`) & Bundle Validator.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const agent_cfg = @import("../../agent/config.zig");
const skills = @import("../../agent/skills.zig");
const charter = @import("../../charter.zig");
const contract = @import("../../charter/contract.zig");
const reader = @import("../../charter/bundle/reader.zig");
const common = @import("../../common.zig");
const sysconfig = @import("../../sysconfig.zig");
pub const parser = @import("parser.zig");

pub const parseSwarmTomlInto = parser.parseSwarmTomlInto;
pub const MAX_APPLIANCE_STEWARDS: usize = 8;

pub const StewardSpec = struct {
    id_buf: [64]u8 = @splat(0),
    id_len: usize = 0,
    prompt_buf: [128]u8 = @splat(0),
    prompt_len: usize = 0,
    skills_buf: [128]u8 = @splat(0),
    skills_len: usize = 0,
    startup_buf: [128]u8 = @splat(0),
    startup_len: usize = 0,
    packages_buf: [128]u8 = @splat(0),
    packages_len: usize = 0,
    min_ram_mb: u32 = 192,
    max_ram_mb: u32 = 512,
    vcpus: u16 = 1,
    allow_wan_egress: bool = false,
    agent_mode: agent_cfg.AgentUserMode = .@"non-sudoer",

    pub fn id(self: *const StewardSpec) []const u8 {
        return self.id_buf[0..self.id_len];
    }

    pub fn prompt(self: *const StewardSpec) []const u8 {
        return self.prompt_buf[0..self.prompt_len];
    }

    pub fn skillsCsv(self: *const StewardSpec) []const u8 {
        return self.skills_buf[0..self.skills_len];
    }

    pub fn startup(self: *const StewardSpec) []const u8 {
        return self.startup_buf[0..self.startup_len];
    }

    pub fn packages(self: *const StewardSpec) []const u8 {
        return self.packages_buf[0..self.packages_len];
    }

    pub fn resolvePromptRel(
        self: *const StewardSpec,
        buf: *[128]u8,
    ) []const u8 {
        if (self.prompt_len > 0) return self.prompt();
        return std.fmt.bufPrint(
            buf,
            "prompts/stewards/{s}.md",
            .{self.id()},
        ) catch "";
    }

    pub fn resolveStartupRel(
        self: *const StewardSpec,
        buf: *[128]u8,
    ) []const u8 {
        if (self.startup_len > 0) return self.startup();
        return std.fmt.bufPrint(
            buf,
            "startup/stewards/{s}.sh",
            .{self.id()},
        ) catch "";
    }
};

pub const ApplianceQuotasPolicy = struct {
    steward_ram_pool_pct: u8 = 30,
    workload_ram_pool_pct: u8 = 55,
    retained_root_pcpu_pct: u8 = 20,
    steward_token_share_pct: u8 = 30,
    workload_token_share_pct: u8 = 40,
    default_unit_tokens: u64 = 100_000,
    default_unit_budget_micros: u64 = 1_000_000,
};

pub const ApplianceLlmPolicy = struct {
    provider: agent_cfg.AgentProvider = .auto,
    default_thinking: agent_cfg.ThinkingLevel = .low,
    endpoint_buf: [256]u8 = @splat(0),
    endpoint_len: usize = 0,
    model_buf: [128]u8 = @splat(0),
    model_len: usize = 0,
    daily_tokens: u64 = 0,
    daily_budget_micros: u64 = 0,
    poll_interval_sec: u32 = 5,
    user_mode: agent_cfg.AgentUserMode = .@"non-sudoer",

    pub fn endpoint(self: *const ApplianceLlmPolicy) []const u8 {
        return self.endpoint_buf[0..self.endpoint_len];
    }

    pub fn model(self: *const ApplianceLlmPolicy) []const u8 {
        return self.model_buf[0..self.model_len];
    }
};

pub const SwarmApplianceConfig = struct {
    name_buf: [64]u8 = @splat(0),
    name_len: usize = 0,
    version_buf: [32]u8 = @splat(0),
    version_len: usize = 0,
    description_buf: [256]u8 = @splat(0),
    description_len: usize = 0,
    root_prompt_buf: [128]u8 = @splat(0),
    root_prompt_len: usize = 0,
    root_startup_buf: [128]u8 = @splat(0),
    root_startup_len: usize = 0,
    hostname_buf: [64]u8 = @splat(0),
    hostname_len: usize = 0,
    expose_ports_buf: [64]u8 = @splat(0),
    expose_ports_len: usize = 0,
    quotas: ApplianceQuotasPolicy = .{},
    llm: ApplianceLlmPolicy = .{},
    stewards: [MAX_APPLIANCE_STEWARDS]StewardSpec = @splat(.{}),
    steward_count: usize = 0,

    pub fn name(self: *const SwarmApplianceConfig) []const u8 {
        return self.name_buf[0..self.name_len];
    }

    pub fn version(self: *const SwarmApplianceConfig) []const u8 {
        if (self.version_len == 0) return "1.0.0";
        return self.version_buf[0..self.version_len];
    }

    pub fn description(self: *const SwarmApplianceConfig) []const u8 {
        return self.description_buf[0..self.description_len];
    }

    pub fn rootPrompt(self: *const SwarmApplianceConfig) []const u8 {
        if (self.root_prompt_len == 0) return "prompts/root.md";
        return self.root_prompt_buf[0..self.root_prompt_len];
    }

    pub fn rootStartup(self: *const SwarmApplianceConfig) []const u8 {
        return self.root_startup_buf[0..self.root_startup_len];
    }

    pub fn hostname(self: *const SwarmApplianceConfig) []const u8 {
        if (self.hostname_len > 0) {
            return self.hostname_buf[0..self.hostname_len];
        }
        return self.name();
    }

    pub fn exposePorts(self: *const SwarmApplianceConfig) []const u8 {
        return self.expose_ports_buf[0..self.expose_ports_len];
    }

    pub fn findSteward(
        self: *const SwarmApplianceConfig,
        steward_id: []const u8,
    ) ?*const StewardSpec {
        for (self.stewards[0..self.steward_count]) |*st| {
            if (std.mem.eql(u8, st.id(), steward_id)) return st;
        }
        return null;
    }
};

pub fn copyBounded(dest: []u8, len_out: *usize, val: []const u8) !void {
    if (val.len > dest.len or !common.isSafeTomlBasicStr(val)) {
        return error.InvalidSwarmConfigValue;
    }
    common.setFixedBuf(dest, len_out, val);
}

pub fn copySafeRelPath(dest: []u8, len_out: *usize, val: []const u8) !void {
    if (val.len == 0) {
        len_out.* = 0;
        return;
    }
    if (val.len > dest.len or !contract.isSafeBundleRelPath(val)) {
        return error.InvalidBundleRelPath;
    }
    common.setFixedBuf(dest, len_out, val);
}

pub fn isValidSwarmSlug(s: []const u8) bool {
    if (s.len == 0 or s.len > 64) return false;
    if (!std.ascii.isLower(s[0]) and !std.ascii.isDigit(s[0])) return false;
    for (s) |c| {
        if (!std.ascii.isLower(c) and !std.ascii.isDigit(c) and c != '-') {
            return false;
        }
    }
    return true;
}

fn validateSkillCsvInBundle(
    bundle: *const reader.LoadedBundle,
    csv: []const u8,
) !void {
    if (csv.len == 0 or std.mem.eql(u8, csv, "*") or
        std.mem.eql(u8, csv, "none")) return;
    var it = std.mem.splitScalar(u8, csv, ',');
    while (it.next()) |raw_sk| {
        const sk = common.trimWhitespace(raw_sk);
        if (sk.len == 0 or std.mem.eql(u8, sk, "none")) continue;
        if (skills.isReservedPlatformSkill(sk)) continue;
        if (!skills.isValidSkillName(sk)) return error.InvalidSkillName;
        var pbuf: [128]u8 = undefined;
        const p = std.fmt.bufPrint(&pbuf, "skills/{s}/SKILL.md", .{sk}) catch
            return error.InvalidSkillName;
        if (bundle.findFile(p) == null) return error.MissingBundleSkill;
    }
}

/// Cross-validates loaded bundle files, Charter quorum, and `swarm.toml`.
pub fn validateApplianceBundle(
    bundle: *const reader.LoadedBundle,
    parsed_charter: *const charter.ParsedCharter,
    swarm_cfg: *const SwarmApplianceConfig,
) !void {
    // DSX-107: enforce Steward quorum count whenever min_stewards > 0 (do not
    // skip validation when steward_count == 0).
    if (parsed_charter.min_stewards > 0 or swarm_cfg.steward_count > 0) {
        if (swarm_cfg.steward_count < parsed_charter.min_stewards or
            swarm_cfg.steward_count != parsed_charter.quorum_total)
        {
            return error.StewardQuorumCountMismatch;
        }
    }
    if (swarm_cfg.root_prompt_len > 0) {
        if (bundle.findFile(swarm_cfg.rootPrompt()) == null) {
            return error.MissingRootPrompt;
        }
    } else if (bundle.findFile("prompts/root.md") == null and
        bundle.findFile("INSTRUCTIONS.md") == null)
    {
        return error.MissingRootPrompt;
    }
    if (swarm_cfg.root_startup_len > 0 and
        bundle.findFile(swarm_cfg.rootStartup()) == null)
    {
        return error.MissingRootStartup;
    }
    for (swarm_cfg.stewards[0..swarm_cfg.steward_count]) |*st| {
        var pbuf: [128]u8 = undefined;
        const prel = st.resolvePromptRel(&pbuf);
        if (st.prompt_len > 0 and bundle.findFile(prel) == null) {
            return error.MissingStewardPrompt;
        }
        if (st.prompt_len == 0 and bundle.findFile(prel) == null and
            bundle.findFile("INSTRUCTIONS.md") == null)
        {
            return error.MissingStewardPrompt;
        }
        if (st.startup_len > 0 and bundle.findFile(st.startup()) == null) {
            return error.MissingStewardStartup;
        }
        try validateSkillCsvInBundle(bundle, st.skillsCsv());
    }
    for (parsed_charter.units[0..parsed_charter.unit_count]) |*u| {
        try validateSkillCsvInBundle(bundle, u.skills());
    }
}

/// Loads `/var/lib/diosix/charter/bundle/swarm.toml` into `out` if present.
pub fn loadInstalledSwarmConfigInto(out: *SwarmApplianceConfig) bool {
    const raw = common.readBinaryFile(
        sysconfig.MISSION_SWARM_TOML_PATH,
        common.MAX_MANIFEST_SIZE,
    ) catch return false;
    defer common.unmapBinaryFile(raw);
    parseSwarmTomlInto(raw, out) catch return false;
    return true;
}

test "swarm/appliance/spec: parses swarm.toml and validates invariants" {
    std.testing.refAllDecls(@This());
    _ = parser;
    const t = std.testing;
    const raw =
        \\[swarm]
        \\name = "ha-mesh"
        \\version = "1.2.0"
        \\root_prompt = "prompts/root.md"
        \\root_startup = "startup/root.sh"
        \\[quotas]
        \\steward_ram_pool_pct = 30
        \\workload_ram_pool_pct = 55
        \\retained_root_pcpu_pct = 20
        \\[llm]
        \\provider = "auto"
        \\default_thinking = "low"
        \\[[stewards]]
        \\id = "ops-steward"
        \\prompt = "prompts/stewards/ops-steward.md"
        \\skills = "mesh-health"
        \\min_ram_mb = 192
        \\max_ram_mb = 512
        \\vcpus = 2
    ;
    const cfg = try t.allocator.create(SwarmApplianceConfig);
    defer t.allocator.destroy(cfg);
    try parseSwarmTomlInto(raw, cfg);
    try t.expectEqualStrings("ha-mesh", cfg.name());
    try t.expectEqualStrings("ha-mesh", cfg.hostname());
    try t.expectEqual(@as(usize, 1), cfg.steward_count);
    try t.expectEqual(@as(u16, 2), cfg.stewards[0].vcpus);
    try t.expectEqual(agent_cfg.AgentUserMode.@"non-sudoer", cfg.llm.user_mode);
    try t.expectEqual(
        agent_cfg.AgentUserMode.@"non-sudoer",
        cfg.stewards[0].agent_mode,
    );
    try t.expect(cfg.findSteward("ops-steward") != null);
}
