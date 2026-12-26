// Unit Tests for Broker UID 0 Spawn, Hold & Grant Policy Validators.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../../../api.zig");
const cfg_mod = @import("../../config.zig");
const charter = @import("../../../charter.zig");
const appliance_spec = @import("../../../swarm/appliance/spec.zig");
const policy = @import("../policy.zig");

test "agent/broker/policy: 6 swarm topologies, slot squatting, hold & grant" {
    const t = std.testing;
    const alloc = t.allocator;

    // 1. Case A: deterministic unit blocks squatting; skill unit passes.
    const ch_a = try alloc.create(charter.ParsedCharter);
    defer alloc.destroy(ch_a);
    try charter.parseCharterTomlInto(
        \\[charter]
        \\id = "ha-mesh"
        \\version = 1
        \\[[units]]
        \\id = "edge-http"
        \\ram_mb = 192
        \\vcpus = 1
        \\instances = { min = 1, target = 1, max = 2 }
        \\[[units]]
        \\id = "kv"
        \\skills = "kv-ops"
        \\packages = "jq"
        \\ram_mb = 256
        \\vcpus = 2
        \\instances = { min = 1, target = 2, max = 3 }
    ,
        ch_a,
    );
    try t.expectError(
        error.UnitSlotSquatting,
        policy.validateBrokerSpawnPolicy(
            .{ .name = "edge-http-1", .ram = "128M" },
            .{ .active_charter = ch_a },
        ),
    );
    // Deterministic unit with valid verified REPLICA_DOWN alert passes!
    const rep_ok = try policy.validateBrokerSpawnPolicy(
        .{ .name = "edge-http-1", .ram = "128M", .repair_alert_seq = 7 },
        .{ .active_charter = ch_a, .verified_alert_target = "edge-http-1" },
    );
    try t.expectEqual(@as(u64, 128), rep_ok.ram_mb);

    try t.expectError(
        error.UnitSlotSquatting,
        policy.validateBrokerSpawnPolicy(
            .{ .name = "kv-evil", .ram = "128M" },
            .{ .active_charter = ch_a },
        ),
    );
    try t.expectError(
        error.UnitSlotSquatting,
        policy.validateBrokerSpawnPolicy(
            .{ .name = "kv-99", .ram = "128M" },
            .{ .active_charter = ch_a },
        ),
    );
    const kv_ok = try policy.validateBrokerSpawnPolicy(
        .{ .name = "kv-1", .ram = "0192M", .packages = "jq" },
        .{ .active_charter = ch_a },
    );
    try t.expectEqual(@as(u64, 192), kv_ok.ram_mb);
    try t.expectEqualStrings("jq", kv_ok.packages());
    try t.expectError(
        error.SpawnNameNotInCharter,
        policy.validateBrokerSpawnPolicy(
            .{ .name = "evil-1" },
            .{ .active_charter = ch_a },
        ),
    );

    // 2. Case B: bundle-declared units (hello-web/personal-todo/nist/ctf).
    const ch_b = try alloc.create(charter.ParsedCharter);
    defer alloc.destroy(ch_b);
    const h24 = "0123456789abcdef01234567";
    const h96 = h24 ++ h24 ++ h24 ++ h24;
    const ch_b_toml =
        "[charter]\nid = \"hello-web\"\nversion = 1\n[bundle]\n" ++
        "\"startup/units/hello-leaf.sh\" = \"" ++ h96 ++ "\"\n" ++
        "\"startup/units/todo-leaf.sh\" = \"" ++ h96 ++ "\"\n" ++
        "\"prompts/units/beacon-seeker.md\" = \"" ++ h96 ++ "\"\n" ++
        "\"prompts/units/child-a.md\" = \"" ++ h96 ++ "\"\n";
    try charter.parseCharterTomlInto(ch_b_toml, ch_b);
    for ([_][]const u8{
        "hello-leaf",
        "todo-leaf",
        "beacon-seeker",
        "child-a",
    }) |nm| {
        _ = try policy.validateBrokerSpawnPolicy(
            .{ .name = nm, .ram = "128M" },
            .{ .active_charter = ch_b },
        );
    }
    try t.expectError(
        error.SpawnNameNotInBundle,
        policy.validateBrokerSpawnPolicy(
            .{ .name = "rogue-miner" },
            .{ .active_charter = ch_b },
        ),
    );

    // 3. Structural bans: non-leaf, wan, sudoer, all-digit name, >medium tier.
    try t.expectError(
        error.InvalidVmName,
        policy.validateBrokerSpawnPolicy(.{ .name = "123" }, .{}),
    );
    try t.expectError(
        error.NonLeafSpawnDenied,
        policy.validateBrokerSpawnPolicy(.{ .name = "w1", .leaf = false }, .{}),
    );
    try t.expectError(
        error.UnsafeNetModeDenied,
        policy.validateBrokerSpawnPolicy(.{ .name = "w1", .net = "wan" }, .{}),
    );
    try t.expectError(
        error.ThinkingTierDenied,
        policy.validateBrokerSpawnPolicy(
            .{ .name = "w1", .max_thinking = "high" },
            .{},
        ),
    );

    // 4. Hold anti-downgrade & release denial.
    try t.expectError(
        error.ReleaseDenied,
        policy.validateBrokerHoldPolicy(.jail, .jail, "normal"),
    );
    try t.expectError(
        error.HoldDowngradeDenied,
        policy.validateBrokerHoldPolicy(.jail, .jail, "restricted"),
    );
    try t.expectEqual(
        api.ContainmentMode.jail,
        try policy.validateBrokerHoldPolicy(.restricted, .restricted, "jail"),
    );

    // 5. Grant quota ceilings (<= .medium, share caps on + deltas & 0% share).
    var sw = appliance_spec.SwarmApplianceConfig{};
    sw.quotas.steward_token_share_pct = 20;
    sw.quotas.workload_token_share_pct = 0;
    try t.expectError(
        error.ThinkingTierDenied,
        policy.validateBrokerGrantPolicy(
            .{ .target = "ops", .max_thinking = "high" },
            false,
            true,
            &sw,
            1_000_000,
            5_000_000,
            0,
            0,
        ),
    );
    try t.expectError(
        error.WorkloadQuotaDisabled,
        policy.validateBrokerGrantPolicy(
            .{ .target = "leaf", .tokens = "1000" },
            false,
            false,
            &sw,
            1_000_000,
            5_000_000,
            0,
            0,
        ),
    );
    try t.expectError(
        error.TargetJailed,
        policy.validateBrokerGrantPolicy(
            .{ .target = "ops", .tokens = "1000" },
            true,
            true,
            &sw,
            1_000_000,
            5_000_000,
            0,
            0,
        ),
    );
    // +delta within 20% cap (150k + 50k == 200k) succeeds; +50001 denied!
    const ok_g = try policy.validateBrokerGrantPolicy(
        .{ .target = "ops", .tokens = "+50000", .max_thinking = "medium" },
        false,
        true,
        &sw,
        1_000_000,
        5_000_000,
        150_000,
        0,
    );
    try t.expectEqual(cfg_mod.ThinkingLevel.medium, ok_g.max_thinking.?);
    try t.expectError(
        error.ShareCapExceeded,
        policy.validateBrokerGrantPolicy(
            .{ .target = "ops", .tokens = "+50001" },
            false,
            true,
            &sw,
            1_000_000,
            5_000_000,
            150_000,
            0,
        ),
    );
    try t.expectError(
        error.ShareCapExceeded,
        policy.validateBrokerGrantPolicy(
            .{ .target = "ops", .budget_usd = "+0.50" },
            false,
            true,
            &sw,
            1_000_000,
            5_000_000,
            0,
            600_000,
        ),
    );
    // Zero steward share denies non-zero Steward grants (absolute & +delta).
    sw.quotas.steward_token_share_pct = 0;
    try t.expectError(
        error.ShareCapExceeded,
        policy.validateBrokerGrantPolicy(
            .{ .target = "ops", .tokens = "1000" },
            false,
            true,
            &sw,
            1_000_000,
            5_000_000,
            0,
            0,
        ),
    );
    try t.expectError(
        error.ShareCapExceeded,
        policy.validateBrokerGrantPolicy(
            .{ .target = "ops", .tokens = "+1000" },
            false,
            true,
            &sw,
            1_000_000,
            5_000_000,
            0,
            0,
        ),
    );
    try t.expectError(
        error.ShareCapExceeded,
        policy.validateBrokerGrantPolicy(
            .{ .target = "ops", .budget_usd = "+0.10" },
            false,
            true,
            &sw,
            1_000_000,
            5_000_000,
            0,
            0,
        ),
    );

    // 6. REPLICA_DOWN parser extracts validated target from JSON & text.
    const t1 = policy.extractReplicaDownTarget(
        alloc,
        "{\"kind\":\"replica_down\",\"target\":\"kv-1\"}",
    ).?;
    defer alloc.free(t1);
    try t.expectEqualStrings("kv-1", t1);
    try t.expect(policy.extractReplicaDownTarget(
        alloc,
        "{\"kind\":\"replica_down\",\"target\":\"123\"}",
    ) == null);
}
