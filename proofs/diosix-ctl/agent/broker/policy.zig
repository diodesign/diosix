// Formal verification proofs for broker spawn, hold, and grant policy gates.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const api = ctl.api;
const broker = ctl.agent.broker;
const policy = broker.policy;
const types = broker.types;

pub const panic = ziguard.panic;

fn pickContainmentMode(v: u8) api.ContainmentMode {
    return switch (v) {
        0 => .normal,
        1 => .restricted,
        else => .jail,
    };
}

pub export fn proof_broker_hold_policy_monotonic() void {
    const cur_k = pickContainmentMode(ziguard.anyRange(u8, 0, 2));
    const cur_s = pickContainmentMode(ziguard.anyRange(u8, 0, 2));
    const req_pick = ziguard.anyRange(u8, 0, 4);
    const req_str: []const u8 = switch (req_pick) {
        0 => "",
        1 => "normal",
        2 => "restricted",
        3 => "jail",
        else => "unknown",
    };

    const res = policy.validateBrokerHoldPolicy(cur_k, cur_s, req_str);
    const cur_eff = @max(@backingInt(cur_k), @backingInt(cur_s));

    var ok = false;
    var err_release = false;
    var err_downgrade = false;
    var err_invalid = false;
    if (res) |target_mode| {
        ok = true;
        ziguard.assert(
            target_mode != .normal,
            "INV-BRK-002: broker hold policy never releases to normal",
        );
        ziguard.assert(
            @backingInt(target_mode) >= cur_eff,
            "INV-BRK-002: broker hold policy never downgrades containment",
        );
    } else |err| {
        err_release = err == error.ReleaseDenied;
        err_downgrade = err == error.HoldDowngradeDenied;
        err_invalid = err == error.InvalidHoldMode;
        if (req_pick == 1) {
            ziguard.assert(
                err_release,
                "INV-BRK-002: normal mode request always returns ReleaseDenied",
            );
        }
    }

    ziguard.cover(ok and req_pick == 0);
    ziguard.cover(ok and req_pick == 2);
    ziguard.cover(err_release);
    ziguard.cover(err_downgrade);
    ziguard.cover(err_invalid);
}

pub export fn proof_broker_grant_policy_fail_closed() void {
    const target_jailed = ziguard.any(bool);
    const is_steward = ziguard.any(bool);
    const tok_pick = ziguard.anyRange(u8, 0, 2);
    const think_pick = ziguard.anyRange(u8, 0, 2);

    const req = types.GrantQuotaReq{
        .target = "worker-1",
        .tokens = switch (tok_pick) {
            0 => "",
            1 => "100",
            else => "+50",
        },
        .max_thinking = switch (think_pick) {
            0 => "",
            1 => "low",
            else => "high",
        },
    };

    var sw = ctl.swarm.appliance.spec.SwarmApplianceConfig{};
    sw.quotas.steward_token_share_pct = ziguard.anyRange(u8, 0, 100);
    sw.quotas.workload_token_share_pct = ziguard.anyRange(u8, 0, 100);

    const root_tokens = ziguard.anyRange(u64, 0, 500);
    const existing_tokens = ziguard.anyRange(u64, 0, 200);

    const res = policy.validateBrokerGrantPolicy(
        req,
        target_jailed,
        is_steward,
        &sw,
        root_tokens,
        1_000_000,
        existing_tokens,
        0,
    );

    var ok = false;
    var err_jailed = false;
    var err_think = false;
    var err_cap = false;
    var err_disabled = false;
    var err_empty = false;

    if (res) |grant| {
        ok = true;
        ziguard.assert(
            !target_jailed,
            "INV-BRK-002: jailed target never receives quota grant",
        );
        if (grant.max_thinking) |lvl| {
            const max_lvl = @backingInt(policy.LOCAL_AGENT_MAX_THINKING);
            ziguard.assert(
                @backingInt(lvl) <= max_lvl,
                "INV-BRK-002: granted thinking tier respects local cap",
            );
        }
        if (grant.tokens) |t_amt| {
            const pct: u64 = if (is_steward)
                sw.quotas.steward_token_share_pct
            else
                sw.quotas.workload_token_share_pct;
            const post = if (t_amt.is_delta)
                existing_tokens +| t_amt.value
            else
                t_amt.value;
            const cap = (root_tokens *| pct) / 100;
            ziguard.assert(
                pct > 0 or post == 0,
                "INV-BRK-002: zero share pct never grants nonzero tokens",
            );
            if (root_tokens > 0 or cap > 0) {
                ziguard.assert(
                    post <= cap,
                    "INV-BRK-002: granted token total never exceeds share cap",
                );
            }
        }
    } else |err| {
        err_jailed = err == error.TargetJailed;
        err_think = err == error.ThinkingTierDenied;
        err_cap = err == error.ShareCapExceeded;
        err_disabled = err == error.WorkloadQuotaDisabled;
        err_empty = err == error.EmptyGrantRequest;
    }

    ziguard.cover(ok);
    ziguard.cover(err_jailed);
    ziguard.cover(err_think);
    ziguard.cover(err_cap);
    ziguard.cover(err_disabled);
    ziguard.cover(err_empty);
}

pub export fn proof_broker_spawn_priv_and_net_fail_closed() void {
    const case_pick = ziguard.anyRange(u8, 0, 7);
    const leaf_ok = case_pick != 2;
    const delegate = case_pick == 3;
    const ctx = policy.SpawnContext{};

    const res = switch (case_pick) {
        0 => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = true,
            .mode = "non-sudoer",
            .net = "local",
            .ram = "128M",
            .vcpus = 1,
        }, ctx),
        1 => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = true,
            .net = "none",
            .ram = "128M",
            .vcpus = 1,
        }, ctx),
        2 => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = false,
            .ram = "128M",
            .vcpus = 1,
        }, ctx),
        3 => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = true,
            .delegate_stake = true,
            .ram = "128M",
            .vcpus = 1,
        }, ctx),
        4 => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = true,
            .mode = "sudoer",
            .ram = "128M",
            .vcpus = 1,
        }, ctx),
        5 => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = true,
            .net = "wan",
            .ram = "128M",
            .vcpus = 1,
        }, ctx),
        6 => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = true,
            .image = "http://a",
            .ram = "128M",
            .vcpus = 1,
        }, ctx),
        else => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = true,
            .image = "../a",
            .ram = "128M",
            .vcpus = 1,
        }, ctx),
    };

    var ok = false;
    var err_priv = false;
    var err_net = false;
    var err_img = false;

    if (res) |spec| {
        ok = true;
        ziguard.assert(
            leaf_ok and !delegate,
            "INV-BRK-002: spawn accepts only leaf VMs without stake delegation",
        );
        ziguard.assert(
            case_pick <= 1,
            "INV-BRK-002: privileged, unsafe net, and bad image always denied",
        );
        ziguard.assert(
            spec.net == .local or spec.net == .none,
            "INV-BRK-002: unsafe network mode never accepted on spawn",
        );
    } else |err| {
        err_priv = err == error.NonLeafSpawnDenied or
            err == error.DelegateStakeDenied or
            err == error.PrivilegedModeDenied;
        err_net = err == error.UnsafeNetModeDenied;
        err_img = err == error.RemoteImageUrlDenied or
            err == error.InvalidImagePath;
    }

    ziguard.cover(ok and case_pick == 0);
    ziguard.cover(ok and case_pick == 1);
    ziguard.cover(err_priv);
    ziguard.cover(err_net);
    ziguard.cover(err_img);
}

pub export fn proof_broker_spawn_quota_and_thinking_fail_closed() void {
    const case_pick = ziguard.anyRange(u8, 0, 3);
    const ctx = policy.SpawnContext{};

    const res = switch (case_pick) {
        0 => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = true,
            .ram = "128M",
            .vcpus = 1,
            .max_thinking = "medium",
            .tokens = "100",
        }, ctx),
        1 => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = true,
            .ram = "128M",
            .vcpus = 1,
            .max_thinking = "high",
        }, ctx),
        2 => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = true,
            .ram = "128M",
            .vcpus = 1,
            .tokens = "+10",
        }, ctx),
        else => policy.validateBrokerSpawnPolicy(.{
            .name = "w1",
            .leaf = true,
            .ram = "128M",
            .vcpus = 1,
        }, ctx),
    };

    var ok = false;
    var err_think = false;
    var err_delta = false;

    if (res) |spec| {
        ok = true;
        ziguard.assert(
            case_pick == 0 or case_pick == 3,
            "INV-BRK-002: over-tier thinking and relative delta always denied",
        );
        if (spec.max_thinking) |lvl| {
            const max_lvl = @backingInt(policy.LOCAL_AGENT_MAX_THINKING);
            ziguard.assert(
                @backingInt(lvl) <= max_lvl,
                "INV-BRK-002: spawn thinking tier never exceeds local cap",
            );
        }
    } else |err| {
        err_think = err == error.ThinkingTierDenied;
        err_delta = err == error.RelativeBudgetDeniedOnSpawn;
    }

    ziguard.cover(ok and case_pick == 0);
    ziguard.cover(ok and case_pick == 3);
    ziguard.cover(err_think);
    ziguard.cover(err_delta);
}

pub export fn proof_broker_spawn_resource_caps_fail_closed() void {
    const ram_pick = ziguard.anyRange(u8, 0, 3);
    const req = types.SpawnReq{
        .name = "w1",
        .leaf = true,
        .ram = switch (ram_pick) {
            0 => "",
            1 => "128M",
            2 => "32M",
            else => "1024M",
        },
        .vcpus = ziguard.anyRange(u16, 0, 4),
    };
    const ctx = policy.SpawnContext{
        .host_pcpus = ziguard.anyRange(u32, 0, 8),
        .effective_child_pool_mb = ziguard.anyRange(u64, 0, 1024),
        .avail_pcpu_pct = ziguard.anyRange(u32, 0, 100),
        .live_children_total = ziguard.anyRange(
            usize,
            0,
            policy.MAX_AUTONOMOUS_CHILDREN + 1,
        ),
    };

    const res = policy.validateBrokerSpawnPolicy(req, ctx);

    var ok = false;
    var err_ram = false;
    var err_vcpu = false;
    var err_pool = false;
    var err_pcpu = false;
    var err_kids = false;

    if (res) |spec| {
        ok = true;
        ziguard.assert(
            spec.vcpus >= 1 and spec.vcpus <= 2,
            "INV-BRK-002: autonomous spawn vcpus bounded within [1, 2]",
        );
        ziguard.assert(
            spec.ram_mb >= 64 and spec.ram_mb <= 512 and
                spec.ram_mb + 64 <= ctx.effective_child_pool_mb,
            "INV-BRK-002: autonomous spawn RAM bounded by cap and child pool",
        );
        ziguard.assert(
            spec.pcpu_pct <= 10 and spec.pcpu_pct <= ctx.avail_pcpu_pct and
                ctx.avail_pcpu_pct >= 5,
            "INV-BRK-002: autonomous spawn pCPU bounded by available quota",
        );
        ziguard.assert(
            ctx.live_children_total < policy.MAX_AUTONOMOUS_CHILDREN,
            "INV-BRK-002: spawn enforces MAX_AUTONOMOUS_CHILDREN ceiling",
        );
    } else |err| {
        err_ram = err == error.InvalidRam or err == error.RamCapExceeded;
        err_vcpu = err == error.VcpuCapExceeded;
        err_pool = err == error.InsufficientChildRamPool;
        err_pcpu = err == error.InsufficientPcpuQuota;
        err_kids = err == error.MaxAutonomousChildrenExceeded;
    }

    ziguard.cover(ok);
    ziguard.cover(err_ram);
    ziguard.cover(err_vcpu);
    ziguard.cover(err_pool);
    ziguard.cover(err_pcpu);
    ziguard.cover(err_kids);
}
