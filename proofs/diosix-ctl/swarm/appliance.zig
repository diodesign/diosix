// Formal verification proofs for swarm appliance quotas, slugs, & port policy.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const ziguard = @import("ziguard");
const ctl = @import("ctl");
const api = ctl.api;
const appliance = ctl.swarm.appliance;
const quota = appliance.quota;
const spec = appliance.spec;
const parser = spec.parser;

pub const panic = ziguard.panic;

pub export fn proof_swarm_snapshot_bounds() void {
    const has_hv = ziguard.any(bool);
    const has_self = ziguard.any(bool);
    const hv = api.HypervisorInfo{
        .host_physical_cores = ziguard.any(u32),
        .host_total_ram_kb = ziguard.any(u64),
        .host_free_ram_kb = ziguard.any(u64),
    };
    var si = std.mem.zeroes(api.GuestInfo);
    si.vcpus = ziguard.any(usize);
    si.used_vcpus = ziguard.any(usize);
    si.max_vcpus = ziguard.any(usize);
    si.self_ram_pages = ziguard.any(usize);
    si.delegated_ram_pages = ziguard.any(usize);
    si.used_ram_pages = ziguard.any(usize);
    si.max_ram_pages = ziguard.any(usize);
    si.pcpu_quota_pct = ziguard.anyRange(u32, 0, 100);
    si.delegated_pcpu_pct = ziguard.any(u32);

    const snap = quota.buildHostResourceSnapshot(
        if (has_hv) hv else null,
        if (has_self) si else null,
        ziguard.any(u64),
        ziguard.any(u32),
    );
    ziguard.assert(
        snap.host_pcpus >= 1 and snap.self_vcpus >= 1,
        "INV-SWM-010: snapshot always reports >= 1 host pCPU and self vCPU",
    );
    ziguard.assert(
        snap.delegated_pcpu_pct <=
            quota.maxDelegablePcpuPct(snap.pcpu_quota_pct),
        "INV-SWM-010: delegated pCPU clamped to M-mode 90% ceiling",
    );
    ziguard.assert(
        snap.retained_pcpu_pct == quota.minRetainedPcpuPct(snap.pcpu_quota_pct),
        "INV-SWM-010: retained pCPU matches M-mode minimum floor",
    );

    ziguard.cover(has_hv and has_self);
    ziguard.cover(has_hv and !has_self);
    ziguard.cover(!has_hv and has_self);
    ziguard.cover(!has_hv and !has_self);
}

pub export fn proof_swarm_appliance_quota_conservation() void {
    var st0 = spec.StewardSpec{
        .min_ram_mb = ziguard.anyRange(u32, 128, 384),
        .max_ram_mb = ziguard.anyRange(u32, 64, 512),
        .vcpus = ziguard.anyRange(u16, 1, 32),
    };
    var st1 = spec.StewardSpec{
        .min_ram_mb = ziguard.anyRange(u32, 128, 384),
        .max_ram_mb = ziguard.anyRange(u32, 64, 512),
        .vcpus = ziguard.anyRange(u16, 1, 32),
    };
    const st_buf = [2]spec.StewardSpec{ st0, st1 };
    _ = &st0;
    _ = &st1;
    const st_n = ziguard.anyRange(u8, 0, 2);

    const zero_tok = ziguard.any(bool);
    const pol = spec.ApplianceQuotasPolicy{
        .steward_ram_pool_pct = 30,
        .workload_ram_pool_pct = 55,
        .retained_root_pcpu_pct = 20,
        .steward_token_share_pct = if (zero_tok) 0 else 30,
        .workload_token_share_pct = if (zero_tok) 0 else 40,
        .default_unit_tokens = 50_000,
        .default_unit_budget_micros = 500_000,
    };

    const q_snap = quota.HostResourceSnapshot{
        .host_pcpus = ziguard.anyRange(u32, 1, 32),
        .effective_child_pool_mb = ziguard.anyRange(u64, 0, 2048),
        .delegated_child_ram_mb = ziguard.anyRange(u64, 0, 512),
        .pcpu_quota_pct = 100,
        .retained_pcpu_pct = 10,
        .delegated_pcpu_pct = ziguard.anyRange(u32, 0, 80),
    };

    const res = switch (st_n) {
        0 => quota.computeApplianceQuotas(
            q_snap,
            pol,
            st_buf[0..0],
            1_000_000,
            5_000_000,
        ),
        1 => quota.computeApplianceQuotas(
            q_snap,
            pol,
            st_buf[0..1],
            1_000_000,
            5_000_000,
        ),
        else => quota.computeApplianceQuotas(
            q_snap,
            pol,
            st_buf[0..2],
            1_000_000,
            5_000_000,
        ),
    };

    if (res) |out| {
        const pool_mb = q_snap.effective_child_pool_mb +|
            q_snap.delegated_child_ram_mb;
        const max_vc: u16 = @intCast(@min(q_snap.host_pcpus, @as(u32, 16)));
        var st_ram_sum: u64 = 0;
        for (0..st_n) |idx| {
            const s = st_buf[idx];
            const o = out.stewards[idx];
            ziguard.assert(
                o.ram_mb >= s.min_ram_mb and o.ram_mb <= s.max_ram_mb,
                "INV-SWM-011: steward RAM clamped within [min, max]",
            );
            ziguard.assert(
                o.vcpus <= s.vcpus and o.vcpus <= max_vc,
                "INV-SWM-011: steward vCPUs bounded by spec and host cores",
            );
            ziguard.assert(
                o.pcpu_pct <= 50,
                "INV-SWM-011: per-steward pCPU share never exceeds 50%",
            );
            st_ram_sum +|= o.ram_mb;
        }
        if (st_n > 0) {
            const headroom: u64 = if (pool_mb > 512) 128 else 64;
            ziguard.assert(
                out.workload_ram_pool_mb <= pool_mb -| st_ram_sum -| headroom,
                "INV-SWM-011: workload RAM respects steward + headroom budget",
            );
        } else {
            ziguard.assert(
                out.workload_ram_pool_mb <= pool_mb,
                "INV-SWM-011: zero-steward workload pool never exceeds total",
            );
        }
        if (zero_tok) {
            ziguard.assert(
                out.per_unit_tokens == 0 and out.per_unit_cost_micros == 0,
                "INV-SWM-011: zero workload token share yields zero budget",
            );
        }
    } else |err| {
        ziguard.assert(
            err == error.InsufficientHostRam or
                err == error.InvalidStewardRamBounds,
            "INV-SWM-011: quota fails only on low RAM or invalid bounds",
        );
    }

    ziguard.cover(st_n == 0);
    ziguard.cover(st_n == 1);
    ziguard.cover(st_n == 2 and zero_tok);
    ziguard.cover(st_n == 2 and !zero_tok);
}

pub export fn proof_swarm_appliance_spec_and_ports() void {
    // 1. Full u16 port security policy (DSX-107).
    const port = ziguard.any(u16);
    const blocked = parser.isBlockedExposePort(port);
    const must_block = (port < 1024) or
        port == 1234 or port == 2222 or port == 6379 or
        port == 8080 or port == 8081 or port == 8099 or
        port == 8484 or port == 8485 or port == 8486;
    ziguard.assert(
        blocked == must_block,
        "INV-SWM-012: expose_ports blocks <1024 & all control/decoy ports",
    );

    // 2. Expose ports CSV validation (concrete literals per branch).
    const csv_pick = ziguard.anyRange(u8, 0, 5);
    const csv_ok = switch (csv_pick) {
        0 => parser.isValidExposePortsCsv(""),
        1 => parser.isValidExposePortsCsv("8088, 9090"),
        2 => parser.isValidExposePortsCsv("80"),
        3 => parser.isValidExposePortsCsv("8486"),
        4 => parser.isValidExposePortsCsv("8088,,9090"),
        else => parser.isValidExposePortsCsv("99999"),
    };
    ziguard.assert(
        csv_ok == (csv_pick <= 1),
        "INV-SWM-012: expose_ports CSV rejects blocked, empty, & OOB ports",
    );

    // 3. Swarm slug validation & TOML injection defense.
    var s_buf: [4]u8 = undefined;
    const slug = ziguard.anySlice(&s_buf);
    const slug_ok = spec.isValidSwarmSlug(slug);
    var exp_slug = slug.len > 0 and
        ((slug[0] >= 'a' and slug[0] <= 'z') or
            (slug[0] >= '0' and slug[0] <= '9'));
    for (slug) |c| {
        const ok = (c >= 'a' and c <= 'z') or
            (c >= '0' and c <= '9') or c == '-';
        if (!ok) exp_slug = false;
    }
    ziguard.assert(
        slug_ok == exp_slug,
        "INV-SWM-013: isValidSwarmSlug allows only [a-z0-9][a-z0-9-]*",
    );

    // copyBounded rejects TOML basic-string injection (quotes, backslash, NL).
    var dst: [8]u8 = @splat(0);
    var dst_len: usize = 0;
    const inj_pick = ziguard.anyRange(u8, 0, 3);
    const copy_res = switch (inj_pick) {
        0 => spec.copyBounded(&dst, &dst_len, "ok-val"),
        1 => spec.copyBounded(&dst, &dst_len, "a\"b"),
        2 => spec.copyBounded(&dst, &dst_len, "a\nb"),
        else => spec.copyBounded(&dst, &dst_len, "too-long-x"),
    };
    if (copy_res) |_| {
        ziguard.assert(
            inj_pick == 0 and dst_len == 6,
            "INV-SWM-013: copyBounded accepts only bounded TOML-safe strings",
        );
    } else |_| {
        ziguard.assert(
            inj_pick != 0,
            "INV-SWM-013: copyBounded rejects quotes, newlines, & overflow",
        );
    }

    ziguard.cover(blocked and port < 1024);
    ziguard.cover(blocked and port >= 1024);
    ziguard.cover(!blocked);
    ziguard.cover(slug_ok);
    ziguard.cover(!slug_ok and slug.len > 0);
    ziguard.cover(inj_pick == 0);
    ziguard.cover(inj_pick == 1);
}
