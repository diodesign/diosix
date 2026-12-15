// Host Resource Discovery & Proportional Quota Engine for Swarm Appliances.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../../api.zig");
const capture = @import("../../agent/autonomy/capture.zig");
const agent_cfg = @import("../../agent/config.zig");
const common = @import("../../common.zig");
const net_http = @import("../../net/http.zig");
const sysconfig = @import("../../sysconfig.zig");
const spec = @import("spec.zig");

const PAGE_KB: u64 = common.PAGE_SIZE_KB;
const KB_MB: u64 = common.KB_PER_MB;

pub const HostResourceSnapshot = struct {
    host_pcpus: u32 = 1,
    host_total_ram_mb: u64 = 0,
    host_free_ram_mb: u64 = 0,
    self_ram_mb: u64 = 0,
    child_max_ram_mb: u64 = 0,
    child_used_ram_mb: u64 = 0,
    delegated_child_ram_mb: u64 = 0,
    effective_child_pool_mb: u64 = 0,
    self_vcpus: u32 = 1,
    max_vcpus: u32 = 1,
    used_vcpus: u32 = 1,
    pcpu_quota_pct: u32 = 100,
    retained_pcpu_pct: u32 = api.DEFAULT_RETAINED_PCPU_PCT,
    delegated_pcpu_pct: u32 = 0,
    from_hypervisor: bool = false,
};

pub const StewardQuota = struct {
    ram_mb: u32 = 192,
    vcpus: u16 = 1,
    pcpu_pct: u32 = 5,
    tokens: u64 = 100_000,
    cost_micros: u64 = 1_000_000,
};

pub const ComputedApplianceQuotas = struct {
    stewards: [spec.MAX_APPLIANCE_STEWARDS]StewardQuota = @splat(.{}),
    steward_count: usize = 0,
    workload_ram_pool_mb: u64 = 0,
    avail_pcpu_pct: u32 = 0,
    per_unit_pcpu_pct: u32 = 10,
    per_unit_tokens: u64 = 100_000,
    per_unit_cost_micros: u64 = 1_000_000,
};

fn parseMeminfoKb(raw_l: []const u8) ?u64 {
    var it = std.mem.tokenizeAny(u8, raw_l, " \t:");
    _ = it.next() orelse return null;
    return std.fmt.parseInt(u64, it.next() orelse return null, 10) catch null;
}

fn readProcMemAvailableMb() u64 {
    const raw = common.readBinaryFile("/proc/meminfo", 8192) catch return 512;
    defer common.unmapBinaryFile(raw);
    var avail_mb: u64 = 0;
    var total_mb: u64 = 0;
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |raw_l| {
        if (std.mem.startsWith(u8, raw_l, "MemTotal:")) {
            if (parseMeminfoKb(raw_l)) |kb| total_mb = kb / KB_MB;
        } else if (std.mem.startsWith(u8, raw_l, "MemAvailable:") or
            (avail_mb == 0 and std.mem.startsWith(u8, raw_l, "MemFree:")))
        {
            if (parseMeminfoKb(raw_l)) |kb| avail_mb = kb / KB_MB;
        }
    }
    return if (avail_mb > 0) avail_mb else if (total_mb > 0) total_mb else 512;
}

/// Builds a resource snapshot from hypervisor & self `GuestInfo` structs.
pub fn buildHostResourceSnapshot(
    hv_opt: ?api.HypervisorInfo,
    self_opt: ?api.GuestInfo,
    fallback_ram_mb: u64,
    fallback_cpus: u32,
) HostResourceSnapshot {
    var snap = HostResourceSnapshot{
        .host_pcpus = @max(@as(u32, 1), fallback_cpus),
        .host_total_ram_mb = fallback_ram_mb,
        .host_free_ram_mb = fallback_ram_mb,
        .self_ram_mb = fallback_ram_mb,
        .effective_child_pool_mb = fallback_ram_mb,
        .from_hypervisor = hv_opt != null,
    };

    if (hv_opt) |hv| {
        if (hv.host_physical_cores > 0) {
            snap.host_pcpus = hv.host_physical_cores;
        }
        snap.host_total_ram_mb = hv.host_total_ram_kb / KB_MB;
        snap.host_free_ram_mb = hv.host_free_ram_kb / KB_MB;
        snap.effective_child_pool_mb = snap.host_free_ram_mb;
    }

    if (self_opt) |si| {
        snap.self_vcpus = @max(@as(u32, 1), @as(u32, @intCast(si.vcpus)));
        snap.used_vcpus = @intCast(@min(si.used_vcpus, std.math.maxInt(u32)));
        snap.max_vcpus = @intCast(@min(si.max_vcpus, std.math.maxInt(u32)));
        snap.pcpu_quota_pct = if (si.pcpu_quota_pct > 0)
            si.pcpu_quota_pct
        else
            100;
        const ret_min: u32 = @min(
            snap.pcpu_quota_pct -| 1,
            api.DEFAULT_RETAINED_PCPU_PCT,
        );
        snap.retained_pcpu_pct = ret_min;
        snap.delegated_pcpu_pct = @min(
            si.delegated_pcpu_pct,
            snap.pcpu_quota_pct -| ret_min,
        );

        const self_mb = (si.self_ram_pages * PAGE_KB) / KB_MB;
        const del_mb = (si.delegated_ram_pages * PAGE_KB) / KB_MB;
        const used_mb = (si.used_ram_pages * PAGE_KB) / KB_MB;
        snap.self_ram_mb = self_mb;
        snap.delegated_child_ram_mb = del_mb;
        snap.child_used_ram_mb = @max(self_mb +| del_mb, used_mb);

        if (si.max_ram_pages > 0 and
            si.max_ram_pages < std.math.maxInt(usize))
        {
            const max_mb = (si.max_ram_pages * PAGE_KB) / KB_MB;
            snap.child_max_ram_mb = max_mb;
            const info_avail = max_mb -| snap.child_used_ram_mb;
            snap.effective_child_pool_mb = if (hv_opt != null and
                snap.host_free_ram_mb > 0)
                @min(info_avail, snap.host_free_ram_mb)
            else
                info_avail;
        } else {
            snap.child_max_ram_mb = snap.host_total_ram_mb;
            snap.effective_child_pool_mb = snap.host_free_ram_mb;
        }
    }
    return snap;
}

const DoasResourcesJson = struct {
    host_pcpus: u32 = 1,
    host_total_ram_mb: u64 = 0,
    host_free_ram_mb: u64 = 0,
    root_ram_mb: u64 = 0,
    child_pool_avail_mb: u64 = 0,
    pcpu_quota_pct: u32 = 100,
    retained_pcpu_pct: u32 = 0,
    delegated_pcpu_pct: u32 = 0,
    delegable_pcpu_pct: u32 = 0,
    from_hypervisor: bool = false,
};

fn discoverViaDoasSnapshot() ?HostResourceSnapshot {
    const alloc = std.heap.page_allocator;
    const dsx_bin = sysconfig.resolveDsxBin();
    const argv = [_:null]?[*:0]const u8{
        sysconfig.DOAS_BIN_PATH, dsx_bin.ptr, "swarm", "resources", "--json",
        null,
    };
    var res = capture.spawnCapturedSubprocess(alloc, &argv, false);
    defer res.deinit(alloc);
    if (!res.ok or res.stdout.len == 0) return null;
    const s_i = std.mem.indexOfScalar(u8, res.stdout, '{') orelse return null;
    const e_i = std.mem.lastIndexOfScalar(u8, res.stdout, '}') orelse
        return null;
    if (e_i < s_i) return null;
    const parsed = std.json.parseFromSlice(
        DoasResourcesJson,
        alloc,
        res.stdout[s_i .. e_i + 1],
        .{ .ignore_unknown_fields = true },
    ) catch return null;
    defer parsed.deinit();
    const v = parsed.value;
    if (!v.from_hypervisor or v.host_total_ram_mb == 0) return null;
    const pq = if (v.pcpu_quota_pct > 0) v.pcpu_quota_pct else 100;
    const ret_eff = @min(
        pq -| 1,
        @max(api.DEFAULT_RETAINED_PCPU_PCT, v.retained_pcpu_pct),
    );
    const max_del = pq -| ret_eff;
    const del_eff = if (v.delegated_pcpu_pct > 0 or
        v.delegable_pcpu_pct == max_del)
        @min(v.delegated_pcpu_pct, max_del)
    else
        max_del -| @min(max_del, v.delegable_pcpu_pct);
    return .{
        .host_pcpus = @max(@as(u32, 1), v.host_pcpus),
        .host_total_ram_mb = v.host_total_ram_mb,
        .host_free_ram_mb = v.host_free_ram_mb,
        .self_ram_mb = v.root_ram_mb,
        .child_max_ram_mb = v.host_total_ram_mb -| v.root_ram_mb,
        .delegated_child_ram_mb = v.host_total_ram_mb -| v.root_ram_mb -|
            v.child_pool_avail_mb,
        .effective_child_pool_mb = v.child_pool_avail_mb,
        .pcpu_quota_pct = pq,
        .retained_pcpu_pct = ret_eff,
        .delegated_pcpu_pct = del_eff,
        .from_hypervisor = true,
    };
}

/// Discovers true physical host cores, RAM headroom, and Root quota ceiling.
pub fn discoverHostResources(client: *api.DiosixClient) HostResourceSnapshot {
    if (client.dev_fd == null and !builtin.is_test and
        linux.geteuid() != 0 and !net_http.isHasParent(client) and
        common.fileExistsPath(sysconfig.DOAS_BIN_PATH))
    {
        if (discoverViaDoasSnapshot()) |doas_snap| return doas_snap;
    }
    const hv_opt = if (client.dev_fd != null)
        (client.getHypervisorInfo() catch null)
    else
        null;
    const self_opt = if (client.dev_fd != null)
        (client.getInfo(common.CID_SELF) catch null)
    else
        null;
    const fb_cpus: u32 = @intCast(@min(std.Thread.getCpuCount() catch 1, 1024));
    var snap = buildHostResourceSnapshot(
        hv_opt,
        self_opt,
        readProcMemAvailableMb(),
        fb_cpus,
    );
    if (!builtin.is_test) applyPolicyRetainedPcpu(&snap);
    return snap;
}

fn applyPolicyRetainedPcpu(snap: *HostResourceSnapshot) void {
    const sw = std.heap.page_allocator.create(spec.SwarmApplianceConfig) catch
        return;
    defer std.heap.page_allocator.destroy(sw);
    if (!spec.loadInstalledSwarmConfigInto(sw)) return;
    const pr: u32 = sw.quotas.retained_root_pcpu_pct;
    snap.retained_pcpu_pct = @min(
        snap.pcpu_quota_pct -| 1,
        @max(snap.retained_pcpu_pct, pr),
    );
}

/// Computes proportional RAM, vCPU, pCPU, and LLM budgets from host limits.
pub fn computeApplianceQuotas(
    snap: HostResourceSnapshot,
    policy: spec.ApplianceQuotasPolicy,
    stewards: []const spec.StewardSpec,
    root_tokens: u64,
    root_cost_micros: u64,
) !ComputedApplianceQuotas {
    var out = ComputedApplianceQuotas{ .steward_count = stewards.len };
    const pol_ret: u32 = policy.retained_root_pcpu_pct;
    const eff_ret: u32 = @max(snap.retained_pcpu_pct, pol_ret);
    const max_del: u32 = snap.pcpu_quota_pct -|
        @min(snap.pcpu_quota_pct -| 1, eff_ret);
    const avail_pcpu: u32 = max_del -| @min(snap.delegated_pcpu_pct, max_del);
    out.avail_pcpu_pct = avail_pcpu;

    const pool_mb = snap.effective_child_pool_mb +| snap.delegated_child_ram_mb;
    const n: u64 = stewards.len;
    if (n > 0) {
        const headroom_mb: u64 = if (pool_mb > 512) 128 else 64;
        const allocatable_mb: u64 = pool_mb -| headroom_mb;
        var min_sum: u64 = 0;
        for (stewards) |st| min_sum +|= st.min_ram_mb;
        if (allocatable_mb < min_sum) return error.InsufficientHostRam;

        const target_pool = (pool_mb * @as(u64, policy.steward_ram_pool_pct)) /
            100;
        const bounded_pool = @min(allocatable_mb, target_pool);
        const per_steward_mb = bounded_pool / n;

        const sum_pcts: u32 = @max(
            @as(u32, 1),
            @as(u32, policy.steward_ram_pool_pct) +
                @as(u32, policy.workload_ram_pool_pct),
        );
        const st_pcpu_pool: u32 = (max_del *
            @as(u32, policy.steward_ram_pool_pct)) / sum_pcts;
        const raw_st_pcpu: u32 = if (max_del >= n)
            @max(@as(u32, 1), st_pcpu_pool / @as(u32, @intCast(n)))
        else
            0;
        const st_pcpu: u32 = @min(@as(u32, 50), raw_st_pcpu);

        const st_tok_total = (root_tokens *
            @as(u64, policy.steward_token_share_pct)) / 100;
        const st_usd_total = (root_cost_micros *
            @as(u64, policy.steward_token_share_pct)) / 100;
        const per_st_tok = @max(@as(u64, 1000), st_tok_total / n);
        const per_st_usd = @max(@as(u64, 10_000), st_usd_total / n);

        const max_host_vc: u16 = @intCast(@min(
            @max(@as(u32, 1), snap.host_pcpus),
            @as(u32, 16),
        ));
        var st_ram_used: u64 = 0;
        for (stewards, 0..) |st, idx| {
            const clamped_ram_u64 = std.math.clamp(
                per_steward_mb,
                @as(u64, st.min_ram_mb),
                @as(u64, st.max_ram_mb),
            );
            st_ram_used +|= clamped_ram_u64;
            out.stewards[idx] = .{
                .ram_mb = @intCast(clamped_ram_u64),
                .vcpus = @min(st.vcpus, max_host_vc),
                .pcpu_pct = st_pcpu,
                .tokens = per_st_tok,
                .cost_micros = per_st_usd,
            };
        }
        const rem_for_work = pool_mb -| st_ram_used -| headroom_mb;
        const policy_work = (pool_mb *
            @as(u64, policy.workload_ram_pool_pct)) / 100;
        out.workload_ram_pool_mb = @min(rem_for_work, policy_work);
        const used_pcpu_st = st_pcpu * @as(u32, @intCast(n));
        const rem_pcpu = max_del -| used_pcpu_st;
        out.per_unit_pcpu_pct = std.math.clamp(rem_pcpu / 2, 5, 35);
    } else {
        out.workload_ram_pool_mb = (pool_mb *
            @as(u64, policy.workload_ram_pool_pct)) / 100;
        out.per_unit_pcpu_pct = std.math.clamp(avail_pcpu / 2, 5, 40);
    }

    const wt: u64 = policy.workload_token_share_pct;
    const base_tok = @max(@as(u64, 10_000), ((root_tokens * wt) / 100) / 2);
    const half_usd = ((root_cost_micros * wt) / 100) / 2;
    const base_usd = @max(@as(u64, 50_000), half_usd);
    const d_tok = policy.default_unit_tokens;
    const d_usd = policy.default_unit_budget_micros;
    out.per_unit_tokens = if (d_tok > 0) @min(d_tok, base_tok) else base_tok;
    out.per_unit_cost_micros = if (d_usd > 0)
        @min(d_usd, base_usd)
    else
        base_usd;
    return out;
}

/// Formats `[HOST_RESOURCES]` summary block for the Root Agent system prompt.
pub fn formatHostResourcesPromptAlloc(
    allocator: std.mem.Allocator,
    snap: HostResourceSnapshot,
) ![]u8 {
    const live_pcpu = snap.pcpu_quota_pct -| snap.delegated_pcpu_pct;
    const avail_pcpu = live_pcpu -| snap.retained_pcpu_pct;
    return allocator.print(
        "[HOST_RESOURCES]\nhost_pcpus={d} host_total_ram_mb={d} " ++
            "host_free_ram_mb={d} root_ram_mb={d} child_pool_avail_mb={d} " ++
            "vcpus_used={d} vcpus_max={d} pcpu_quota_pct={d} " ++
            "delegated_pcpu_pct={d} root_live_pcpu_pct={d} " ++
            "retained_root_pcpu_pct={d} delegable_pcpu_pct={d}\n" ++
            "[/HOST_RESOURCES]\n",
        .{
            snap.host_pcpus,              snap.host_total_ram_mb,
            snap.host_free_ram_mb,        snap.self_ram_mb,
            snap.effective_child_pool_mb, snap.used_vcpus,
            snap.max_vcpus,               snap.pcpu_quota_pct,
            snap.delegated_pcpu_pct,      live_pcpu,
            snap.retained_pcpu_pct,       avail_pcpu,
        },
    );
}

pub fn cmdResources(client: *api.DiosixClient, json_mode: bool) void {
    const allocator = std.heap.page_allocator;
    const snap = discoverHostResources(client);
    const sw_cfg = allocator.create(spec.SwarmApplianceConfig) catch return;
    defer allocator.destroy(sw_cfg);
    const has_sw = spec.loadInstalledSwarmConfigInto(sw_cfg);
    const policy = if (has_sw) sw_cfg.quotas else spec.ApplianceQuotasPolicy{};

    var cfg = agent_cfg.loadAgentConfig(allocator, false);
    defer cfg.deinit();
    const st_slice = if (has_sw)
        sw_cfg.stewards[0..sw_cfg.steward_count]
    else
        &[_]spec.StewardSpec{};
    const q = computeApplianceQuotas(
        snap,
        policy,
        st_slice,
        cfg.root_token_budget,
        cfg.root_cost_budget_micros,
    ) catch |e| {
        common.printApiError("Compute proportional appliance quotas", e);
        return common.failExit();
    };
    const eff_ret = @max(
        snap.retained_pcpu_pct,
        @as(u32, policy.retained_root_pcpu_pct),
    );
    const live_pcpu = snap.pcpu_quota_pct -| snap.delegated_pcpu_pct;

    if (json_mode) {
        common.printFmt(
            "{{\"host_pcpus\":{d},\"host_total_ram_mb\":{d}," ++
                "\"host_free_ram_mb\":{d},\"root_ram_mb\":{d}," ++
                "\"child_pool_avail_mb\":{d},\"pcpu_quota_pct\":{d}," ++
                "\"retained_pcpu_pct\":{d},\"delegated_pcpu_pct\":{d}," ++
                "\"delegable_pcpu_pct\":{d},\"steward_count\":{d}," ++
                "\"workload_ram_pool_mb\":{d},\"per_unit_pcpu_pct\":{d}," ++
                "\"from_hypervisor\":{}}}\n",
            .{
                snap.host_pcpus,              snap.host_total_ram_mb,
                snap.host_free_ram_mb,        snap.self_ram_mb,
                snap.effective_child_pool_mb, snap.pcpu_quota_pct,
                eff_ret,                      snap.delegated_pcpu_pct,
                q.avail_pcpu_pct,             q.steward_count,
                q.workload_ram_pool_mb,       q.per_unit_pcpu_pct,
                snap.from_hypervisor,
            },
        );
    } else {
        common.printFmt(
            \\=== Diosix Swarm Appliance Host Resources ===
            \\  Host physical CPUs : {d} (live: {d}%, floor: {d}%, avail: {d}%)
            \\  Host DRAM          : {d} MB total ({d} MB free)
            \\  Root VM RAM        : {d} MB ({d} MB child pool available)
            \\  Workloads pool     : {d} MB (~{d}% pCPU per unit)
            \\
        , .{
            snap.host_pcpus,        live_pcpu,
            eff_ret,                q.avail_pcpu_pct,
            snap.host_total_ram_mb, snap.host_free_ram_mb,
            snap.self_ram_mb,       snap.effective_child_pool_mb,
            q.workload_ram_pool_mb, q.per_unit_pcpu_pct,
        });
    }
}

test "swarm/appliance/quota: proportional sizing from 2G QEMU to 64G host" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    var st = [3]spec.StewardSpec{ .{}, .{}, .{} };
    for (&st) |*s| {
        s.min_ram_mb = 192;
        s.max_ram_mb = 512;
        s.vcpus = 2;
    }
    const pol = spec.ApplianceQuotasPolicy{};
    const q_hv = api.HypervisorInfo{
        .host_physical_cores = 4,
        .host_total_ram_kb = 2048 * 1024,
        .host_free_ram_kb = 1400 * 1024,
    };
    var q_self = std.mem.zeroes(api.GuestInfo);
    q_self.guest_id = 1;
    q_self.is_trusted = 1;
    q_self.vcpus = 4;
    q_self.self_ram_pages = 512 * 256;
    q_self.used_vcpus = 4;
    q_self.max_vcpus = 16;
    q_self.used_ram_pages = 512 * 256;
    q_self.max_ram_pages = 1912 * 256;
    const s1 = buildHostResourceSnapshot(q_hv, q_self, 512, 4);
    const c1 = try computeApplianceQuotas(s1, pol, &st, 10_000_000, 50_000_000);
    try t.expectEqual(@as(u32, 192), c1.stewards[0].ram_mb);
    const sp0 = c1.stewards[0].pcpu_pct;
    try t.expect(sp0 >= 5 and sp0 <= 15);
    try t.expect(c1.workload_ram_pool_mb >= 600);

    var big_hv = q_hv;
    big_hv.host_physical_cores = 32;
    big_hv.host_total_ram_kb = 65536 * 1024;
    big_hv.host_free_ram_kb = 60000 * 1024;
    var big_self = q_self;
    big_self.max_ram_pages = 62000 * 256;
    const s2 = buildHostResourceSnapshot(big_hv, big_self, 512, 32);
    const c2 = try computeApplianceQuotas(s2, pol, &st, 10_000_000, 50_000_000);
    try t.expectEqual(@as(u32, 512), c2.stewards[0].ram_mb);

    const s_tiny = buildHostResourceSnapshot(null, null, 256, 1);
    try t.expectError(
        error.InsufficientHostRam,
        computeApplianceQuotas(s_tiny, pol, &st, 10_000_000, 50_000_000),
    );
    var sp = s1;
    sp.retained_pcpu_pct = 20;
    sp.delegated_pcpu_pct = 55;
    const hr = try formatHostResourcesPromptAlloc(t.allocator, sp);
    defer t.allocator.free(hr);
    try t.expect(std.mem.indexOf(u8, hr, "root_live_pcpu_pct=45") != null);
    try t.expect(std.mem.indexOf(u8, hr, "retained_root_pcpu_pct=20") != null);
    try t.expect(std.mem.indexOf(u8, hr, "delegable_pcpu_pct=25") != null);
}
