// Broker- & Doas-Elevated Host Resource Snapshot Discovery for UID 1000 Agents.
//
// Queries `/run/diosix/lifecycle.sock` (`POST /v1/lifecycle/inspect` with
// `["swarm", "resources", "--json"]`) FIRST, falling back to `doas` ONLY when
// the broker socket is absent and `DOAS_BIN_PATH` exists in `.sudoer` mode.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const broker_client = @import("../../../agent/broker/client.zig");
const capture = @import("../../../agent/autonomy/capture.zig");
const common = @import("../../../common.zig");
const sysconfig = @import("../../../sysconfig.zig");
const quota = @import("../quota.zig");

const DoasResourcesJson = struct {
    host_pcpus: u32 = 1,
    host_total_ram_mb: u64 = 0,
    host_free_ram_mb: u64 = 0,
    root_ram_mb: u64 = 0,
    child_max_ram_mb: u64 = 0,
    delegated_child_ram_mb: u64 = 0,
    child_pool_avail_mb: u64 = 0,
    pcpu_quota_pct: u32 = 100,
    retained_pcpu_pct: u32 = 0,
    delegated_pcpu_pct: u32 = 0,
    delegable_pcpu_pct: u32 = 0,
    from_hypervisor: bool = false,
};

pub fn parseDoasResourcesJson(
    alloc: std.mem.Allocator,
    raw: []const u8,
) ?quota.HostResourceSnapshot {
    const s_i = std.mem.indexOfScalar(u8, raw, '{') orelse return null;
    const e_i = std.mem.lastIndexOfScalar(u8, raw, '}') orelse return null;
    if (e_i < s_i) return null;
    const parsed = std.json.parseFromSlice(
        DoasResourcesJson,
        alloc,
        raw[s_i .. e_i + 1],
        .{ .ignore_unknown_fields = true },
    ) catch return null;
    defer parsed.deinit();
    const v = parsed.value;
    if (!v.from_hypervisor or v.host_total_ram_mb == 0) return null;
    const pq = if (v.pcpu_quota_pct > 0) v.pcpu_quota_pct else 100;
    const ret_eff = @min(
        pq -| 1,
        @max(quota.minRetainedPcpuPct(pq), v.retained_pcpu_pct),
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
        .child_max_ram_mb = if (v.child_max_ram_mb > 0)
            v.child_max_ram_mb
        else
            v.child_pool_avail_mb +| v.delegated_child_ram_mb,
        .delegated_child_ram_mb = v.delegated_child_ram_mb,
        .effective_child_pool_mb = v.child_pool_avail_mb,
        .pcpu_quota_pct = pq,
        .retained_pcpu_pct = ret_eff,
        .delegated_pcpu_pct = del_eff,
        .from_hypervisor = true,
    };
}

fn isSudoerAgentMode() bool {
    const raw = common.readBinaryFile(sysconfig.AGENT_MODE_PATH, 64) catch
        return false;
    defer common.unmapBinaryFile(raw);
    return std.mem.eql(u8, common.trimWhitespace(raw), "sudoer");
}

pub fn discoverViaDoasSnapshot() ?quota.HostResourceSnapshot {
    const alloc = std.heap.page_allocator;
    if (broker_client.isSocketPresent()) {
        var bres = broker_client.inspectDsx(
            alloc,
            &.{ "swarm", "resources", "--json" },
        );
        defer bres.deinit(alloc);
        if (bres.ok and bres.stdout.len > 0) {
            return parseDoasResourcesJson(alloc, bres.stdout);
        }
        return null;
    }
    if (!isSudoerAgentMode() or
        !common.fileExistsPath(sysconfig.DOAS_BIN_PATH))
    {
        return null;
    }
    const dsx_bin = sysconfig.resolveDsxBin();
    const argv = [_:null]?[*:0]const u8{
        sysconfig.DOAS_BIN_PATH, dsx_bin.ptr, "swarm", "resources", "--json",
        null,
    };
    var res = capture.spawnCapturedSubprocess(alloc, &argv, false);
    defer res.deinit(alloc);
    if (!res.ok or res.stdout.len == 0) return null;
    return parseDoasResourcesJson(alloc, res.stdout);
}

test "swarm/appliance/quota/doas: does not misattribute HV RAM as delegated" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const js =
        \\{"host_pcpus":4,"host_total_ram_mb":2048,"host_free_ram_mb":1400,
        \\"root_ram_mb":512,"child_max_ram_mb":1912,
        \\"delegated_child_ram_mb":128,"child_pool_avail_mb":1272,
        \\"pcpu_quota_pct":100,"retained_pcpu_pct":20,
        \\"delegated_pcpu_pct":10,"delegable_pcpu_pct":70,
        \\"from_hypervisor":true}
    ;
    const snap = parseDoasResourcesJson(t.allocator, js).?;
    try t.expectEqual(@as(u64, 128), snap.delegated_child_ram_mb);
    try t.expectEqual(@as(u64, 1912), snap.child_max_ram_mb);
    try t.expectEqual(@as(u64, 1272), snap.effective_child_pool_mb);
}
