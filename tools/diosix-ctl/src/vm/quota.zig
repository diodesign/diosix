// Diosix Hypervisor Guest Management CLI — Resource Quota Commands.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const api = @import("../api.zig");
const common = @import("../common.zig");
const owned = @import("owned.zig");
const restart_state = @import("restart/state.zig");

const CID_PARENT = common.CID_PARENT;
const PAGE_SIZE_KB = common.PAGE_SIZE_KB;
const KB_PER_MB = common.KB_PER_MB;
const PAGES_PER_MB: usize = KB_PER_MB / PAGE_SIZE_KB;
const printStr = common.printStr;
const printApiError = common.printApiError;

const QuotaOption = enum {
    @"--ram",
    @"--pcpu",
    @"--pcpu-quota",
    @"--retained-pcpu",
    @"--vcpus",
    @"--depth",
    @"--descendants",
};

/// Validates `--pcpu` against `target_cid`. Self (`CID_SELF`) may
/// monotonically lower its own `pcpu_quota_pct` (`1..100`), while children are
/// bounded by M-mode's `MAX_CHILD_PCPU_QUOTA_PCT` (`1..90`) ceiling.
pub fn resolvePcpuQuotaArg(target_cid: usize, pcpu_pct: usize) !usize {
    if (pcpu_pct == 0) return 0;
    if (target_cid == common.CID_PARENT) return error.InvalidTargetCid;
    if (target_cid == common.CID_SELF) {
        if (pcpu_pct > 100) return error.PcpuQuotaOutOfRange;
        return pcpu_pct;
    }
    if (pcpu_pct > api.MAX_CHILD_PCPU_QUOTA_PCT) {
        return error.ChildPcpuExceedsCeiling;
    }
    return pcpu_pct;
}

pub fn persistQuotaSidecarAtPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    ram_quota_mb: ?usize,
    pcpu_pct: usize,
    max_children: ?usize,
    max_depth: ?usize,
) !void {
    try restart_state.patchSidecarAtPath(allocator, path, .{
        .ram_quota_mb = ram_quota_mb,
        .pcpu_quota_pct = if (pcpu_pct > 0) @intCast(pcpu_pct) else null,
        .max_children = max_children,
        .max_depth = max_depth,
    });
}

/// Queries or updates symmetric resource quotas for `target_cid`.
pub fn cmdQuota(
    client: *api.DiosixClient,
    target_cid: usize,
    argv: []const [*:0]const u8,
) !void {
    var ram_pages: usize = 0;
    var ram_quota_mb: ?usize = null;
    var pcpu_pct: usize = 0;
    var vcpus: usize = 0;
    var depth: u64 = 0;
    var depth_val: ?usize = null;
    var descendants: u64 = 0;
    var desc_val: ?usize = null;
    var has_update = false;

    if (target_cid == CID_PARENT) {
        printStr("Error: Cannot query or set quotas on parent VM (CID 0).\n");
        return common.failExit();
    }

    var i: usize = 2;
    while (i < argv.len) : (i += 1) {
        const flag = std.mem.span(argv[i]);
        if (i == 2 and !std.mem.startsWith(u8, flag, "-")) continue;
        if (std.meta.stringToEnum(QuotaOption, flag)) |opt| {
            switch (opt) {
                .@"--ram" => {
                    if (i + 1 >= argv.len) {
                        printStr(
                            "Error: Option '--ram' requires a value in MB.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    const raw_val = std.mem.span(argv[i]);
                    const mb = common.parseMemorySizeMbStrict(raw_val) orelse {
                        printStr(
                            "Error: Invalid numeric value for '--ram'.\n",
                        );
                        return common.failExit();
                    };
                    ram_pages = std.math.mul(usize, mb, PAGES_PER_MB) catch {
                        printStr(
                            "Error: Requested '--ram' size overflows.\n",
                        );
                        return common.failExit();
                    };
                    ram_quota_mb = mb;
                    has_update = true;
                },
                .@"--pcpu", .@"--pcpu-quota" => {
                    if (i + 1 >= argv.len) {
                        printStr(
                            "Error: '--pcpu' requires a percentage " ++
                                "(1-100 for self, 1-90 for children).\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    const raw_pct = std.mem.trimEnd(
                        u8,
                        std.mem.span(argv[i]),
                        "%",
                    );
                    pcpu_pct = std.fmt.parseInt(usize, raw_pct, 10) catch {
                        printStr(
                            "Error: Invalid numeric value for '--pcpu'.\n",
                        );
                        return common.failExit();
                    };
                    if (pcpu_pct == 0 or pcpu_pct > 100) {
                        printStr(
                            "Error: '--pcpu' must be between 1 and 100%.\n",
                        );
                        return common.failExit();
                    }
                    has_update = true;
                },
                .@"--retained-pcpu" => {
                    printStr(
                        "Error: '--retained-pcpu' has been removed; use " ++
                            "'dsx quota self --pcpu <1-100>' to lower self " ++
                            "pCPU quota (M-mode reserves 10% headroom).\n",
                    );
                    return common.failExit();
                },
                .@"--vcpus" => {
                    if (i + 1 >= argv.len) {
                        printStr("Error: Option '--vcpus' requires a value.\n");
                        return common.failExit();
                    }
                    i += 1;
                    vcpus = std.fmt.parseInt(
                        usize,
                        std.mem.span(argv[i]),
                        10,
                    ) catch {
                        printStr(
                            "Error: Invalid numeric value for '--vcpus'.\n",
                        );
                        return common.failExit();
                    };
                    if (vcpus == 0 or vcpus > api.MAX_GUEST_VCPUS) {
                        printStr(
                            "Error: '--vcpus' must be between 1 and 4096.\n",
                        );
                        return common.failExit();
                    }
                    has_update = true;
                },
                .@"--depth" => {
                    if (i + 1 >= argv.len) {
                        printStr("Error: Option '--depth' requires a value.\n");
                        return common.failExit();
                    }
                    i += 1;
                    const parsed_d = std.fmt.parseInt(
                        u64,
                        std.mem.span(argv[i]),
                        10,
                    ) catch {
                        printStr(
                            "Error: Invalid numeric value for '--depth'.\n",
                        );
                        return common.failExit();
                    };
                    depth = if (parsed_d == 0)
                        api.QUOTA_ZERO_SENTINEL
                    else
                        parsed_d;
                    depth_val = std.math.cast(usize, parsed_d);
                    has_update = true;
                },
                .@"--descendants" => {
                    if (i + 1 >= argv.len) {
                        printStr(
                            "Error: Option '--descendants' requires a value.\n",
                        );
                        return common.failExit();
                    }
                    i += 1;
                    const parsed_desc = std.fmt.parseInt(
                        u64,
                        std.mem.span(argv[i]),
                        10,
                    ) catch {
                        printStr(
                            "Error: Invalid numeric value for " ++
                                "'--descendants'.\n",
                        );
                        return common.failExit();
                    };
                    descendants = if (parsed_desc == 0)
                        api.QUOTA_ZERO_SENTINEL
                    else
                        parsed_desc;
                    desc_val = std.math.cast(usize, parsed_desc);
                    has_update = true;
                },
            }
        } else if (std.mem.startsWith(u8, flag, "-")) {
            common.printFmt(
                "Error: Unknown option '{s}'. Available: --pcpu, " ++
                    "--ram, --vcpus, --depth, --descendants.\n",
                .{flag},
            );
            return common.failExit();
        }
    }

    if (!has_update) {
        if (client.getInfo(target_cid)) |info| {
            const used_ram_mb = info.used_ram_pages / PAGES_PER_MB;
            const max_ram_mb = if (info.max_ram_pages >=
                std.math.maxInt(usize) / 2)
                0
            else
                info.max_ram_pages / PAGES_PER_MB;
            const self_ram_mb = info.self_ram_pages / PAGES_PER_MB;
            const del_ram_mb = info.delegated_ram_pages / PAGES_PER_MB;
            const avail_ram_mb = max_ram_mb -| @max(
                self_ram_mb +| del_ram_mb,
                used_ram_mb,
            );
            const self_vcpus = if (info.vcpus > 0) info.vcpus else 1;
            const pcpu_q: u32 = if (info.pcpu_quota_pct > 0)
                info.pcpu_quota_pct
            else
                100;
            const max_del: u32 = @intCast(
                (@as(u64, pcpu_q) *
                    @as(u64, api.MAX_CHILD_PCPU_QUOTA_PCT)) / 100,
            );
            const del_pcpu: u32 = @min(info.delegated_pcpu_pct, max_del);
            const ret_pcpu: u32 = pcpu_q -| del_pcpu;

            const q_fmt =
                "Resource Quotas (CID {d}):\n" ++
                "  Logical Config : {d} vCPUs, {d} MB RAM\n" ++
                "  pCPU Quota     : {d}% ({d}% delegated to children, " ++
                "{d}% retained)\n" ++
                "  RAM Quota Pool : {d} MB in use / {d} MB max " ++
                "({d} MB delegated, {d} MB available)\n" ++
                "  Child VMs      : {d} active\n";
            common.printFmt(q_fmt, .{
                target_cid,
                self_vcpus,
                self_ram_mb,
                pcpu_q,
                del_pcpu,
                ret_pcpu,
                used_ram_mb,
                max_ram_mb,
                del_ram_mb,
                avail_ram_mb,
                info.child_count,
            });
            return;
        } else |err| {
            printApiError("Query quotas", err);
            return common.failExit();
        }
    }

    const eff_pcpu_arg = resolvePcpuQuotaArg(target_cid, pcpu_pct) catch |err| {
        switch (err) {
            error.InvalidTargetCid => printStr(
                "Error: Cannot set pCPU quota on parent VM (CID 0).\n",
            ),
            error.PcpuQuotaOutOfRange => printStr(
                "Error: Self '--pcpu' quota must be between 1 and 100%.\n",
            ),
            error.ChildPcpuExceedsCeiling => common.printFmt(
                "Error: Child '--pcpu' quota cannot exceed {d}% " ++
                    "(M-mode retains 10% parent headroom).\n",
                .{api.MAX_CHILD_PCPU_QUOTA_PCT},
            ),
        }
        common.failExit();
        return;
    };
    client.setQuotaWithPcpu(
        target_cid,
        ram_pages,
        vcpus,
        depth,
        descendants,
        eff_pcpu_arg,
        0,
    ) catch |err| {
        printApiError("Set quota", err);
        return common.failExit();
    };
    if (!builtin.is_test and target_cid >= common.CID_FIRST_CHILD) {
        var sp_buf: [common.MAX_PATH_LEN]u8 = undefined;
        if (restart_state.sidecarPath(target_cid, &sp_buf)) |sp| {
            persistQuotaSidecarAtPath(
                std.heap.page_allocator,
                sp,
                ram_quota_mb,
                pcpu_pct,
                desc_val,
                depth_val,
            ) catch {};
        }
    }
    printStr("Quotas updated successfully.\n");
}

test "vm/quota: QuotaOption enum parses expected CLI flags" {
    std.testing.refAllDecls(@This());
    try std.testing.expectEqual(
        QuotaOption.@"--ram",
        std.meta.stringToEnum(QuotaOption, "--ram").?,
    );
    try std.testing.expectEqual(
        QuotaOption.@"--pcpu",
        std.meta.stringToEnum(QuotaOption, "--pcpu").?,
    );
    // Self allows 1..100; children enforce M-mode MAX_CHILD_PCPU_QUOTA_PCT.
    try std.testing.expectEqual(
        @as(usize, 0),
        try resolvePcpuQuotaArg(common.CID_SELF, 0),
    );
    try std.testing.expectEqual(
        @as(usize, 50),
        try resolvePcpuQuotaArg(common.CID_SELF, 50),
    );
    try std.testing.expectEqual(
        @as(usize, 100),
        try resolvePcpuQuotaArg(common.CID_SELF, 100),
    );
    try std.testing.expectError(
        error.PcpuQuotaOutOfRange,
        resolvePcpuQuotaArg(common.CID_SELF, 101),
    );
    try std.testing.expectEqual(
        @as(usize, 90),
        try resolvePcpuQuotaArg(2, 90),
    );
    try std.testing.expectError(
        error.ChildPcpuExceedsCeiling,
        resolvePcpuQuotaArg(2, 91),
    );
    try std.testing.expectError(
        error.InvalidTargetCid,
        resolvePcpuQuotaArg(common.CID_PARENT, 50),
    );

    // DSX-050: quota updates persist to sidecar without dropping other fields.
    const t = std.testing;
    const sp = "/tmp/diosix-test-quota-sidecar.toml";
    _ = linux.unlink(sp);
    defer _ = linux.unlink(sp);
    try restart_state.saveSidecarAtPath(t.allocator, sp, &.{
        .name = "w1",
        .vcpus = 2,
        .ram = "256 MB",
        .pkg_allow = "curl",
        .delegate_stake = true,
        .cmdline = "quiet",
        .ram_quota_mb = 256,
        .pcpu_quota_pct = 20,
        .max_children = 4,
        .max_depth = 2,
    });
    try persistQuotaSidecarAtPath(t.allocator, sp, 512, 35, 0, 1);
    var strings = owned.OwnedStrings.init(t.allocator);
    defer strings.deinit();
    var loaded = restart_state.SavedGuest{
        .name = "w1",
        .vcpus = 2,
        .ram = "256 MB",
    };
    restart_state.loadSidecarAtPath(sp, &strings, &loaded);
    try t.expectEqual(@as(usize, 512), loaded.ram_quota_mb);
    try t.expectEqual(@as(?u32, 35), loaded.pcpu_quota_pct);
    try t.expectEqual(@as(?usize, 0), loaded.max_children);
    try t.expectEqual(@as(?usize, 1), loaded.max_depth);
    try t.expectEqualStrings("curl", loaded.pkg_allow);
    try t.expect(loaded.delegate_stake);
    try t.expectEqualStrings("quiet", loaded.cmdline.?);
}
