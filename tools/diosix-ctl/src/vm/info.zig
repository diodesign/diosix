// Diosix Hypervisor Guest Management CLI — VM Status & Inspection (dsx info).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const api = @import("../api.zig");
const common = @import("../common.zig");
const host = @import("../host.zig");

const MAX_MANIFEST_SIZE = common.MAX_MANIFEST_SIZE;
const PAGE_SIZE_KB = common.PAGE_SIZE_KB;
const KB_PER_MB = common.KB_PER_MB;
const PAGES_PER_MB: usize = KB_PER_MB / PAGE_SIZE_KB;

const printStr = common.printStr;
const parseCid = common.parseCid;
const printApiError = common.printApiError;
const sanitizeJsonStr = common.sanitizeJsonStr;
const readBinaryFile = common.readBinaryFile;
const unmapBinaryFile = common.unmapBinaryFile;
const matchTarget = common.matchTarget;

const InfoOption = enum {
    @"--host",
    @"-h",
    @"--json",
    @"-j",
};

const TargetAlias = common.TargetAlias;

const OOM_MSG = "Error: Out of memory formatting output.\n";

const GuestTelemetry = struct {
    cpu_khz_ticks: u32 = 0,
    runqueue_wait_khz_ticks: u32 = 0,
    throttled_windows: u32 = 0,
    stage2_faults: u64 = 0,
    mmio_traps: u64 = 0,

    fn fromInfo(info: api.GuestInfo) GuestTelemetry {
        return .{
            .cpu_khz_ticks = info.cpu_khz_ticks,
            .runqueue_wait_khz_ticks = info.runqueue_wait_khz_ticks,
            .throttled_windows = info.throttled_windows,
            .stage2_faults = info.stage2_faults,
            .mmio_traps = info.mmio_traps,
        };
    }
};

const GUEST_JSON_FMT =
    "{{\"name\":\"{s}\",\"cid\":{d},\"status\":\"{s}\"," ++
    "\"hardware_trust\":\"{s}\",\"ram\":\"{s}\",\"vcpus\":{d}," ++
    "\"disk\":\"{s}\",\"cdrom\":\"{s}\",\"ip\":\"{s}\"," ++
    "\"cpu_khz_ticks\":{d},\"runqueue_wait_khz_ticks\":{d}," ++
    "\"throttled_windows\":{d},\"stage2_faults\":{d}," ++
    "\"mmio_traps\":{d}}}\n";

const GUEST_TEXT_FMT =
    \\Name           : {s}
    \\Context ID     : {d}
    \\Status         : {s}
    \\Hardware trust : {s}
    \\RAM allocation : {s}
    \\Virtual CPUs   : {d}
    \\Storage disk   : {s}
    \\CD-ROM media   : {s}
    \\IP / Endpoint  : {s}
    \\
;

const SELF_JSON_FMT =
    "{{\"assigned_cid\":{d},\"architecture\":\"{s}\"," ++
    "\"has_parent\":{s},\"parent\":\"{s}\"," ++
    "\"hardware_trust\":{s},\"ram_mb\":{d}," ++
    "\"ram_pages\":{d},\"vcpus\":{d},\"pcpu_quota_pct\":{d}," ++
    "\"delegated_pcpu_pct\":{d},\"ram_quota_mb\":{d}," ++
    "\"available_ram_quota_mb\":{d},\"child_vms\":{d}," ++
    "\"cpu_khz_ticks\":{d},\"runqueue_wait_khz_ticks\":{d}," ++
    "\"throttled_windows\":{d},\"stage2_faults\":{d}," ++
    "\"mmio_traps\":{d}}}\n";

const SELF_TEXT_FMT =
    \\Assigned CID   : {d}
    \\Architecture   : {s}
    \\Parent         : {s}
    \\Hardware trust : {s}
    \\RAM allocation : {d} MB ({d} pages)
    \\Virtual CPUs   : {d}
    \\pCPU quota     : {d}% ({d}% delegated, {d}% retained)
    \\RAM quota pool : {d} MB ({d} MB available for children)
    \\Child VMs      : {d}
    \\
;

/// Sanitizes several strings into one heap block sized up front, so JSON
/// fields are never truncated. Sanitizing only ever drops characters, so a
/// block as large as the sum of the raw strings always suffices.
const JsonScratch = struct {
    block: []u8,
    used: usize = 0,

    fn init(allocator: std.mem.Allocator, capacity: usize) !JsonScratch {
        return .{ .block = try allocator.alloc(u8, capacity) };
    }

    fn deinit(self: JsonScratch, allocator: std.mem.Allocator) void {
        allocator.free(self.block);
    }

    fn clean(self: *JsonScratch, raw: []const u8) []const u8 {
        std.debug.assert(raw.len <= self.block.len - self.used);
        const dest = self.block[self.used..][0..raw.len];
        const out = sanitizeJsonStr(dest, raw);
        self.used += out.len;
        return out;
    }
};

/// Formats guest details into a heap string owned by the caller.
fn allocGuestDetail(
    allocator: std.mem.Allocator,
    cid: usize,
    name: []const u8,
    vcpus: usize,
    ram: []const u8,
    ip: []const u8,
    trust: []const u8,
    status: []const u8,
    disk: []const u8,
    cdrom: []const u8,
    telemetry: GuestTelemetry,
    json_mode: bool,
) ![]u8 {
    const disk_s = if (disk.len > 0) disk else "none";
    const cdrom_s = if (cdrom.len > 0) cdrom else "none";
    const ip_s = if (ip.len > 0) ip else "none";
    if (json_mode) {
        var scratch = try JsonScratch.init(
            allocator,
            name.len + status.len + trust.len + ram.len +
                disk_s.len + cdrom_s.len + ip_s.len,
        );
        defer scratch.deinit(allocator);
        return allocator.print(GUEST_JSON_FMT, .{
            scratch.clean(name),
            cid,
            scratch.clean(status),
            scratch.clean(trust),
            scratch.clean(ram),
            vcpus,
            scratch.clean(disk_s),
            scratch.clean(cdrom_s),
            scratch.clean(ip_s),
            telemetry.cpu_khz_ticks,
            telemetry.runqueue_wait_khz_ticks,
            telemetry.throttled_windows,
            telemetry.stage2_faults,
            telemetry.mmio_traps,
        });
    }
    return allocator.print(GUEST_TEXT_FMT, .{
        name, cid, status, trust, ram, vcpus, disk_s, cdrom_s, ip_s,
    });
}

fn printGuestDetail(
    cid: usize,
    name: []const u8,
    vcpus: usize,
    ram: []const u8,
    ip: []const u8,
    trust: []const u8,
    status: []const u8,
    disk: []const u8,
    cdrom: []const u8,
    telemetry: GuestTelemetry,
    json_mode: bool,
) void {
    const allocator = std.heap.page_allocator;
    const out = allocGuestDetail(
        allocator,
        cid,
        name,
        vcpus,
        ram,
        ip,
        trust,
        status,
        disk,
        cdrom,
        telemetry,
        json_mode,
    ) catch {
        printStr(OOM_MSG);
        return;
    };
    defer allocator.free(out);
    printStr(out);
}

/// Formats this VM's own info into a heap string owned by the caller.
pub fn allocSelfInfo(
    allocator: std.mem.Allocator,
    info: api.GuestInfo,
    json_mode: bool,
) ![]u8 {
    const target_arch =
        std.enums.fromInt(api.TargetArch, info.target_arch) orelse .riscv64;
    const arch_name = switch (target_arch) {
        .riscv64 => "riscv64",
        .riscv32 => "riscv32",
        .aarch64 => "aarch64",
        .x86_64 => "x86_64",
    };

    const has_parent = info.has_parent != 0;
    const is_trusted = info.is_trusted != 0;
    const assigned_cid = if (info.assigned_cid > 0) info.assigned_cid else 1;
    const default_vcpus: usize = 1;
    const vcpus = if (info.vcpus > 0) info.vcpus else default_vcpus;
    const default_ram_mb: usize = 256;
    const ram_mb = if (info.self_ram_pages > 0)
        info.self_ram_pages / PAGES_PER_MB
    else
        default_ram_mb;
    const self_ram_pages = if (info.self_ram_pages > 0)
        info.self_ram_pages
    else
        (ram_mb * PAGES_PER_MB);
    const pcpu_pct: u32 = if (info.pcpu_quota_pct > 0)
        info.pcpu_quota_pct
    else
        100;
    const min_ret: u32 = @min(pcpu_pct -| 1, api.DEFAULT_RETAINED_PCPU_PCT);
    const max_del_pcpu: u32 = pcpu_pct -| min_ret;
    const del_pcpu_pct: u32 = @min(info.delegated_pcpu_pct, max_del_pcpu);
    const ret_pcpu_pct: u32 = pcpu_pct -| del_pcpu_pct;
    const max_ram_mb = if (info.max_ram_pages > 0 and
        info.max_ram_pages < std.math.maxInt(usize) / 2)
        info.max_ram_pages / PAGES_PER_MB
    else
        ram_mb;
    const del_ram_mb = info.delegated_ram_pages / PAGES_PER_MB;
    const used_ram_mb = info.used_ram_pages / PAGES_PER_MB;
    const avail_ram_mb = max_ram_mb -| @max(ram_mb +| del_ram_mb, used_ram_mb);

    if (json_mode) {
        return allocator.print(SELF_JSON_FMT, .{
            assigned_cid,
            arch_name,
            if (has_parent) "true" else "false",
            if (has_parent) "cid0" else "hypervisor",
            if (is_trusted) "true" else "false",
            ram_mb,
            self_ram_pages,
            vcpus,
            pcpu_pct,
            del_pcpu_pct,
            max_ram_mb,
            avail_ram_mb,
            info.child_count,
            info.cpu_khz_ticks,
            info.runqueue_wait_khz_ticks,
            info.throttled_windows,
            info.stage2_faults,
            info.mmio_traps,
        });
    }

    return allocator.print(SELF_TEXT_FMT, .{
        assigned_cid,
        arch_name,
        if (has_parent) "CID 0" else "hypervisor",
        if (is_trusted) "yes" else "no",
        ram_mb,
        self_ram_pages,
        vcpus,
        pcpu_pct,
        del_pcpu_pct,
        ret_pcpu_pct,
        max_ram_mb,
        avail_ram_mb,
        info.child_count,
    });
}

fn isSelfInfoTarget(target_str: ?[]const u8) bool {
    const t = target_str orelse return true;
    if (std.mem.eql(u8, t, "1")) return true;
    const alias = std.meta.stringToEnum(TargetAlias, t) orelse return false;
    return alias == .self or alias == .root or alias == .current;
}

pub fn cmdInfo(client: *api.DiosixClient, args: []const [*:0]const u8) !void {
    var target_str: ?[]const u8 = null;
    var host_mode = false;
    var json_mode = false;

    for (args) |arg| {
        const span = std.mem.span(arg);
        if (std.meta.stringToEnum(InfoOption, span)) |opt| {
            switch (opt) {
                .@"--host", .@"-h" => host_mode = true,
                .@"--json", .@"-j" => json_mode = true,
            }
        } else if (std.mem.startsWith(u8, span, "-")) {
            common.printFmt("Error: Unknown option '{s}'.\n", .{span});
            return common.failExit();
        } else {
            target_str = span;
        }
    }

    if (host_mode) {
        try host.cmdHostInfo(client, json_mode);
        return;
    }

    if (isSelfInfoTarget(target_str)) {
        const info = client.getInfo(1) catch |err| {
            printApiError("Query VM info", err);
            return common.failExit();
        };

        const allocator = std.heap.page_allocator;
        const out = allocSelfInfo(allocator, info, json_mode) catch {
            printStr(OOM_MSG);
            return common.failExit();
        };
        defer allocator.free(out);
        printStr(out);
    } else {
        const t_str = target_str.?;
        const alias_opt = std.meta.stringToEnum(TargetAlias, t_str);
        if (alias_opt != null and
            (alias_opt.? == .parent or alias_opt.? == .@"0"))
        {
            printStr(
                "Error: Cannot query parent VM (CID 0). Inspection is " ++
                    "restricted to self or direct children.\n",
            );
            return common.failExit();
        }
        const target_cid = parseCid(t_str) catch 0;
        var found = false;

        if (readBinaryFile(
            common.GUEST_REGISTRY_PATH,
            MAX_MANIFEST_SIZE,
        )) |content| {
            defer unmapBinaryFile(content);
            var iter = common.GuestRegistryIter.init(content);
            while (iter.next()) |entry| {
                if (matchTarget(t_str, target_cid, entry.cid, entry.name)) {
                    found = true;
                    var vcpus = entry.vcpus;
                    var ram_buf: [32]u8 = undefined;
                    var ram_s = entry.ram;
                    var telemetry = GuestTelemetry{};
                    if (entry.cid >= 2) {
                        if (client.getInfo(entry.cid)) |info| {
                            telemetry = GuestTelemetry.fromInfo(info);
                            if (info.vcpus > 0) vcpus = info.vcpus;
                            if (info.self_ram_pages > 0) {
                                const mb = info.self_ram_pages / PAGES_PER_MB;
                                ram_s = std.fmt.bufPrint(
                                    &ram_buf,
                                    "{d} MB",
                                    .{mb},
                                ) catch entry.ram;
                            }
                        } else |_| {}
                    }
                    printGuestDetail(
                        entry.cid,
                        entry.name,
                        vcpus,
                        ram_s,
                        entry.ip,
                        entry.trust,
                        entry.status,
                        entry.disk,
                        entry.cdrom,
                        telemetry,
                        json_mode,
                    );
                    break;
                }
            }
        } else |_| {}

        if (!found and target_cid >= 2) {
            if (client.getInfo(target_cid)) |info| {
                found = true;
                const is_trusted_str =
                    if (info.is_trusted != 0) "trusted" else "untrusted";
                const ram_mb = if (info.self_ram_pages > 0)
                    info.self_ram_pages / PAGES_PER_MB
                else
                    256;
                const allocator = std.heap.page_allocator;
                const ram_str = allocator.print("{d} MB", .{ram_mb}) catch {
                    printStr(OOM_MSG);
                    return common.failExit();
                };
                defer allocator.free(ram_str);
                printGuestDetail(
                    info.guest_id,
                    t_str,
                    info.vcpus,
                    ram_str,
                    "",
                    is_trusted_str,
                    "running",
                    "",
                    "",
                    GuestTelemetry.fromInfo(info),
                    json_mode,
                );
            } else |_| {}
        }

        if (!found) {
            printStr("Error: Guest VM not found.\n");
            return common.failExit();
        }
    }
}

test "vm_info: allocSelfInfo handles zero and unknown target_arch safely" {
    std.testing.refAllDecls(@This());
    const info = std.mem.zeroes(api.GuestInfo);
    const out = try allocSelfInfo(std.testing.allocator, info, true);
    defer std.testing.allocator.free(out);
    try std.testing.expect(
        std.mem.indexOf(u8, out, "\"architecture\":\"riscv64\"") != null,
    );
    try std.testing.expect(isSelfInfoTarget(null));
    try std.testing.expect(isSelfInfoTarget("1"));
    try std.testing.expect(isSelfInfoTarget("current"));
    try std.testing.expect(isSelfInfoTarget("self"));
    try std.testing.expect(!isSelfInfoTarget("2"));
}

test "vm_info: JSON guest detail is never truncated" {
    const long_name: [300]u8 = @splat('n');
    const out = try allocGuestDetail(
        std.testing.allocator,
        2,
        &long_name,
        1,
        "64 MB",
        "",
        "trusted",
        "running",
        "",
        "",
        .{},
        true,
    );
    defer std.testing.allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, &long_name) != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"ip\":\"none\"") != null);
}
