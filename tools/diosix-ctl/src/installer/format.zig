// Diosix Host Installer Receipt & Output Formatters (`dsx host install`).
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const common = @import("../common.zig");
const installer = @import("../installer.zig");

/// Formats `/var/lib/diosix/install.receipt` for a completed host install.
/// Caller owns the returned slice.
pub fn allocInstallReceiptToml(
    allocator: std.mem.Allocator,
    plan: installer.InstallPlan,
) ![]u8 {
    if (!common.isSafeTomlBasicStr(plan.target_disk) or
        !common.isSafeTomlBasicStr(plan.hostname) or
        !common.isSafeTomlBasicStr(plan.seat_profile) or
        !common.isSafeTomlBasicStr(plan.edition) or
        !common.isSafeTomlBasicStr(plan.personal_image))
    {
        return error.InvalidConfigValue;
    }
    return allocator.print(
        \\# Diosix Host Installation Receipt
        \\[install]
        \\mode = "{s}"
        \\target_disk = "{s}"
        \\hostname = "{s}"
        \\seat_profile = "{s}"
        \\boot_part_mb = {d}
        \\state_part_mb = {d}
        \\active_slot = "{s}"
        \\standby_slot = "{s}"
        \\enable_stewards = {s}
        \\standby_root_vm = {s}
        \\edition = "{s}"
        \\personal_image = "{s}"
        \\personal_dma_trusted = {s}
        \\personal_auto_start = {s}
        \\
    ,
        .{
            plan.mode.label(),
            plan.target_disk,
            plan.hostname,
            plan.seat_profile,
            plan.boot_part_mb,
            plan.state_part_mb,
            plan.active_slot,
            plan.standby_slot,
            if (plan.enable_stewards) "true" else "false",
            if (plan.standby_root_vm) "true" else "false",
            plan.edition,
            plan.personal_image,
            if (plan.personal_dma_trusted) "true" else "false",
            if (plan.personal_auto_start) "true" else "false",
        },
    );
}

/// Formats human-readable or JSON output for `dsx host install`.
/// Caller owns the returned slice.
pub fn allocInstallPlanOutput(
    allocator: std.mem.Allocator,
    plan: installer.InstallPlan,
    json_mode: bool,
) ![]u8 {
    const p_sep: []const u8 =
        if (std.mem.indexOf(u8, plan.target_disk, "nvme") != null or
        std.mem.indexOf(u8, plan.target_disk, "mmcblk") != null or
        std.mem.indexOf(u8, plan.target_disk, "loop") != null)
            "p"
        else
            "";
    if (json_mode) {
        const disk_e = try common.escapeJsonAlloc(allocator, plan.target_disk);
        defer allocator.free(disk_e);
        const host_e = try common.escapeJsonAlloc(allocator, plan.hostname);
        defer allocator.free(host_e);
        const seat_e = try common.escapeJsonAlloc(
            allocator,
            plan.seat_profile,
        );
        defer allocator.free(seat_e);
        const ed_e = try common.escapeJsonAlloc(allocator, plan.edition);
        defer allocator.free(ed_e);
        const img_e = try common.escapeJsonAlloc(
            allocator,
            plan.personal_image,
        );
        defer allocator.free(img_e);
        const json_fmt =
            "{{\"status\":\"{s}\",\"mode\":\"{s}\",\"target_disk\":\"{s}\"," ++
            "\"hostname\":\"{s}\",\"seat_profile\":\"{s}\"," ++
            "\"storage_layout\":\"single_volume_diosix_data\"," ++
            "\"partitions\":[" ++
            "{{\"label\":\"DIOSIX_BOOT\",\"dev\":\"{s}{s}1\"," ++
            "\"size_mb\":{d},\"role\":\"reserved_empty\"," ++
            "\"mounted\":false}}," ++
            "{{\"label\":\"DIOSIX_STATE\",\"dev\":\"{s}{s}2\"," ++
            "\"size_mb\":{d},\"role\":\"reserved_empty\"," ++
            "\"mounted\":false}}," ++
            "{{\"label\":\"DIOSIX_DATA\",\"dev\":\"{s}{s}3\"," ++
            "\"size_mb\":\"remaining\",\"role\":\"persistent_root\"," ++
            "\"mounted\":true,\"mountpoint\":\"/var/lib/diosix\"," ++
            "\"slots\":[\"{s}\",\"{s}\"]}}]," ++
            "\"enable_stewards\":{s},\"standby_root_vm\":{s}," ++
            "\"edition\":\"{s}\",\"personal_image\":\"{s}\"," ++
            "\"personal_dma_trusted\":{s},\"personal_auto_start\":{s}}}\n";
        return allocator.print(
            json_fmt,
            .{
                if (plan.dry_run) "dry_run" else "installed",
                plan.mode.label(),
                disk_e,
                host_e,
                seat_e,
                disk_e,
                p_sep,
                plan.boot_part_mb,
                disk_e,
                p_sep,
                plan.state_part_mb,
                disk_e,
                p_sep,
                plan.active_slot,
                plan.standby_slot,
                if (plan.enable_stewards) "true" else "false",
                if (plan.standby_root_vm) "true" else "false",
                ed_e,
                img_e,
                if (plan.personal_dma_trusted) "true" else "false",
                if (plan.personal_auto_start) "true" else "false",
            },
        );
    }

    const steward_str = if (plan.enable_stewards)
        "enabled (Root -> Stewards -> Leafs)"
    else
        "optional (Root -> Leafs default)";
    const standby_str = if (plan.standby_root_vm)
        "enabled (warm failover replica)"
    else
        "disabled";
    const status_str = if (plan.dry_run)
        "✓ Dry-run complete (no block devices modified)."
    else
        "✓ Persistent host installation layout staged " ++
            "(/var/lib/diosix/install.receipt).";

    const text_fmt =
        "Diosix host installer ({s} mode)\n" ++
        "  Target disk      : {s}\n" ++
        "  Hostname         : {s}\n" ++
        "  Seat profile     : {s}\n" ++
        "  GPT partition 1  : {s}{s}1 (DIOSIX_BOOT, {d} MB, " ++
        "reserved vfat, unmounted)\n" ++
        "  GPT partition 2  : {s}{s}2 (DIOSIX_STATE, {d} MB, " ++
        "reserved ext4, unmounted)\n" ++
        "  GPT partition 3  : {s}{s}3 (DIOSIX_DATA, remaining capacity, " ++
        "mounted at /var/lib/diosix; slots {s}+{s}, state, passkeys, " ++
        "charter, images & disks)\n" ++
        "  Steward tier     : {s}\n" ++
        "  Standby Root VM  : {s}\n" ++
        "{s}\n";

    return allocator.print(
        text_fmt,
        .{
            plan.mode.label(),
            plan.target_disk,
            plan.hostname,
            plan.seat_profile,
            plan.target_disk,
            p_sep,
            plan.boot_part_mb,
            plan.target_disk,
            p_sep,
            plan.state_part_mb,
            plan.target_disk,
            p_sep,
            plan.active_slot,
            plan.standby_slot,
            steward_str,
            standby_str,
            status_str,
        },
    );
}

test "installer/format: receipt and single-volume DIOSIX_DATA output" {
    std.testing.refAllDecls(@This());
    const t = std.testing;
    const plan = installer.InstallPlan{ .target_disk = "/dev/loop0" };
    const js = try allocInstallPlanOutput(t.allocator, plan, true);
    defer t.allocator.free(js);
    try t.expect(std.mem.indexOf(u8, js, "\"dev\":\"/dev/loop0p1\"") != null);
    try t.expect(std.mem.indexOf(u8, js, "single_volume_diosix_data") != null);
    const rec = try allocInstallReceiptToml(t.allocator, plan);
    defer t.allocator.free(rec);
    try t.expect(std.mem.indexOf(u8, rec, "boot_part_mb = 256") != null);
}
