// Guest Flattened Device Tree (DTB) builder for RISC-V Root VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const dt = @import("../dt.zig");
const guest = @import("../guest.zig");
const debug = @import("../debug.zig");
const sbi = @import("interface").sbi;

pub const MAX_DT_ITER_DEPTH: usize = 10;

const BASE_RISCV_BOOTARGS =
    "console=hvc0 rootfstype=ramfs cma=32M no4lvl maxcpus={} " ++
    "lpj=50000 rcupdate.rcu_cpu_stall_suppress=1 rcutree.kthread_prio=1 " ++
    "unaligned_scalar_speed=fast video=1280x800 vt.global_cursor_default=0 " ++
    "ipv6.disable=1{s}";

fn isHostSerialNode(device_tree: *const dt.DeviceTree, path: []const u8) bool {
    const base_name = if (std.mem.lastIndexOfScalar(u8, path, '/')) |idx|
        path[idx + 1 ..]
    else
        path;
    if (std.mem.startsWith(u8, base_name, "serial@") or
        std.mem.startsWith(u8, base_name, "uart@"))
    {
        return true;
    }
    const compat = device_tree.getProperty(path, "compatible") catch
        return false;
    const text = compat.asText() catch return false;
    for ([_][]const u8{
        "ns16550",
        "16550",
        "sifive,uart",
        "snps,dw-apb-uart",
        "mrvl,pxa-uart",
        "arm,pl011",
    }) |sig| {
        if (std.mem.indexOf(u8, text, sig) != null) return true;
    }
    return false;
}

fn findSerialNodePath(
    device_tree: *const dt.DeviceTree,
    buf: *[128]u8,
) ?[]const u8 {
    var it = device_tree.iter("/", MAX_DT_ITER_DEPTH);
    while (it.next()) |path| {
        if (!isHostSerialNode(device_tree, path)) continue;
        if (path.len > buf.len) continue;
        @memcpy(buf[0..path.len], path);
        return buf[0..path.len];
    }
    return null;
}

/// Modifies the parsed host device tree in place for a RISC-V Root VM and
/// serializes it to a binary DTB blob. Populates `guest_hart_ids` with the
/// discovered `reg` properties of enabled CPU nodes.
pub fn buildRiscvGuestDtb(
    cpu_allocator: std.mem.Allocator,
    device_tree: *dt.DeviceTree,
    guest_arch: guest.TargetArch,
    root_vm_gpa_base: usize,
    rootvm_ram_size: usize,
    cpu_count: usize,
    host_bootargs: []const u8,
    guest_hart_ids: []usize,
) ![]u8 {
    // Delete any existing /memory@* nodes from the host DTB.
    while (true) {
        var mem_it = device_tree.iter("/", 1);
        var found_mem: ?[]const u8 = null;
        while (mem_it.next()) |path| {
            if (std.mem.startsWith(u8, path, "/memory@")) {
                found_mem = path;
                break;
            }
        }
        if (found_mem) |path| {
            device_tree.deleteNode(path);
        } else break;
    }

    const guest_memory_node = try cpu_allocator.print(
        "/memory@{x}",
        .{root_vm_gpa_base},
    );
    defer cpu_allocator.free(guest_memory_node);

    try device_tree.editProperty(
        guest_memory_node,
        "reg",
        try dt.DeviceTreeProperty.fromMultiU64(
            cpu_allocator,
            &.{ root_vm_gpa_base, rootvm_ram_size },
        ),
    );
    try device_tree.editProperty(
        guest_memory_node,
        "device_type",
        try dt.DeviceTreeProperty.fromText(cpu_allocator, "memory"),
    );

    const guest_cpus: usize = if (guest_arch != .riscv64) 1 else cpu_count;
    const mitigations = if (guest_arch != .riscv64)
        " mitigations=off clocksource=riscv_clocksource"
    else
        "";
    const bootargs = if (host_bootargs.len > 0)
        try cpu_allocator.print(
            BASE_RISCV_BOOTARGS ++ " {s}",
            .{ guest_cpus, mitigations, host_bootargs },
        )
    else
        try cpu_allocator.print(
            BASE_RISCV_BOOTARGS,
            .{ guest_cpus, mitigations },
        );
    defer cpu_allocator.free(bootargs);

    device_tree.editProperty(
        "/chosen",
        "bootargs",
        try dt.DeviceTreeProperty.fromText(cpu_allocator, bootargs),
    ) catch |err| {
        debug.printf(
            "Warning: Failed to inject bootargs into guest DTB: {s}\n",
            .{@errorName(err)},
        );
    };

    // Clear host-specific reserved memory nodes and entries.
    device_tree.reserved_count = 0;
    while (true) {
        var res_it = device_tree.iter("/reserved-memory", MAX_DT_ITER_DEPTH);
        if (res_it.next()) |path| {
            device_tree.deleteNode(path);
        } else break;
    }

    // Remove AIA interrupt controller nodes (aplic and imsic) so the guest
    // kernel falls back to PLIC.
    while (true) {
        var aia_it = device_tree.iter("/", MAX_DT_ITER_DEPTH);
        var found_aia: ?[]const u8 = null;
        while (aia_it.next()) |path| {
            if (std.mem.indexOf(u8, path, "aplic") != null or
                std.mem.indexOf(u8, path, "imsic") != null)
            {
                found_aia = path;
                break;
            }
        }
        if (found_aia) |path| {
            device_tree.deleteNode(path);
        } else break;
    }

    // Set /cpus timebase-frequency to the host timer frequency (10 MHz).
    try device_tree.editProperty(
        "/cpus",
        "timebase-frequency",
        try dt.DeviceTreeProperty.fromU32(
            cpu_allocator,
            sbi.HOST_TIMER_FREQ_HZ,
        ),
    );

    var cpu_it = device_tree.iter("/cpus/cpu@", MAX_DT_ITER_DEPTH);
    var enabled_cpu_index: usize = 0;
    while (cpu_it.next()) |path| {
        if (dt.prop.countChar(path, '/') != 2) continue;

        if (guest_arch == .riscv32) {
            try device_tree.editProperty(
                path,
                "riscv,isa",
                try dt.DeviceTreeProperty.fromText(
                    cpu_allocator,
                    "rv32imafdc",
                ),
            );
            try device_tree.editProperty(
                path,
                "riscv,isa-base",
                try dt.DeviceTreeProperty.fromText(cpu_allocator, "rv32i"),
            );
            try device_tree.editProperty(
                path,
                "mmu-type",
                try dt.DeviceTreeProperty.fromText(
                    cpu_allocator,
                    "riscv,sv32",
                ),
            );
            var minimal_exts = std.ArrayList(u8).empty;
            defer minimal_exts.deinit(cpu_allocator);
            for ([_][]const u8{
                "i",
                "m",
                "a",
                "f",
                "d",
                "c",
                "zicsr",
                "zifencei",
            }) |ext| {
                try minimal_exts.appendSlice(cpu_allocator, ext);
                try minimal_exts.append(cpu_allocator, 0);
            }
            try device_tree.editProperty(
                path,
                "riscv,isa-extensions",
                try dt.DeviceTreeProperty.fromBytes(
                    cpu_allocator,
                    minimal_exts.items,
                ),
            );
        }

        if (enabled_cpu_index < cpu_count) {
            try device_tree.editProperty(
                path,
                "status",
                try dt.DeviceTreeProperty.fromText(cpu_allocator, "okay"),
            );
            var reg_val: usize = enabled_cpu_index;
            if (device_tree.getProperty(path, "reg")) |reg_prop| {
                if (reg_prop.data) |reg_data| {
                    if (reg_data.len == 8) {
                        reg_val = std.mem.readInt(u64, reg_data[0..8], .big);
                    } else if (reg_data.len == 4) {
                        reg_val = std.mem.readInt(u32, reg_data[0..4], .big);
                    }
                }
            } else |_| {}

            if (enabled_cpu_index < guest_hart_ids.len) {
                guest_hart_ids[enabled_cpu_index] = reg_val;
            }
            enabled_cpu_index += 1;
        } else {
            try device_tree.editProperty(
                path,
                "status",
                try dt.DeviceTreeProperty.fromText(cpu_allocator, "disabled"),
            );
        }
    }

    // Delete extra CPU nodes beyond cpu_count and all their descendants.
    while (true) {
        var del_it = device_tree.iter("/cpus/cpu@", MAX_DT_ITER_DEPTH);
        var del_index: usize = 0;
        var found_to_delete: ?[]const u8 = null;
        var delete_prefix: ?[]const u8 = null;
        while (del_it.next()) |path| {
            if (delete_prefix) |prefix| {
                if (std.mem.startsWith(u8, path, prefix)) {
                    found_to_delete = path;
                    break;
                }
                found_to_delete = null;
                delete_prefix = null;
            }

            if (dt.prop.countChar(path, '/') == 2) {
                if (del_index >= cpu_count) {
                    delete_prefix = path;
                    found_to_delete = path;
                } else {
                    del_index += 1;
                }
            }
        }
        if (found_to_delete) |path| {
            device_tree.deleteNode(path);
        } else break;
    }

    // Strip host physical UART/serial nodes and stdout-path so guests never
    // probe host UART MMIO or bypass SSH/console rings.
    _ = device_tree.deleteProperty("/chosen", "stdout-path");
    _ = device_tree.deleteProperty("/chosen", "linux,stdout-path");
    var serial_path_buf: [128]u8 = undefined;
    while (findSerialNodePath(device_tree, &serial_path_buf)) |path| {
        device_tree.deleteNode(path);
    }

    return device_tree.toBlob();
}

test "buildRiscvGuestDtb rewrites memory, bootargs, and CPU nodes" {
    std.testing.refAllDecls(@This());
    const allocator = std.testing.allocator;
    const P = dt.DeviceTreeProperty;
    const tree = try dt.DeviceTree.init(allocator);
    defer tree.deinit();

    try tree.editProperty("/", "#address-cells", try P.fromU32(allocator, 2));
    try tree.editProperty("/", "#size-cells", try P.fromU32(allocator, 2));
    try tree.editProperty(
        "/cpus/cpu@0",
        "reg",
        try P.fromU32(allocator, 0),
    );
    try tree.editProperty(
        "/chosen",
        "stdout-path",
        try P.fromText(allocator, "/soc/serial@10000000:115200n8"),
    );
    try tree.editProperty(
        "/soc/serial@10000000",
        "compatible",
        try P.fromText(allocator, "ns16550a"),
    );
    var hart_ids: [4]usize = @splat(99);
    const blob = try buildRiscvGuestDtb(
        allocator,
        tree,
        .riscv64,
        0x8000_0000,
        0x1000_0000,
        1,
        "diosix.mode=live",
        &hart_ids,
    );
    defer allocator.free(blob);

    try std.testing.expectEqual(@as(usize, 0), hart_ids[0]);
    const bootargs = try (try tree.getProperty("/chosen", "bootargs")).asText();
    try std.testing.expect(
        std.mem.indexOf(u8, bootargs, "diosix.mode=live") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, bootargs, "console=hvc0") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, bootargs, "ipv6.disable=1") != null,
    );
    try std.testing.expect(
        std.mem.indexOf(u8, bootargs, "earlycon") == null,
    );
    try std.testing.expectError(
        error.NotFound,
        tree.getProperty("/chosen", "stdout-path"),
    );
    try std.testing.expect(!tree.nodeExists("/soc/serial@10000000"));
}
