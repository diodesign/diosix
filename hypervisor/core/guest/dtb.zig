// Guest Flattened Device Tree (DTB) builder for RISC-V Root VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const dt = @import("../dt.zig");
const guest = @import("../guest.zig");
const debug = @import("../debug.zig");
const entropy = @import("../sbi/entropy.zig");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const fp = @import("../../hardware/native/cpu/riscv64/xint/fp.zig");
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

fn startsWithIgnoreCase(s: []const u8, prefix: []const u8) bool {
    if (s.len < prefix.len) return false;
    return std.ascii.eqlIgnoreCase(s[0..prefix.len], prefix);
}

fn matchIsaToken(ext: []const u8, name: []const u8) bool {
    if (!startsWithIgnoreCase(ext, name)) return false;
    if (ext.len == name.len) return true;
    return std.ascii.isDigit(ext[name.len]);
}

/// Returns true if a RISC-V ISA extension token must be stripped when host
/// vector (`strip_v`), double-precision FP (`strip_d`), or single-precision
/// FP (`strip_f`) state is unavailable to guests (DSX-032).
fn shouldDropIsaExt(
    ext: []const u8,
    strip_v: bool,
    strip_d: bool,
    strip_f: bool,
) bool {
    if (strip_v) {
        if (matchIsaToken(ext, "v") or startsWithIgnoreCase(ext, "zv")) {
            return true;
        }
    }
    if (strip_d) {
        for ([_][]const u8{ "d", "zcd", "zve64d" }) |tok| {
            if (matchIsaToken(ext, tok)) return true;
        }
    }
    if (strip_f) {
        for ([_][]const u8{
            "f",
            "zcf",
            "zfa",
            "zfh",
            "zfhmin",
            "zfbfmin",
            "zvfh",
            "zvfhmin",
            "zve32f",
            "zve64f",
        }) |tok| {
            if (matchIsaToken(ext, tok)) return true;
        }
    }
    return false;
}

fn stripUnsupportedIsaForRv64(
    allocator: std.mem.Allocator,
    device_tree: *dt.DeviceTree,
    cpu_path: []const u8,
) !void {
    const strip_v = !fp.hostSupportsGuestVector();
    const strip_d = !fp.hostSupportsGuestFpD();
    const strip_f = !fp.hostSupportsGuestFp();
    if (!strip_v and !strip_d and !strip_f) return;

    if (device_tree.getProperty(cpu_path, "riscv,isa")) |prop| {
        if (prop.asText()) |isa| {
            const out = try allocator.alloc(u8, isa.len);
            defer allocator.free(out);
            var n: usize = 0;
            const split = std.mem.indexOfScalar(u8, isa, '_') orelse isa.len;
            const prefix_end: usize = @min(split, 4); // Preserve "rv64".
            @memcpy(out[0..prefix_end], isa[0..prefix_end]);
            n = prefix_end;
            var skipping_ver = false;
            var saw_ver_digit = false;
            for (isa[prefix_end..split]) |ch| {
                const lc = std.ascii.toLower(ch);
                if (skipping_ver) {
                    if (std.ascii.isDigit(ch)) {
                        saw_ver_digit = true;
                        continue;
                    }
                    if (saw_ver_digit and lc == 'p') continue;
                    skipping_ver = false;
                    saw_ver_digit = false;
                }
                if ((strip_v and lc == 'v') or
                    (strip_d and lc == 'd') or
                    (strip_f and lc == 'f'))
                {
                    skipping_ver = true;
                    saw_ver_digit = false;
                    continue;
                }
                out[n] = ch;
                n += 1;
            }
            if (split < isa.len) {
                var tok_it = std.mem.splitScalar(u8, isa[split + 1 ..], '_');
                while (tok_it.next()) |ext| {
                    if (ext.len == 0) continue;
                    if (shouldDropIsaExt(ext, strip_v, strip_d, strip_f)) {
                        continue;
                    }
                    out[n] = '_';
                    n += 1;
                    @memcpy(out[n .. n + ext.len], ext);
                    n += ext.len;
                }
            }
            if (n != isa.len or !std.mem.eql(u8, out[0..n], isa)) {
                try device_tree.editProperty(
                    cpu_path,
                    "riscv,isa",
                    try dt.DeviceTreeProperty.fromText(allocator, out[0..n]),
                );
            }
        } else |_| {}
    } else |_| {}

    if (device_tree.getProperty(cpu_path, "riscv,isa-extensions")) |prop| {
        if (prop.data) |raw| {
            var filtered = std.ArrayList(u8).empty;
            defer filtered.deinit(allocator);
            var changed = false;
            var it = std.mem.splitScalar(u8, raw, 0);
            while (it.next()) |ext| {
                if (ext.len == 0) continue;
                if (shouldDropIsaExt(ext, strip_v, strip_d, strip_f)) {
                    changed = true;
                    continue;
                }
                try filtered.appendSlice(allocator, ext);
                try filtered.append(allocator, 0);
            }
            if (changed) {
                try device_tree.editProperty(
                    cpu_path,
                    "riscv,isa-extensions",
                    try dt.DeviceTreeProperty.fromBytes(
                        allocator,
                        filtered.items,
                    ),
                );
            }
        }
    } else |_| {}
}

fn isUsableAppCpuNode(
    device_tree: *const dt.DeviceTree,
    path: []const u8,
) bool {
    if (device_tree.getProperty(path, "status")) |st| {
        if (st.asText()) |s_txt| {
            const tr = std.mem.trim(u8, s_txt, " \t\r\n\x00");
            if (!std.mem.eql(u8, tr, "okay") and
                !std.mem.eql(u8, tr, "ok")) return false;
        } else |_| {}
    } else |_| {}
    if (device_tree.getProperty(path, "mmu-type")) |mt| {
        if (mt.asText()) |m_txt| {
            const tr = std.mem.trim(u8, m_txt, " \t\r\n\x00");
            if (std.mem.eql(u8, tr, "riscv,none")) return false;
        } else |_| {}
    } else |_| {}
    return true;
}

fn isCpuNodeDisabled(device_tree: *const dt.DeviceTree, path: []const u8) bool {
    const st = device_tree.getProperty(path, "status") catch return false;
    const s_txt = st.asText() catch return false;
    const tr = std.mem.trim(u8, s_txt, " \t\r\n\x00");
    return std.mem.eql(u8, tr, "disabled");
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
    const arch_args = if (guest_arch != .riscv64)
        " clocksource=riscv_clocksource"
    else
        "";
    const bootargs = if (host_bootargs.len > 0)
        try cpu_allocator.print(
            BASE_RISCV_BOOTARGS ++ " {s}",
            .{ guest_cpus, arch_args, host_bootargs },
        )
    else
        try cpu_allocator.print(
            BASE_RISCV_BOOTARGS,
            .{ guest_cpus, arch_args },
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

    // DSX-011/DSX-031: Inject fresh 64-byte cryptographic /chosen/rng-seed
    // when genuine host hardware entropy is available; never fabricate from
    // predictable timers or pass raw host seed material through.
    var rng_seed_buf: [entropy.DTB_RNG_SEED_LEN]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &rng_seed_buf);
    if (entropy.fillDtbRngSeed(0, &rng_seed_buf)) {
        try device_tree.editProperty(
            "/chosen",
            "rng-seed",
            try dt.DeviceTreeProperty.fromBytes(cpu_allocator, &rng_seed_buf),
        );
    } else {
        _ = device_tree.deleteProperty("/chosen", "rng-seed");
    }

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

    // Preserve discovered host /cpus/timebase-frequency; fall back to 10 MHz
    // only when absent or zero (GAP-015).
    const existing_tb: u32 = blk: {
        if (device_tree.getProperty("/cpus", "timebase-frequency")) |p| {
            if (p.asU32()) |hz| break :blk hz else |_| {}
        } else |_| {}
        break :blk 0;
    };
    if (existing_tb == 0) {
        try device_tree.editProperty(
            "/cpus",
            "timebase-frequency",
            try dt.DeviceTreeProperty.fromU32(
                cpu_allocator,
                sbi.HOST_TIMER_FREQ_HZ,
            ),
        );
    }

    var cpu_it = device_tree.iter("/cpus/cpu@", MAX_DT_ITER_DEPTH);
    var enabled_cpu_index: usize = 0;
    while (cpu_it.next()) |path| {
        if (dt.prop.countChar(path, '/') != 2) continue;

        if (!isUsableAppCpuNode(device_tree, path) or
            enabled_cpu_index >= cpu_count)
        {
            try device_tree.editProperty(
                path,
                "status",
                try dt.DeviceTreeProperty.fromText(cpu_allocator, "disabled"),
            );
            continue;
        }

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
        } else if (guest_arch == .riscv64) {
            try stripUnsupportedIsaForRv64(cpu_allocator, device_tree, path);
        }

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
    }

    // Delete disabled, monitor-only, and excess CPU nodes and their children.
    while (true) {
        var del_it = device_tree.iter("/cpus/cpu@", MAX_DT_ITER_DEPTH);
        var found_to_delete: ?[]const u8 = null;
        var delete_prefix: ?[]const u8 = null;
        while (del_it.next()) |path| {
            if (delete_prefix) |prefix| {
                if (path.len > prefix.len and path[prefix.len] == '/' and
                    std.mem.startsWith(u8, path, prefix))
                {
                    found_to_delete = path;
                }
                break;
            }
            if (dt.prop.countChar(path, '/') == 2 and
                isCpuNodeDisabled(device_tree, path))
            {
                delete_prefix = path;
                found_to_delete = path;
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

test "guest/dtb declarations and submodule tests" {
    std.testing.refAllDecls(@This());
    _ = @import("dtb/tests.zig");
}
