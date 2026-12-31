// Guest Flattened Device Tree (DTB) builder for RISC-V Root VMs.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const dt = @import("../dt.zig");
const guest = @import("../guest.zig");
const debug = @import("../debug.zig");
const physmem = @import("../physmem.zig");
const entropy = @import("../sbi/entropy.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const fp = @import("../../hardware/native/cpu/riscv64/xint/fp.zig");
const filter = @import("dtb/filter.zig");
const sbi = @import("interface").sbi;

pub const MAX_DT_ITER_DEPTH: usize = 10;

pub const BASE_RISCV_BOOTARGS =
    "console=hvc0 rootfstype=ramfs cma=32M no4lvl maxcpus={} " ++
    "lpj=50000 rcupdate.rcu_cpu_stall_suppress=1 rcutree.kthread_prio=1 " ++
    "unaligned_scalar_speed=fast video=1280x800 vt.global_cursor_default=0 " ++
    "ipv6.disable=1{s}";

pub const IsaExtFilterResult = struct {
    len: usize,
    changed: bool,
};

/// Validates Root VM guest RAM base GPA and size: non-zero, 4 KiB page-aligned,
/// overflow-free, and strictly within the Sv39x4 guest physical address space.
pub fn validateGuestMemorySpan(
    base_gpa: usize,
    ram_size: usize,
) error{InvalidAddress}!void {
    if (ram_size == 0) return error.InvalidAddress;
    const mask = physmem.PageSize - 1;
    if ((base_gpa & mask) != 0 or (ram_size & mask) != 0) {
        return error.InvalidAddress;
    }
    const end_gpa = std.math.add(usize, base_gpa, ram_size) catch
        return error.InvalidAddress;
    if (end_gpa > sv39x4.MAX_GPA) return error.InvalidAddress;
}

pub fn resolveGuestCpuCount(arch: guest.TargetArch, cpu_count: usize) usize {
    return if (arch != .riscv64) 1 else cpu_count;
}
pub fn resolveArchBootargsSuffix(arch: guest.TargetArch) []const u8 {
    return if (arch != .riscv64) " clocksource=riscv_clocksource" else "";
}
pub fn resolveTimebaseFreq(existing_tb: u32) u32 {
    return if (existing_tb == 0) sbi.HOST_TIMER_FREQ_HZ else existing_tb;
}

fn hasPrefix(s: []const u8, prefix: []const u8) bool {
    if (s.len < prefix.len) return false;
    for (0..prefix.len) |i| {
        if (s[i] != prefix[i]) return false;
    }
    return true;
}

fn hasSubstr(haystack: []const u8, needle: []const u8) bool {
    if (needle.len == 0) return true;
    if (haystack.len < needle.len) return false;
    const limit = haystack.len - needle.len + 1;
    for (0..limit) |off| {
        if (hasPrefix(haystack[off..], needle)) return true;
    }
    return false;
}

fn bytesEql(a: []const u8, b: []const u8) bool {
    return a.len == b.len and hasPrefix(a, b);
}

fn isTrimSpace(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\r' or c == '\n' or c == 0;
}
fn trimAscii(s: []const u8) []const u8 {
    var start: usize = 0;
    while (start < s.len and isTrimSpace(s[start])) : (start += 1) {}
    var end: usize = s.len;
    while (end > start and isTrimSpace(s[end - 1])) : (end -= 1) {}
    return s[start..end];
}
pub fn isMemoryNodePath(path: []const u8) bool {
    return hasPrefix(path, "/memory@");
}
pub fn isAiaNodePath(path: []const u8) bool {
    return hasSubstr(path, "aplic") or hasSubstr(path, "imsic");
}
pub fn isDirectCpuNodePath(path: []const u8) bool {
    return dt.prop.countChar(path, '/') == 2;
}
pub fn isDisabledCpuChildPath(path: []const u8, prefix: []const u8) bool {
    return path.len > prefix.len and path[prefix.len] == '/' and
        hasPrefix(path, prefix);
}

pub fn isStatusEnabled(status_text: ?[]const u8) bool {
    const s_txt = status_text orelse return true;
    const tr = trimAscii(s_txt);
    return bytesEql(tr, "okay") or bytesEql(tr, "ok");
}

pub fn isStatusDisabled(status_text: ?[]const u8) bool {
    const s_txt = status_text orelse return false;
    return bytesEql(trimAscii(s_txt), "disabled");
}

pub fn isUsableMmuType(mmu_text: ?[]const u8) bool {
    const m_txt = mmu_text orelse return true;
    return !bytesEql(trimAscii(m_txt), "riscv,none");
}

pub fn shouldEnableCpuNode(
    status_text: ?[]const u8,
    mmu_text: ?[]const u8,
    enabled_count: usize,
    cpu_limit: usize,
) bool {
    return isStatusEnabled(status_text) and
        isUsableMmuType(mmu_text) and
        enabled_count < cpu_limit;
}

pub fn parseCpuRegBytes(reg_data: ?[]const u8, fallback: usize) usize {
    const data = reg_data orelse return fallback;
    if (data.len == 8) return std.mem.readInt(u64, data[0..8], .big);
    if (data.len == 4) return std.mem.readInt(u32, data[0..4], .big);
    return fallback;
}

/// Filters a NUL-separated `riscv,isa-extensions` byte stream into `out`,
/// stripping unsupported V/D/F extensions. Returns `null` if `out.len <
/// raw.len + 1`.
pub fn filterIsaExtensionsList(
    raw: []const u8,
    out: []u8,
    strip_v: bool,
    strip_d: bool,
    strip_f: bool,
) ?IsaExtFilterResult {
    const min_cap = std.math.add(usize, raw.len, 1) catch return null;
    if (out.len < min_cap) return null;
    var pos: usize = 0;
    var out_len: usize = 0;
    var changed = false;
    while (pos < raw.len) {
        var end = pos;
        while (end < raw.len and raw[end] != 0) : (end += 1) {}
        const ext = raw[pos..end];
        pos = if (end < raw.len) end + 1 else raw.len;
        if (ext.len == 0) continue;
        if (filter.shouldDropIsaExt(ext, strip_v, strip_d, strip_f)) {
            changed = true;
            continue;
        }
        for (ext) |b| {
            out[out_len] = b;
            out_len += 1;
        }
        out[out_len] = 0;
        out_len += 1;
    }
    return .{ .len = out_len, .changed = changed };
}

/// Injects fresh 64-byte `/chosen/rng-seed` when hardware entropy is present,
/// or deletes any stale host seed fail-closed (DSX-011), zeroing `seed_buf`
/// on every exit path.
pub fn applyRngSeedWith(
    comptime Ops: type,
    ctx: Ops.Ctx,
    seed_buf: *[entropy.DTB_RNG_SEED_LEN]u8,
) Ops.Err!bool {
    seed_buf.* = @splat(0);
    defer std.crypto.secureZero(u8, seed_buf);
    if (Ops.fillSeed(ctx, seed_buf)) {
        try Ops.setRngSeed(ctx, seed_buf);
        return true;
    }
    Ops.deleteRngSeed(ctx);
    return false;
}

fn setTextProp(
    alloc: std.mem.Allocator,
    tree: *dt.DeviceTree,
    path: []const u8,
    name: []const u8,
    val: []const u8,
) !void {
    try tree.editProperty(
        path,
        name,
        try dt.DeviceTreeProperty.fromText(alloc, val),
    );
}

fn isHostSerialNode(device_tree: *const dt.DeviceTree, path: []const u8) bool {
    if (filter.isHostSerialNode(path, null)) return true;
    const compat = device_tree.getProperty(path, "compatible") catch
        return false;
    const text = compat.asText() catch return false;
    return filter.isHostSerialNode(path, text);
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
            const n = filter.filterRv64IsaString(
                isa,
                out,
                strip_v,
                strip_d,
                strip_f,
            );
            if (n != isa.len or !std.mem.eql(u8, out[0..n], isa)) {
                try setTextProp(
                    allocator,
                    device_tree,
                    cpu_path,
                    "riscv,isa",
                    out[0..n],
                );
            }
        } else |_| {}
    } else |_| {}

    if (device_tree.getProperty(cpu_path, "riscv,isa-extensions")) |prop| {
        if (prop.data) |raw| {
            const cap = std.math.add(usize, raw.len, 1) catch
                return error.OutOfMemory;
            const out = try allocator.alloc(u8, cap);
            defer allocator.free(out);
            if (filterIsaExtensionsList(
                raw,
                out,
                strip_v,
                strip_d,
                strip_f,
            )) |res| {
                if (res.changed) {
                    try device_tree.editProperty(
                        cpu_path,
                        "riscv,isa-extensions",
                        try dt.DeviceTreeProperty.fromBytes(
                            allocator,
                            out[0..res.len],
                        ),
                    );
                }
            }
        }
    } else |_| {}
}

fn readOptionalTextProp(
    device_tree: *const dt.DeviceTree,
    path: []const u8,
    name: []const u8,
) ?[]const u8 {
    const p = device_tree.getProperty(path, name) catch return null;
    return p.asText() catch null;
}

const DtRngCtx = struct { alloc: std.mem.Allocator, tree: *dt.DeviceTree };
const DtRngOps = struct {
    pub const Ctx = DtRngCtx;
    pub const Err = anyerror;
    pub fn fillSeed(_: Ctx, buf: *[entropy.DTB_RNG_SEED_LEN]u8) bool {
        return entropy.fillDtbRngSeed(0, buf);
    }
    pub fn setRngSeed(c: Ctx, buf: *const [entropy.DTB_RNG_SEED_LEN]u8) !void {
        try c.tree.editProperty(
            "/chosen",
            "rng-seed",
            try dt.DeviceTreeProperty.fromBytes(c.alloc, buf),
        );
    }
    pub fn deleteRngSeed(c: Ctx) void {
        _ = c.tree.deleteProperty("/chosen", "rng-seed");
    }
};

fn deleteMatchingNodes(
    tree: *dt.DeviceTree,
    prefix: []const u8,
    max_depth: usize,
    comptime pred: fn ([]const u8) bool,
) void {
    while (true) {
        var it = tree.iter(prefix, max_depth);
        var found: ?[]const u8 = null;
        while (it.next()) |path| {
            if (pred(path)) {
                found = path;
                break;
            }
        }
        if (found) |path| tree.deleteNode(path) else break;
    }
}

fn alwaysTrue(_: []const u8) bool {
    return true;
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
    try validateGuestMemorySpan(root_vm_gpa_base, rootvm_ram_size);
    deleteMatchingNodes(device_tree, "/", 1, isMemoryNodePath);

    const alloc = cpu_allocator;
    const tree = device_tree;
    const mem_node = try alloc.print("/memory@{x}", .{root_vm_gpa_base});
    defer alloc.free(mem_node);

    try tree.editProperty(
        mem_node,
        "reg",
        try dt.DeviceTreeProperty.fromMultiU64(
            alloc,
            &.{ root_vm_gpa_base, rootvm_ram_size },
        ),
    );
    try setTextProp(alloc, tree, mem_node, "device_type", "memory");

    const guest_cpus = resolveGuestCpuCount(guest_arch, cpu_count);
    const arch_args = resolveArchBootargsSuffix(guest_arch);
    const bootargs = if (host_bootargs.len > 0)
        try alloc.print(
            BASE_RISCV_BOOTARGS ++ " {s}",
            .{ guest_cpus, arch_args, host_bootargs },
        )
    else
        try alloc.print(BASE_RISCV_BOOTARGS, .{ guest_cpus, arch_args });
    defer alloc.free(bootargs);

    setTextProp(alloc, tree, "/chosen", "bootargs", bootargs) catch |err| {
        debug.printf(
            "Warning: Failed to inject bootargs into guest DTB: {s}\n",
            .{@errorName(err)},
        );
    };

    var rng_buf: [entropy.DTB_RNG_SEED_LEN]u8 = undefined;
    _ = try applyRngSeedWith(
        DtRngOps,
        .{ .alloc = alloc, .tree = tree },
        &rng_buf,
    );

    tree.reserved_count = 0;
    deleteMatchingNodes(
        tree,
        "/reserved-memory",
        MAX_DT_ITER_DEPTH,
        alwaysTrue,
    );
    deleteMatchingNodes(tree, "/", MAX_DT_ITER_DEPTH, isAiaNodePath);

    const existing_tb: u32 = blk: {
        if (tree.getProperty("/cpus", "timebase-frequency")) |p| {
            if (p.asU32()) |hz| break :blk hz else |_| {}
        } else |_| {}
        break :blk 0;
    };
    if (existing_tb == 0) {
        try tree.editProperty(
            "/cpus",
            "timebase-frequency",
            try dt.DeviceTreeProperty.fromU32(
                alloc,
                resolveTimebaseFreq(existing_tb),
            ),
        );
    }

    var cpu_it = tree.iter("/cpus/cpu@", MAX_DT_ITER_DEPTH);
    var enabled_cpu_index: usize = 0;
    while (cpu_it.next()) |path| {
        if (!isDirectCpuNodePath(path)) continue;

        const st = readOptionalTextProp(tree, path, "status");
        const mmu = readOptionalTextProp(tree, path, "mmu-type");
        if (!shouldEnableCpuNode(st, mmu, enabled_cpu_index, cpu_count)) {
            try setTextProp(alloc, tree, path, "status", "disabled");
            continue;
        }

        if (guest_arch == .riscv32) {
            const rv32_exts =
                "i\x00m\x00a\x00f\x00d\x00c\x00zicsr\x00zifencei\x00";
            try setTextProp(alloc, tree, path, "riscv,isa", "rv32imafdc");
            try setTextProp(alloc, tree, path, "riscv,isa-base", "rv32i");
            try setTextProp(alloc, tree, path, "mmu-type", "riscv,sv32");
            try tree.editProperty(
                path,
                "riscv,isa-extensions",
                try dt.DeviceTreeProperty.fromBytes(alloc, rv32_exts),
            );
        } else if (guest_arch == .riscv64) {
            try stripUnsupportedIsaForRv64(alloc, tree, path);
        }

        try setTextProp(alloc, tree, path, "status", "okay");
        const reg_data: ?[]const u8 = if (tree.getProperty(path, "reg")) |rp|
            rp.data
        else |_|
            null;
        const reg_val = parseCpuRegBytes(reg_data, enabled_cpu_index);

        if (enabled_cpu_index < guest_hart_ids.len) {
            guest_hart_ids[enabled_cpu_index] = reg_val;
        }
        enabled_cpu_index += 1;
    }

    while (true) {
        var del_it = device_tree.iter("/cpus/cpu@", MAX_DT_ITER_DEPTH);
        var found_to_delete: ?[]const u8 = null;
        var delete_prefix: ?[]const u8 = null;
        while (del_it.next()) |path| {
            if (delete_prefix) |prefix| {
                if (isDisabledCpuChildPath(path, prefix)) {
                    found_to_delete = path;
                }
                break;
            }
            if (isDirectCpuNodePath(path) and
                isStatusDisabled(readOptionalTextProp(
                    device_tree,
                    path,
                    "status",
                )))
            {
                delete_prefix = path;
                found_to_delete = path;
            }
        }
        if (found_to_delete) |path| device_tree.deleteNode(path) else break;
    }

    _ = device_tree.deleteProperty("/chosen", "stdout-path");
    _ = device_tree.deleteProperty("/chosen", "linux,stdout-path");
    var serial_path_buf: [128]u8 = undefined;
    while (findSerialNodePath(device_tree, &serial_path_buf)) |path| {
        device_tree.deleteNode(path);
    }

    return device_tree.toBlob();
}

test "guest/dtb declarations and submodule tests" {
    _ = filter;
    std.testing.refAllDecls(@This());
    _ = @import("dtb/tests.zig");
}
