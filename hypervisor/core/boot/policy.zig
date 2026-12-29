// Root VM sizing policy, bootargs sanitization, and host peripheral discovery.
//
// Copyright (c) 2026 Chris Williams <chrisw@diosix.org>
// SPDX-License-Identifier: MIT

const std = @import("std");
const riscv = @import("../../hardware/native/cpu/riscv64/mod.zig");
const sv39x4 = @import("../../hardware/native/cpu/riscv64/sv39x4.zig");
const dt = @import("../dt.zig");
const boot = @import("../boot.zig");
const physmem = @import("../physmem.zig");
const passthrough = @import("../passthrough.zig");

/// Computes Root VM RAM allocation from total host physical RAM.
pub fn computeRootVmRamBytes(total_host_ram_bytes: usize) usize {
    if (total_host_ram_bytes == 0) return boot.MIN_ROOT_VM_RAM_SIZE_BYTES;
    const align_2mb: usize = 2 * 1024 * 1024;
    if (total_host_ram_bytes < boot.MIN_HOST_RAM_SIZE_BYTES) {
        const half =
            std.mem.alignBackward(usize, total_host_ram_bytes / 2, align_2mb);
        const res: usize = @max(align_2mb, half);
        return res;
    }
    const scaled = std.mem.alignBackward(
        usize,
        total_host_ram_bytes / boot.ROOT_RAM_HOST_DIVISOR,
        align_2mb,
    );
    return std.math.clamp(
        scaled,
        boot.MIN_ROOT_VM_RAM_SIZE_BYTES,
        boot.MAX_ROOT_VM_RAM_SIZE_BYTES,
    );
}

/// Computes Root VM virtual CPU count from total discovered host CPUs.
pub fn computeRootVmVcpuCount(host_cpu_count: usize) usize {
    if (host_cpu_count == 0) return boot.MAX_ROOT_VM_VCPU_COUNT;
    return std.math.clamp(
        host_cpu_count,
        boot.MIN_ROOT_VM_VCPU_COUNT,
        boot.MAX_ROOT_VM_VCPU_COUNT,
    );
}

const AllowedKey = enum {
    mode,
    demo,
    swarm,
    swarm_ip,
    swarm_peers,
    mgmt_ip,
    mgmt_mac,
    boot_server,
    sums_digest,
    ssh_pubkey,
    dev_keys,
    agent,
    agent_mode,
    decoy,
    allow_insecure_boot_server,
};
const AllowedMode = enum {
    dev,
    live,
    install,
    diskless,
    persistent,
    ephemeral,
};
const AllowedAgentMode = enum { off, root, sudoer, @"non-sudoer" };
const DigestAlg = enum { sha256, sha384 };

fn findByte(s: []const u8, needle: u8) ?usize {
    for (s, 0..) |b, i| {
        if (b == needle) return i;
    }
    return null;
}

fn isSafeArgValue(val: []const u8, hex_only: bool) bool {
    if (val.len == 0) return false;
    for (val) |ch| {
        if (hex_only) {
            if (!std.ascii.isHex(ch)) return false;
        } else switch (ch) {
            '0'...'9', 'a'...'z', 'A'...'Z' => {},
            '.', '_', ':', '/', ',', '+', '-', '=', '@' => {},
            else => return false,
        }
    }
    return true;
}

fn isValidSumsDigest(val: []const u8) bool {
    if (findByte(val, ':')) |colon| {
        const alg = std.meta.stringToEnum(DigestAlg, val[0..colon]) orelse
            return false;
        const hex = val[colon + 1 ..];
        const want_len: usize = switch (alg) {
            .sha256 => 64,
            .sha384 => 96,
        };
        return hex.len == want_len and isSafeArgValue(hex, true);
    }
    return (val.len == 64 or val.len == 96) and isSafeArgValue(val, true);
}

/// Strict DSX-076 allowlist for host-supplied `/chosen/bootargs` tokens.
pub fn isAllowedBootarg(tok: []const u8) bool {
    if (!std.mem.startsWith(u8, tok, "diosix.")) return false;
    const rest = tok["diosix.".len..];
    const eq = findByte(rest, '=') orelse return false;
    const key = std.meta.stringToEnum(AllowedKey, rest[0..eq]) orelse
        return false;
    const val = rest[eq + 1 ..];
    return switch (key) {
        .mode => std.meta.stringToEnum(AllowedMode, val) != null,
        .agent_mode => std.meta.stringToEnum(AllowedAgentMode, val) != null,
        .demo => std.mem.eql(u8, val, "cli"),
        .swarm,
        .dev_keys,
        .agent,
        .decoy,
        .allow_insecure_boot_server,
        => std.mem.eql(u8, val, "0") or std.mem.eql(u8, val, "1"),
        .sums_digest => isValidSumsDigest(val),
        .swarm_ip,
        .swarm_peers,
        .mgmt_ip,
        .mgmt_mac,
        .boot_server,
        .ssh_pubkey,
        => isSafeArgValue(val, false),
    };
}

/// Sanitizes host-supplied `/chosen/bootargs` by stripping control characters,
/// collapsing consecutive whitespace, keeping only strictly allowlisted
/// `diosix.*` parameters, and bounding length to `buf.len`.
pub fn sanitizeBootargs(buf: []u8, raw: []const u8) []const u8 {
    var out_len: usize = 0;
    var i: usize = 0;
    while (i < raw.len and out_len < buf.len) {
        while (i < raw.len and
            (std.ascii.isControl(raw[i]) or raw[i] == ' ')) : (i += 1)
        {}
        const start = i;
        while (i < raw.len and
            !std.ascii.isControl(raw[i]) and raw[i] != ' ') : (i += 1)
        {}
        if (i == start) break;
        const tok = raw[start..i];
        if (!isAllowedBootarg(tok)) continue;
        const need_space: usize = if (out_len > 0) 1 else 0;
        if (out_len + need_space + tok.len > buf.len) break;
        if (need_space > 0) {
            buf[out_len] = ' ';
            out_len += 1;
        }
        @memmove(buf[out_len .. out_len + tok.len], tok);
        out_len += tok.len;
    }
    return buf[0..out_len];
}

fn isNodeEnabled(device_tree: *const dt.DeviceTree, path: []const u8) bool {
    const st_prop = device_tree.getProperty(path, "status") catch return true;
    const raw = st_prop.asText() catch return true;
    const st = std.mem.trim(u8, raw, " \t\r\n\x00");
    return std.mem.eql(u8, st, "okay") or std.mem.eql(u8, st, "ok");
}

fn resolveStdoutPath(
    device_tree: *const dt.DeviceTree,
    buf: *[128]u8,
) ?[]const u8 {
    const prop = device_tree.getProperty("/chosen", "stdout-path") catch
        return null;
    const raw = prop.asText() catch return null;
    const trimmed = std.mem.trim(u8, raw, " \t\r\n\x00");
    const colon = std.mem.indexOfScalar(u8, trimmed, ':') orelse trimmed.len;
    var path = trimmed[0..colon];
    if (path.len == 0) return null;
    if (path[0] != '/') {
        const alias_p = device_tree.getProperty("/aliases", path) catch
            return null;
        const a_raw = alias_p.asText() catch return null;
        const a_trim = std.mem.trim(u8, a_raw, " \t\r\n\x00");
        const a_col = std.mem.indexOfScalar(u8, a_trim, ':') orelse a_trim.len;
        path = a_trim[0..a_col];
        if (path.len == 0 or path[0] != '/') return null;
    }
    if (path.len > buf.len) return null;
    @memcpy(buf[0..path.len], path);
    return buf[0..path.len];
}

fn hasNonEmptyCompat(compat_raw: []const u8) bool {
    var it = std.mem.splitScalar(u8, compat_raw, 0);
    while (it.next()) |elem| {
        if (elem.len > 0) return true;
    }
    return false;
}

fn compatListContains(compat_raw: []const u8, needle: []const u8) bool {
    var it = std.mem.splitScalar(u8, compat_raw, 0);
    while (it.next()) |elem| {
        if (elem.len == 0) continue;
        if (std.mem.indexOf(u8, elem, needle) != null) return true;
    }
    return false;
}

fn compatListContainsAny(
    compat_raw: []const u8,
    needles: []const []const u8,
) bool {
    var it = std.mem.splitScalar(u8, compat_raw, 0);
    while (it.next()) |elem| {
        if (elem.len == 0) continue;
        for (needles) |needle| {
            if (std.mem.indexOf(u8, elem, needle) != null) return true;
        }
    }
    return false;
}

fn applyUartNode(
    device_tree: *const dt.DeviceTree,
    path: []const u8,
    compat_raw: []const u8,
) !bool {
    const addr = (try device_tree.readAddress(path)) orelse return false;
    if (addr == 0) return false;
    riscv.uart_base = addr;
    if (readRegRange(device_tree, path)) |r| {
        riscv.uart_size = @intCast(r.size);
    }
    if (compatListContains(compat_raw, "sifive,uart0")) {
        riscv.uart_is_sifive = true;
        riscv.uart_reg_shift = 0;
        riscv.uart_reg_io_width = 4;
    } else if (compatListContainsAny(
        compat_raw,
        &.{ "snps,dw-apb-uart", "mrvl,pxa-uart" },
    )) {
        riscv.uart_is_sifive = false;
        riscv.uart_reg_shift = 2;
        riscv.uart_reg_io_width = 4;
    } else {
        riscv.uart_is_sifive = false;
        riscv.uart_reg_shift = 0;
        riscv.uart_reg_io_width = 1;
    }
    if (device_tree.getProperty(path, "reg-shift")) |p| {
        if (p.asU32()) |shift| {
            if (shift <= 4) riscv.uart_reg_shift = @intCast(shift);
        } else |_| {}
    } else |_| {}
    if (device_tree.getProperty(path, "reg-io-width")) |p| {
        if (p.asU32()) |width| {
            if (width == 1 or width == 4) {
                riscv.uart_reg_io_width = @intCast(width);
            }
        } else |_| {}
    } else |_| {}
    return true;
}

fn readRegRange(
    device_tree: *const dt.DeviceTree,
    path: []const u8,
) ?struct { base: u64, size: u64 } {
    const reg_prop = device_tree.getProperty(path, "reg") catch return null;
    const data = reg_prop.data orelse return null;
    const parent = dt.getParent(device_tree.allocator, path) catch return null;
    defer device_tree.allocator.free(parent);
    const cells = device_tree.getAddressSizeCells(parent);
    const need = (cells.address + cells.size) * @sizeOf(u32);
    if (data.len < need) return null;
    const base = physmem.readCells(data, cells.address) catch return null;
    const size = physmem.readCells(
        data[cells.address * @sizeOf(u32) ..],
        cells.size,
    ) catch return null;
    if (size == 0) return null;
    return .{ .base = base, .size = size };
}

fn registerAllRegRanges(
    device_tree: *const dt.DeviceTree,
    path: []const u8,
    is_critical: bool,
    is_stage2_excl: bool,
) void {
    const reg_prop = device_tree.getProperty(path, "reg") catch return;
    const data = reg_prop.data orelse return;
    const parent = dt.getParent(device_tree.allocator, path) catch return;
    defer device_tree.allocator.free(parent);
    const cells = device_tree.getAddressSizeCells(parent);
    const stride = (cells.address + cells.size) * @sizeOf(u32);
    if (stride == 0) return;
    var off: usize = 0;
    while (off + stride <= data.len) : (off += stride) {
        const base = physmem.readCells(data[off..], cells.address) catch
            continue;
        const size = physmem.readCells(
            data[off + cells.address * @sizeOf(u32) ..],
            cells.size,
        ) catch continue;
        if (size == 0) continue;
        if (is_critical) {
            passthrough.registerHostForbiddenMmio(base, size);
            if (is_stage2_excl) {
                sv39x4.policy.addHostDeniedMmio(@intCast(base), @intCast(size));
            }
        } else {
            passthrough.registerAssignableMmio(base, size);
        }
    }
}

fn isCriticalForbiddenCompat(compat: []const u8) bool {
    const needles = [_][]const u8{
        "clint",            "plic",        "riscv,aplic",   "riscv,imsics",
        "riscv,iommu",      "riscv,iopmp", "pci-host-ecam", "pci-host-cam",
        "pcie",             "tpm",         "syscon",        "sifive,test",
        "reboot",           "poweroff",    "watchdog",      "wdt",
        "uart",             "ns16550",     "serial",        "clock-controller",
        "reset-controller",
    };
    return compatListContainsAny(compat, &needles);
}

fn isStage2ExcludedCompat(compat: []const u8) bool {
    const needles = [_][]const u8{
        "riscv,iopmp", "syscon", "reboot", "poweroff", "watchdog", "wdt", "tpm",
    };
    return compatListContainsAny(compat, &needles);
}

fn isMemoryOrCpuNode(device_tree: *const dt.DeviceTree, path: []const u8) bool {
    if (std.mem.startsWith(u8, path, "/cpus") or
        std.mem.startsWith(u8, path, "/memory") or
        std.mem.startsWith(u8, path, "/reserved-memory"))
    {
        return true;
    }
    const prop = device_tree.getProperty(path, "device_type") catch
        return false;
    const raw = prop.asText() catch return false;
    const t = std.mem.trim(u8, raw, " \t\r\n\x00");
    return std.mem.eql(u8, t, "memory") or std.mem.eql(u8, t, "cpu");
}

fn registerPciMmioRanges(
    device_tree: *const dt.DeviceTree,
    path: []const u8,
) void {
    const prop = device_tree.getProperty(path, "ranges") catch return;
    const data = prop.data orelse return;
    const parent = dt.getParent(device_tree.allocator, path) catch return;
    defer device_tree.allocator.free(parent);
    const p_cells = device_tree.getAddressSizeCells(parent);
    const c_cells = device_tree.getAddressSizeCells(path);
    if (c_cells.address != 3 or p_cells.address == 0 or c_cells.size == 0) {
        return;
    }
    const stride = (3 + p_cells.address + c_cells.size) * @sizeOf(u32);
    var off: usize = 0;
    while (off + stride <= data.len) : (off += stride) {
        const flags = std.mem.readInt(u32, data[off..][0..4], .big);
        const space_code = (flags >> 24) & 3;
        if (space_code != 2 and space_code != 3) continue;
        const cpu_off = off + 3 * @sizeOf(u32);
        const sz_off = cpu_off + p_cells.address * @sizeOf(u32);
        const base = physmem.readCells(data[cpu_off..], p_cells.address) catch
            continue;
        const size = physmem.readCells(data[sz_off..], c_cells.size) catch
            continue;
        if (base != 0 and size != 0) {
            passthrough.registerAssignableMmio(base, size);
        }
    }
}

pub fn discoverHostPeripherals(device_tree: *const dt.DeviceTree) !void {
    defer passthrough.activateFdtAllowlist();

    var uart_found = false;
    var stdout_buf: [128]u8 = undefined;
    if (resolveStdoutPath(device_tree, &stdout_buf)) |sp| {
        if (isNodeEnabled(device_tree, sp)) {
            if (device_tree.getProperty(sp, "compatible")) |cp| {
                if (cp.data) |ct| {
                    uart_found = try applyUartNode(device_tree, sp, ct);
                }
            } else |_| {}
        }
    }

    var dt_it = device_tree.iter("/", boot.MAX_DT_DISCOVERY_DEPTH);
    while (dt_it.next()) |path| {
        if (!isNodeEnabled(device_tree, path)) continue;
        if (isMemoryOrCpuNode(device_tree, path)) continue;
        const compat_prop = device_tree.getProperty(path, "compatible") catch
            continue;
        const compat_raw = compat_prop.data orelse continue;
        if (!hasNonEmptyCompat(compat_raw)) continue;

        if (compatListContains(compat_raw, "riscv,iommu")) {
            if (readRegRange(device_tree, path)) |r| {
                riscv.iommu_base = @intCast(r.base);
                riscv.iommu_size = @intCast(r.size);
                passthrough.registerHardwareIommu(
                    @intCast(r.base),
                    @intCast(r.size),
                );
            }
            continue;
        }

        const is_crit = isCriticalForbiddenCompat(compat_raw);
        if (is_crit) {
            registerAllRegRanges(
                device_tree,
                path,
                true,
                isStage2ExcludedCompat(compat_raw),
            );
            if (compatListContainsAny(
                compat_raw,
                &.{ "pci-host-ecam", "pci-host-cam", "pcie" },
            )) {
                registerPciMmioRanges(device_tree, path);
            }
        } else {
            registerAllRegRanges(device_tree, path, false, false);
        }

        if (compatListContainsAny(compat_raw, &.{ "clint", "sifive,clint0" })) {
            if (readRegRange(device_tree, path)) |r| {
                riscv.clint_base = @intCast(r.base);
                riscv.clint_size = @intCast(r.size);
            } else if (try device_tree.readAddress(path)) |addr| {
                riscv.clint_base = addr;
            }
        } else if (!uart_found and compatListContainsAny(
            compat_raw,
            &.{
                "sifive,uart0",
                "snps,dw-apb-uart",
                "mrvl,pxa-uart",
                "ns16550a",
                "uart",
            },
        )) {
            uart_found = try applyUartNode(device_tree, path, compat_raw);
        } else if (compatListContains(compat_raw, "sifive,test")) {
            if (readRegRange(device_tree, path)) |r| {
                riscv.test_device_base = @intCast(r.base);
                riscv.test_device_size = @intCast(r.size);
            } else if (try device_tree.readAddress(path)) |addr| {
                riscv.test_device_base = addr;
            }
        } else if (compatListContainsAny(
            compat_raw,
            &.{ "plic", "sifive,plic" },
        )) {
            if (readRegRange(device_tree, path)) |r| {
                riscv.plic_base = @intCast(r.base);
                riscv.plic_size = @intCast(r.size);
            } else if (try device_tree.readAddress(path)) |addr| {
                riscv.plic_base = addr;
            }
            passthrough.plic.parsePlicInterruptsExtended(device_tree, path);
        }
    }
}

test "boot policy RAM scaling, vCPU clamping, and compat matching" {
    _ = @import("tests.zig");
    std.testing.refAllDecls(@This());
    const testing = std.testing;
    const mib: usize = 1024 * 1024;
    const gib: usize = 1024 * mib;
    for ([_][2]usize{
        .{ 512 * mib, 128 * mib },  .{ 1 * gib, 256 * mib },
        .{ 1536 * mib, 384 * mib }, .{ 2 * gib, 512 * mib },
        .{ 128 * gib, 512 * mib },
    }) |c| try testing.expectEqual(c[1], computeRootVmRamBytes(c[0]));
    for ([_][2]usize{ .{ 0, 4 }, .{ 1, 1 }, .{ 2, 2 }, .{ 64, 4 } }) |c| {
        try testing.expectEqual(c[1], computeRootVmVcpuCount(c[0]));
    }
    try testing.expect(isCriticalForbiddenCompat("jh7110-crg\x00syscon\x00"));
    try testing.expect(!isCriticalForbiddenCompat("foo,sys\x00con,bar\x00"));
}
